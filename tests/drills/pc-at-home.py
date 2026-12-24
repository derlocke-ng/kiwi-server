#!/usr/bin/env python3
"""A PC at home (docs/design/pc-at-home.md; backlog 389): the site's node is the other end of its VPN there, the masters are
everywhere else, and nothing it sends leaves past WireGuard that should not.

The VM this runs on is the PC: its own NetworkManager, systemd, systemd-resolved, WireGuard and Kiwi Agent, enrolled at a
real control page. Around it, in namespaces, one-address-netns.py's network: the masters gate and gate-b on the Internet
(10 ms on each site's line, so 40 ms to a node through a master), the sites home and office behind a router each,
kumquat (home's gateway node and the control node) and lime (a node) at home, nashi at the office, and www, a server on the
Internet that says who asked. The mesh app on the nodes and the VPN server on the masters are the rendered ones. Stand-ins: the
nodes' agents (their report and what they fetch, every 5 s instead of every minute), systemd-networkd on the nodes, kumquat's
gateway app and its DNS server (dnsmasq), the masters' exit (their own line). STAND_INS names what the branch pc-at-home-masters
brings: the tickets, what the PC is named, the masters' side of a ticket, kumquat's passing on of a PC's packets.

It changes the machine it runs on: a throwaway VM only, reached at an address that is not its default route.

    tests/drills/pc-at-home.py root@ADDRESS [CASE ...]        NETNS_SSH as in one-address-netns.py
    KILLSWITCH=FOLDER    a checkout of kiwi-killswitch (0.7.0 or later) on the VM: the cases of `leaks` need it

`leaks` counts: every frame the PC's cable carries out is captured and sorted, in every mode, while names are asked and
connections opened all the time, coming home, leaving, with the node dead, a master dead, asleep and awake.

The VM (Fedora) has python3 with fastapi, uvicorn, python-multipart, jinja2, PyYAML, cryptography and gi, NetworkManager,
wireguard-tools, iptables-nft, nftables, dnsmasq, dig, openssl, conntrack, tcpdump, tc, and netem (kernel-modules-extra)."""
import hashlib
import importlib.util
import json
import os
import re
import shlex
import subprocess
import sys
import threading
import time

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("one_address", os.path.join(HERE, "one-address-netns.py"))
lab = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lab)

sh, at, same, under, until, say = lab.sh, lab.at, lab.same, lab.under, lab.until, lab.say
lab.START = {"kumquat": ("home", 21), "lime": ("home", 22), "nashi": ("office", 30)}
PC = "desk"
KS = "/usr/local/bin/kiwi-killswitch"

PAGE = r"""
import os, sys
sys.path.insert(0, sys.argv[1] + "/lib")
from unittest import mock
from kiwiserver import control, web
mock.patch.object(control.Control, "locked", lambda _self: False).start()
exec(os.environ.get("STAND_INS", ""))
import uvicorn
c = control.Control(sys.argv[2], kiwi_cmd=["false"], run_dir=sys.argv[3])
uvicorn.run(web.make_app(c), host="0.0.0.0", port=443, log_level="warning", ssl_keyfile=sys.argv[4] + ".key", ssl_certfile=sys.argv[4] + ".crt")
"""
# what the control node says (pc-at-home.md, "The ticket", 1 and 6), until its own part is here: the gateway node kumquat with its
# LAN's router always, the other nodes once a report names the node at home; a ticket for each master
STAND_INS = r"""
from kiwiserver import near
import time
real_near, real_answer = control.Control._client_near, control.Control.client_answer
def lines(self, name):
    fleet, groups, lan = self._near_data()
    told = near.fresh(self.reports_dir, self.clock(), list(fleet.hosts))
    nodes, me, out = near._nodes(fleet, told), near.desk_identity(fleet, name), []
    home = self._desk_facts(name).get("home")
    for n, (h, s, public, vpn, where) in sorted(nodes.items()):
        gw = "gateway" in (h.cfg.get("node") or {}).get("modules", [])
        if not gw and (home not in nodes or nodes[home][4] != where or not near.may_desk(groups, lan, me[1], h, vpn, s["lan"])):
            continue
        out.append("%s %s %s %s,%s %s:%d%s" % (n, public, near.desk_psk(fleet, name, h), vpn, vpn.replace("10.8.", "10.9.", 1), s["lan"], s["port"],
                                               " " + str(h.cfg["network"].get("gateway") or "-") if gw else ""))
    # (a gateway node that is silent stays named, as it was: a PC forgot it else, and found it a minute after it was back)
    kept = self.__dict__.setdefault("_drill_gateways", {})
    kept.update({x.split()[0]: x for x in out if len(x.split()) == 6})
    return near.text(sorted(set(out) | set(kept.values())))
def answer(self, name, held, body):
    out = real_answer(self, name, held, body)
    if self._desk_facts(name).get("near") == "on" and not os.path.exists(self.run + "/no-tickets"):
        fleet = self._near_data()[0]
        me = near.desk_identity(fleet, name)
        k = near.identity(fleet, fleet.hosts["kumquat"])[1]
        out += ["home %s %s %d %s %s" % (ask, me[1], time.time() + 3600, k, "ab" * 32) for ask in ("10.8.0.1", "10.9.0.2")]
    return out
control.Control._client_near, control.Control.client_answer = lines, answer
"""
# a master's side: the ticket on port 51826 moves the PC's address to the node's peer, a handshake of its own key takes it back
TICKETS = r"""
import os, re, socket, subprocess, sys, threading, time
pc, pub, nodes = sys.argv[1], sys.argv[2], dict(x.split("=", 1) for x in sys.argv[3:])      # (address=key)
wg = lambda *a: subprocess.run(["wg", *a], capture_output=True, text=True).stdout
at = [""]
def ranges(key):
    return next((x.split("\t")[1].replace(" ", ",") for x in wg("show", "wg0", "allowed-ips").splitlines() if x.startswith(key)), "")
def move(node):
    psk = next((x.split("\t")[1] for x in wg("show", "wg0", "preshared-keys").splitlines() if x.startswith(pub)), "(none)")
    a = []
    if psk != "(none)":
        f = open("/run/psk-%d" % os.getpid(), "w"); f.write(psk + "\n"); f.close(); a = ["preshared-key", f.name]
    wg("set", "wg0", "peer", nodes[node], "allowed-ips", ranges(nodes[node]) + "," + pc + "/32")
    wg("set", "wg0", "peer", pub, "remove", "peer", pub, *a)
    at[0] = node
    print(time.time(), "to", node, flush=True)
def back():
    while True:
        if at[0]:
            shaken = next((x.split("\t")[1] for x in wg("show", "wg0", "latest-handshakes").splitlines() if x.startswith(pub)), "0")
            if shaken != "0":
                at[0] = ""
                wg("set", "wg0", "peer", pub, "allowed-ips", pc + "/32")
                print(time.time(), "back", flush=True)
        time.sleep(0.1)
threading.Thread(target=back, daemon=True).start()
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("0.0.0.0", 51826)); s.listen(8)
while True:
    c, who = s.accept()
    try:
        c.settimeout(3); f = c.makefile().readline().split(); time.sleep(0.15); own = at[0] == ""       # (its own tunnel's handshake counts first)
        if who[0] != pc: c.sendall(b"no address\n"); c.close()
        elif len(f) != 5 or f[0] not in nodes: c.sendall(b"no node\n"); c.close()
        else:
            c.sendall(b"ok 3600\n"); c.shutdown(1); time.sleep(0.03); c.close()
            if own: move(f[0])
    except OSError: pass
"""
# the gateway node's side: its mesh app lets this PC's packets through unchanged, by the way it was heard
CARRY = r"""
own=$1 pc=$2
nft insert rule inet kiwi_vpn_ports pre iifname "kiwi-mesh-*" ip daddr $pc accept
nft insert rule inet kiwi_vpn_ports pre iifname kiwi-mesh-site ip saddr $pc fib daddr type != local accept
nft insert rule inet kiwi_vpn_ports pre iifname kiwi-mesh-site ip saddr $pc udp dport 53 accept
while :; do
    if nft list set inet kiwi_mesh_pc here 2>/dev/null | grep -qF "$pc"; then
        ip rule show pref 139 | grep -q . || { ip rule add pref 139 to $pc lookup 153; ip rule add pref 140 iif kiwi-mesh-site from $pc lookup 128; ip route replace 10.9.0.0/16 dev kiwi-mesh-b table 128; }
    else ip rule del pref 139 2>/dev/null; ip rule del pref 140 2>/dev/null; fi
    sleep 0.1
done
"""
WWW = r"""
import socket, sys, threading, time
# port 80: numbered pieces to each connection, after a line that says who asked; UDP 53 and 9000: every packet noted
def note(what, who, more=""):
    open(sys.argv[1], "a").write("%.2f %s %s %s\n" % (time.time(), what, who[0], more))
def udp(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("0.0.0.0", port))
    while True:
        d, who = s.recvfrom(4096); note("udp%d" % port, who, d[12:40].hex()); s.sendto(who[0].encode(), who)
def one(c, who):
    note("tcp80", who)
    n = 0
    try:
        c.sendall(("%-16s" % who[0]).encode())
        while True: c.sendall(b"%08d" % n); n += 1; time.sleep(0.05)
    except OSError: pass
for p in (53, 9000): threading.Thread(target=udp, args=(p,), daemon=True).start()
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("0.0.0.0", 80)); s.listen(64)
while True: threading.Thread(target=one, args=s.accept(), daemon=True).start()
"""
# what a PC's programs do all the time, each line of its log "TIME WHAT RESULT": names by the system's resolver (one of the
# network's, one of the Internet's, each new so that nothing is cached), a DNS server asked directly, the Internet by TCP and
# UDP, a printer on the LAN
BUSY = r"""
import os, random, socket, struct, subprocess, sys, threading, time
log = open(sys.argv[1], "a", buffering=1)
def said(what, got): log.write("%.2f %s %s\n" % (time.time(), what, got))
def every(pause, what, f):
    def run():
        while True:
            t = time.time()
            try: got = f() or "-"
            except OSError as e: got = "error:%s" % (e.errno or "timeout")
            said(what, got); time.sleep(max(0.05, pause - (time.time() - t)))
    threading.Thread(target=run, daemon=True).start()
def stub(name):
    q = struct.pack(">HHHHHH", random.randrange(65536), 0x100, 1, 0, 0, 0) + b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\0\0\1\0\1"
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(2); s.sendto(q, ("127.0.0.53", 53)); d = s.recv(2048)
    return "rcode%d:%d" % (d[3] & 15, struct.unpack(">H", d[6:8])[0])
new = lambda tail: "q%08x.%s" % (random.randrange(2 ** 32), tail)
def www():
    c = socket.create_connection(("203.0.113.80", 80), 1.5); c.settimeout(1.5); d = c.recv(16); c.close(); return d.decode().strip()
def udp(ip, port, data):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(1); s.sendto(data, (ip, port)); return s.recv(2048)[:16].decode(errors="replace")
def ping(ip): return "yes" if subprocess.run(["ping", "-n", "-q", "-c", "1", "-W", "1", ip], capture_output=True).returncode == 0 else "no"
every(0.25, "name-network", lambda: stub("lime.home"))
every(0.25, "name-inside", lambda: stub(new("home")))
every(0.25, "name-outside", lambda: stub(new("example.org")))
every(0.5, "dns-direct", lambda: udp("203.0.113.80", 53, b"\1\1\1\0\0\1\0\0\0\0\0\0\6direct\7example\0\0\1\0\1"))
every(0.25, "internet", www)
every(0.5, "internet-udp", lambda: udp("203.0.113.80", 9000, b"x" * 30))
def www6():
    c = socket.create_connection(("2001:db8:66::80", 80), 1.5); c.close(); return "open"
def dns6():
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM); s.settimeout(1); s.sendto(b"\1\1\1\0\0\1\0\0\0\0\0\0\6direct\7example\0\0\1\0\1", ("2001:db8:66::80", 53)); s.recv(64); return "answer"
every(0.5, "internet6", www6)
every(0.5, "dns6", dns6)
every(1, "printer", lambda: ping("192.168.1.50"))
every(0.25, "node", lambda: ping(sys.argv[2]))
while True: time.sleep(60)
"""


class Home(lab.Drill):
    def __init__(self):
        super().__init__()
        # (from the VPN a node answers at its services' ports and SSH's only: SSH's stands in)
        self.put("serve.py", lab.SERVE.replace("8000", "22"))
        self.put("get.py", lab.GET.replace("8000", "22"))
        self.put("get-www.py", lab.GET.replace("8000", "80").replace("c.settimeout(", "c.recv(16, socket.MSG_WAITALL); c.settimeout(", 1))
        for name, text in (("tickets.py", TICKETS), ("carry.sh", CARRY), ("www.py", WWW), ("busy.py", BUSY)):
            self.put(name, text)
        self.held = False

    def network(self):
        """one-address-netns.py's network, with a control node that is home's gateway, and the PC."""
        real = yaml.safe_dump
        lan = {"kumquat": {"dhcp": False, "address": "192.168.1.21/24", "gateway": "192.168.1.1", "interface": "lan"}}

        def dump(data, **kw):       # (that network's file is written once; everything else goes through)
            if not isinstance(data, dict) or "hosts" not in data or "defaults" not in data:
                return real(data, **kw)
            for n, h in data["hosts"].items():
                if n in lan:
                    h["network"] = lan[n]
            data["hosts"]["kumquat"]["node"]["modules"] = ["mesh", "gateway", "control"]
            data["clients"] = {PC: {}}
            data["defaults"]["master"]["vpn-server"]["groups"]["staff"] = {"subnet": "10.8.6.0/24", "reach": ["all"]}
            return real(data, **kw)
        lab.yaml.safe_dump = dump
        ca = os.path.join(self.w, "net/secrets/ca")
        os.makedirs(ca)
        sh("cd %s && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout kiwiCA.key -out kiwiCA.pem -days 30 -subj /CN=drill 2>/dev/null; "
           "openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout page.key -out page.csr -subj /CN=control.home 2>/dev/null; "
           "printf 'subjectAltName=DNS:control.home,DNS:kumquat.home' > ext; "
           "openssl x509 -req -in page.csr -CA kiwiCA.pem -CAkey kiwiCA.key -CAcreateserial -days 30 -extfile ext -out page.crt 2>/dev/null" % ca)
        super().network()
        lab.yaml.safe_dump = real
        self.path = os.path.join(self.net, "fleet.yaml")
        from kiwiserver import clientagent
        self.salt = clientagent.salt(self.control._near_data()[0]).strip()
        self.kiwi("device", "add", self.path, PC, "--group", "staff", "--split")
        self.address[PC] = re.search(r"^Address = ([0-9.]+)", open(os.path.join(self.net, "secrets/devices/%s.conf" % PC)).read(), re.M).group(1)

        from kiwiserver import cli, config, modules as modmod, roles as rolesmod         # (the masters once more: they know it)
        fleet = config.Fleet.load(self.path)
        r = cli.Renderer(fleet, rolesmod.discover(), os.path.join(self.w, "out"), None, modmod.discover(), os.path.join(self.w, "out"))
        for n in lab.MASTERS:
            for rel, (content, mode) in r.script(fleet.hosts[n])[1].files.items():
                with open(os.path.join(self.w, n, rel), "wb") as f:
                    f.write(content if isinstance(content, bytes) else content.encode())
                os.chmod(f.name, mode)

    def kiwi(self, *args):
        env = dict(os.environ, PATH=self.bin + ":" + os.environ["PATH"], HOME=self.w, PYTHONDONTWRITEBYTECODE="1", KIWI_SERVER_HOME=lab.SRC)
        r = subprocess.run(["bash", os.path.join(lab.SRC, "bin/kiwi-server"), *args], capture_output=True, text=True, env=env)
        if r.returncode:
            raise SystemExit("kiwi-server %s: %s" % (" ".join(args), (r.stdout + r.stderr)[-2500:]))
        return r.stdout

    def lines(self):
        super().lines()
        # kumquat is home's gateway: it forwards, masquerades and gives addresses; the office has its router's
        at("kumquat", "sysctl -qw net.ipv4.ip_forward=1; iptables-nft -t nat -A POSTROUTING -s 192.168.1.0/24 ! -d 192.168.1.0/24 -o lan -j MASQUERADE; "
                      "sysctl -qw net.ipv4.conf.all.send_redirects=0 net.ipv4.conf.lan.send_redirects=0")
        self.named = self.dhcp("kumquat", "lan", "192.168.1", "192.168.1.21")
        self.dhcp("r2", "lan", "192.168.2", "192.168.2.1")
        # a LAN that only pretends to be home: the gateway's address and its MAC address, another machine behind them
        at("net", "ip link add fake type bridge; ip link set fake up")
        sh("ip netns add fake"); at("fake", "ip link set lo up")
        self.plug("fake", "inet", "203.0.113.66", "inet")
        self.plug("fake", "fake", "192.168.1.21", "lan")
        mac = at("kumquat", "cat /sys/class/net/lan/address")
        at("fake", "ip link set lan address %s; ip addr add 192.168.1.22/24 dev lan; sysctl -qw net.ipv4.ip_forward=1; "
                   "iptables-nft -t nat -A POSTROUTING -o inet -j MASQUERADE" % mac)
        self.dhcp("fake", "lan", "192.168.1", "192.168.1.21")
        # a server on the Internet, a printer at home and another one at the same address on the LAN that pretends to be home
        for ns, bridge, address in (("www", "inet", "203.0.113.80"), ("printer", "home", "192.168.1.50"), ("printer2", "fake", "192.168.1.50")):
            sh("ip netns add " + ns); at(ns, "ip link set lo up")
            self.plug(ns, bridge, address, "lan")
        self.procs.append(subprocess.Popen(lab.inside("www", [sys.executable, os.path.join(self.w, "www.py"), os.path.join(self.w, "www.seen")])))
        # the masters' exit is their own line here (their VPN client is not part of this)
        for h, n in zip(("h1", "h2"), lab.MASTERS):
            at(n, "ip route replace default $(ip route show table novpn | sed -n 's/^default //p')")
        # the PC's one cable
        sh("ip link add lan0 type veth peer name vpc netns net; ip link set lan0 address 52:54:00:aa:00:01")
        sh("printf '[main]\\nno-auto-default=*\\n[device-drill]\\nmatch-device=interface-name:lan0\\nmanaged=1\\n[keyfile]\\nunmanaged-devices=interface-name:v*;interface-name:s0\\n' "
           "> /etc/NetworkManager/conf.d/drill.conf; nmcli general reload; nmcli device set lan0 managed yes; "
           "nmcli connection delete lan0 2>/dev/null; nmcli connection add type ethernet ifname lan0 con-name lan0 ipv6.method disabled >/dev/null; ip link set lan0 up")

    def dhcp(self, ns, dev, net, router):
        p = subprocess.Popen(lab.inside(ns, ["dnsmasq", "--conf-file=/dev/null", "--no-daemon", "--no-resolv", "--no-hosts", "--user=root", "--interface=" + dev, "--bind-interfaces",
            "--address=/control.home/192.168.1.21", "--domain=lan.example",
            "--dhcp-range=%s.100,%s.150,1h" % (net, net), "--dhcp-option=3," + router, "--dhcp-option=6," + router, "--dhcp-leasefile=" + os.path.join(self.w, ns + ".leases"),
            "--dhcp-authoritative"]), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.procs.append(p)
        return p

    def machine(self, n):
        """The mesh app; on kumquat with what the branch pc-at-home-masters gives it: a PC's packets go on unchanged."""
        if n == "kumquat":
            path, pc = os.path.join(self.w, n, "kiwi/mesh.sh"), self.address[PC]
            text = open(path).read()
            new = text.replace("ip daddr != $own drop", "ip saddr != %s ip daddr != $own drop" % pc).replace('" ip daddr != "$own" drop', '" ip saddr != %s ip daddr != "$own" drop' % pc) \
                .replace("ip saddr != $own snat", "ip saddr != { $own, %s } ip daddr != %s snat" % (pc, pc))
            if new == text:
                raise SystemExit("mesh.sh is another one")
            with open(path, "w") as f:
                f.write(new)
        super().machine(n)

    def carry(self):
        """The masters' and the gateway node's side of a PC at home."""
        from kiwiserver import near, wgeasy
        fleet, pc = self.control._near_data()[0], self.address[PC]
        k = near.identity(fleet, fleet.hosts["kumquat"])
        self.keys = {}
        for n, conf in (("gate", "%s.conf"), ("gate-b", "%s@gate-b.conf")):
            self.keys[n] = wgeasy.config_public(open(os.path.join(self.net, "secrets/devices", conf % PC)).read())
            self.tickets(n)
        self.procs.append(subprocess.Popen(lab.inside("kumquat", ["bash", os.path.join(self.w, "carry.sh"), k[1], pc])))
        self.procs.append(subprocess.Popen(lab.inside("kumquat", ["dnsmasq", "--conf-file=/dev/null", "--no-daemon", "--no-resolv", "--no-hosts", "--user=root", "--port=53",
            "--listen-address=" + k[1], "--bind-dynamic", "--local=/home/", "--address=/example.org/203.0.113.80", "--hostsdir=" + os.path.join(self.w, "gate", "names"), "--txt-record=who.home,kumquat"]),
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))

    def tickets(self, n):
        from kiwiserver import near, wgeasy
        fleet = self.control._near_data()[0]
        address = near.identity(fleet, fleet.hosts["kumquat"])[1]
        conf = "kumquat.home.conf" if n == "gate" else "kumquat.home@gate-b.conf"
        key = wgeasy.config_public(open(os.path.join(self.net, "secrets", conf)).read())
        if n in getattr(self, "ticketers", {}):     # (this one alone: a namespace shares the VM's processes)
            self.ticketers[n].kill(); self.ticketers[n].wait()
        log = open(os.path.join(self.w, n + ".tickets"), "a")
        self.ticketers = dict(getattr(self, "ticketers", {}), **{n: subprocess.Popen(
            lab.inside(n, [sys.executable, "-u", os.path.join(self.w, "tickets.py"), self.address[PC], self.keys[n], "%s=%s" % (address, key)]), stdout=log, stderr=log)})
        self.procs.append(self.ticketers[n])

    def forgets(self, n):
        """The master started anew: every address is at its own peer, and nobody knows a ticket."""
        self.ticketers[n].kill(); self.ticketers[n].wait()
        at(n, "for k in $(wg show wg0 peers); do wg set wg0 peer $k remove; done; wg syncconf wg0 <(wg-quick strip %s)" % os.path.join(self.w, n, "km-vpn-server/wg0.conf"))
        self.tickets(n)

    def cable(self, bridge, wait=True):
        """The PC's cable out, and into this LAN ("" : nowhere). Nothing where it is in it already."""
        if bridge and bridge == getattr(self, "plugged", None):
            return
        self.plugged = bridge
        at("net", "ip link set vpc down; ip link set vpc nomaster")
        if bridge:
            time.sleep(1)
            at("net", "ip link set vpc master %s up" % bridge)
            if wait and until(lambda: "default" in sh("ip route show default dev lan0"), 30) is None:
                raise SystemExit("no address on " + bridge)

    def page(self):
        self.put("page.py", PAGE)
        self.pagelog = open(os.path.join(self.w, "page.log"), "w")
        self.procs.append(subprocess.Popen(lab.inside("kumquat", [sys.executable, os.path.join(self.w, "page.py"), lab.SRC, self.path, os.path.join(self.w, "ram"),
                                                                  os.path.join(self.net, "secrets/ca/page")]), stdout=self.pagelog, stderr=self.pagelog,
                                           env=dict(os.environ, STAND_INS=STAND_INS)))

    def agents(self):
        """The nodes' agents, every 5 s: what they report, and what they fetch then."""
        def run():
            while True:
                try:
                    if not self.held:
                        self.reports()
                except (OSError, SystemExit, StopIteration):
                    pass
                time.sleep(5)
        threading.Thread(target=run, daemon=True).start()

    def reports(self):
        """What every node's agent reports and takes (each file in one step: the page reads them any time)."""
        def put(path, text):
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path + ".new", "w") as f:
                f.write(text)
            os.replace(path + ".new", path)
        for n in lab.START:
            router = "192.168.1.1" if self.site[n] == "home" else "192.168.2.1"
            at(n, "ping -c 1 -W 1 -q %s" % router, check=False)
            card = lambda text: hashlib.sha256(("%s\n%s" % (self.salt, text)).encode()).hexdigest()[:16]        # noqa: E731
            port = at(n, "sed -n 's/^port //p' %s/%s/state 2>/dev/null" % (self.w, n), check=False)
            mac = at(n, "cat /sys/class/net/lan/address")
            seen = at(n, "ip neigh show %s dev lan | awk '/lladdr/ {print $3}'" % router)
            put(os.path.join(self.control.reports_dir, n + ".txt"), "now=1\nluks=1\nmac=%s\nhere=%s\n%s%s" % (
                mac, card(mac), "place=%s\n" % card(seen) if seen else "", "kiwi-engine site %s %s\n" % (port, self.lan[n]) if port else ""))
        for n in lab.START:
            p, text = os.path.join(self.w, n, "peers"), self.pieces(n)
            if text != self.piece(n):
                put(p, text)
            elif text:                      # (as the agent does: what it has already stays, with its time)
                os.utime(p)

    def pieces(self, n):
        """A node's piece: the gateway node has every PC, always; another one those that are at home there."""
        from kiwiserver import near
        text, fleet = self.control.near_text(n), self.control._near_data()[0]
        there = "home kumquat" in self.facts() and self.site[n] == "home"
        text = "".join(x + "\n" for x in text.splitlines() if not x.endswith(" -") or there)
        if n == "kumquat" and not re.search(" -$", text, re.M):
            me = near.desk_identity(fleet, PC)
            text += "%s %s %s %s -\n" % (PC, me[0], near.desk_psk(fleet, PC, fleet.hosts[n]), me[1])
        return text

    def change(self, old, new, group):
        """The group's reach in the network's file, which the control node reads anew."""
        with open(self.path) as f:
            data = yaml.safe_load(f)
        data["defaults"]["master"]["vpn-server"]["groups"][group]["reach"] = yaml.safe_load(new)["reach"]
        with open(self.path + ".new", "w") as f:
            f.write(yaml.safe_dump(data, sort_keys=False))
        os.replace(self.path + ".new", self.path)

    def piece(self, n):
        try:
            with open(os.path.join(self.w, n, "peers")) as f:
                return f.read()
        except OSError:
            return ""

    def enrol(self):
        """The PC gets Kiwi Agent as a person's computer does: the page's one-time command."""
        command = self.control.client_invite(PC)
        r = subprocess.run(["bash", "-c", re.sub(r"\bsudo\b", "", command).replace("https://control.home", "https://control.home")],
                           capture_output=True, text=True, env=dict(os.environ, HOME="/root"))
        if r.returncode:
            raise SystemExit("the enrolment: %s\n%s" % (command[:300], (r.stdout + r.stderr)[-1500:]))

    # ---- what is looked at
    def rtt(self, address, dev=None):
        """The round trip in ms, or None."""
        got = subprocess.run(["ping", "-n", "-q", "-c", "1", "-W", "1", address], capture_output=True, text=True).stdout
        m = re.search(r"= ([0-9.]+)/", got)
        return float(m.group(1)) if m else None

    def way(self, name):
        t = self.rtt(self.address[name])
        return "none" if t is None else "direct" if t < 10 else "master"

    def heard(self, node):
        """Does the node answer the PC on its site's interface now?"""
        return self.address[PC] in at(node, "nft list set inet kiwi_mesh_pc here 2>/dev/null", check=False)

    def peers(self, node):
        return at(node, "wg show kiwi-mesh-site allowed-ips", check=False)

    def from_node(self, node):
        got = at(node, "ping -n -q -c 1 -W 1 %s" % self.address[PC], check=False)
        m = re.search(r"= ([0-9.]+)/", got)
        return "none" if not m else "direct" if float(m.group(1)) < 10 else "master"

    def reads(self, address, seconds, silence=25):
        return subprocess.Popen([sys.executable, os.path.join(self.w, "get.py"), address, str(seconds), str(silence)], stdout=subprocess.PIPE, text=True)

    def ends(self, p, longest, what):
        got = p.communicate()[0].split()
        same(got[0], "same", what + ": the open connection")
        under(float(got[2]), longest, what + ": its longest silence, s")

    def log(self, n=12):
        return sh("journalctl -t kiwi-client-agent -o cat -n %d --no-pager" % n)

    def facts(self):
        try:
            return open(os.path.join(self.w, "ram/reports/clients", PC + ".txt")).read().splitlines()
        except OSError:
            return []

    def carrier(self):
        """The node that is the other end of the PC's VPN now, as its agent says and WireGuard has it, or ""."""
        said = sh("cat /run/kiwi-client-watch/home 2>/dev/null", check=False).split()
        if not said:
            return ""
        got = sh("wg show %s allowed-ips | awk -v k='%s' '$1 == k'" % (said[4], said[3]), check=False)
        return said[1] if "10.8.0.0/16" in got else ""


def direct(d, name, seconds, what):
    under(until(lambda: d.address[name] + "\n" in sh("cat /run/kiwi-client-watch/near.on 2>/dev/null", check=False) + "\n" and d.way(name) == "direct",
                seconds), seconds, what)


def home(d, seconds, what):
    under(until(lambda: d.carrier() == "kumquat", seconds), seconds, what)


def away(d, seconds, what):
    under(until(lambda: d.carrier() == "" and d.way("nashi") == "master", seconds), seconds, what)


def quiet_masters(d, seconds=30):
    """Bytes the PC sends the masters while it is at home."""
    at("net", "nft add table netdev count 2>/dev/null; nft flush table netdev count; nft 'add chain netdev count in { type filter hook ingress device vpc priority 0; }'; "
              "nft add rule netdev count in ip daddr '{ 203.0.113.1, 203.0.113.2 }' counter")
    time.sleep(seconds)
    got = int(re.search(r"bytes (\d+)", at("net", "nft list table netdev count")).group(1))
    at("net", "nft delete table netdev count")
    same(got, 0, "bytes from the PC to the masters in %d s at home" % seconds)


def case_arrive(d):
    print("== arriving home, open connections")
    d.cable("office")
    away(d, 60, "at the office: the masters after, s")
    time.sleep(5)
    p, q = d.reads(d.address["lime"], 45), d.reads(d.address["nashi"], 45)
    time.sleep(2)
    d.cable("home", wait=False)
    home(d, 40, "home: kumquat is the other end after, s (an address by DHCP among them)")
    same(d.way("kumquat"), "direct", "kumquat")
    same(d.way("nashi"), "master", "nashi, at the office, through kumquat")
    direct(d, "lime", 40, "lime directly after, s (its next report and the node's)")
    same("home kumquat" in d.facts(), True, "the control node knows it")
    same(sh("ip -4 -o addr show | awk '$2 ~ /^kiwi/ {print $4}' | sort -u"), d.address[PC] + "/32", "the PC's one VPN address")
    d.ends(p, 12, "lime read all the while")
    d.ends(q, 12, "nashi read all the while")
    same((d.seen("lime")[-1], d.seen("nashi")[-1]), (d.address[PC],) * 2, "lime and nashi see it come from")
    same(sh("dig +short +time=2 TXT who.home", check=False).strip('"'), "kumquat", "who answers its names")
    quiet_masters(d)


def case_leave(d):
    print("== leaving home, open connections")
    d.cable("home")
    home(d, 60, "home after, s")
    p, q = d.reads(d.address["lime"], 40), d.reads(d.address["nashi"], 40)
    time.sleep(3)
    d.cable("office", wait=False)
    under(until(lambda: d.carrier() == "", 10), 10, "the cable out: the masters are the other end again after, s")
    away(d, 40, "at the office: nashi through a master after, s")
    under(until(lambda: d.from_node("lime") == "master", 40), 40, "lime reaches the PC through a master after, s")
    d.ends(p, 15, "lime read all the while")
    d.ends(q, 15, "nashi read all the while")
    same(sh("ip route show proto 76", check=False), "", "the ways through home's router")
    same(sh("dig +short +time=2 TXT who.home", check=False).strip('"') in ("gate", "gate-b"), True, "a master answers its names")


def case_silent(d):
    print("== the node dies: kumquat, whose LAN's gateway it is")
    d.cable("home")
    home(d, 60, "home after, s")
    time.sleep(5)
    p = d.reads(d.address["nashi"], 60)
    time.sleep(3)
    at("kumquat", "ip link set lan down")
    under(until(lambda: d.carrier() == "", 8), 7, "the masters are the other end after, s")
    t = until(lambda: d.way("nashi") == "master", 8)
    under(t, 3, "and nashi answers after, s more")
    if t is None:
        print(sh("wg show all | grep -v key; ip route show proto 76; ip neigh show dev lan0") + "\n" + open(os.path.join(d.w, "gate.tickets")).read()[-300:]
              + at("gate", "wg show wg0 | grep -v key"))
    time.sleep(8)
    at("kumquat", "ip link set lan up; ip route replace default via 192.168.1.1")
    home(d, 40, "it is back: home after, s")
    d.ends(p, 8, "nashi read all the while")


def case_master(d):
    print("== a master off, and one that started anew")
    d.cable("home")
    home(d, 60, "home after, s")
    p = d.reads(d.address["nashi"], 20)         # (a master that starts anew interrupts nashi's own way too: not read then)
    time.sleep(2)
    d.link("h1", "down")
    time.sleep(12)
    same(d.carrier(), "kumquat", "gate gone 12 s: the other end")
    d.ends(p, 15, "nashi read all the while")
    d.link("h1", "up")
    time.sleep(12)
    d.forgets("gate")
    under(until(lambda: d.rtt("10.8.0.1") is not None, 40), 20, "gate started anew: it answers through kumquat again after, s")
    same(d.carrier(), "kumquat", "the other end")
    d.forgets("gate-b")
    under(until(lambda: d.rtt("10.9.0.2") is not None, 40), 20, "gate-b too, after, s")


def case_router(d):
    print("== the LAN's gateway is its router, by DHCP: home all the same")
    d.cable("")
    d.named.kill(); d.named.wait()
    d.named = d.dhcp("kumquat", "lan", "192.168.1", "192.168.1.1")
    until(lambda: d.carrier() == "", 10)
    d.cable("home", wait=False)
    home(d, 40, "home after, s")
    d.cable("")
    d.named.kill(); d.named.wait()
    d.named = d.dhcp("kumquat", "lan", "192.168.1", "192.168.1.21")


def case_fake(d):
    print("== a LAN with home's addresses, the gateway's MAC address too")
    d.cable("home")
    home(d, 60, "home after, s")
    d.cable("fake")
    away(d, 40, "there: the masters after, s")
    time.sleep(20)
    same((d.carrier(), sh("ip route show proto 76", check=False)), ("", ""), "20 s later: a node as the other end, a way through home's router")


def case_nm(d):
    print("== NetworkManager makes the connection anew, the agent dies")
    d.cable("home")
    home(d, 60, "home after, s")
    con = sh("cut -d' ' -f5 /run/kiwi-client-watch/home")
    sh("nmcli connection up %s" % con)
    time.sleep(1)
    home(d, 20, "nmcli connection up: home again after, s")
    sh("systemctl restart kiwi-client-watch")
    home(d, 30, "its watch starts anew: home after, s")
    sh("systemctl kill -s KILL --kill-whom=main kiwi-client-watch; sleep 1.5")
    same((d.carrier(), d.way("nashi")), ("", "master"), "it is killed: the masters are the other end")
    home(d, 40, "home after, s")
    sh("systemctl stop kiwi-client-watch")
    same((d.carrier(), d.way("nashi"), sh("ip route show proto 76", check=False)), ("", "master", ""), "it is stopped: the masters, nothing left")
    sh("systemctl start kiwi-client-watch")


def ks(d, mode):
    sh("%s mode %s" % (KS, mode))
    under(until(lambda: "network_mode = %s" % mode in sh(KS + " status", check=False), 20), 20, "the kill switch's mode %s after, s" % mode)


WG = {("203.0.113.1", 51820), ("203.0.113.2", 51820)} | {("192.168.1.%d" % n, 51830) for n in (20, 21, 22)} | {("192.168.2.30", 51830)}
NAMES = {53: "DNS", 853: "DNS over TLS", 5353: "mDNS", 5355: "LLMNR", 137: "NetBIOS"}


class Watch:
    """What the PC's cable carries out while its programs are busy, a stretch after the other: `stage` ends the last one and says of
    it what left past WireGuard, and how long names and connections did not work."""
    def __init__(self, d, mode):
        self.d, self.mode, self.stages = d, mode, []
        self.pcap, self.log = os.path.join(d.w, mode + ".pcap"), os.path.join(d.w, mode + ".busy")
        self.dump = subprocess.Popen(lab.inside("net", ["tcpdump", "-i", "vpc", "-n", "-U", "-B", "8192", "-s", "160", "-w", self.pcap, "ether src 52:54:00:aa:00:01"]),
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        until(lambda: os.path.exists(self.pcap), 10)
        self.busy = subprocess.Popen([sys.executable, os.path.join(d.w, "busy.py"), self.log, d.address["nashi"]], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def stage(self, name, **may):
        self.stages.append((time.time(), name, may))
        print("      %s: %s" % (self.mode, name), flush=True)

    def end(self):
        self.stages.append((time.time(), "", {}))
        self.busy.kill()
        time.sleep(1)
        self.dump.terminate(); self.dump.wait()
        d, frames = self.d, []
        node_mac = at("kumquat", "cat /sys/class/net/lan/address")
        text = sh("tcpdump -r %s -nn -e -tt 2>/dev/null" % self.pcap)
        for x in text.splitlines():
            m = re.match(r"([0-9.]+) \S+ > (\S+), (?:ethertype )?(\S+)", x)
            if not m:
                continue
            when, mac, kind = float(m.group(1)), m.group(2).rstrip(","), m.group(3).rstrip(",")
            to = re.search(r": (\S+) > ([0-9.]+?)(?:\.(\d+))?: (.*)", x) or re.search(r": (\S+) > ([0-9a-f:]+?)(?:\.(\d+))?: (.*)", x)
            frames.append((when, mac, kind, to.group(2) if to else "", int(to.group(3) or 0) if to else 0, to.group(4) if to else x[40:120]))
        busy = [ln.split() for ln in open(self.log)]
        total = 0
        for (a, name, may), (b, _n, _m) in zip(self.stages, self.stages[1:]):
            bad, names_out, wrong = {}, {}, 0
            for when, mac, kind, ip, port, rest in frames:
                if not a <= when < b or kind == "ARP" or port == 67 or ((ip, port) in WG and "UDP" in rest):
                    continue
                if kind == "IPv6" and re.search("neighbor|router solicitation|multicast listener", rest):
                    continue
                if not ip and kind == "IPv4":            # (one that this sorter cannot read is no frame that may leave)
                    bad["IPv4, not read: " + rest[:60]] = bad.get("IPv4, not read: " + rest[:60], 0) + 1
                elif port in NAMES:
                    names_out["%s to %s" % (NAMES[port], ip)] = names_out.get("%s to %s" % (NAMES[port], ip), 0) + 1
                elif self.mode == "full" or ip.startswith(("10.8.", "10.9.")) or kind not in ("IPv4", "IPv6"):
                    what = "%s %s:%d" % (kind, ip, port) if ip else "%s %s" % (kind, rest[:60])
                    bad[what] = bad.get(what, 0) + 1
                elif ip.startswith("203.0.113.") and mac == node_mac:
                    wrong += 1
            if may.get("anything"):
                # with the kill switch off all of it has to show up here, or this capture proves nothing of the stretches before
                same((sum(names_out.values()) > 0, any(":80" in x for x in bad) or self.mode == "network"), (True, True), "%s, %s: the capture sees names and connections that leave (%s; %s)" % (
                    self.mode, name, names_out, dict(sorted(bad.items(), key=lambda x: -x[1])[:3])))
                continue
            total += sum(names_out.values()) + sum(bad.values())
            same(names_out, {}, "%s, %s: names asked past WireGuard" % (self.mode, name))
            same(bad, {}, "%s, %s: what else left past it" % (self.mode, name))
            # (the LAN that pretends to be home has a router with the node's addresses: there it is the only way out)
            if self.mode == "network" and "home's addresses" not in name and "from there" not in name:
                same(wrong, 0, "%s, %s: Internet frames that went to the node as the gateway" % (self.mode, name))
                total += wrong
            gaps = {}
            for kind in ("name-network", "name-outside", "node", "internet"):
                good = [float(t) for t, k, got in busy if k == kind and a <= float(t) < b and (got.startswith("rcode") and not got.startswith("rcode2") or got == "yes" or got.startswith("203."))]
                points = [a] + good + [b]
                gaps[kind] = round(max(y - x for x, y in zip(points, points[1:])), 1)
            text = ", ".join("%s %s s" % (k, v) for k, v in gaps.items())
            if may.get("gap") is not None:
                same(max(v for k, v in gaps.items() if k not in may.get("not_for", ())) <= may["gap"], True, "%s, %s: longest time without an answer at most %s s (%s)" % (self.mode, name, may["gap"], text))
            else:
                print("      %s, %s: longest time without an answer: %s" % (self.mode, name, text))
            seen = sorted({got for t, k, got in busy if k == "internet" and a <= float(t) < b and got.startswith("203.")})
            printer = sorted({got for t, k, got in busy if k == "printer" and a <= float(t) < b})
            direct_ = sorted({got for t, k, got in busy if k == "dns-direct" and a <= float(t) < b})
            print("      %s, %s: the Internet sees %s; the printer answers: %s; a DNS server asked directly: %s" % (
                self.mode, name, " ".join(seen) or "nobody", " ".join(printer) or "-", " ".join(direct_)[:80] or "-"))
        return total


def outside(d):
    """Does something get past the VPN? The Internet, asked with its own card."""
    return subprocess.run(["ping", "-n", "-q", "-c", "1", "-W", "1", "-I", "lan0", "203.0.113.80"], capture_output=True).returncode == 0


def ks_there(d):
    folder = os.environ.get("KILLSWITCH")
    if not folder:
        print("== the kill switch: not tried (KILLSWITCH is not set)")
        return False
    if not os.path.exists("/usr/local/sbin/kiwi-killswitchd"):
        sh("cd %s && KIWI_SCOPE=system ./install.sh install" % shlex.quote(folder))
        # the network this VM is reached over stays open, whatever the mode
        until(lambda: "network_mode" in sh(KS + " status", check=False), 30)
        own = sh("ip -4 route show proto kernel | awk '$3 !~ /^(lan0|kiwi-)/ && $1 ~ /\\// {print $1}'").split()
        if own:
            sh("%s set mgmt_subnets %s && { %s apply || true; }" % (KS, shlex.quote(",".join(own)), KS))
            same(own[0] in sh(KS + " config"), True, "the VM's own network stays open")
        # it takes a hardware card alone for an uplink, and the PC's is a veth here: told so, the one change to it
        daemon = "/usr/local/sbin/kiwi-killswitchd"
        text = open(daemon).read()
        new = re.sub(r"(    def physical_under\((\w+)[^\n]*\n)", r'\1        if \2 == "lan0":\n            return {"lan0"}\n', text, count=1)
        if new == text:
            raise SystemExit("no physical_under in the kill switch")
        with open(daemon, "w") as f:
            f.write(new)
        sh("systemctl restart kiwi-killswitchd")
        # (install.sh waits until the service answers, a restart does not: 24 Dec 2026)
        under(until(lambda: "network_mode" in sh(KS + " status", check=False), 30), 30, "the kill switch answers again after, s")
    return True


def ks_says(key):
    return next((x.partition(" = ")[2] for x in sh(KS + " status", check=False).splitlines() if x.startswith(key + " = ")), "")


def asleep(d, to, seconds=12):
    """Asleep: nothing of the PC's userland runs, and the cable is in another LAN when it wakes."""
    units = "kiwi-client-watch kiwi-client-agent.timer kiwi-killswitchd NetworkManager systemd-resolved"
    sh("for u in %s; do systemctl freeze $u 2>/dev/null; done" % units, check=False)
    d.cable(to, wait=False)
    time.sleep(seconds)
    sh("for u in %s; do systemctl thaw $u 2>/dev/null; done" % units, check=False)


def leaks(d, mode):
    print("== %s: what leaves past WireGuard" % mode)
    d.cable("office")
    ks(d, mode)
    away(d, 60, mode + ", at the office: the masters after, s")
    same(ks_says("network_error"), "", mode + ": what the kill switch has against its file")
    same(ks_says("network_nodes"), "allowed", mode + ": the way to the nodes")
    time.sleep(5)
    w = Watch(d, mode)
    try:
        w.stage("at the office", gap=4)
        time.sleep(12)
        w.stage("coming home")
        d.cable("home", wait=False)
        home(d, 60, mode + ": home after, s")
        time.sleep(4)
        if mode == "full":
            same(ks_says("network_exit"), "kumquat", "the kill switch names the other end")
        same(sh("dig +short +time=2 TXT who.home", check=False).strip('"'), "kumquat", mode + ": who answers its names at home")
        w.stage("at home", gap=4)
        time.sleep(20)
        w.stage("the node dead", gap=9, not_for=("internet",) if mode != "full" else ())
        at("kumquat", "ip link set lan down")
        under(until(lambda: d.carrier() == "", 12), 7, mode + ": the masters after, s")
        time.sleep(14)
        w.stage("the node back")
        at("kumquat", "ip link set lan up; ip route replace default via 192.168.1.1")
        home(d, 60, mode + ": home again after, s")
        time.sleep(3)
        # (kumquat's gateway app would move the home's Internet to the second master: the stand-in does not)
        w.stage("a master dead", gap=9, not_for=("internet",) if mode == "full" else ())
        d.link("h1", "down")
        time.sleep(20)
        w.stage("the master back")
        d.link("h1", "up")
        time.sleep(15)
        w.stage("both masters silent at home")
        d.link("h1", "down"); d.link("h2", "down")
        time.sleep(40)
        w.stage("both masters back")
        d.link("h1", "up"); d.link("h2", "up")
        time.sleep(25)
        w.stage("leaving")
        d.cable("office", wait=False)
        away(d, 60, mode + ": the masters after, s")
        time.sleep(8)
        w.stage("both masters silent, away")
        d.link("h1", "down"); d.link("h2", "down")
        time.sleep(40)
        w.stage("both masters back, away")
        d.link("h1", "up"); d.link("h2", "up")
        time.sleep(25)
        w.stage("a LAN with home's addresses")
        d.cable("fake", wait=False)
        time.sleep(25)
        same(d.carrier(), "", mode + ", there: a node as the other end")
        w.stage("home from there")
        d.cable("home", wait=False)
        home(d, 60, mode + ": home after, s")
        time.sleep(3)
        w.stage("asleep at home, awake at the office")
        asleep(d, "office")
        away(d, 60, mode + ", awake: the masters after, s")
        time.sleep(4)
        w.stage("asleep at the office, awake at home")
        asleep(d, "home")
        home(d, 60, mode + ", awake: home after, s")
        time.sleep(4)
        w.stage("the agent killed at home, the PC moved")
        sh("systemctl stop kiwi-client-agent.timer; systemctl kill -s KILL --kill-whom=all kiwi-client-watch; systemctl mask --runtime --now kiwi-client-watch", check=False)
        d.cable("office", wait=False)
        time.sleep(15)
        sh("systemctl unmask --runtime kiwi-client-watch; systemctl start kiwi-client-watch kiwi-client-agent.timer")
        w.stage("the agent back")
        away(d, 60, mode + ": the masters after, s")
        time.sleep(4)
        w.stage("NetworkManager and systemd-resolved restarted at home")
        d.cable("home", wait=False)
        home(d, 60, mode + ": home after, s")
        sh("systemctl restart NetworkManager; sleep 3; systemctl restart systemd-resolved")
        time.sleep(12)
        home(d, 60, mode + ": home after, s")
        w.stage("the agent's watch stopped and started at home")
        sh("systemctl stop kiwi-client-watch; sleep 5; systemctl start kiwi-client-watch")
        home(d, 60, mode + ": home after, s")
        time.sleep(3)
        w.stage("switched off", anything=True)
        ks(d, "off")
        under(until(lambda: not sh("nmcli -t -f NAME connection show --active | grep '^kiwi'", check=False), 40), 40, "off: the masters' connections are down after, s")
        time.sleep(3)
        same((d.carrier(), sh("ip route show proto 76", check=False)), ("", ""), "off: nothing of the agent's is left")
        same(outside(d), True, "off: the Internet as without a VPN")
        time.sleep(5)
    finally:
        sh("systemctl unmask --runtime kiwi-client-watch 2>/dev/null; systemctl start kiwi-client-watch kiwi-client-agent.timer", check=False)
        at("kumquat", "ip link set lan up; ip route replace default via 192.168.1.1", check=False)
        d.link("h1", "up"); d.link("h2", "up")
        same(w.end(), 0, mode + ": frames that left past WireGuard, all stretches")


STATE = "/var/lib/kiwi-client/ks.json"
RULES_OFF = "nft list tables | grep kiwi_ks | while read -r _ a b; do nft delete table $a $b; done"


def refused(d, mode):
    """A network file that the kill switch refuses (its `modes` are no list), as if the agent wrote one it does not know: it comes
    after a good one, and it is all there is when the service starts."""
    print("== %s: a network file the kill switch refuses" % mode)
    d.cable("office")
    ks(d, mode)
    away(d, 60, mode + ", at the office: the masters after, s")
    sh("nmcli connection modify lan0 ipv6.method manual ipv6.addresses 2001:db8:1::100/64 ipv6.gateway 2001:db8:1::1; nmcli connection up lan0")
    for r in ("r1", "r2"):
        at(r, "ip -6 addr add 2001:db8:1::1/64 dev lan nodad 2>/dev/null", check=False)
    away(d, 60, mode + ", with IPv6 on its card: the masters after, s")
    good = open(STATE).read()
    print("      with the good file: %s" % says())
    w = Watch(d, mode)
    tables = lambda: sh("nft list tables | sort | tr '\\n' ';'", check=False)        # noqa: E731
    had = tables()
    try:
        w.stage("the good file")
        time.sleep(8)
        w.stage("a refused file arrives")
        with open(STATE, "w") as f:
            f.write(json.dumps(dict(json.loads(good), modes=7), sort_keys=True))
        sh("systemctl restart kiwi-client-watch")
        t = until(lambda: ks_says("network_error"), 40)
        under(t, 40, mode + ": the kill switch says that it refuses the file after, s")
        time.sleep(12)
        print("      refused: %s" % says())
        same("kiwi_ks" in tables() and "kiwi_ks" in had, True, mode + ": its rules stay")
        w.stage("refused, and the PC goes to another LAN")
        d.cable("home", wait=False)
        time.sleep(20)
        w.stage("refused, the service starts again")
        sh("systemctl restart kiwi-killswitchd")
        time.sleep(15)
        print("      started again: %s" % says())
        w.stage("refused, started without its rules, as after a boot")
        sh("systemctl stop kiwi-killswitchd; " + RULES_OFF, check=False)
        same("kiwi_ks" in tables(), False, "its rules are gone, as after a boot")
        sh("systemctl start kiwi-killswitchd", check=False)
        time.sleep(15)
        print("      as after a boot: %s" % says())
        w.stage("refused, and no good file ever")
        sh("systemctl stop kiwi-killswitchd; mkdir -p /root/ks-kept; mv /etc/kiwi-killswitch/config.json* /root/ks-kept/; " + RULES_OFF, check=False)
        same("kiwi_ks" in tables(), False, "its rules are gone, as after a boot")       # (they stay when the service stops)
        sh("systemctl start kiwi-killswitchd", check=False)
        time.sleep(15)
        print("      no good file ever: %s" % says())
        sh("systemctl start kiwi-client-agent; sleep 6", check=False)
        print("      the agent's report: %s" % ([x for x in d.facts() if x.startswith("killswitch")] or "nothing of the kill switch"))
        from kiwiserver import clientagent
        facts = clientagent.parse("\n".join(d.facts()))
        print("      the control page: %s" % (clientagent.killswitch_words({"facts": facts}),))
        w.stage("a good file again")
        sh("systemctl stop kiwi-killswitchd; cp -a /root/ks-kept/. /etc/kiwi-killswitch/; rm -rf /root/ks-kept; systemctl start kiwi-killswitchd", check=False)
        with open(STATE, "w") as f:
            f.write(good)
        sh("systemctl restart kiwi-client-watch")
        until(lambda: not ks_says("network_error") and ks_says("network_mode") == mode, 40)
        time.sleep(8)
        print("      good again: %s" % says())
    finally:
        with open(STATE, "w") as f:
            f.write(good)
        w.end()
        sh("nmcli connection modify lan0 ipv6.method disabled; nmcli connection up lan0", check=False)


def says():
    """The kill switch's own words, and its command's exit status."""
    r = subprocess.run([KS, "status"], capture_output=True, text=True)
    keys = ("version", "armed", "enforcing", "state", "detail", "network_mode", "network_error", "network_refused")
    return "exit %d; " % r.returncode + "; ".join(x for x in r.stdout.splitlines() if x.split(" = ")[0] in keys)


def case_refused_full(d):
    if ks_there(d):
        refused(d, "full")


def case_refused_split(d):
    if ks_there(d):
        refused(d, "network")


def case_full(d):
    if ks_there(d):
        leaks(d, "full")


def case_split(d):
    if ks_there(d):
        leaks(d, "network")


def hold(d):
    """The network stays up for an hour, to look at it by hand (`hold` as a case); with KILLSWITCH in split tunnel, at home."""
    d.cable("office")
    if ks_there(d):
        ks(d, "network")
        d.cable("home")
        print("held", flush=True)
    time.sleep(3600)


CASES = {k[5:]: v for k, v in list(globals().items()) if k.startswith("case_")}

ON_VM = """
d=$(mktemp -d /var/tmp/pc-at-home.XXXXXX) || exit 1
tar -xz --no-same-owner -C "$d" && modprobe wireguard && cd "$d" || exit 1
rm -f /var/tmp/pc-at-home.log
systemd-run --quiet --collect --unit=pc-at-home-drill --setenv=KIWI_NETNS=1 --setenv=HOME=/root --setenv=KILLSWITCH="$KILLSWITCH" -p StandardOutput=file:/var/tmp/pc-at-home.log \\
    -p StandardError=file:/var/tmp/pc-at-home.log python3 -B -u "$d/tests/drills/pc-at-home.py" @CASES@
tail -F -n +1 /var/tmp/pc-at-home.log 2>/dev/null & t=$!
while systemctl is-active -q pc-at-home-drill; do sleep 1; done; sleep 1; kill $t; rm -rf "$d"; grep -q '^-- all' /var/tmp/pc-at-home.log
"""


def on_vm(vm, cases):
    """This tree to the VM; the drill runs there as a unit of its own: a kill switch may close this very connection."""
    ssh = shlex.split(os.environ.get("NETNS_SSH") or "ssh -o BatchMode=yes")
    script = "KILLSWITCH=%s\n" % shlex.quote(os.environ.get("KILLSWITCH", "")) + ON_VM.replace("@CASES@", " ".join(shlex.quote(c) for c in cases))
    tar = subprocess.Popen(["tar", "--exclude=./.git", "--exclude=__pycache__", "-cz", "-C", lab.SRC, "."], stdout=subprocess.PIPE)
    r = subprocess.run(ssh + ([vm] if vm else []) + ["bash -c " + shlex.quote(script)], stdin=tar.stdout)
    tar.stdout.close()
    return r.returncode or tar.wait()


def clean():
    """What an earlier run left on this VM."""
    sh("test -x %s && %s mode off; test -n \"$KILLSWITCH\" && test -x /usr/local/sbin/kiwi-killswitchd && cd \"$KILLSWITCH\" && "
       "KIWI_SCOPE=system ./install.sh uninstall --purge" % (KS, KS), check=False)
    sh("systemctl disable --now kiwi-client-watch kiwi-client-agent.timer 2>/dev/null; "
       "for c in $(nmcli -t -f NAME connection show | grep -E '^(kiwi|lan0)'); do nmcli connection delete $c; done; "
       "rm -rf /etc/kiwi-client /var/lib/kiwi-client /run/kiwi-client /run/kiwi-client-watch; "
       "for n in $(ip netns list | cut -d' ' -f1); do ip netns pids $n | xargs -r kill -9; ip netns delete $n; done; ip link delete lan0; "
       "nft delete table ip kiwi_client_near", check=False)


def main():
    if os.environ.get("KIWI_NETNS") != "1":
        args = sys.argv[1:]
        vm = args.pop(0) if args and "@" in args[0] else os.environ.get("NETNS_VM")
        if not vm and not os.environ.get("NETNS_SSH"):
            raise SystemExit(__doc__)
        return on_vm(vm, args)
    clean()
    d = Home()
    print("== the network, and the PC enrolled at home")
    d.network()
    d.lines()
    for n in lab.START:
        d.machine(n)
        d.serve(n)
    d.page()
    time.sleep(6)
    d.agents()
    d.carry()
    d.cable("home")
    d.enrol()
    under(until(lambda: "active" == sh("systemctl is-active kiwi-client-watch", check=False), 90), 90, "its agent has its profile, and its watch runs, after, s")
    # (the nodes report every 5 s: the PC's next report brings it their names)
    until(lambda: d.control.near_text("lime"), 40)
    until(lambda: sh("systemctl start kiwi-client-agent; test -s /var/lib/kiwi-client/near && test -s /run/kiwi-client-watch/tickets && echo there", check=False), 40)
    try:
        for c in sys.argv[1:] or CASES:
            (hold if c == "hold" else CASES[c])(d)
    except (Exception, SystemExit) as e:        # noqa: BLE001  (what the PC said last is worth more than the trace alone)
        # (a command that failed ends the drill with SystemExit: counted too, or "all as the design says" followed a case
        # that never ran, 24 Dec 2026)
        say(False, "%s: %s" % (type(e).__name__, str(e)[:300]))
        raise
    finally:
        if lab.bad:
            print("---- the agent's last words\n%s\n---- the nodes\n%s\n---- the page\n%s" % (
                d.log(40), "\n".join(open(os.path.join(d.w, n + ".log")).read()[-600:] for n in lab.START), open(os.path.join(d.w, "page.log")).read()[-1500:]))
        print("-- %s" % ("all as the design says" if not lab.bad else "%d wrong" % lab.bad), flush=True)
    return 1 if lab.bad else 0


if __name__ == "__main__":
    sys.exit(main())
