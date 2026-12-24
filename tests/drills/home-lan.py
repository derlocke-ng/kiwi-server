#!/usr/bin/env python3
"""A PC at home (docs/design/one-address.md; backlog 389): on a LAN its agent checked, a PC reaches the nodes there directly
over the LAN, at their VPN address, and through a master everywhere else.

The VM this runs on is the PC: its own NetworkManager, systemd, systemd-resolved, WireGuard and Kiwi Agent, enrolled at a
real control page. Around it, in namespaces, one-address-netns.py's network: the masters gate and gate-b on the Internet
(10 ms on each site's line, so 40 ms to a node through a master), the sites home and office behind a router each,
kumquat (home's gateway and the control node) and lime (a node) at home, nashi at the office. The mesh app on the nodes is
the rendered one. Stand-ins: the nodes' agents (their report and what they fetch, every 5 s instead of every minute),
systemd-networkd on the nodes, kumquat's gateway app (it forwards and masquerades), its DHCP server (dnsmasq).

It changes the machine it runs on: a throwaway VM only, reached at an address that is not its default route.

    tests/drills/home-lan.py root@ADDRESS [CASE ...]        NETNS_SSH as in one-address-netns.py
    KILLSWITCH=FOLDER    a checkout of kiwi-killswitch: also the cases with it, full and network

modules/mesh has to be the mesh app 0.7.0 or later: an older one takes no PC as a peer.

The VM (Fedora) has python3 with fastapi, uvicorn, python-multipart, jinja2, PyYAML and cryptography, NetworkManager,
wireguard-tools, iptables-nft, nftables, dnsmasq, dig, openssl, conntrack."""
import hashlib
import importlib.util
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
import uvicorn
c = control.Control(sys.argv[2], kiwi_cmd=["false"], run_dir=sys.argv[3])
uvicorn.run(web.make_app(c), host="0.0.0.0", port=443, log_level="warning", ssl_keyfile=sys.argv[4] + ".key", ssl_certfile=sys.argv[4] + ".crt")
"""


class Home(lab.Drill):
    def __init__(self):
        super().__init__()
        # (from the VPN a node answers at its services' ports and SSH's only: SSH's stands in)
        self.put("serve.py", lab.SERVE.replace("8000", "22"))
        self.put("get.py", lab.GET.replace("8000", "22"))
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
        self.dhcp("kumquat", "lan", "192.168.1", "192.168.1.21")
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
        # the PC's one cable
        sh("ip link add lan0 type veth peer name vpc netns net; ip link set lan0 address 52:54:00:aa:00:01")
        sh("printf '[main]\\nno-auto-default=*\\n[device-drill]\\nmatch-device=interface-name:lan0\\nmanaged=1\\n[keyfile]\\nunmanaged-devices=interface-name:v*;interface-name:s0\\n' "
           "> /etc/NetworkManager/conf.d/drill.conf; nmcli general reload; nmcli device set lan0 managed yes; "
           "nmcli connection delete lan0 2>/dev/null; nmcli connection add type ethernet ifname lan0 con-name lan0 ipv6.method disabled >/dev/null; ip link set lan0 up")

    def dhcp(self, ns, dev, net, router):
        self.procs.append(subprocess.Popen(lab.inside(ns, ["dnsmasq", "--conf-file=/dev/null", "--no-daemon", "--no-resolv", "--no-hosts", "--user=root", "--interface=" + dev, "--bind-interfaces",
            "--address=/control.home/192.168.1.21",
            "--dhcp-range=%s.100,%s.150,1h" % (net, net), "--dhcp-option=3," + router, "--dhcp-option=6," + router, "--dhcp-leasefile=" + os.path.join(self.w, ns + ".leases"),
            "--dhcp-authoritative"]), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))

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
                                                                  os.path.join(self.net, "secrets/ca/page")]), stdout=self.pagelog, stderr=self.pagelog))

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
            p, text = os.path.join(self.w, n, "peers"), self.control.near_text(n)
            if text != self.piece(n):
                put(p, text)
            elif text:                      # (as the agent does: what it has already stays, with its time)
                os.utime(p)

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
        return open(os.path.join(self.w, "ram/reports/clients", PC + ".txt")).read().splitlines()


def direct(d, name, seconds, what):
    # (its agent says so too: on this LAN a computer without its VPN up reaches the nodes through the gateway, as fast)
    under(until(lambda: d.address[name] + "\n" in sh("cat /run/kiwi-client-watch/near.on 2>/dev/null", check=False) + "\n" and d.way(name) == "direct",
                seconds), seconds, what)


def master(d, name, seconds, what):
    under(until(lambda: d.way(name) == "master", seconds), seconds, what)


def case_arrive(d):
    print("== arriving home, an open connection")
    d.cable("office")
    master(d, "lime", 40, "at the office: lime through a master after, s")
    time.sleep(8)
    same(d.way("lime"), "master", "at the office, lime")
    same("near on" in d.facts(), False, "the PC says it is on a checked LAN")
    p = d.reads(d.address["lime"], 60)
    time.sleep(2)
    d.cable("home", wait=False)
    direct(d, "lime", 50, "home: lime directly after, s (an address by DHCP and the nodes' next report among them)")
    direct(d, "kumquat", 20, "and kumquat, the gateway, s")
    same(d.way("nashi"), "master", "nashi, at the office")
    same(d.from_node("lime"), "direct", "lime reaches the PC")
    same(sh("ip -4 -o addr show | awk '$2 ~ /^kiwi/ {print $4}' | sort -u"), d.address[PC] + "/32", "the PC's one VPN address")
    d.ends(p, 12, "lime read all the while")
    same(d.seen("lime")[-1], d.address[PC], "lime sees it come from")


def case_leave(d):
    print("== leaving home, an open connection")
    d.cable("home")
    direct(d, "lime", 60, "home: lime directly after, s")
    p = d.reads(d.address["lime"], 40)
    time.sleep(2)
    d.cable("office", wait=False)
    under(until(lambda: d.from_node("lime") == "master", 40), 40, "gone: lime reaches the PC through a master after, s")
    same(d.way("lime"), "master", "and the PC lime")
    d.ends(p, 15, "lime read all the while")
    under(until(lambda: d.address[PC] not in d.piece("lime"), 90), 90, "the control node names the PC to lime no more after, s")
    under(until(lambda: d.address[PC] not in d.peers("lime"), 20), 20, "and lime has no peer for it after, s")
    same(sh("test -s /run/kiwi-client-watch/near.on && echo there", check=False), "", "the PC's peers")


def case_range(d):
    print("== connections to the second master's address of a node, home and away")
    other = d.address["lime"].replace("10.8.", "10.9.", 1)
    d.cable("office")
    master(d, "lime", 40, "at the office: lime through a master after, s")
    until(lambda: d.rtt(other), 20)
    p, q = d.reads(d.address["lime"], 70), []
    for _ in range(8):                  # (each at another moment of the turn to the direct way)
        q.append(d.reads(other, 110, 100))
        time.sleep(0.31)
    d.cable("home", wait=False)
    direct(d, "lime", 50, "home: lime directly after, s")
    under(until(lambda: (d.rtt(other) or 99) < 10, 5), 5, "and at the second master's address, s")
    r = d.reads(other, 50)              # (one opened at home)
    time.sleep(12)
    d.cable("office", wait=False)
    under(until(lambda: d.from_node("lime") == "master", 40), 40, "gone: lime reaches the PC through a master after, s")
    until(lambda: d.rtt(other), 20)
    same(d.rtt(other) > 10, True, "at the second master's address through that master")
    d.ends(p, 12, "opened away, at its VPN address")
    # (the second master learns where the PC is now with the next packet of the PC to it: WireGuard's keepalive after 25 s, when
    # nothing else goes there. So does every PC with two masters that comes to another network)
    for x in q:
        d.ends(x, 60, "opened away, at the second master's address")
    d.ends(r, 12, "opened at home, at the second master's address")


def case_silent(d):
    print("== the direct way fails, the LAN stays")
    d.cable("home")
    direct(d, "lime", 60, "home: lime directly after, s")
    time.sleep(3)
    p = d.reads(d.address["lime"], 45)
    time.sleep(3)
    at("lime", "nft add table inet cut; nft 'add chain inet cut in { type filter hook input priority -300; }'; nft 'add chain inet cut out { type filter hook output priority -300; }'; "
               "nft add rule inet cut in iifname lan udp dport 51830 ip saddr != 192.168.1.21 drop; nft add rule inet cut out oifname lan udp sport 51830 ip daddr != 192.168.1.21 drop")
    master(d, "lime", 20, "nothing passes between the PC and lime on the LAN: through a master after, s")
    same(d.way("kumquat"), "direct", "kumquat stays")
    time.sleep(5)
    at("lime", "nft delete table inet cut")
    direct(d, "lime", 25, "it does again: directly after, s")
    d.ends(p, 10, "lime read all the while")


def case_gateway(d):
    print("== the gateway off (kumquat, whose LAN it is, and the way to the Internet)")
    d.cable("home")
    direct(d, "lime", 60, "home: lime directly after, s")
    at("kumquat", "ip link set lan down")
    left = until(lambda: not sh("test -s /run/kiwi-client-watch/near.on && echo there", check=False), 75)
    under(left, 75, "the LAN counts as checked no more: no peer after, s")
    at("kumquat", "ip link set lan up; ip route replace default via 192.168.1.1")
    under(until(lambda: d.way("lime") in ("master", "direct"), 60), 60, "the gateway is back: lime again after, s")
    direct(d, "lime", 120, "and directly after, s")


def case_master(d):
    print("== a master off")
    d.cable("home")
    direct(d, "lime", 60, "home: lime directly after, s")
    other = d.address["lime"].replace("10.8.", "10.9.", 1)
    p, q = d.reads(d.address["lime"], 25), d.reads(other, 25)
    time.sleep(2)
    d.link("h1", "down")
    for _ in range(10):
        same(d.way("lime"), "direct", "gate gone, lime") if _ in (0, 9) else None
        time.sleep(1)
    same((d.rtt(other) or 99) < 10, True, "at the address gate-b's DNS server gives for it: directly")
    under(until(lambda: "prefer gate-b" in open("/run/kiwi-client/connect").read(), 15), 15, "the agent finds gate silent, with direct peers there, after, s")
    d.link("h1", "up")
    d.ends(p, 1, "lime read all the while")
    d.ends(q, 1, "and at its address in gate-b's range")
    under(until(lambda: "prefer gate\n" in open("/run/kiwi-client/connect").read(), 60), 60, "gate back: asked again after, s")


def case_fake(d):
    print("== a LAN that only pretends to be home: the gateway's address and MAC address, no certificate")
    d.cable("home")
    direct(d, "lime", 60, "home: lime directly after, s")
    d.put("tls.py", "import http.server, ssl, sys\ns = http.server.HTTPServer(('0.0.0.0', 443), http.server.SimpleHTTPRequestHandler)\n"
                    "c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain(sys.argv[1] + '.crt', sys.argv[1] + '.key'); s.socket = c.wrap_socket(s.socket, server_side=True); s.serve_forever()\n")
    sh("cd %s && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout own.key -out own.crt -days 3 -subj /CN=control.home "
       "-addext subjectAltName=DNS:control.home 2>/dev/null" % d.w)
    at("fake", "nft add table inet count; nft 'add chain inet count in { type filter hook input priority -300; }'; nft add rule inet count in iifname lan udp dport 51830 counter")
    for what in ("nobody answers there", "somebody answers with a certificate of its own"):
        tls = subprocess.Popen(lab.inside("fake", [sys.executable, os.path.join(d.w, "tls.py"), os.path.join(d.w, "own")]),
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) if "own" in what else None
        d.cable("fake")
        master(d, "lime", 40, what + ": lime through a master after, s")
        came = lambda: re.search(r"counter packets (\d+)", at("fake", "nft list table inet count")).group(1)       # noqa: E731
        time.sleep(5)
        before = came()
        time.sleep(15)
        same(d.way("lime"), "master", "20 s later, lime")
        same(sh("cat /run/kiwi-client-watch/verified /run/kiwi-client-watch/near.on 2>/dev/null", check=False), "", "a checked LAN, or a peer")
        same(came(), before, "packets for a node's peer that came there: none more after the first seconds")
        d.cable("")
        if tls:
            tls.kill()


def case_rules(d):
    print("== a group that is given less, and nothing behind a node")
    d.cable("home")
    direct(d, "lime", 60, "home: lime directly after, s")
    # a PC that would use lime as its way to nashi, to lime's LAN and to another PC
    ifc, key = sh("awk '$3 == \"%s\" {print $1, $2}' /run/kiwi-client-watch/near.on" % d.address["lime"]).split()
    at("nashi", "nft add table inet count; nft 'add chain inet count in { type filter hook prerouting priority -300; }'; nft add rule inet count in ip saddr %s counter" % d.address[PC])
    at("lime", "sysctl -qw net.ipv4.ip_forward=1")
    sh("systemctl stop kiwi-client-watch; wg set %s peer '%s' preshared-key <(awk '$2 == \"%s\" {print $3}' /var/lib/kiwi-client/near) endpoint 192.168.1.22:51830 "
       "allowed-ips %s/32,%s/32,192.168.1.0/24" % (ifc, key, key, d.address["lime"], d.address["nashi"]))
    same(d.way("lime"), "direct", "a PC that takes more addresses to lime: lime itself")
    sh("ip route add 192.168.1.1/32 dev %s" % ifc)
    before = at("nashi", "nft list table inet count")
    same((d.rtt(d.address["nashi"]), d.rtt("192.168.1.1")), (None, None), "nashi, and lime's router, through lime")
    same(at("nashi", "nft list table inet count") == before, True, "nashi saw nothing of it")
    sh("ip route del 192.168.1.1/32 dev %s; systemctl start kiwi-client-watch" % ifc)
    direct(d, "lime", 60, "its agent again: directly after, s")
    d.change("reach: [all]", "reach: ['lime:22']", "staff")
    t = until(lambda: d.address[PC] not in d.peers("lime"), 30)
    under(t, 30, "the group reaches one port of lime only: lime has no peer for the PC after, s (its next report)")
    under(until(lambda: d.address["lime"] not in sh("cat /run/kiwi-client-watch/near.on 2>/dev/null", check=False), 90), 90, "nor the PC one for lime after, s (its next report)")
    d.change("reach: ['lime:22']", "reach: [all]", "staff")
    direct(d, "lime", 120, "given everything again: directly after, s")


def case_removed(d):
    print("== the PC waits for its removal with its person: the masters cut its key then")
    d.cable("home")
    direct(d, "lime", 60, "home: lime directly after, s")
    leaves = lambda state: d.control.offboarding()._write({"name": "anna", "begun": 1, "steps": [{"key": "device:" + PC, "state": state}]})     # noqa: E731
    leaves("waiting")
    under(until(lambda: d.address[PC] not in d.peers("lime"), 30), 30, "lime has no peer for it after, s (its next report)")
    under(until(lambda: not sh("cat /run/kiwi-client-watch/near.on 2>/dev/null", check=False), 90), 90, "nor the PC one for a node after, s (its next report)")
    leaves("skipped")
    direct(d, "lime", 120, "it stays after all: directly after, s")
    print("== the control node says nothing more to lime")
    d.held = True
    p = os.path.join(d.w, "lime", "peers")
    os.utime(p, (time.time() - 3700,) * 2)
    under(until(lambda: d.address[PC] not in d.peers("lime"), 20), 20, "an hour later lime has no peer for the PC after, s")
    d.held = False


def case_nm(d):
    print("== NetworkManager makes the connection anew")
    d.cable("home")
    direct(d, "lime", 60, "home: lime directly after, s")
    con = sh("cut -d' ' -f1 /run/kiwi-client-watch/near.on | head -n 1")
    for what in ("connection up %s" % con, "device reapply %s" % con, "device modify %s ipv4.route-metric 60" % con):
        sh("nmcli %s" % what, check=False)
        time.sleep(1)
        direct(d, "lime", 45, "nmcli %s: directly again after, s" % what)
        psk = sh("wg show %s preshared-keys | grep -c '(none)'" % con, check=False)
        print("      peers without a pre-shared key: %s" % psk)
    sh("nmcli connection up %s" % con)        # (`device modify` and `device reapply` can take the master's own key away: NetworkManager's part, as before)
    direct(d, "lime", 45, "and up once more, as the agent does it: directly after, s")
    sh("systemctl restart kiwi-client-watch")
    direct(d, "lime", 45, "the agent's watch starts anew: directly after, s")
    sh("systemctl kill -s KILL --kill-whom=main kiwi-client-watch; sleep 2")
    same(sh("wg show %s peers | wc -l" % con), "1", "it is killed: peers of the connection until it starts again")
    direct(d, "lime", 45, "directly after, s")
    sh("systemctl stop kiwi-client-watch")
    same(d.way("lime"), "master", "it is stopped, lime")
    same(sh("wg show %s peers | wc -l" % con), "1", "peers of the connection then")
    sh("systemctl start kiwi-client-watch")


def ks(d, mode):
    sh("%s mode %s" % (KS, mode))
    under(until(lambda: "network_mode = %s" % mode in sh(KS + " status", check=False), 20), 20, "the kill switch's mode %s after, s" % mode)


def outside(d):
    """What the PC reaches past the VPN: the Internet's address of the home router, asked with its own card."""
    return subprocess.run(["ping", "-n", "-q", "-c", "1", "-W", "1", "-I", "lan0", "203.0.113.8"], capture_output=True).returncode == 0


def case_killswitch(d):
    folder = os.environ.get("KILLSWITCH")
    if not folder:
        print("== the kill switch: not tried (KILLSWITCH is not set)")
        return
    print("== kiwi-killswitch: full and network")
    sh("cd %s && KIWI_SCOPE=system ./install.sh install" % shlex.quote(folder))
    # it trusts a gateway only behind a hardware card, and the PC's is a veth here: told so, the one change to it
    daemon = "/usr/local/sbin/kiwi-killswitchd"
    text = open(daemon).read()
    new = re.sub(r"(    def physical_under\((\w+)[^\n]*\n)", r'\1        if \2 == "lan0":\n            return {"lan0"}\n', text, count=1)
    if new == text:
        raise SystemExit("no physical_under in the kill switch")
    with open(daemon, "w") as f:
        f.write(new)
    sh("systemctl restart kiwi-killswitchd")
    # (install.sh waits until the service answers, a restart does not: on a slow VM the next command came too early,
    # 24 Dec 2026)
    under(until(lambda: "network_mode" in sh(KS + " status", check=False), 30), 30, "the kill switch answers again after, s")
    d.cable("home")
    for mode in ("full", "network"):
        ks(d, mode)
        under(until(lambda: "network_gateway = trusted" in sh(KS + " status", check=False), 60), 60, mode + ", home: the kill switch trusts the gateway after, s")
        direct(d, "lime", 60, mode + ", home: lime directly after, s")
        same((d.rtt(d.address["lime"].replace("10.8.", "10.9.", 1)) or 99) < 10, True, mode + ", home: at its address in gate-b's range, directly")
        same(d.from_node("lime"), "direct", mode + ", home: lime reaches the PC")
        same(d.way("nashi"), "master", mode + ", home: nashi")
        p = d.reads(d.address["lime"], 45)
        time.sleep(2)
        d.cable("office", wait=False)
        master(d, "lime", 45, mode + ", the office: lime through a master after, s")
        same(outside(d), mode == "network", mode + ", the office: something past the VPN")
        d.ends(p, 20, mode + ": lime read all the while")
        d.cable("fake")
        master(d, "lime", 45, mode + ", the LAN that pretends to be home: lime through a master after, s")
        time.sleep(10)
        same(sh("cat /run/kiwi-client-watch/near.on 2>/dev/null", check=False), "", mode + ", there: a node's peer")
        d.cable("home", wait=False)
        direct(d, "lime", 90, mode + ", home again: directly after, s")
    d.link("h1", "down")
    under(until(lambda: "prefer gate-b" in open("/run/kiwi-client/connect").read(), 15), 15, "gate gone: the agent asks gate-b after, s, whatever the kill switch counts")
    same(d.way("lime"), "direct", "gate gone, lime")
    d.link("h1", "up")
    ks(d, "off")


def hold(d):
    """The network stays up for an hour, to look at it by hand (`hold` as a case)."""
    d.cable("office")
    time.sleep(3600)


CASES = {k[5:]: v for k, v in list(globals().items()) if k.startswith("case_")}

ON_VM = """
d=$(mktemp -d /var/tmp/home-lan.XXXXXX) || exit 1
tar -xz --no-same-owner -C "$d" && modprobe wireguard && cd "$d" || exit 1
rm -f /var/tmp/home-lan.log
systemd-run --quiet --collect --unit=home-lan-drill --setenv=KIWI_NETNS=1 --setenv=HOME=/root --setenv=KILLSWITCH="$KILLSWITCH" -p StandardOutput=file:/var/tmp/home-lan.log \\
    -p StandardError=file:/var/tmp/home-lan.log python3 -B -u "$d/tests/drills/home-lan.py" @CASES@
tail -F -n +1 /var/tmp/home-lan.log 2>/dev/null & t=$!
while systemctl is-active -q home-lan-drill; do sleep 1; done; sleep 1; kill $t; rm -rf "$d"; grep -q '^-- all' /var/tmp/home-lan.log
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
    d.cable("home")
    d.enrol()
    under(until(lambda: "active" == sh("systemctl is-active kiwi-client-watch", check=False), 90), 90, "its agent has its profile, and its watch runs, after, s")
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
