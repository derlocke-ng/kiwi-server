#!/usr/bin/env python3
"""A master at home behind the line's router (docs/design/master-at-home.md), on a made-up network in namespaces: the router
forwards UDP 51820 to it and does not send its own public address back into the LAN. A machine at home dials that master at
its LAN address, which the control node names in its site file; a machine at the office dials it by its public name. Then:
the first master off, the LAN address silent, the line's public address changed, and the master away from home: a machine
there with direct connections off loses the line too, and gets it again once the master is back.

Everything that decides comes from kiwi-server: it puts the machines on both masters (device add), renders the masters' VPN
servers and the machines' mesh app, and names each machine its neighbours and the master at its site from what the machines
report. The kernel's WireGuard carries it. Stand-ins: systemd-networkd, the machine agent's trip to the control node (it
takes the control node's line as near_take does), DNS (the master's public name). It needs root, so it runs on a Linux VM,
in namespaces of its own that are gone when it ends:

    tests/drills/master-at-home-netns.py root@ADDRESS        or NETNS_VM=root@ADDRESS

NETNS_SSH: the ssh command with its options, as for one-address-netns.py, whose machinery this drill uses (the VM has what
that one says). The network: gate (10.8.0.1) on the Internet; gate-b (10.8.0.2) at home behind r1 at 192.168.1.2, dialled
as home.example.net; lime and kumquat (direct connections off) at home, nashi at the office behind r2.
"""
import importlib.util
import os
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("one_address_netns", os.path.join(HERE, "one-address-netns.py"))
oa = importlib.util.module_from_spec(spec)
spec.loader.exec_module(oa)
at, same, under, until = oa.at, oa.same, oa.under, oa.until

NAME, LINE, LINE_LATER, HOME_LAN = "home.example.net", "203.0.113.8", "203.0.113.18", "192.168.1.2"
oa.MASTERS = {"gate": "203.0.113.1", "gate-b": NAME}
oa.SITES = {"home": (LINE, "192.168.1"), "office": ("203.0.113.9", "192.168.2")}
oa.START = {"lime": ("home", 20), "kumquat": ("home", 21), "nashi": ("office", 30)}
oa.OFF = ("kumquat",)
LAN_WAIT = 6


class Drill(oa.Drill):
    def __init__(self):
        super().__init__()
        self.put("names", "%s %s\n" % (LINE, NAME), 0o644)
        self.away = None            # gate-b's report from another site: its router's card
        self.put("bin/resolve", '#!/bin/bash\nawk -v n="$1" \'$2 == n {print $1, "STREAM"}\' %s\n' % os.path.join(self.w, "names"), 0o755)

    def lines(self):
        """gate on the Internet; gate-b in the home's LAN, its router r1 forwarding UDP 51820 to it, and nothing that comes
        from the LAN for r1's own public address goes back into the LAN."""
        for n in ["net", "h1", "h2", "r1", "r2"] + list(oa.MASTERS) + list(oa.START):
            oa.sh("ip netns add " + n)
            at(n, "ip link set lo up")
        at("net", "for b in inet home office; do ip link add $b type bridge; ip link set $b up; done")
        for r, (site, (outside, lan)) in zip(("r1", "r2"), oa.SITES.items()):
            self.plug(r, "inet", outside, "inet")
            self.plug(r, site, lan + ".1", "lan")
            at(r, "sysctl -qw net.ipv4.ip_forward=1; iptables-nft -t nat -A POSTROUTING -o inet -j MASQUERADE; "
                  "tc qdisc add dev inet root netem delay 10ms")
        at("r1", "iptables-nft -t nat -A PREROUTING -i inet -p udp --dport 51820 -j DNAT --to-destination " + HOME_LAN)
        self.site, self.lan = {}, {}
        for n, (site, last) in oa.START.items():
            address = "%s.%d" % (oa.SITES[site][1], last)
            self.plug(n, site, address, "lan")
            at(n, "ip route add default via %s.1" % oa.SITES[site][1])
            self.site[n], self.lan[n] = site, address
        self.plug("h1", "inet", oa.MASTERS["gate"], "inet")
        self.master("h1", "gate")
        self.plug("h2", "home", HOME_LAN, "inet")
        at("h2", "ip route add default via 192.168.1.1")
        self.master("h2", "gate-b")

    def machine(self, n):
        env = {"PATH": self.bin + ":" + os.environ["PATH"], "KIWI_MESH_NETWORKD": os.path.join(self.w, n, "network"),
               "KIWI_MESH_NEAR": os.path.join(self.w, n, "peers"), "KIWI_MESH_STATE": os.path.join(self.w, n, "state"),
               "KIWI_MESH_AT": os.path.join(self.w, n, "standby"), "KIWI_MESH_CLOCK": os.path.join(self.w, n, "clock"),
               "KIWI_MESH_RESOLVER": os.path.join(self.bin, "resolve"), "KIWI_MESH_LAN_WAIT": str(LAN_WAIT)}
        os.makedirs(env["KIWI_MESH_NETWORKD"], exist_ok=True)
        with open(os.path.join(self.w, n + ".log"), "w") as log:
            if subprocess.run(oa.inside(n, ["bash", os.path.join(self.w, n, "kiwi/mesh.sh")]), env=dict(os.environ, **env), stdout=log, stderr=log).returncode:
                raise SystemExit("%s: mesh.sh failed: %s" % (n, open(log.name).read()[-1500:]))
            # (the drill's own program is closed on the VPN, as every port no app names: a person opens it, as here)
            at(n, "nft add rule inet kiwi_vpn_ports open tcp dport 8000 accept")
            self.procs.append(subprocess.Popen(oa.inside(n, ["bash", os.path.join(self.w, n, "kiwi/mesh.sh"), "watch"]),
                                               env=dict(os.environ, **env), stdout=log, stderr=log))

    def reports(self):
        """As in one-address-netns.py, and gate-b's own report: its router's card and its LAN address (facts' `lan`)."""
        at("h2", "ping -c 1 -W 1 -q 192.168.1.1", check=False)
        card = self.away or at("h2", "ip neigh show 192.168.1.1 dev inet | awk '{print $3}'")
        p = os.path.join(self.control.reports_dir, "gate-b.txt")
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            f.write("now=1\nluks=1\nplace=%s\nlan=%s\n" % (oa.hashlib.sha256(card.encode()).hexdigest()[:16], HOME_LAN))
        return super().reports()

    def take(self, n):
        """As the machine agent: the control node's line `near SUM AT SIGNATURE` for it; with `-` it drops the file it had,
        with another SUM it takes what the line names (near_take)."""
        line = self.control.near_line(n)
        if line is None:
            return
        if line.split()[1] == "-":
            if os.path.exists(os.path.join(self.w, n, "peers")):
                os.remove(os.path.join(self.w, n, "peers"))
            return
        self.write(n, self.control._near_told[n][1])

    def goes(self, n, x="b"):
        return at(n, "wg show kiwi-mesh-%s endpoints | cut -f2" % x, check=False)

    def answers(self, n, x="b"):
        return at(n, "ping -c 1 -W 2 -I kiwi-mesh-%s 10.8.0.%d >/dev/null 2>&1 && echo yes || echo no" % (x, 1 if x == "a" else 2), check=False)


def main():
    vm = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("NETNS_VM")
    if os.environ.get("KIWI_NETNS") != "1":
        if not vm:
            raise SystemExit(__doc__)
        oa.ON_VM = oa.ON_VM.replace("tests/drills/one-address-netns.py", "tests/drills/master-at-home-netns.py")
        return oa.on_vm(vm)
    d = Drill()
    print("== 1 kiwi-server puts them on both masters; gate-b at home is dialled by its name")
    d.network()
    a = d.address
    d.lines()
    for n in oa.START:
        d.machine(n)
    for n in oa.START:
        d.serve(n)
    time.sleep(5)
    same(d.goes("nashi"), LINE + ":51820", "nashi, at the office: gate-b's tunnel goes to its name's address")
    same(d.answers("nashi"), "yes", "and gate-b answers there")
    for n in ("lime", "kumquat"):
        same(d.goes(n), LINE + ":51820", "%s, at home, before the control node names gate-b: the same" % n)
        same(d.answers(n), "no", "and gets no answer (the router does not send its own address back in)")

    print("== 2 the control node names gate-b at the home's site")
    told = d.reports()
    same(told, {"lime": ["@master"], "kumquat": ["@master"], "nashi": []}, "what the control node names each")
    for n in ("lime", "kumquat"):
        same(open(os.path.join(d.w, n, "peers")).read().strip(), "@master 10.8.0.2 %s:51820" % HOME_LAN, "%s's site file" % n)
        under(until(lambda: d.goes(n) == HOME_LAN + ":51820", 15), 12, "%s dials gate-b at its LAN address after, s" % n)
        same(d.answers(n), "yes", "and gate-b answers %s there" % n)
    same(d.goes("nashi"), LINE + ":51820", "nashi still dials it by its name")
    same(d.answers("nashi"), "yes", "and gate-b answers nashi there")

    print("== 3 the first master off: lime and nashi through gate-b, connections open")
    far, back = d.reading("lime", a["nashi"], 20), d.reading("nashi", a["lime"], 20)
    time.sleep(3)
    d.link("h1", "down")
    under(until(lambda: d.dev("lime", a["nashi"]) == "kiwi-mesh-b", 10), 6, "gate gone: lime goes through gate-b after, s")
    under(until(lambda: d.dev("nashi", a["lime"]) == "kiwi-mesh-b", 10), 6, "and nashi")
    same(d.reading("lime", a["nashi"], 1).communicate()[0].split()[0], "same", "a new connection from lime to nashi")
    same(d.reading("nashi", a["lime"], 1).communicate()[0].split()[0], "same", "and from nashi to lime")
    time.sleep(3)
    d.link("h1", "up")
    under(until(lambda: d.dev("lime", a["nashi"]) == "kiwi-mesh-a", 15), 12, "gate back: lime goes through it again after, s")
    d.read(far, 8, "lime reads from nashi all the while")
    d.read(back, 8, "nashi reads from lime")

    print("== 4 gate-b's LAN address silent for lime")
    at("h2", "iptables-nft -t raw -I PREROUTING -i inet -s %s -p udp --dport 51820 -j DROP" % d.lan["lime"])
    under(until(lambda: d.goes("lime") == LINE + ":51820", 10), 6, "two misses: lime dials gate-b by its name again after, s")
    same(d.reading("lime", a["nashi"], 1).communicate()[0].split()[0], "same", "lime reaches nashi, through gate")
    at("h2", "iptables-nft -t raw -D PREROUTING -i inet -s %s -p udp --dport 51820 -j DROP" % d.lan["lime"])
    under(until(lambda: d.goes("lime") == HOME_LAN + ":51820", LAN_WAIT * 8), LAN_WAIT * 7, "it answers again: lime back at its LAN address after, s")
    under(until(lambda: d.answers("lime") == "yes", 6), 5, "and gate-b answers lime there after, s")

    print("== 5 the line's public address changes, the name follows")
    at("r1", "ip addr flush dev inet; ip addr add %s/24 dev inet" % LINE_LATER)
    d.put("names", "%s %s\n" % (LINE_LATER, NAME), 0o644)          # (as the router's dynamic DNS client points it)
    under(until(lambda: d.goes("nashi") == LINE_LATER + ":51820", 40), 30, "nashi dials gate-b at the name's new address after, s")
    under(until(lambda: d.answers("nashi") == "yes", 10), 8, "and gate-b answers nashi there after, s")
    same(d.goes("lime"), HOME_LAN + ":51820", "lime stays at the LAN address")
    same(d.answers("lime"), "yes", "and gate-b answers lime")

    print("== 6 gate-b leaves home: kumquat, with direct connections off, loses its line")
    d.away = "02:00:5e:00:53:09"            # (another router's card: gate-b reports from another site)
    gone = ["iptables-nft -t raw %s PREROUTING -i inet -s 192.168.1.0/24 -p udp --dport 51820 -j DROP",
            "iptables-nft %s FORWARD -o inet -d 192.168.1.0/24 -p udp --sport 51820 -j DROP"]
    for x in gone:                          # (and is gone from the home's LAN, both ways)
        at("h2", x % "-I")
    same(d.reports(), {"lime": [], "kumquat": [], "nashi": []}, "what the control node names each")
    same(d.control.near_line("kumquat").split()[1], "-", "its line to kumquat: no neighbour")
    same(os.path.exists(os.path.join(d.w, "kumquat", "peers")), False, "and kumquat drops its site file")
    for n in ("kumquat", "lime"):
        under(until(lambda: d.goes(n) == LINE_LATER + ":51820", 15), 12, "%s dials gate-b by its name after, s" % n)
        same(sum("not named at this site any more" in x for x in open(os.path.join(d.w, n + ".log"))), 1, "%s's mesh app: gate-b not named here" % n)
    tried = set()                           # (with the line, the LAN address is tried after 6, 12, 24 s)
    end = time.time() + LAN_WAIT * 8
    while time.time() < end:
        tried |= {n for n in ("kumquat", "lime") if d.goes(n) != LINE_LATER + ":51820"}
        time.sleep(0.2)
    same(sorted(tried), [], "machines that tried the LAN address again in %d s" % (LAN_WAIT * 8))

    print("== 7 gate-b back at home: kumquat dials it at its LAN address again")
    d.away = None
    for x in gone:
        at("h2", x % "-D")
    same(d.reports()["kumquat"], ["@master"], "what the control node names kumquat")
    under(until(lambda: d.goes("kumquat") == HOME_LAN + ":51820", 15), 12, "kumquat dials gate-b at its LAN address after, s")
    under(until(lambda: d.answers("kumquat") == "yes", 6), 5, "and gate-b answers kumquat there after, s")
    same(sum("stands at this site" in x for x in open(os.path.join(d.w, "kumquat.log"))), 2, "kumquat's mesh app: gate-b named here, twice now")
    same(d.goes("nashi"), LINE_LATER + ":51820", "nashi dials it by its name all the while")
    same(d.answers("nashi"), "yes", "and gate-b answers nashi there")
    for n in oa.START:
        print("      what %s's mesh app said:" % n)
        print("".join("      " + x for x in open(os.path.join(d.w, n + ".log")) if "LAN" in x or "gate-b" in x or "10.8.0.2" in x), end="")
    print("-- %s" % ("all as the design says" if not oa.bad else "%d wrong" % oa.bad))
    if not oa.bad:
        shutil.rmtree(d.w, ignore_errors=True)
    return 1 if oa.bad else 0


if __name__ == "__main__":
    sys.exit(main())
