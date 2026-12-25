#!/usr/bin/env python3
"""IPv6 beside the VPN (docs/design/ipv6.md, "Until it is built"; backlog 281): a desktop without kiwi-killswitch that sends
everything through the VPN, at a site whose router advertises IPv6. Nothing may leave by IPv6 while its VPN connection is up, a
program takes IPv4 at once, the LAN's own IPv6 stays, and nothing is left of it when the connection is gone.

The VM this runs on is the desktop: its own NetworkManager, systemd-resolved and WireGuard, and the machine agent's watch as
clientagent.py has it, with a profile in its own form. Its second network card, on the same LAN, is the site's router, in a
namespace: router advertisements (radvd) with a global prefix, one of the LAN's own, a route to a second LAN and one
to all of the Internet (2000::/3). Behind it, in
namespaces, the Internet: the masters a and b (kernel WireGuard, IPv4 only, a DNS server each) and www, a web server on IPv4 and
IPv6 that says who asked. Stand-in: the control node; the agent makes its connections from the profile it keeps (conns_again).

It changes the machine it runs on: a throwaway VM only, reached at an address on its LAN (its default route becomes the router).

    tests/drills/desktop-ipv6.py root@ADDRESS [CASE ...]      NETNS_SSH: the ssh command with its options (a key, a jump host)

The VM (Fedora) has two network cards on one network without IPv6 of its own, python3, NetworkManager, systemd-resolved,
wireguard-tools, nftables, radvd, dnsmasq, curl and rsync. `suspend` needs a VM that can sleep (S3), `power` resets it."""
import base64
import json
import os
import re
import shlex
import socket
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
W = "/var/tmp/kiwi-desktop-ipv6"
LAN6, LAN_ULA, LAN2_ULA, WWW6 = "2001:db8:87", "fd12:3456:789a", "fd12:3456:789b", "2001:db8:80::80"
WWW4, DNS4 = "198.51.100.80", "198.51.100.53"
SEEN = {"198.51.100.1": "master a", "198.51.100.2": "master b", "198.51.100.9": "the site's line"}
CON = "kiwi-lab"
NAMES = ["--address=/v4.test/%s" % WWW4, "--address=/v6.test/%s" % WWW6, "--address=/dual.test/%s" % WWW4, "--address=/dual.test/%s" % WWW6]
SERVER = r"""
import socket, sys, threading, time
# port 80: who asked; UDP 9: every packet noted with its time
def web(fam, addr, port=80):
    s = socket.socket(fam); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if fam == socket.AF_INET6: s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    s.bind((addr, port)); s.listen(64)
    while True:
        c, who = s.accept(); c.settimeout(2)
        try: c.recv(2048); b = who[0].encode(); c.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: %d\r\n\r\n" % len(b) + b)
        except OSError: pass
        c.close()
def udp(fam, addr):
    s = socket.socket(fam, socket.SOCK_DGRAM); s.bind((addr, 9)); f = open(sys.argv[1], "a", buffering=1)
    while True: _d, who = s.recvfrom(64); f.write("%.3f %s\n" % (time.time(), who[0]))
for a in sys.argv[2:]:
    fam = socket.AF_INET6 if ":" in a else socket.AF_INET
    for t in (web, udp): threading.Thread(target=t, args=(fam, a), daemon=True).start()
while True: time.sleep(60)
"""
bad = 0


def sh(cmd, check=True, t=60):
    r = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True, timeout=t)
    if check and r.returncode:
        raise SystemExit("%s\n%s%s" % (cmd, r.stdout, r.stderr))
    return r.stdout.strip()


def at(ns, cmd, **kw):
    return sh("ip netns exec kd-%s bash -c %s" % (ns, shlex.quote(cmd)), **kw)


def bg(ns, argv, log):
    subprocess.Popen(["ip", "netns", "exec", "kd-" + ns] + argv, stdout=open(os.path.join(W, log), "ab"), stderr=subprocess.STDOUT, start_new_session=True)


def say(ok, what):
    global bad
    bad += not ok
    print("%s  %s" % ("ok  " if ok else "FAIL", what), flush=True)
    return ok


def same(got, want, what):
    return say(got == want, "%s: %s%s" % (what, got, "" if got == want else ", not %s" % (want,)))


def until(f, t, every=0.2):
    end = time.time() + t
    while time.time() < end:
        got = f()
        if got:
            return got
        time.sleep(every)
    return None


# ---- the site, the Internet and the masters
def network(wide=True):
    """`wide`: the router also announces a route for all of the Internet (2000::/3) beside its default route."""
    os.makedirs(W, exist_ok=True)
    lan, up = cards()
    sh("mkdir -p /etc/NetworkManager/conf.d; printf '[keyfile]\\nunmanaged-devices=interface-name:%s;interface-name:kd-*\\n' > /etc/NetworkManager/conf.d/90-kiwi-lab.conf; nmcli general reload conf" % up)
    clean()
    for ns in "rwab":
        sh("ip netns add kd-%s; ip -n kd-%s link set lo up; ip netns exec kd-%s sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv6.conf.default.accept_dad=0" % (ns, ns, ns))
    sh("ip link set %s netns kd-r; ip -n kd-w link add pub type bridge; ip -n kd-w link set pub up" % up)
    for ns, four in (("r", 9), ("a", 1), ("b", 2)):
        sh("ip link add kd-%s0 type veth peer name kd-%s1; ip link set kd-%s0 netns kd-%s name pub; ip link set kd-%s1 netns kd-w; ip -n kd-w link set kd-%s1 master pub up; "
           "ip -n kd-%s addr add 198.51.100.%d/24 dev pub; ip -n kd-%s link set pub up" % (ns, ns, ns, ns, ns, ns, ns, four, ns))
        at(ns, "nft add table ip nat; nft 'add chain ip nat post { type nat hook postrouting priority 100; }'; nft add rule ip nat post oifname pub ip saddr != 198.51.100.0/24 masquerade")
    for a in (WWW4 + "/24", DNS4 + "/24", WWW6 + "/64 nodad"):
        sh("ip -n kd-w addr add %s dev pub" % a)
    for a in ("10.87.0.2/24", LAN6 + "::1/64 nodad", LAN6 + "::50/64 nodad", LAN_ULA + "::1/64 nodad"):
        sh("ip -n kd-r addr add %s dev %s" % (a, up))
    sh("ip -n kd-r link set %s up; ip -n kd-r addr add %s::50/128 dev lo; ip -n kd-r addr add 2001:db8:80::9/64 dev pub nodad; ip -n kd-w route add %s::/64 via 2001:db8:80::9" % (up, LAN2_ULA, LAN6))
    keys = {}
    if os.path.exists(W + "/keys.json"):
        keys = json.load(open(W + "/keys.json"))
    for n in "pab":
        keys.setdefault(n, sh("wg genkey"))
    with open(os.open(W + "/keys.json", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
        json.dump(keys, f)
    pub = {n: sh("wg pubkey <<< %s" % k) for n, k in keys.items()}
    for n, net in (("a", "10.9"), ("b", "10.10")):
        at(n, "ip link add wg0 type wireguard; wg set wg0 private-key <(echo %s) listen-port 51820 peer %s allowed-ips 10.9.0.2/32; ip addr add %s.0.1/16 dev wg0; ip link set wg0 up mtu 1376; ip route replace 10.9.0.2/32 dev wg0"
           % (keys[n], pub["p"], net))
    with open(W + "/server.py", "w") as f:
        f.write(SERVER)
    with open(W + "/radvd.conf", "w") as f:
        f.write("interface %s { AdvSendAdvert on; MinRtrAdvInterval 3; MaxRtrAdvInterval 4; AdvDefaultLifetime 60; prefix %s::/64 {}; prefix %s::/64 {}; route %s::/64 {}; %s};\n"
                % (up, LAN6, LAN_ULA, LAN2_ULA, "route 2000::/3 {}; " if wide else ""))
    os.chmod(W + "/radvd.conf", 0o644)
    bg("w", ["python3", W + "/server.py", W + "/udp.log", WWW4, WWW6], "www.log")
    bg("r", ["python3", W + "/server.py", W + "/lan-udp.log", LAN6 + "::50", LAN_ULA + "::1", LAN2_ULA + "::50"], "lan.log")
    for n in "wab":
        bg(n, ["dnsmasq", "-k", "--conf-file=/dev/null", "--no-resolv", "--no-hosts", "--bind-interfaces", "--pid-file=", "--local=/#/"]
           + ["--listen-address=" + {"w": DNS4, "a": "10.9.0.1", "b": "10.10.0.1"}[n]] + NAMES, "dns-%s.log" % n)
    bg("r", ["radvd", "-n", "-C", W + "/radvd.conf", "-p", "/run/kd-radvd.pid", "-u", "root"], "radvd.log")
    con = sh("nmcli -g GENERAL.CONNECTION device show %s" % lan)
    sh("nmcli connection modify %s ipv4.method manual ipv4.addresses %s ipv4.gateway 10.87.0.2 ipv4.dns %s ipv6.method auto connection.autoconnect yes; nmcli connection up %s"
       % (shlex.quote(con), sh("ip -4 -o addr show %s | awk '{print $4; exit}'" % lan), DNS4, shlex.quote(con)))
    say(until(lambda: "proto ra" in sh("ip -6 route show default") and address6(), 30) is not None, "the site's router: %s" % sh("ip -6 route show default | head -n 1"))
    return keys, pub


def cards():
    """(the desktop's card, the router's): the one that has the address this is reached at, and the other."""
    if os.path.exists(W + "/cards"):
        return open(W + "/cards").read().split()
    every = [c for c in sh("ls /sys/class/net").split() if os.path.exists("/sys/class/net/%s/device" % c)]
    lan = sh("ip -4 -o route get %s | grep -o 'dev [^ ]*' | cut -d' ' -f2" % os.environ["SSH_CONNECTION"].split()[0])
    other = [c for c in every if c != lan]
    if len(other) != 1:
        raise SystemExit("two network cards wanted, there are: %s" % " ".join(every))
    with open(W + "/cards", "w") as f:
        f.write("%s %s\n" % (lan, other[0]))
    return [lan, other[0]]


def address6():
    """Its own global IPv6 address, once it is usable (no longer tentative)."""
    return LAN6 + ":" in sh("ip -6 -o addr show dev %s scope global | grep -v tentative" % cards()[0], check=False)


def clean():
    sh("systemctl stop kiwi-client-watch 2>/dev/null; for c in %s %s-b by-hand; do nmcli connection delete $c; done; for n in r w a b; do for p in $(ip netns pids kd-$n); do kill $p; done; done; sleep 1; "
       "for n in r w a b; do ip netns del kd-$n; done; rm -rf /var/lib/kiwi-client /run/kiwi-client-watch /run/kiwi-client %s/udp.log; sleep 1" % (CON, CON, W), check=False)


# ---- the desktop: its connections and its agent
KEYS = PUB = None


def conf(letter, allowed, address="10.9.0.2/32"):
    net, ip = {"a": ("10.9", "198.51.100.1"), "b": ("10.10", "198.51.100.2")}[letter]
    return ("[Interface]\nPrivateKey = %s\nAddress = %s\nDNS = %s.0.1\nMTU = 1376\n\n[Peer]\nPublicKey = %s\nAllowedIPs = %s.0.0/16%s\nPersistentKeepalive = 25\nEndpoint = %s:51820\n"
            % (KEYS["p"], address, net, PUB[letter], net, allowed, ip))


FULL, FOUR = ", 0.0.0.0/0, ::/0", ", 0.0.0.0/0"        # (what a client's full tunnel names today; a managed desktop's, whose agent adds the Internet)


def agent(masters="ab", mode="full", allowed=FULL):
    """The agent's watch, with what its last profile brought (vpn_part keeps the same lines), as on an enrolled desktop."""
    from kiwiserver import clientagent
    enc = lambda x: base64.b64encode(conf(x, allowed).encode()).decode()       # noqa: E731
    lines = ["connection " + CON, "vpn " + enc("a")] + (["vpn_b " + enc("b")] if "b" in masters else []) + ["vpn_mode " + mode, "search ~lab"]
    lines += ["master %s %s %s lab %s %s" % (n, n, ip, ip, ip) for n, ip in (("a", "10.9.0.1"), ("b", "10.10.0.1")) if n in masters]
    st = "/var/lib/kiwi-client"
    sh("systemctl stop kiwi-client-watch 2>/dev/null; for c in %s %s-b; do nmcli connection delete $c; done; rm -rf %s /run/kiwi-client-watch; install -d -m 0700 %s %s" % (CON, CON, st, st, clientagent.DIR), check=False)
    for path, text, m in ((clientagent.SCRIPT_PATH, clientagent.SCRIPT % {"dir": clientagent.DIR, "version": clientagent.VERSION, "cil": clientagent.CIL}, 0o755),
                          ("/etc/systemd/system/kiwi-client-watch.service", clientagent.WATCH, 0o644),
                          (clientagent.DIR + "/conf", "URL=https://control.invalid\nNAME=desk\nAT=\"\"\n", 0o600),
                          (st + "/vpn.profile", "\n".join(lines) + "\n", 0o600), (st + "/vpn.name", CON + "\n", 0o644), (st + "/vpn.mode", mode + "\n", 0o644),
                          (st + "/masters", "".join(x[7:] + "\n" for x in lines if x.startswith("master ")), 0o644)):
        with open(path, "w") as f:
            f.write(text)
        os.chmod(path, m)
    sh("restorecon -R %s /etc/systemd/system 2>/dev/null; systemctl daemon-reload; systemctl enable -q --now kiwi-client-watch" % clientagent.SCRIPT_PATH)
    say(until(lambda: all(up(c) for c in conns(masters)), 40) is not None and settled(), "the agent made %s and brought %s up"
        % (" and ".join(conns(masters)), "it" if len(masters) == 1 else "them"))


def conns(masters):
    return [CON + ("-b" if m == "b" else "") for m in masters]


def up(c):
    return c in sh("nmcli -t -f NAME connection show --active").splitlines()


def settled(t=20):
    """The agent's look is over: NetworkManager's connections stay as they are for 4 s."""
    last, since = None, time.time()
    end = time.time() + t
    while time.time() < end:
        now = sh("nmcli -t -f NAME,UUID,ACTIVE-PATH connection show --active; ip -6 route show table all type unreachable; ip -6 rule show")
        if now != last:
            last, since = now, time.time()
        if time.time() - since >= 4:
            return True
        time.sleep(0.3)
    return False


# ---- what a program gets
def ask(name, port=80, t=10):
    """(who the server says asked, or the error; the seconds it took), as a program that takes a name's addresses in the system's order."""
    t0 = time.time()
    try:
        with socket.create_connection((name, port), t) as c:
            c.sendall(b"GET / HTTP/1.0\r\n\r\n")
            got = b""
            while True:
                d = c.recv(2048)
                if not d:
                    break
                got += d
        who = got.decode().split("\r\n\r\n")[-1]
        who = SEEN.get(who, "the desktop's own IPv6 address" if who.startswith(LAN6 + ":") else who)
    except OSError as e:
        who = "timeout" if isinstance(e, TimeoutError) else e.strerror or str(e)
    return who, round(time.time() - t0, 2)


def quick(got, want, what, limit=0.5):
    return say(got[0] == want and got[1] <= limit, "%s: %s after %.2f s%s" % (what, got[0], got[1], "" if got[0] == want else ", not " + want))


class Busy:
    """A packet to www over IPv6 and one over IPv4 every 20 ms; how many arrived, and from whom."""

    def __enter__(self):
        self.t0, self.go = time.time(), True
        self.t = threading.Thread(target=self.run, daemon=True)
        self.t.start()
        return self

    def run(self):
        while self.go:
            for fam, to in ((socket.AF_INET6, WWW6), (socket.AF_INET, WWW4)):
                try:
                    with socket.socket(fam, socket.SOCK_DGRAM) as s:
                        s.setblocking(False)
                        s.sendto(b"x", (to, 9))
                except OSError:
                    pass
            time.sleep(0.02)

    def __exit__(self, *_a):
        self.go = False
        self.t.join()
        time.sleep(0.5)

    def seen(self):
        out = {}
        for line in open(W + "/udp.log"):
            t, who = line.split()
            if float(t) >= self.t0:
                who = "IPv6" if ":" in who else SEEN.get(who, who)
                out[who] = out.get(who, 0) + 1
        return out


def left():
    """What is there of ours for IPv6: routes without a way, NetworkManager's rules for a tunnel."""
    return sh("ip -6 route show table all type unreachable; ip -6 rule show | grep -v -E '^(0|32766|32767):'", check=False)


def own_line(what):
    """No VPN: IPv6 as the site has it, and nothing left."""
    same(left(), "", "%s: IPv6 routes and rules left" % what)
    quick(ask("v6.test"), "the desktop's own IPv6 address", "%s: v6.test sees" % what)


def lan_there(what):
    got = [ask(a)[0] for a in (LAN6 + "::50", LAN_ULA + "::1", LAN2_ULA + "::50")]
    mine = [x == "the desktop's own IPv6 address" or x.startswith(LAN_ULA) or x.startswith(LAN6) for x in got]
    linked = sh("ping -6 -c 1 -W 2 -q %s%%%s >/dev/null && echo yes" % (sh("ip -n kd-r -6 -o addr show dev %s scope link | awk '{print $4}' | cut -d/ -f1" % cards()[1]), cards()[0]), check=False)
    say(all(mine) and linked == "yes", "%s: the LAN's own IPv6 answers: its global prefix, its own prefix, the second LAN, link-local%s" % (what, "" if all(mine) and linked else ": %s %s" % (got, linked)))


def closed(what, master="master a"):
    """The VPN is up: nothing by IPv6, a program takes IPv4 at once, the LAN is there."""
    with Busy() as b:
        quick(ask("dual.test"), master, "%s: dual.test sees" % what)
        got = ask("v6.test")
        say(got[0] in ("No route to host", "Network is unreachable") and got[1] < 0.5, "%s: v6.test: %s after %.2f s" % (what, got[0], got[1]))
        lan_there(what)
    same(b.seen().get("IPv6", 0), 0, "%s: IPv6 packets at www" % what)


# ---- the cases
def before(_a):
    own_line("no VPN")
    quick(ask("dual.test"), "the desktop's own IPv6 address", "no VPN: dual.test sees")
    lan_there("no VPN")


def by_hand():
    """What the documentation says to set on such a connection."""
    text = open(os.path.join(os.path.dirname(os.path.dirname(HERE)), "docs", "network-reference.md")).read()
    return re.search(r"nmcli connection modify laptop (ipv6\.[^`]*)`", text).group(1)


def was(_a):
    """What it was, and what a config imported by hand gets, at an ordinary router: only told, nothing is judged."""
    for what, allowed, more, *address in (("the connection until agent 42, AllowedIPs without ::/0", FOUR, "ipv6.method disabled"), ("a client's config imported into NetworkManager by hand (::/0)", FULL, ""),
                                ("the same with an IPv6 address in the file", FULL, "", "10.9.0.2/24, fd44:30a0:dba7::2/128"),
                                ("the same with the rules of docs/network-reference.md", FULL, by_hand())):
        with open(W + "/by-hand.conf", "w") as f:
            f.write(conf("a", allowed, *(address or ["10.9.0.2/24"])))
        sh("nmcli connection import type wireguard file %s/by-hand.conf; nmcli connection modify by-hand ipv4.dns-search '~.' ipv4.dns-priority -50 %s; nmcli connection up by-hand" % (W, more))
        time.sleep(2)
        with Busy() as b:
            d, s = ask("dual.test"), ask("v6.test")
            c = sh("curl -s -m 20 -w ' %{time_total} s' http://dual.test/", check=False)
        print("      %s: dual.test %s after %.2f s, v6.test %s after %.2f s, curl %s, packets %s" % (what, d[0], d[1], s[0], s[1], c, b.seen()), flush=True)
        sh("nmcli connection delete by-hand")
        time.sleep(1)
        own_line("that connection deleted")
    with open(W + "/kd-hand.conf", "w") as f:       # (without its DNS line: wg-quick wants a resolvconf for it)
        f.write(re.sub("DNS = .*\n", "", conf("a", FULL, "10.9.0.2/24")))
    sh("chmod 600 {0}/kd-hand.conf; wg-quick up {0}/kd-hand.conf 2>&1".format(W))
    with Busy() as b:
        d, s = ask(WWW4), ask(WWW6)
        c = sh("curl -s -m 20 --resolve dual.test:80:[%s],%s -w ' %%{time_total} s' http://dual.test/" % (WWW6, WWW4), check=False)
    print("      a client's config with wg-quick: IPv4 %s after %.2f s, IPv6 %s after %.2f s, curl %s, packets %s" % (d[0], d[1], s[0], s[1], c, b.seen()), flush=True)
    sh("wg-quick down %s/kd-hand.conf 2>&1" % W)
    own_line("wg-quick down")


def full(_a):
    for allowed, words in ((FULL, "::/0 in its config"), (FOUR, "no ::/0 in its config")):
        agent("a", allowed=allowed)
        closed("one master, %s" % words)
    print("      %s" % sh("ip -6 rule show").replace("\n", "; "))


def two(_a):
    agent("ab")
    closed("two masters")
    with Busy() as b:
        at("a", "ip link set wg0 down")
        say(until(lambda: ask("v4.test", t=1)[0] == "master b", 40) is not None, "master a gone: the Internet goes through master b")
        settled()
        closed("master b carries it", "master b")
        at("a", "ip link set wg0 up; ip route replace 10.9.0.2/32 dev wg0")
        say(until(lambda: ask("v4.test", t=1)[0] == "master a", 90) is not None, "master a is back: through master a again")
        settled()
    same(b.seen().get("IPv6", 0), 0, "from one master to the other and back, IPv6 packets at www (%s)" % b.seen())
    closed("back at master a")


def site(_a):
    """The place changes under the connection: the cable, a new prefix, the router's advertisement again."""
    agent("ab")
    lan, up_ = cards()
    with Busy() as b:
        at("r", "ip link set %s down" % up_)
        sh("nmcli device disconnect %s; sleep 2; nmcli device connect %s" % (lan, lan), t=90, check=False)
        at("r", "ip link set {0} up; for a in {1}::1/64 {1}::50/64 {2}::1/64; do ip addr replace $a dev {0} nodad; done".format(up_, LAN6, LAN_ULA))
        until(lambda: "proto ra" in sh("ip -6 route show default") and address6(), 30)
        until(lambda: all(up(c) for c in conns("ab")), 40)
        settled()
    same(b.seen().get("IPv6", 0), 0, "the LAN's card off and on, IPv6 packets at www (%s)" % b.seen())
    closed("on the LAN again")


def down(_a):
    agent("a")
    sh("systemctl stop kiwi-client-watch")
    closed("the agent stopped, its connection up")
    sh("nmcli connection down %s" % CON)
    own_line("the connection taken down")
    sh("nmcli connection up %s" % CON)
    closed("up again by hand")
    agent("a", mode="split", allowed="")
    own_line_split()


def own_line_split():
    same(sh("ip -6 route show table all type unreachable; ip -6 rule show | grep unreachable", check=False), "", "split tunnel: unreachable IPv6 routes and rules")
    quick(ask("v6.test"), "the desktop's own IPv6 address", "split tunnel: v6.test sees")
    lan_there("split tunnel")


def killed(_a):
    agent("ab")
    sh("systemctl mask --runtime kiwi-client-watch; systemctl kill -s KILL --kill-whom=all kiwi-client-watch", check=False)
    time.sleep(2)
    closed("the agent killed")
    sh("nmcli connection down %s; nmcli connection down %s-b" % (CON, CON))
    own_line("the agent killed, its connections taken down")
    sh("systemctl unmask --runtime kiwi-client-watch", check=False)


def manager(_a):
    """NetworkManager is restarted, or dies, with the connection up: it takes over what it finds, and what is the connection's goes with it."""
    for how, do in (("restarted", "systemctl restart NetworkManager"), ("killed", "systemctl kill -s KILL NetworkManager")):
        agent("a")
        sh("systemctl mask --runtime --now kiwi-client-watch", check=False)
        with Busy() as b:
            sh(do)
            time.sleep(1)
            until(lambda: sh("nmcli -g RUNNING general", check=False) == "running", 20)
            time.sleep(3)
        same(b.seen().get("IPv6", 0), 0, "NetworkManager %s: IPv6 packets at www (%s)" % (how, b.seen()))
        closed("NetworkManager %s" % how)
        sh("nmcli connection down %s" % CON)
        until(lambda: "proto ra" in sh("ip -6 route show default") and address6(), 20)
        own_line("NetworkManager %s, then the VPN off" % how)
        sh("systemctl unmask --runtime kiwi-client-watch", check=False)


def suspend(_a):
    slept = lambda: int(sh("journalctl -k -b --no-pager | grep -c 'PM: suspend exit'", check=False) or 0)      # noqa: E731
    agent("ab")
    was = slept()
    with Busy() as b:
        sh("rtcwake -m no -s 12 && systemctl suspend", t=60)        # (by logind, which tells NetworkManager)
        until(lambda: slept() > was, 60, 1)
        until(lambda: all(up(c) for c in conns("ab")), 60)
        settled()
    say(slept() > was, "the desktop slept and woke")
    same(b.seen().get("IPv6", 0), 0, "asleep and awake, IPv6 packets at www (%s)" % b.seen())
    closed("awake again")
    sh("systemctl stop kiwi-client-watch; nmcli connection down %s; nmcli connection down %s-b" % (CON, CON))
    own_line("after a sleep, the VPN off")


def leave(_a):
    agent("ab")
    print("      %s" % sh("/usr/local/sbin/kiwi-client-agent leave 2>&1", check=False).replace("\n", "; "))
    own_line("the desktop left the network")


def power(_a):
    """The desktop's power goes with the connection up. (on_vm goes on with `powered` after the start)"""
    agent("ab")
    closed("before the power cut")
    sh("sync; (sleep 1; echo b > /proc/sysrq-trigger) >/dev/null 2>&1 &")
    print("      the power is cut", flush=True)
    os._exit(97)


def powered(_a):
    say(until(lambda: all(up(c) for c in conns("ab")), 60) is not None and settled(), "after the start the agent's connections are up")
    closed("after a power cut")
    sh("systemctl stop kiwi-client-watch; nmcli connection down %s; nmcli connection down %s-b" % (CON, CON))
    own_line("after a power cut, the VPN off")


CASES = {f.__name__: f for f in (before, was, full, two, site, down, killed, manager, suspend, leave, power)}


def on_vm(vm, cases):
    """This tree's lib and this file onto the VM, and the cases there, each in a run of its own."""
    ssh = shlex.split(os.environ.get("NETNS_SSH") or "ssh -o BatchMode=yes") + [vm]
    tree = os.path.dirname(os.path.dirname(HERE))
    tar = subprocess.Popen(["tar", "c", "-C", tree, "--exclude=__pycache__", "lib", "docs/network-reference.md", "tests/drills/" + os.path.basename(__file__)], stdout=subprocess.PIPE)
    subprocess.run(ssh + ["rm -rf %s/tree; mkdir -p %s/tree; tar x -C %s/tree" % (W, W, W)], stdin=tar.stdout, check=True)
    here = "PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=%s/tree/lib KIWI_NETNS=1 python3 -u %s/tree/tests/drills/%s " % (W, W, os.path.basename(__file__))
    rc = 0
    for c in cases or list(CASES):
        got = subprocess.run(ssh + [here + c]).returncode
        if c == "power" and got in (97, 255):
            time.sleep(10)
            until(lambda: subprocess.run(ssh + ["true"], capture_output=True).returncode == 0, 180, 3)
            got = subprocess.run(ssh + [here + "powered"]).returncode
        rc |= got != 0
    print("-- %s" % ("all as wanted" if not rc else "something is wrong"))
    return rc


def main():
    global KEYS, PUB
    if os.environ.get("KIWI_NETNS") != "1":
        if len(sys.argv) < 2 or "@" not in sys.argv[1]:
            raise SystemExit(__doc__)
        return on_vm(sys.argv[1], sys.argv[2:])
    for c in sys.argv[1:]:
        print("== %s" % c, flush=True)
        kept = c == "powered"
        if kept:            # (the desktop's own connections stay as the power cut left them: only the site and the masters anew)
            globals()["clean"] = lambda: None
        KEYS, PUB = network(wide=c != "was")
        dict(CASES, powered=powered)[c](None)
        if bad:
            print("---- the agent's last words\n%s" % sh("journalctl -b -t kiwi-client-agent -o short-precise -n 25 --no-pager; ip -6 route; ip -6 rule", check=False))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
