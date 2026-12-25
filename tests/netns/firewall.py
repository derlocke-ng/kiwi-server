#!/usr/bin/env python3
"""A firewall of our own (docs/design/firewall.md), tried on this computer's kernel: throwaway network namespaces in a user
namespace, no root, nothing of this computer's network touched. Not the product's code: the smallest form of each idea.

    laptop, laptop2   10.8.3.7 and 10.8.3.8, the group staff: what its list of rules says
    phone             10.8.2.5, the group admins: everything
    lime              10.8.0.5, a machine of the network: a service (443), SSH (22), the control page (9000)
    a, b              two masters (10.8.0.1, 10.8.0.2), each with a name server and the same rules
    net               the Internet: a name server, books.test, other.test, and two names at one address
                      (shop.test, forum.test), each over IPv4 and IPv6

The VPN is a plain wire here (WireGuard is tried elsewhere). What a group reaches inside and outside is one list in one
nftables table; what it let pass has a mark, and the VPN server's own chain (iptables, as in start.sh) drops what has none.

    python3 tests/netns/firewall.py
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import threading
import time

if os.environ.get("KIWI_NETNS_INNER") != "1":
    sys.exit(subprocess.run(["unshare", "-rnm", "--propagation", "private", sys.executable] + sys.argv,
                            env=dict(os.environ, KIWI_NETNS_INNER="1")).returncode)

W = tempfile.mkdtemp(prefix="kiwi-fw-")
ULA, V6 = "fd44:30a0:dba7", "2001:db8"
SITES = {"books.test": 10, "other.test": 20, "shop.test": 30, "forum.test": 30, "dns.test": 53}
fails, procs = 0, []


def check(ok, what, more=""):
    global fails
    print("%s %s%s" % ("PASS" if ok else "FAIL", what, "   [%s]" % more if more else ""), flush=True)
    fails += 0 if ok else 1


def sh(cmd, ns=None, rc=True, stdin=None):
    r = subprocess.run((["ip", "netns", "exec", ns] if ns else []) + ["sh", "-c", cmd], capture_output=True, text=True, input=stdin)
    if rc and r.returncode:
        raise SystemExit("%s: %s\n%s%s" % (ns or "here", cmd, r.stdout, r.stderr))
    return r


def start(ns, *argv):
    procs.append(subprocess.Popen(["ip", "netns", "exec", ns] + list(argv), stdout=subprocess.DEVNULL, stderr=open(W + "/err", "a")))
    return procs[-1]


# ---- the wires ----
sh("mount -t tmpfs none /run && mkdir -p /run/netns")
for n in ("laptop", "laptop2", "phone", "lime", "a", "b", "net", "wire"):
    sh("ip netns add %s && ip netns exec %s ip link set lo up" % (n, n))
for br in ("vpn", "inet"):
    sh("ip link add %s type bridge && ip link set %s up" % (br, br), "wire")


def plug(ns, dev, br, *addresses):
    sh("ip link add v%s%s netns wire type veth peer name %s netns %s" % (ns[:3] + ns[-2:], br, dev, ns))
    sh("ip link set v%s%s master %s up" % (ns[:3] + ns[-2:], br, br), "wire")
    for x in addresses:
        sh("ip addr add %s dev %s %s" % (x, dev, "nodad" if ":" in x else ""), ns)
    sh("ip link set %s up" % dev, ns)


CLIENTS = {"laptop": ("10.8.3.7", ":3::7"), "laptop2": ("10.8.3.8", ":3::8"), "phone": ("10.8.2.5", ":2::5"), "lime": ("10.8.0.5", "::5")}
for n, (v4, v6) in CLIENTS.items():
    # (a wire's kernel tells a peer of the shorter way past the master, ICMPv6 redirect; WireGuard has none)
    sh("sysctl -qw net.ipv6.conf.default.accept_redirects=0 net.ipv6.conf.all.accept_redirects=0 net.ipv4.conf.all.accept_redirects=0", n)
    plug(n, "wg0", "vpn", v4 + "/32", ULA + v6 + "/128")       # (a peer reaches the others through a master only)
for i, m in ((1, "a"), (2, "b")):
    plug(m, "wg0", "vpn", "10.8.0.%d/16" % i, "%s::%d/48" % (ULA, i))
    plug(m, "eth0", "inet", "203.0.113.%d/24" % i, "%s::%d/64" % (V6, i))
    sh("sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv4.conf.all.send_redirects=0 net.ipv4.conf.wg0.send_redirects=0", m)
plug("net", "eth0", "inet", *sum((["203.0.113.%d/24" % x, "%s::%d/64" % (V6, x)] for x in sorted(set(SITES.values()))), []))


def exit_through(i):
    for n in CLIENTS:
        for m in (1, 2):
            sh("ip route replace 10.8.0.%d dev wg0; ip -6 route replace %s::%d dev wg0" % (m, ULA, m), n)
        sh("ip route replace default via 10.8.0.%d; ip -6 route replace default via %s::%d" % (i, ULA, i), n)


exit_through(1)

# ---- the Internet: a site answers its first line at once, then a line every 50 ms while asked to ----
open(W + "/site.py", "w").write(textwrap.dedent('''
    import socket, sys, threading, time
    def one(c):
        try:
            long = c.recv(100).startswith(b"long"); c.sendall(b"ok\\n")
            while long: time.sleep(0.05); c.sendall(b"more\\n")
        except OSError: pass
        c.close()
    def port(p):
        s = socket.socket(socket.AF_INET6); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0); s.bind(("::", p)); s.listen(50)
        while True: threading.Thread(target=one, args=(s.accept()[0],), daemon=True).start()
    for p in (443, 25, 22, 9000): threading.Thread(target=port, args=(p,), daemon=True).start()
    time.sleep(3600)
'''))
start("net", sys.executable, W + "/site.py")
start("lime", sys.executable, W + "/site.py")
DNSMASQ = ["dnsmasq", "--conf-file=/dev/null", "--keep-in-foreground", "--no-resolv", "--no-hosts", "--user=root", "--group=", "--pid-file="]
start("net", *DNSMASQ, "--listen-address=203.0.113.53", "--bind-interfaces", "--local-ttl=2",
      *["--host-record=%s,203.0.113.%d,%s::%d" % (n, x, V6, x) for n, x in SITES.items()])

# ---- a master's name server, and the small program that names in a rule go through ----
# It asks on, puts the answer's addresses into the name's set here and at the other master, and only then answers.
open(W + "/names.py", "w").write(textwrap.dedent('''
    import ipaddress, json, socket, subprocess, sys, threading
    conf, other = sys.argv[1], sys.argv[2]
    def name_at(d, i):
        out, jumped, n = [], False, i
        while d[i]:
            if d[i] >= 192:
                n = n if jumped else i + 2; i = (d[i] & 63) << 8 | d[i + 1]; jumped = True; continue
            out.append(d[i + 1:i + 1 + d[i]].decode()); i += d[i] + 1
        return ".".join(out).lower(), n if jumped else i + 1
    def addresses(d):
        q, i = name_at(d, 12); i += 4; got = []
        for _ in range(d[6] << 8 | d[7]):
            _n, i = name_at(d, i); kind, size = d[i] << 8 | d[i + 1], d[i + 8] << 8 | d[i + 9]
            if kind in (1, 28): got.append(str(ipaddress.ip_address(d[i + 10:i + 10 + size])))
            i += 10 + size
        return q, got
    def put(name, got):
        text = ""
        for rule, s in json.load(open(conf)).items():
            if name == rule or name.endswith("." + rule):
                for x in got:
                    e = "element inet kiwi_rules %s_%d { %s" % (s, 6 if ":" in x else 4, x)
                    text += "add %s timeout 1d }\\ndelete %s }\\nadd %s timeout 1d }\\n" % (e, e, e)   # (its day starts anew)
        if text: subprocess.run(["nft", "-f", "-"], input=text, text=True, stderr=subprocess.DEVNULL)   # (no table: the answer goes out all the same)
    def heard():                                        # what the other master's program says: put it in, say so
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("0.0.0.0", 5337))
        while True:
            d, who = s.recvfrom(4096); put(*json.loads(d)); s.sendto(b"ok", who)
    threading.Thread(target=heard, daemon=True).start()
    def one(d, who):
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.settimeout(2); u.sendto(d, ("203.0.113.53", 53))
        try: a = u.recv(4096)
        except OSError: return
        said = addresses(a); put(*said)
        if other != "-" and said[1]:
            o = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); o.settimeout(0.1)
            o.sendto(json.dumps(said).encode(), (other, 5337))
            try: o.recv(16)
            except OSError: pass                        # the other master is away: the answer does not wait for it
        me.sendto(a, who)
    me = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); me.bind(("127.0.0.1", 5336))
    while True:
        d, who = me.recvfrom(4096); threading.Thread(target=one, args=(d, who), daemon=True).start()
'''))
dns = {}


def names(m, wanted):
    """The names in rules ({name: set}): read again by the name server's reload, which also empties its cache."""
    open("%s/names-%s.json" % (W, m), "w").write(json.dumps(wanted))
    open("%s/servers-%s" % (W, m), "w").write("".join("server=/%s/127.0.0.1#5336\n" % n for n in wanted))
    if m in dns:
        dns[m].send_signal(1)
        time.sleep(0.3)


def name_server(m, i, other):
    names(m, {"books.test": "d1"})
    dns[m] = start(m, *DNSMASQ, "--listen-address=10.8.0.%d" % i, "--bind-interfaces", "--server=203.0.113.53",
                   "--servers-file=%s/servers-%s" % (W, m))
    return start(m, sys.executable, W + "/names.py", "%s/names-%s.json" % (W, m), other)


name_server("a", 1, "203.0.113.2")
b_names = name_server("b", 2, "203.0.113.1")

# ---- the rules ----
MARK = "0x01000000"         # a bit on the packet: the rules let it pass
LIME, LIME6 = "10.8.0.5", ULA + "::5"


def lines(rule):
    """A rule ("allow books 443") as nftables has it, for both families: a place is everything, the network (inside), the
    Internet, a machine, a site's address or a name's set; the rest of the rule is its port."""
    act, place, port = (rule.split() + [""])[:3]
    goto = "goto pass" if act == "allow" else "goto no"
    dport = " tcp dport %s" % port if port else ""
    inside = ("ip daddr 10.8.0.0/16", "ip6 daddr %s::/48" % ULA)
    to = {"everything": ("meta nfproto ipv4", "meta nfproto ipv6"), "inside": inside, "internet": tuple(x.replace("daddr", "daddr !=") for x in inside),
          "lime": ("ip daddr " + LIME, "ip6 daddr " + LIME6), "books": ("ip daddr @d1_4", "ip6 daddr @d1_6"),
          "shop": ("ip daddr @d2_4", "ip6 daddr @d2_6"), "list": ("ip daddr @c_4", "")}.get(place)
    if to is None:              # (a site by its last number)
        to = ("ip daddr 203.0.113.%s" % place, "ip6 daddr %s::%s" % (V6, place))
    return ["%s%s %s" % (x, dport, goto) for x in to if x]


def rules(generation, staff, everybody=(), laptop=()):
    """The table as a whole, loaded in one transaction. The sets of names stay when the rules change: only the chains are made
    anew. `generation` is kept in the connection's mark: one from before is looked at once more, by its next packet."""
    chains = ("forward", "rules", "everybody", "laptop", "staff", "admins", "pass", "no")
    L = ["table inet kiwi_rules {"]
    for d in ("d1", "d2"):
        for fam in ("4", "6"):
            L.append("  set %s_%s { type ipv%s_addr; flags timeout; size 65535; }" % (d, fam, fam))
    for what in ("refused", "opened"):
        for fam in ("4", "6"):
            L.append("  set %s%s { type ipv%s_addr . ipv%s_addr . inet_proto . inet_service; flags dynamic,timeout; timeout 1h; size 65535; counter; }" % (
                what, fam, fam, fam))
    L += ["  chain forward { type filter hook forward priority -10; policy accept; }"] + ["  chain %s { }" % c for c in chains[1:]] + ["}"]
    L += ["flush chain inet kiwi_rules %s" % c for c in chains]

    def chain(name, body):
        return ["  chain %s {" % name] + ["    " + x for x in body] + ["  }"]
    let = "meta mark set meta mark or %s accept" % MARK
    L += ["table inet kiwi_rules {"]
    L += chain("forward", ["iifname wg0 jump rules"])
    L += chain("rules", [
        "ip saddr 10.8.2.0/24 ip daddr %s tcp dport { 22, 9000 } goto pass" % LIME,         # always open: the admins' SSH, the control page
        "ip saddr 10.8.0.0/24 %s" % let, "ip6 saddr %s::/64 %s" % (ULA, let),              # the machines: their updates, their answers
        "ct direction reply %s" % let,                                                     # an answer decides nothing about its connection
        "ct mark and 0xff000000 == 0x%02x000000 %s" % (generation, let),
        "jump everybody",
        "ip saddr 10.8.3.7 jump laptop", "ip6 saddr %s:3::7 jump laptop" % ULA,
        "ip saddr 10.8.3.0/24 goto staff", "ip6 saddr %s:3::/64 goto staff" % ULA,
        "ip saddr 10.8.2.0/24 goto admins", "ip6 saddr %s:2::/64 goto admins" % ULA])
    for name, listed in (("everybody", everybody), ("laptop", laptop), ("staff", staff), ("admins", ["allow everything"])):
        L += chain(name, [x for r in listed for x in lines(r)] + ([] if name in ("everybody", "laptop") else ["goto no"]))
    saw = ["update @%s4 { ip saddr . ip daddr . meta l4proto . th dport }", "update @%s6 { ip6 saddr . ip6 daddr . meta l4proto . th dport }"]
    L += chain("pass", [x % "opened" for x in saw] + ["ct mark set ct mark and 0x00ffffff or 0x%02x000000 %s" % (generation, let)])
    L += chain("no", [x % "refused" for x in saw] + ["meta l4proto tcp reject with tcp reset", "reject with icmpx admin-prohibited"])
    return "\n".join(L + ["}"]) + "\n"


def load(m, text):
    return sh("nft -f -", m, rc=False, stdin=text)


NAMED = ["allow lime 443", "allow books 443"]
for m in ("a", "b"):
    sh("iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE; ip6tables -t nat -A POSTROUTING -o eth0 -j MASQUERADE", m)
    # the VPN server's own chain: what is always open, then nothing without the rules' mark
    sh("iptables -A FORWARD -i wg0 -s 10.8.2.0/24 -d %s -p tcp -m multiport --dports 22,9000 -j ACCEPT; "
       "iptables -A FORWARD -i wg0 -s 10.8.0.0/24 -j ACCEPT; ip6tables -A FORWARD -i wg0 -s %s::/64 -j ACCEPT; "
       "iptables -A FORWARD -i wg0 -m mark ! --mark %s/%s -j DROP; ip6tables -A FORWARD -i wg0 -m mark ! --mark %s/%s -j DROP" % (
           LIME, ULA, MARK, MARK, MARK, MARK), m)

# ---- asking ----
open(W + "/ask.py", "w").write(textwrap.dedent('''
    import socket, sys, time
    host, port, fam, server = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
    import subprocess
    if host[0].isalpha() and ":" not in host:
        host = subprocess.run(["dig", "+short", "+tries=1", "+time=3", "@" + server, host, "AAAA" if fam == "6" else "A"],
                              capture_output=True, text=True).stdout.split("\\n")[0]
    t = time.time()
    try:
        s = socket.create_connection((host, port), timeout=3); s.sendall(b"hello"); r = s.recv(8).decode().strip() or "closed"
    except OSError as e: r = type(e).__name__
    print(r, "%.1f" % (time.time() - t), host)
'''))


def ask(ns, host, port=443, fam="4", server="10.8.0.1"):
    return sh("%s %s/ask.py %s %d %s %s" % (sys.executable, W, host, port, fam, server), ns).stdout.split()


def opens(*a, **k):
    return ask(*a, **k)[0] == "ok"


class Long(threading.Thread):
    """An open connection that gets a line every 50 ms: how long it lasted, and its longest silence."""
    def __init__(self, ns, address):
        super().__init__(daemon=True)
        self.p = subprocess.Popen(["ip", "netns", "exec", ns, sys.executable, "-uc", textwrap.dedent('''
            import socket, sys, time
            s = socket.create_connection((sys.argv[1], 443), timeout=3); s.sendall(b"long"); last, gap, t0 = time.time(), 0, time.time()
            end = "open"
            try:
                while time.time() - t0 < 4:
                    if not s.recv(100): end = "closed"; break
                    gap = max(gap, time.time() - last); last = time.time()
            except OSError as e: end = type(e).__name__
            print(end, "%.1f %.2f" % (time.time() - t0, gap))'''), address], stdout=subprocess.PIPE, text=True)
        self.start()

    def run(self):
        self.said = self.p.communicate()[0].split()

    def ended(self):
        self.join()
        return self.said


time.sleep(1)
try:
    print("== 1 everything, as a group has it today")
    for m in ("a", "b"):
        r = load(m, rules(1, ["allow everything"]))
        check(r.returncode == 0, "%s loads the table" % m, r.stderr.strip()[:200])
    check(all(opens(n, h, fam=f) for n in ("laptop", "phone") for h in SITES if h != "dns.test" for f in "46"), "everybody opens every site, IPv4 and IPv6")
    check(all(opens("laptop", h, port=p) for h in (LIME, LIME6) for p in (443, 22)), "and the machine lime")

    print("== 2 one list for inside and outside")
    for m in ("a", "b"):
        load(m, rules(2, NAMED))
    check(all(opens("laptop", h) for h in (LIME, LIME6)) and not any(opens("laptop", h, port=22) for h in (LIME, LIME6)), "lime's service opens, its SSH does not")
    check(all(opens("laptop", "books.test", fam=f) for f in "46"), "the first connection to books.test opens, IPv4 and IPv6")
    r = ask("laptop", "other.test")
    check(r[0] == "ConnectionRefusedError" and float(r[1]) < 0.2, "other.test is refused at once", " ".join(r[:2]))
    check(not opens("laptop", "other.test", fam="6"), "and over IPv6")
    check(not opens("laptop", "books.test", port=25), "books.test on another port is refused")
    check(all(opens("phone", h) for h in ("books.test", "other.test", LIME)), "the other group: everything, as before")

    def entry(which, who, to):
        out = sh("nft list set inet kiwi_rules %s4" % which, "a").stdout.replace("elements = {", "\n").replace(", 10.", "\n10.").split("\n")
        return " ".join(" ".join(x for x in out if "%s . %s ." % (who, to) in x).split()[:12])
    for _ in range(4):
        ask("laptop", "203.0.113.20")
    check("packets 5" in entry("refused", "10.8.3.7", "203.0.113.20"), "five refused tries are one entry with a count", entry("refused", "10.8.3.7", "203.0.113.20"))
    before = entry("opened", "10.8.3.7", "203.0.113.10").split("packets ")[1].split()[0]
    for _ in range(3):
        ask("laptop", "203.0.113.10")
    after = entry("opened", "10.8.3.7", "203.0.113.10").split("packets ")[1].split()[0]
    check(int(after) - int(before) == 3, "opened connections are counted the same way, one per connection", "%s, then %s" % (before, after))

    print("== 3 the first rule that fits counts")
    load("a", rules(3, ["block 30", "allow internet"]))
    check(not opens("laptop", "shop.test") and opens("laptop", "other.test"), "a block above the allow counts")
    load("a", rules(4, ["allow internet", "block 30"]))
    check(opens("laptop", "shop.test"), "below it, it does not")
    load("a", rules(5, ["allow internet"], everybody=["block 20"]))
    check(not opens("laptop", "other.test") and not opens("phone", "other.test") and opens("phone", "shop.test"), "everybody's rules come before each group's")
    load("a", rules(6, [], laptop=["allow 20 443"]))
    check(opens("laptop", "other.test") and not opens("laptop2", "other.test"), "a device's own before its group's")
    load("a", rules(7, []))
    check(not opens("laptop", "other.test") and not opens("laptop", LIME), "no rule allows it: blocked, inside and outside")

    print("== 4 always open, whatever the rules say")
    load("a", rules(8, ["block everything"], everybody=["block everything"]))
    check(sh("dig +short +tries=1 @10.8.0.1 other.test", "laptop").stdout.strip() != "", "names answer")
    check(opens("phone", LIME, port=9000) and opens("phone", LIME, port=22), "an admin opens the control page and SSH")
    check(not opens("phone", LIME) and not opens("phone", "other.test") and not opens("laptop", LIME, port=9000), "and nothing else; nobody else does")
    check(opens("lime", "other.test") and opens("lime", "other.test", fam="6"), "a machine reaches its updates")

    print("== 5 names and their limits")
    for m in ("a", "b"):
        load(m, rules(9, NAMED))
    time.sleep(2.2)
    dug = sh("dig +tries=1 @10.8.0.1 books.test A | sed -n 's/.*Query time: //p'", "laptop").stdout.strip()
    check(bool(dug) and int(dug.split()[0]) < 100, "a name in a rule, asked anew after its 2 s, both masters told", dug)
    sh("nft flush set inet kiwi_rules d1_4", "a")
    check(not opens("laptop", "203.0.113.10"), "an address nobody asked our name server for is not open, although its name is allowed")
    for m in ("a", "b"):
        names(m, {"books.test": "d1", "shop.test": "d2"})
        load(m, rules(10, NAMED + ["allow shop 443"]))
    check(opens("laptop", "shop.test"), "a second name added: open, the name server never restarted")
    check(opens("laptop", "forum.test"), "LIMIT: forum.test, never allowed, is at the same address as shop.test and opens too")

    print("== 6 a change while connections are open")
    opens("laptop", "books.test")
    good, bad, far, inside = (Long("laptop", "203.0.113.10"), Long("laptop", "203.0.113.30"), Long("phone", "203.0.113.20"), Long("laptop2", LIME))
    time.sleep(1.5)
    load("a", rules(11, ["allow books 443"]))
    g, b, f, i = good.ended(), bad.ended(), far.ended(), inside.ended()
    check(g[0] == "open" and float(g[2]) < 0.2, "what stays allowed goes on, longest silence", g[2] + " s")
    check(b[0] != "open" and float(b[1]) < 2.0, "what is refused now ends", "%s after %.1f s" % (b[0], float(b[1]) - 1.5))
    check(i[0] != "open" and float(i[1]) < 2.0, "also a download from the machine lime", "%s after %.1f s" % (i[0], float(i[1]) - 1.5))
    check(f[0] == "open" and float(f[2]) < 0.2, "the other group's goes on, longest silence", f[2] + " s")

    print("== 7 a change nobody confirms goes back")
    for n, text in (("new", rules(12, [])), ("old", rules(13, ["allow books 443"]))):
        open("%s/%s.nft" % (W, n), "w").write(text)
    stays = Long("phone", "203.0.113.20")
    start("a", "sh", "-c", "nft -f %s/new.nft; sleep 2; [ -e %s/keep ] || nft -f %s/old.nft" % (W, W, W))      # (the master does it, asking nobody)
    time.sleep(0.7)
    check(not opens("laptop", "books.test"), "the new rules count")
    time.sleep(2)
    check(opens("laptop", "books.test"), "two seconds later the ones before")
    f = stays.ended()
    check(f[0] == "open" and float(f[2]) < 0.2, "a connection both allow goes on, longest silence", f[2] + " s")

    print("== 8 rules that do not load")
    r = load("a", rules(14, ["allow list 443"]))
    check(r.returncode != 0, "nft refuses them as a whole", r.stderr.split("\n")[0][:90])
    check(opens("laptop", "books.test") and not opens("laptop", "other.test") and opens("phone", "other.test"), "the rules from before count")

    print("== 9 the table is not there (its app is not started, or somebody took it away)")
    sh("nft delete table inet kiwi_rules", "a")
    check(not opens("laptop", "203.0.113.10") and not opens("phone", "203.0.113.20"), "nobody has a way out")
    check(opens("phone", LIME, port=9000) and opens("phone", LIME, port=22), "an admin opens the control page and SSH")
    check(sh("dig +short +tries=1 @10.8.0.1 other.test", "laptop").stdout.strip() != "" and opens("lime", "other.test"), "names answer, a machine reaches its updates")
    load("a", rules(15, NAMED))
    check(opens("laptop", "books.test"), "loaded again: open")

    print("== 10 two masters: asked at a, out through b")
    load("b", rules(15, NAMED))
    exit_through(2)
    sh("nft flush set inet kiwi_rules d1_4", "b")
    check(not opens("laptop", "203.0.113.10"), "b alone does not know the address")
    names("a", {"books.test": "d1"})
    check(opens("laptop", "books.test"), "a told b before it answered: open")
    exit_through(1)
    b_names.kill()
    names("a", {"books.test": "d1"})
    r = sh("dig +tries=1 @10.8.0.1 books.test A | sed -n 's/.*Query time: //p'", "laptop").stdout.strip()
    check(bool(r) and int(r.split()[0]) < 200, "b does not answer: a's answer comes all the same", r)

    print("== 11 a large list (a country's networks), its set in the same table")
    n = 200000
    big = "table inet kiwi_rules {\n set c_4 { type ipv4_addr; flags interval; elements = { %s } }\n}\n" % ", ".join(
        "%d.%d.%d.0/24" % (20 + (i * 2 >> 16), i * 2 >> 8 & 255, i * 2 & 255) for i in range(n))

    def took(what, do):
        t = time.time()
        r = do()
        check(r.returncode == 0, what, "%.2f s" % (time.time() - t))
    took("%d networks loaded" % n, lambda: load("a", big))
    took("a change of the rules beside them", lambda: load("a", rules(16, NAMED, everybody=["block list"])))
    took("an address added to a name's set beside them", lambda: load("a", "add element inet kiwi_rules d1_4 { 192.0.2.1 timeout 1d }\n"))
    time.sleep(2.2)         # (its answer has run out of the name server's cache: asked anew, through the program, which calls nft)
    t = time.time()
    r = sh("dig +short +tries=1 +time=30 @10.8.0.1 books.test", "laptop", rc=False).stdout.strip()
    check(r == "203.0.113.10", "a name in a rule asked anew beside them, by a program that calls nft", "%.2f s" % (time.time() - t))
finally:
    for p in procs:
        p.kill()
    if fails:
        print(open(W + "/err").read()[-2000:])
    shutil.rmtree(W, ignore_errors=True)
print("%d failed" % fails)
sys.exit(1 if fails else 0)
