#!/usr/bin/env python3
"""One address per device (docs/design/one-address.md) on a made-up network in namespaces: a machine keeps its VPN address
and its open connections while the first master goes away and comes back, and while it moves from one site to another; so
does a phone with the plain WireGuard app.

Everything that decides comes from kiwi-server: it puts the machines and the phone on both masters (device add), renders
the masters' VPN servers and the machines' mesh app, and names each machine its neighbours from what the machines
report. The kernel's WireGuard carries it. A stand-in: systemd-networkd's part, the machine agent's trip to the control
node, DNS. It needs root, so it runs on a Linux VM, in namespaces of its own that are gone when it ends, never on a
computer's own network:

    tests/drills/one-address-netns.py root@ADDRESS        or NETNS_VM=root@ADDRESS

NETNS_SSH: the ssh command with its options (a key, a jump host), "ssh -o BatchMode=yes" when it is not set. This tree
is copied to a temporary folder there and removed again. The VM has python3 with jinja2 and PyYAML, iproute with tc,
wireguard-tools, iptables-nft, nftables, iputils, diffutils, openssl, dnsmasq, dig and tar.

The network: gate (10.8.0.1) and gate-b (10.8.0.2; 10.9.0.0/16 for phones) on the Internet, the sites home and office,
each behind a router that masquerades. lime starts at home, where kumquat is; nashi is at the office; the phone starts
on the Internet.
"""
import atexit
import hashlib
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(os.path.dirname(HERE))
sys.dont_write_bytecode = True
os.environ["KIWI_SERVER_HOME"] = SRC            # (an image may carry a kiwi-server of its own)
sys.path.insert(0, os.path.join(SRC, "lib"))

MASTERS = {"gate": "203.0.113.1", "gate-b": "203.0.113.2"}
SITES = {"home": ("203.0.113.8", "192.168.1"), "office": ("203.0.113.9", "192.168.2")}
START = {"lime": ("home", 20), "kumquat": ("home", 21), "nashi": ("office", 30)}
OFF = ()                # machines whose mesh app has direct connections off (mesh.direct: false)
PHONE = "annas-phone"
bad = 0

NETWORKCTL = r"""#!/bin/bash
# systemd-networkd's part: reload makes every interface that has files, reconfigure IFC that one
if [ "${1:-}" = reload ]; then
    for f in "$KIWI_MESH_NETWORKD"/50-*.netdev; do [ -f "$f" ] || continue; f=${f##*/50-}; "$0" reconfigure "${f%.netdev}"; done
    exit 0
fi
[ "${1:-}" = reconfigure ] || exit 0
ifc=$2; nd=$KIWI_MESH_NETWORKD/50-$ifc.netdev; nw=$KIWI_MESH_NETWORKD/50-$ifc.network
[ -f "$nd" ] && [ -f "$nw" ] || { ip link delete "$ifc" 2>/dev/null; exit 0; }
v() { sed -n "s/^$1=//p" "$2" | head -n 1; }
ip link show "$ifc" >/dev/null 2>&1 || ip link add "$ifc" type wireguard || exit 1
psk=$(v PresharedKeyFile "$nd"); ep=$(v Endpoint "$nd")
wg set "$ifc" private-key "$(v PrivateKeyFile "$nd")" peer "$(v PublicKey "$nd")" ${psk:+preshared-key "$psk"} \
    ${ep:+endpoint "$ep"} allowed-ips "$(v AllowedIPs "$nd")" persistent-keepalive "$(v PersistentKeepalive "$nd")" || exit 1
ip addr replace "$(v Address "$nw")" dev "$ifc"; ip link set "$ifc" mtu "$(v MTUBytes "$nw")" up
awk 'function out() { if (d != "") print d, s, m, t }
     /^\[/ { out(); d = ""; s = m = t = "-"; r = ($0 == "[Route]"); next }
     r && /^Destination=/ { d = substr($0, 13) } r && /^PreferredSource=/ { s = substr($0, 17) }
     r && /^Metric=/ { m = substr($0, 8) } r && /^Table=/ { t = substr($0, 7) } END { out() }' "$nw" |
while read -r dst src metric table; do
    ip route replace "$dst" dev "$ifc" proto static $( [ "$src" = - ] || echo "src $src" ) $( [ "$metric" = - ] || echo "metric $metric" ) \
        $( [ "$table" = - ] || echo "table $table" )
done
"""
INSTALL = r"""#!/bin/bash
a=(); while [ $# -gt 0 ]; do case $1 in -o|-g) shift 2 ;; *) a+=("$1"); shift ;; esac; done
exec /usr/bin/install "${a[@]}"
"""
SERVE = r"""
import socket, sys, threading, time
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("0.0.0.0", 8000)); s.listen(8)
def one(c, who):
    n = 0
    open(sys.argv[1], "a").write(who[0] + "\n")
    try:
        while True: c.sendall(b"%08d" % n); n += 1; time.sleep(0.05)
    except OSError: pass
while True: threading.Thread(target=one, args=s.accept(), daemon=True).start()
"""
GET = r"""
import socket, sys, time
# ADDRESS SECONDS [SILENCE]: the numbered pieces of one connection; how many came, whether in order, the longest silence
try: c = socket.create_connection((sys.argv[1], 8000), 5)
except OSError as e: print("refused 0 0.0"); sys.exit(0)
c.settimeout(float((sys.argv + ["25"])[3])); end = time.time() + float(sys.argv[2]); last = time.time(); gap = 0.0; want = 0; buf = b""; said = "same"
try:
    while time.time() < end:
        d = c.recv(4096)
        if not d: said = "closed"; break
        now = time.time(); gap = max(gap, now - last); last = now; buf += d
        while len(buf) >= 8:
            if int(buf[:8]) != want: said = "out-of-order"
            want += 1; buf = buf[8:]
except OSError: said = "stalled"
print("%s %d %.1f" % (said, want, gap))
"""


def say(good, text):
    global bad
    bad += 0 if good else 1
    print(("ok    " if good else "FAIL  ") + text, flush=True)


def same(got, want, what):
    say(got == want, "%s: %s%s" % (what, got, "" if got == want else " (expected %s)" % (want,)))


def under(got, limit, what):
    say(got is not None and got < limit, "%s: %s%s" % (what, got, "" if got is not None and got < limit else " (expected under %s)" % limit))


def sh(cmd, check=True, **kw):
    r = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True, **kw)
    if check and r.returncode:
        raise SystemExit("failed: %s\n%s" % (cmd, (r.stdout + r.stderr)[-1500:]))
    return r.stdout.strip()


def inside(ns, args):
    """The command line that runs `args` in a namespace with that namespace's own /sys."""
    return ["nsenter", "--net=/run/netns/" + ns, "unshare", "-m", "--propagation", "private", "bash", "-c",
            'mount -t sysfs none /sys 2>/dev/null; exec "$@"', "_"] + args


def at(ns, cmd, check=True):
    r = subprocess.run(inside(ns, ["bash", "-c", cmd]), capture_output=True, text=True)
    if check and r.returncode:
        raise SystemExit("%s: failed: %s\n%s" % (ns, cmd, (r.stdout + r.stderr)[-1500:]))
    return r.stdout.strip()


def until(fn, seconds):
    """How long until fn() is true, in seconds; None when it was not within `seconds`."""
    start = time.time()
    while time.time() - start < seconds:
        if fn():
            return round(time.time() - start, 1)
        time.sleep(0.1)
    return None


class Drill:
    PHONE_AT_START = True       # the phone on both masters with the network (enrol-netns.py adds it later, as Kiwi does)
    RUN_SH = False              # each master's VPN server as its container runs it (vpn-server's run.sh), not wg-quick alone

    def __init__(self):
        self.w = tempfile.mkdtemp(prefix="one-address-")
        self.procs = []
        atexit.register(self.end)
        self.bin = os.path.join(self.w, "bin")
        self.put("bin/networkctl", NETWORKCTL, 0o755)
        self.put("bin/timedatectl", "#!/bin/bash\necho yes\n", 0o755)          # (the clock is right)
        self.put("bin/install", INSTALL, 0o755)
        self.put("bin/systemctl", '#!/bin/bash\ncase "$*" in *firewalld*) exit 1 ;; esac\nexit 0\n', 0o755)
        self.put("bin/ssh", "#!/bin/bash\necho 'no way there in this drill' >&2\nexit 255\n", 0o755)     # (nothing is pushed: the files are taken)
        self.put("serve.py", SERVE)
        self.put("get.py", GET)

    def end(self):
        for p in self.procs:
            p.kill()

    def put(self, rel, text, mode=0o600):
        p = os.path.join(self.w, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            f.write(text)
        os.chmod(p, mode)
        return p

    # ---- the network's data: kiwi-server's part ----
    def network(self):
        from kiwiserver import bootrelay, cli, config, modules as modmod, roles as rolesmod, util, zone
        self.net = os.path.join(self.w, "net")
        self.put("net/secrets/seed", "S" * 32 + "\n")
        vpn = {"wg_easy": False, "groups": {"family": {"subnet": "10.8.5.0/24", "reach": ["all"]}}}
        client = {"wireguard_private_key": "k", "wireguard_addresses": "10.66.1.2/32", "server_countries": "Germany"}
        hosts = {n: {"role": "master", "target": "debian", "master": dict(
            {"modules": ["vpn-client", "vpn-server", "dns"], "vpn-client": client, "vpn-server": {"wg_host": ip}},
            **({"docker_dir": os.path.join(self.w, n)} if self.RUN_SH else {}),
            **({"mesh_subnet": "10.9.0.0/16"} if n == "gate-b" else {}))} for n, ip in MASTERS.items()}
        for n in START:
            hosts[n] = {"role": "node", "network": {"dhcp": True},
                        "node": {"modules": ["mesh"], "pub_iface": "lan", "docker_dir": os.path.join(self.w, n),
                                 "mesh": dict({"config_a": "secrets/%s.home.conf" % n}, **({"direct": False} if n in OFF else {}))}}
        path = self.put("net/fleet.yaml", yaml.safe_dump({"defaults": {
            "target": "debian", "domain": "home", "timezone": "Europe/Berlin", "disk": "/dev/sda",
            "admin": {"user": "core", "password": "a-made-up-one", "ssh_keys": ["ssh-ed25519 " + "A" * 68 + " drill"]},
            "master": {"mesh_subnet": "10.8.0.0/16", "vpn-server": vpn}}, "hosts": hosts}, sort_keys=False))
        env = dict(os.environ, PATH=self.bin + ":" + os.environ["PATH"], HOME=self.w, PYTHONDONTWRITEBYTECODE="1", KIWI_SERVER_HOME=SRC)
        for args in [[n] for n in START] + ([[PHONE, "--group", "family", "--split"]] if self.PHONE_AT_START else []):
            r = subprocess.run(["bash", os.path.join(SRC, "bin/kiwi-server"), "enroll", path] + args,
                               capture_output=True, text=True, env=env)
            if r.returncode:
                raise SystemExit("enroll %s: %s" % (args[0], (r.stdout + r.stderr)[-2500:]))
        fleet, roles, ms = config.Fleet.load(path), rolesmod.discover(), modmod.discover()
        if fleet.errors:
            raise SystemExit("the made-up network: %s" % fleet.errors)
        self.address = {}
        for n in START:
            texts = [util.read_text(os.path.join(self.net, "secrets", f)) for f in ("%s.home.conf" % n, "%s.home@gate-b.conf" % n)]
            seen = {re.search(r"^Address = ([0-9.]+)", t, re.M).group(1) for t in texts}
            same(len(seen), 1, "%s: addresses in the configs of the two masters" % n)
            self.address[n] = min(seen)
        if self.PHONE_AT_START:
            self.phone = util.read_text(os.path.join(self.net, "secrets/devices/%s.conf" % PHONE))
            self.address[PHONE] = re.search(r"^Address = ([0-9.]+)", self.phone, re.M).group(1)
            same((self.phone.count("Address = "), self.phone.count("[Peer]")), (1, 2), "the phone's one config: addresses, peers")
        r = cli.Renderer(fleet, roles, os.path.join(self.w, "out"), None, ms, os.path.join(self.w, "out"))
        for n in list(MASTERS) + list(START):
            _script, b = r.script(fleet.hosts[n])
            for rel, (content, mode) in b.files.items():
                p = os.path.join(self.w, n, rel)
                os.makedirs(os.path.dirname(p), exist_ok=True)
                with open(p, "wb") as f:
                    f.write(content if isinstance(content, bytes) else content.encode())
                os.chmod(p, mode)
        self.names = [ln.split("\t") for ln in zone.make(fleet, roles, ms, r).splitlines() if ln.startswith("A\t")]
        self.vpn_dns = bootrelay.names_address(fleet)
        from unittest import mock
        from kiwiserver import control
        mock.patch.object(control.Control, "locked", lambda _self: False).start()
        self.control = control.Control(path, kiwi_cmd=["false"], run_dir=os.path.join(self.w, "ram"))

    # ---- the lines ----
    def plug(self, ns, bridge, address, dev):
        sh("ip link add v%s type veth peer name %s netns %s; ip link set v%s netns net" % (ns[:10] + dev[:3], dev, ns, ns[:10] + dev[:3]))
        at("net", "ip link set v%s master %s up" % (ns[:10] + dev[:3], bridge))
        at(ns, "ip link set %s up; ip addr add %s/24 dev %s" % (dev, address, dev))

    def lines(self):
        for n in ["net", "h1", "h2", "r1", "r2", "phone"] + list(MASTERS) + list(START):
            sh("ip netns add " + n)
            at(n, "ip link set lo up")
        at("net", "for b in inet home office; do ip link add $b type bridge; ip link set $b up; done")
        for r, (site, (outside, lan)) in zip(("r1", "r2"), SITES.items()):
            self.plug(r, "inet", outside, "inet")
            self.plug(r, site, lan + ".1", "lan")
            at(r, "sysctl -qw net.ipv4.ip_forward=1; iptables-nft -t nat -A POSTROUTING -o inet -j MASQUERADE; "
                  "tc qdisc add dev inet root netem delay 10ms")
        self.site, self.lan = {}, {}
        for n, (site, last) in START.items():
            address = "%s.%d" % (SITES[site][1], last)
            self.plug(n, site, address, "lan")
            at(n, "ip route add default via %s.1" % SITES[site][1])
            self.site[n], self.lan[n] = site, address
        self.plug("phone", "inet", "203.0.113.50", "lan")
        for h, (n, ip) in zip(("h1", "h2"), MASTERS.items()):
            self.plug(h, "inet", ip, "inet")
            self.master(h, n)

    def master(self, h, n):
        """A master: its host, and its VPN server's container with the rendered start.sh, groups.rules and wg0.conf."""
        d = os.path.join(self.w, n, "km-vpn-server")
        start = open(os.path.join(d, "start.sh")).read()
        gw = re.search(r"^ip route add default via ([0-9.]+) dev eth0 table novpn", start, re.M).group(1)
        with open(os.path.join(self.w, n, "docker-compose.yml")) as f:
            own = yaml.safe_load(f)["services"]["km-vpn-server"]["networks"]
        own = next(iter(own.values()))["ipv4_address"]
        sh("ip link add s0 netns %s type veth peer name eth0 netns %s" % (h, n))
        at(h, "ip addr add %s/24 dev s0; ip link set s0 up; sysctl -qw net.ipv4.ip_forward=1; "
              "iptables-nft -t nat -A PREROUTING -i inet -p udp --dport 51820 -j DNAT --to-destination %s; "
              "iptables-nft -t nat -A PREROUTING -i inet -p udp --dport 51823 -j DNAT --to-destination %s; "
              "iptables-nft -t nat -A POSTROUTING -o inet -j MASQUERADE" % (gw, own, own))     # (51823: the link of the masters)
        at(n, "ip addr add %s/24 dev eth0; ip link set eth0 up; ip route add default via %s; sysctl -qw net.ipv4.ip_forward=1" % (own, gw))
        up = "mkdir -p /etc/wireguard; mount --bind %s /etc/wireguard; mount -t tmpfs none /run; mount -t tmpfs none /dev/shm; " % d
        if self.RUN_SH:         # (its pid: where `podman exec` and `podman kill` of the drill's stand-in go)
            log = open(os.path.join(self.w, n + "-vpn.log"), "w")
            p = subprocess.Popen(inside(n, ["bash", "-c", up + "exec bash /etc/wireguard/run.sh"]), stdout=log, stderr=log)
            self.procs.append(p)
            self.put("%s.pid" % n, "%d\n" % p.pid, 0o644)
            if until(lambda: "interface" in at(n, "wg show wg0 2>/dev/null", check=False), 20) is None:
                raise SystemExit("%s: run.sh did not bring wg0 up: %s" % (n, open(log.name).read()[-1500:]))
        else:
            at(n, up + "wg-quick up /etc/wireguard/wg0.conf")
        # its DNS server (Pi-hole's part): the zone's names as kiwi-stack's view of it has them for this master, and who it is
        i = list(MASTERS).index(n)
        self.put("%s/names/zone.hosts" % n, "".join("%s %s\n" % (a, x[1]) for x in self.names for a in dict.fromkeys([x[5], x[5 + i]])), 0o644)
        os.chmod(os.path.join(self.w, n, "names"), 0o755)
        self.procs.append(subprocess.Popen(inside(n, ["dnsmasq", "--conf-file=/dev/null", "--no-daemon", "--no-resolv", "--no-hosts", "--user=root",
            "--hostsdir=" + os.path.join(self.w, n, "names"), "--localise-queries", "--local-ttl=30", "--address=/example.org/203.0.113.80", "--txt-record=who.home," + n]),
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))

    def machine(self, n):
        env = {"PATH": self.bin + ":" + os.environ["PATH"], "KIWI_MESH_NETWORKD": os.path.join(self.w, n, "network"),
               "KIWI_MESH_NEAR": os.path.join(self.w, n, "peers"), "KIWI_MESH_STATE": os.path.join(self.w, n, "state"),
               "KIWI_MESH_AT": os.path.join(self.w, n, "standby"), "KIWI_MESH_CLOCK": os.path.join(self.w, n, "clock")}
        os.makedirs(env["KIWI_MESH_NETWORKD"], exist_ok=True)
        with open(os.path.join(self.w, n + ".log"), "w") as log:
            if subprocess.run(inside(n, ["bash", os.path.join(self.w, n, "kiwi/mesh.sh")]), env=dict(os.environ, **env), stdout=log, stderr=log).returncode:
                raise SystemExit("%s: mesh.sh failed: %s" % (n, open(log.name).read()[-1500:]))
            self.procs.append(subprocess.Popen(inside(n, ["bash", os.path.join(self.w, n, "kiwi/mesh.sh"), "watch"]),
                                               env=dict(os.environ, **env), stdout=log, stderr=log))

    def serve(self, ns):
        self.procs.append(subprocess.Popen(inside(ns, [sys.executable, os.path.join(self.w, "serve.py"), os.path.join(self.w, ns + ".seen")])))

    def phone_up(self):
        self.put("phone/wg0.conf", re.sub(r"^DNS = .*\n", "", self.phone, flags=re.M))        # (no resolver in a namespace)
        at("phone", "wg-quick up %s/phone/wg0.conf" % self.w)

    # ---- the control node's part ----
    def reports(self):
        """Every machine reports as its agent does (its router's card, where its mesh app listens); the control node's
        answer, its neighbours, goes where the mesh app reads it."""
        for n in START:
            router = SITES[self.site[n]][1] + ".1"
            at(n, "ping -c 1 -W 1 -q %s" % router, check=False)
            card = at(n, "ip neigh show %s dev lan | awk '{print $3}'" % router)
            state = os.path.join(self.w, n, "state")
            port = next((x.split()[1] for x in (open(state).read().splitlines() if os.path.exists(state) else []) if x.startswith("port ")), "")
            lines = ["now=1", "luks=1", "place=" + hashlib.sha256(card.encode()).hexdigest()[:16]]
            if port:
                lines.append("kiwi-engine site %s %s" % (port, self.lan[n]))
            p = os.path.join(self.control.reports_dir, n + ".txt")
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w") as f:
                f.write("\n".join(lines) + "\n")
        for n in START:
            self.take(n)
        return {n: [x.split()[0] for x in (open(p) if os.path.exists(p) else [])] for n in START for p in [os.path.join(self.w, n, "peers")]}

    def take(self, n):
        """The control node's answer, its neighbours, where the mesh app reads it."""
        self.write(n, self.control.near_text(n) or "")

    def write(self, n, text):
        p = os.path.join(self.w, n, "peers")
        with open(p + ".new", "w") as f:
            f.write(text)
        os.chmod(p + ".new", 0o600)
        os.replace(p + ".new", p)

    # ---- what is looked at, and what happens ----
    def dev(self, n, address):
        return at(n, "ip -o route get %s" % address, check=False).partition(" dev ")[2].split(" ")[0]

    def vpn_addresses(self, n):
        """Every VPN address a machine or the phone has, on whichever interface."""
        return sorted({x.split()[3].split("/")[0] for x in at(n, "ip -4 -o addr show").splitlines() if x.split()[3].startswith(("10.8.", "10.9."))})

    def one_address(self, when):
        for n in list(START) + ["phone"]:
            same(self.vpn_addresses(n), [self.address[PHONE if n == "phone" else n]], "%s, %s: its VPN addresses" % (when, n))

    def seen(self, ns):
        with open(os.path.join(self.w, ns + ".seen")) as f:
            return f.read().split()

    def reading(self, ns, address, seconds):
        return subprocess.Popen(inside(ns, [sys.executable, os.path.join(self.w, "get.py"), address, str(seconds)]), stdout=subprocess.PIPE, text=True)

    def read(self, p, longest, what):
        got = p.communicate()[0].split()
        same(got[0], "same", what + ": the connection")
        under(float(got[2]), longest, what + ": its longest silence, s")

    def ask(self, ns, name="lime.home", kind="A"):
        return at(ns, "dig +short +time=1 +tries=1 -t %s @%s %s" % (kind, self.vpn_dns, name), check=False).split()

    def asking(self, ns, seconds):
        """Asks for lime every 0.3 s: (the answers there were, the longest time without one)."""
        code = ("import subprocess, sys, time\nend = time.time() + %d; last = time.time(); gap = 0; had = set()\n"
                "while time.time() < end:\n"
                "    got = subprocess.run(['dig', '+short', '+time=1', '+tries=1', '@%s', 'lime.home'], capture_output=True, text=True)\n"
                "    if got.returncode == 0 and got.stdout.strip(): gap = max(gap, time.time() - last); last = time.time(); had.add(got.stdout.strip())\n"
                "    time.sleep(0.3)\n"
                "print(','.join(sorted(had)), '%%.1f' %% max(gap, time.time() - last))" % (seconds, self.vpn_dns))
        return subprocess.Popen(inside(ns, [sys.executable, "-c", code]), stdout=subprocess.PIPE, text=True)

    def asked(self, p, longest, what):
        had, gap = p.communicate()[0].split()
        same(had, self.address["lime"], what + ": the one answer")
        under(float(gap), longest, what + ": longest time without one, s")

    def carries(self, n):
        """The phone as Kiwi has it: the VPN subnet goes to this master's peer (the same interface, address and DNS server)."""
        keys = re.findall(r"^PublicKey = (\S+)", self.phone, re.M)
        ranges = [["10.8.0.0/16"], ["10.9.0.0/16"]] if n == "gate" else [[], ["10.8.0.0/16", "10.9.0.0/16"]]
        for k, r in zip(keys, ranges):
            at("phone", "wg set wg0 peer %s allowed-ips '%s'" % (k, ",".join(r)))

    def link(self, h, state):
        at(h, "ip link set inet " + state)

    def move(self, ns, site, last):
        """The cable into another site's network: another LAN address, another router."""
        lan, port = SITES[site][1], "v" + ns[:10] + "lan"
        at("net", "ip link set %s master %s" % (port, site))
        at(ns, "ip addr flush dev lan; ip addr add %s.%d/24 dev lan; ip route replace default via %s.1" % (lan, last, lan))
        if ns in self.site:
            self.site[ns], self.lan[ns] = site, "%s.%d" % (lan, last)


ON_VM = """
d=$(mktemp -d /var/tmp/netns.XXXXXX) || exit 1; trap 'rm -rf "$d"' EXIT
tar -xz --no-same-owner -C "$d" && modprobe wireguard && cd "$d" || exit 1
unshare --net --mount --pid --fork --kill-child --mount-proc --propagation private bash -c '
    mount -t tmpfs none /run && mount -t tmpfs none /tmp && mount -t sysfs none /sys && ip link set lo up &&
    exec env KIWI_NETNS=1 python3 tests/drills/one-address-netns.py' < /dev/null
"""


def on_vm(vm):
    """This tree to the VM, and this drill there in namespaces of its own: its exit status."""
    ssh = shlex.split(os.environ.get("NETNS_SSH") or "ssh -o BatchMode=yes")
    tar = subprocess.Popen(["tar", "--exclude=./.git", "--exclude=__pycache__", "-cz", "-C", SRC, "."], stdout=subprocess.PIPE)
    r = subprocess.run(ssh + [vm, "bash -c " + shlex.quote(ON_VM)], stdin=tar.stdout)
    tar.stdout.close()
    return r.returncode or tar.wait()


def main():
    vm = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("NETNS_VM")
    if os.environ.get("KIWI_NETNS") != "1":
        if not vm:
            raise SystemExit(__doc__)
        return on_vm(vm)
    d = Drill()
    print("== 1 kiwi-server puts them on both masters")
    d.network()
    a = d.address
    d.lines()
    for n in START:
        d.machine(n)
    d.phone_up()
    for n in list(START) + ["phone"]:
        d.serve(n)
    time.sleep(5)
    d.one_address("both masters there")
    for n in START:
        same(at(n, "ip -4 -o addr show | awk '$2 ~ /^kiwi-mesh-[ab]$/ {print $2, $4}'").splitlines(),
             ["kiwi-mesh-a %s/32" % a[n], "kiwi-mesh-b %s/32" % a[n]], "%s on each master's interface" % n)
    same(d.reports(), {"lime": ["kumquat"], "kumquat": ["lime"], "nashi": []}, "the neighbours the control node names")
    under(until(lambda: d.dev("lime", a["kumquat"]) == "kiwi-mesh-site", 15), 15, "lime reaches kumquat directly after, s")
    same(d.dev("lime", a["nashi"]), "kiwi-mesh-a", "and nashi, at the office, through the first master")

    print("== 2 the first master goes away and comes back, connections open")
    b_side = lambda n: a[n].replace("10.8.", "10.9.", 1)      # noqa: E731  (where a phone's plain config reaches it through gate-b)
    far, near, back, phone = d.reading("lime", a["nashi"], 24), d.reading("lime", a["kumquat"], 24), d.reading("nashi", a["lime"], 24), d.reading("phone", b_side("lime"), 24)
    time.sleep(3)
    d.link("h1", "down")
    under(until(lambda: d.dev("lime", a["nashi"]) == "kiwi-mesh-b", 10), 5, "gate gone: lime goes through gate-b after, s")
    d.one_address("gate gone")
    same(d.reading("lime", a["nashi"], 1).communicate()[0].split()[0], "same", "a new connection from lime to nashi")
    same(d.seen("nashi")[-1], a["lime"], "nashi sees it come from")
    time.sleep(3)
    d.link("h1", "up")
    under(until(lambda: d.dev("lime", a["nashi"]) == "kiwi-mesh-a", 15), 12, "gate back: lime goes through it again after, s")
    d.read(far, 8, "lime reads from nashi all the while")
    d.read(near, 1, "lime reads from kumquat, at its site")
    d.read(back, 8, "nashi reads from lime")
    d.read(phone, 1, "the phone reads from lime through gate-b")
    d.one_address("gate back")

    print("== 2b one DNS server address, while the first master goes away and comes back")
    same(d.vpn_dns, "10.8.254.53", "every master answers names at")
    same((d.ask("lime", "who.home", "TXT"), d.ask("phone", "who.home", "TXT")), (['"gate"'], ['"gate"']), "asked by lime and the phone, the first master answers")
    who = lambda ns, m: until(lambda: d.ask(ns, "who.home", "TXT") == ['"%s"' % m], 8)      # noqa: E731
    names, names_p, far = d.asking("lime", 24), d.asking("phone", 24), d.reading("phone", a["lime"], 24)
    time.sleep(3)
    d.link("h1", "down")
    time.sleep(2)               # (Kiwi sees that gate does not answer)
    d.carries("gate-b")
    under(who("phone", "gate-b"), 8, "gate gone: the second one answers the phone at the same address after, s")
    under(who("lime", "gate-b"), 8, "and lime")
    d.one_address("gate gone")
    time.sleep(3)
    d.link("h1", "up")
    under(who("lime", "gate"), 8, "gate back: it answers lime again after, s")
    same(d.ask("phone", "who.home", "TXT"), ['"gate-b"'], "the phone stays with the second one, which answers it")
    d.asked(names, 6, "lime asks for a name all the while")
    d.asked(names_p, 6, "the phone, as Kiwi carries it")
    d.read(far, 8, "the phone reads from lime all the while, at its one address")
    same(d.seen("lime")[-1], a[PHONE], "lime sees it come from")
    # back to the first master while the second answers, on a connection where the phone only receives. WireGuard on the
    # phone drops what the second one still brings, so no ACK goes out; what lime sends again goes through both masters
    far = d.reading("phone", a["lime"], 14)
    time.sleep(2)
    d.carries("gate")
    d.read(far, 5, "the phone goes back while it only receives")
    same(d.reading("phone", a["lime"], 1).communicate()[0].split()[0], "same", "a new one, through the first master")

    print("== 3 lime moves from home to the office, connections open")
    left, far, back = d.reading("lime", a["kumquat"], 30), d.reading("lime", a["nashi"], 30), d.reading("nashi", a["lime"], 30)
    time.sleep(3)
    d.move("lime", "office", 31)
    under(until(lambda: d.dev("lime", a["kumquat"]) == "kiwi-mesh-a", 10), 6, "lime reaches kumquat through a master after, s")
    d.one_address("lime moved")
    same(d.reports(), {"lime": ["nashi"], "kumquat": [], "nashi": ["lime"]}, "the neighbours the control node names now")
    under(until(lambda: d.dev("lime", a["nashi"]) == "kiwi-mesh-site", 15), 15, "lime reaches nashi directly after, s")
    d.read(left, 12, "lime reads from kumquat, which it left")
    d.read(far, 12, "lime reads from nashi, which it came to")
    d.read(back, 12, "nashi reads from lime")
    same(d.reading("lime", a["kumquat"], 1).communicate()[0].split()[0], "same", "a new connection from lime to kumquat")
    same(d.seen("kumquat")[-1], a["lime"], "kumquat sees it come from")

    print("== 4 the phone moves from the Internet to home, a connection open")
    phone = d.reading("phone", a["lime"], 12)
    time.sleep(3)
    d.move("phone", "home", 40)
    # a phone that only listens is found again by its next packet, at the latest its keepalive after 25 s; the WireGuard app
    # sends one at once when the network changed. The kernel does not: one ping stands for it
    at("phone", "ping -c 1 -W 2 10.8.0.1", check=False)
    d.read(phone, 8, "the phone reads from lime")
    same(set(d.seen("lime")[-1:]), {a[PHONE]}, "lime sees the phone come from")
    d.one_address("the phone moved")

    print("== 5 lime moves back home while the first master is away, and gate comes back")
    far = d.reading("lime", a["nashi"], 32)
    time.sleep(2)
    d.link("h1", "down")
    d.move("lime", "home", 22)
    under(until(lambda: d.dev("lime", a["nashi"]) == "kiwi-mesh-b", 12), 8, "lime reaches nashi through gate-b after, s")
    same(d.reports(), {"lime": ["kumquat"], "kumquat": ["lime"], "nashi": []}, "the neighbours the control node names")
    under(until(lambda: d.dev("lime", a["kumquat"]) == "kiwi-mesh-site", 15), 15, "lime reaches kumquat directly after, s")
    d.one_address("lime back home, gate gone")
    d.link("h1", "up")
    under(until(lambda: d.dev("lime", a["nashi"]) == "kiwi-mesh-a", 15), 12, "gate back: lime goes through it again after, s")
    d.read(far, 14, "lime reads from nashi all the while")
    d.one_address("at the end")
    print("-- %s" % ("all as the design says" if not bad else "%d wrong" % bad))
    if not bad:
        shutil.rmtree(d.w, ignore_errors=True)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
