#!/bin/bash
# IPv6 in the network (docs/design/ipv6.md), tried with the kernel's WireGuard in network namespaces. As root on a machine that
# is thrown away, or in a container without a network (the host needs the wireguard module loaded):
#   podman run --rm --privileged --network none -v "$PWD":/src:ro,z -w /src IMAGE bash tests/netns/ipv6.sh
# IMAGE: Fedora with iproute wireguard-tools nftables dnsmasq bind-utils radvd python3 iputils curl util-linux. About 90 s.
#
# The Internet (core) has a web server w with an IPv4 address, an IPv6 address and three names: v4.test, v6.test, dual.test.
# It answers with the address it sees the visitor come from. Two masters a and b, each with a public IPv4 and IPv6 address.
# A laptop d on a line with both families, a phone q on a line with IPv6 only. A site: its router r has IPv6 of its own
# (2001:db8:51::/64) and IPv4 only through the carrier's NAT cg (as with DS-Lite), which a neighbour n shares. At the site the
# machine x (also the gateway), a device p without a VPN, and e, which advertises itself as an IPv6 router without being one.
# The network's prefix comes from its seed; an address is 10.8.GROUP.NUMBER and PREFIX:GROUP::NUMBER, the same digits.
# The namespace sw holds the switches: pub (the Internet), cgn (behind the carrier's NAT), lan (the site).
set -u
SRC=$(cd "$(dirname "$(readlink -f "$0")")/../.." && pwd)
W=$(mktemp -d); touch /etc/resolv.conf 2>/dev/null
U=$(python3 -c 'import hashlib, hmac; h = hmac.new(b"example", b"kiwi ipv6 prefix", hashlib.sha256).hexdigest(); print("fd%s:%s:%s" % (h[:2], h[2:6], h[6:10]))')
N="sw core w a b d q cg r n x p e"
at() { local n=$1; shift; nsenter --net="/run/netns/$n" -- "$@"; }
for n in $N; do ip netns del $n 2>/dev/null; ip netns add $n; at $n ip link set lo up
    at $n sysctl -qw net.ipv6.conf.default.accept_ra=0 net.ipv6.conf.default.dad_transmits=0 net.ipv6.conf.all.dad_transmits=0; done
gone() { at sw ip link set "v$1pub" down; }; back() { at sw ip link set "v$1pub" up; }      # a machine's line to the Internet
at sw sysctl -qw net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1
for s in pub cgn lan; do at sw ip link add $s type bridge; at sw ip link set $s up; done
plug() { # NAMESPACE SWITCH CARD [ADDRESS...]
    local n=$1 s=$2 i=$3 a; shift 3
    ip link add "v$n$s" type veth peer name "$i" netns "$n"; ip link set "v$n$s" netns sw; at sw ip link set "v$n$s" master "$s" up
    at $n ip link set dev "$i" up; for a in "$@"; do at $n ip addr add "$a" dev "$i" $([[ $a != *:* ]] || echo nodad); done; }
out() { at $1 ip route replace default via 203.0.113.254; at $1 ip -6 route replace default via 2001:db8:0:1::fe; }
mac() { at $1 ip -br link show $2 | awk '{print $3}'; }
plug core pub net 203.0.113.254/24 2001:db8:0:1::fe/64
at core ip link add tow type veth peer name net netns w; at core ip link set dev tow up; at w ip link set dev net up
at core ip addr add 198.51.100.254/24 dev tow; at core ip addr add 2001:db8:80::fe/64 dev tow nodad
at w ip addr add 198.51.100.80/24 dev net; at w ip addr add 2001:db8:80::80/64 dev net nodad
at w ip route add default via 198.51.100.254; at w ip -6 route add default via 2001:db8:80::fe
at core sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1; at core ip -6 route add 2001:db8:51::/64 via 2001:db8:0:1::51
# the carrier's NAT: one public IPv4 address for every customer behind it, a smaller MTU
plug cg pub net 203.0.113.100/24; plug cg cgn cgn 100.64.0.1/24; at cg ip route add default via 203.0.113.254; at cg sysctl -qw net.ipv4.ip_forward=1
at cg nft -f - <<'E'
table ip nat {
    chain postrouting { type nat hook postrouting priority 100;
        oifname "net" masquerade
    }
}
E
plug n cgn cgn 100.64.0.3/24; plug n pub net 2001:db8:0:1::53/64; at n ip route add default via 100.64.0.1; at n ip -6 route add default via 2001:db8:0:1::fe
# the site's router: IPv4 through the carrier's NAT, IPv6 of its own; nothing comes in that was not asked for
plug r cgn cgn 100.64.0.2/24; plug r pub net 2001:db8:0:1::51/64; plug r lan lan 192.168.1.1/24 2001:db8:51::1/64
at r ip route add default via 100.64.0.1; at r ip -6 route add default via 2001:db8:0:1::fe; at r sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
for n in cg r n; do at $n ip link set dev cgn mtu 1460; done
at r nft -f - <<'E'
table inet router {
    chain forward { type filter hook forward priority 0; policy drop;
        ct state established,related accept
        iifname "lan" accept
        meta l4proto ipv6-icmp accept
    }
    chain postrouting { type nat hook postrouting priority 100;
        oifname "cgn" masquerade
    }
}
E
declare -A KEY PUB; for n in a b x d q; do KEY[$n]=$(wg genkey); PUB[$n]=$(wg pubkey <<<"${KEY[$n]}"); done
printf '%s\n' "10.8.0.5 lime.home" "$U::5 lime.home" "198.51.100.80 v4.test" "2001:db8:80::80 v6.test" "198.51.100.80 dual.test" "2001:db8:80::80 dual.test" > $W/names
for m in a b; do i=$([ $m = a ] && echo 1 || echo 2)                                    # the masters
    plug $m pub net 203.0.113.$i/24 2001:db8:0:1::$i/64; out $m; at $m sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
    at $m ip link add wg0 type wireguard; at $m wg set wg0 private-key <(echo "${KEY[$m]}") listen-port 51820 \
        peer "${PUB[x]}" allowed-ips "10.8.0.5/32,$U::5/128,$U:1001::/64" \
        peer "${PUB[d]}" allowed-ips "10.8.3.9/32,$U:3::9/128" peer "${PUB[q]}" allowed-ips "10.8.3.14/32,$U:3::14/128"
    at $m ip addr add 10.8.0.$i/16 dev wg0; at $m ip addr add $U::$i/48 dev wg0 nodad; at $m ip link set wg0 up mtu 1376
    at $m nft -f - <<E
table inet kiwi {
    counter refused { }
    set gate4 { type ipv4_addr; }
    set gate6 { type ipv6_addr; flags interval; }
    chain input { type filter hook input priority 0; policy accept;
        tcp dport 7601 ip saddr @gate4 accept
        tcp dport 7601 ip6 saddr @gate6 accept
        tcp dport 7601 counter name refused reject with tcp reset
    }
    chain forward { type filter hook forward priority 0; policy drop;
        ct state established,related accept
        iifname "wg0" oifname "wg0" accept
        iifname "wg0" oifname "net" accept
    }
    chain postrouting { type nat hook postrouting priority 100;
        oifname "net" ip saddr 10.8.0.0/16 masquerade
        oifname "net" ip6 saddr $U::/48 masquerade
    }
}
E
    at $m dnsmasq --conf-file=/dev/null --keep-in-foreground --no-resolv --no-hosts --addn-hosts=$W/names --user=root \
        --listen-address=10.8.0.$i,$U::$i --bind-interfaces >/dev/null 2>&1 &
done
cat > $W/web.py <<'P'
import socket, sys, threading
s = socket.socket(socket.AF_INET6); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
s.bind(("::", int(sys.argv[1]))); s.listen(16)
def one(c, a):
    try: c.recv(1024); c.sendall(("HTTP/1.0 200 OK\r\n\r\n%s\n" % a[0].replace("::ffff:", "")).encode())
    except OSError: pass
    finally: c.close()
while True:
    c, a = s.accept(); threading.Thread(target=one, args=(c, a), daemon=True).start()
P
cat > $W/ask.py <<'P'
import socket, sys, time
host, limit, port = sys.argv[1], float(sys.argv[2]) if len(sys.argv) > 2 else 3, int(sys.argv[3]) if len(sys.argv) > 3 else 80
fam = {socket.AF_INET6: "IPv6", socket.AF_INET: "IPv4"}; t0 = time.time(); why = None
try: found = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
except OSError as e: print("no address (%s) after %.1f s" % (e.strerror or e, time.time() - t0)); sys.exit(1)
for f, t, p, _c, addr in found:
    s = socket.socket(f, t, p); s.settimeout(limit)
    try:
        s.connect(addr); s.sendall(b"GET / HTTP/1.0\r\n\r\n"); seen = s.recv(1024).decode().split("\r\n\r\n")[-1].strip()
        print("over %s after %.1f s, seen there as %s" % (fam[f], time.time() - t0, seen)); sys.exit(0)
    except OSError as e: why = e
    finally: s.close()
print("no answer after %.1f s (tried %s: %s)" % (time.time() - t0, ", ".join(fam[f] for f, *_ in found), why.strerror or type(why).__name__)); sys.exit(1)
P
cat > $W/serve.py <<'P'
import socket, time, threading
s = socket.socket(socket.AF_INET6); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
s.bind(("::", 8000)); s.listen(8)
def one(c):
    n = 0
    try:
        while True: c.sendall(b"%08d" % n); n += 1; time.sleep(0.1)
    except OSError: pass
while True: threading.Thread(target=one, args=(s.accept()[0],), daemon=True).start()
P
cat > $W/get.py <<'P'
import socket, sys, time
c = socket.create_connection((sys.argv[1], 8000), 5); c.settimeout(float(sys.argv[3])); end = time.time() + float(sys.argv[2]); last = time.time(); gap = 0; want = 0; buf = b""
try:
    while time.time() < end:
        d = c.recv(4096)
        if not d: print("closed"); break
        now = time.time(); gap = max(gap, now - last); last = now; buf += d
        while len(buf) >= 8: assert int(buf[:8]) == want; want += 1; buf = buf[8:]
    print("the same connection, %d pieces in order, longest silence %.1f s" % (want, gap))
except (TimeoutError, OSError) as e: print("the connection stalled after %d pieces: %s" % (want, e))
P
as() { # NAMESPACE RESOLVERS COMMAND...: a program of that machine, with the machine's own name servers
    local n=$1 dns=$2; shift 2; printf 'nameserver %s\n' $dns > $W/resolv.$n
    nsenter --net="/run/netns/$n" -- unshare -m sh -c 'mount --bind "$0" /etc/resolv.conf && exec "$@"' $W/resolv.$n "$@"; }
ask() { local n=$1 dns=$2; shift 2; as $n "$dns" python3 $W/ask.py "$@"; }     # NAMESPACE RESOLVERS HOST [SECONDS] [PORT]
tries() { local i; for i in $(seq 10); do "$@"; done | sed 's/ after [0-9.]* s//' | sort | uniq -c | sed 's/^ *\([0-9]*\) /   \1 of 10: /'; }
shake() { local i; for i in 1 2 3 4 5 6; do [ "$(at $1 wg show $2 latest-handshakes | awk -v p="$3" '$1 == p {print $2}')" -gt 0 ] 2>/dev/null && return 0; sleep 0.5; done; return 1; }
at w python3 $W/web.py 80 & at x python3 $W/web.py 80 & at x python3 $W/serve.py &
# the machine x at the site: an interface per master, the same pair of addresses on both, the first master's route first
plug x lan lan 192.168.1.20/24 2001:db8:51::20/64; at x ip route add default via 192.168.1.1; at x ip -6 route add default via 2001:db8:51::1
for m in a b; do i=$([ $m = a ] && echo 1 || echo 2)
    at x ip link add mesh-$m type wireguard; at x wg set mesh-$m private-key <(echo "${KEY[x]}") peer "${PUB[$m]}" \
        endpoint "[2001:db8:0:1::$i]:51820" persistent-keepalive 25 allowed-ips 0.0.0.0/0,::/0
    at x ip addr add 10.8.0.5/32 dev mesh-$m; at x ip addr add $U::5/128 dev mesh-$m nodad || echo "NO: the same IPv6 address on mesh-$m"
    at x ip link set mesh-$m up mtu 1376; at x ip route add 10.8.0.$i/32 dev mesh-$m src 10.8.0.5; at x ip -6 route add $U::$i/128 dev mesh-$m src $U::5
    at x ip route add 10.8.0.0/16 dev mesh-$m src 10.8.0.5 metric ${i}0; at x ip -6 route add $U::/48 dev mesh-$m src $U::5 metric ${i}0
done
watch_x() { at x bash -s "$U" <<'E' &
U=$1; declare -A miss=([a]=0 [b]=0) i=([a]=1 [b]=2)
while :; do for m in a b; do
    if ping -6 -q -c1 -W1 -I mesh-$m $U::${i[$m]} >/dev/null 2>&1; then miss[$m]=0
        ip route replace 10.8.0.0/16 dev mesh-$m src 10.8.0.5 metric ${i[$m]}0; ip -6 route replace $U::/48 dev mesh-$m src $U::5 metric ${i[$m]}0
    else miss[$m]=$((miss[$m] + 1)); [ ${miss[$m]} -lt 2 ] || { ip route del 10.8.0.0/16 dev mesh-$m 2>/dev/null; ip -6 route del $U::/48 dev mesh-$m 2>/dev/null; }; fi
done; sleep 1; done
E
}
# the laptop d: one interface, a peer per master. `today-nm`: IPv4 only in the tunnel, IPv6 left alone (the connection
# kiwi-server makes: ipv6.method disabled). `today-quick`: IPv4 only, and ::/0 in AllowedIPs (the config a master issues,
# brought up with wg-quick). `both`: the proposal
plug d pub net 203.0.113.50/24 2001:db8:0:1::50/64; out d
at d nft -f - <<'E'
table inet beside {
    counter beside { }
    chain output { type filter hook output priority 0; policy accept;
        oifname "net" udp dport 51820 accept
        oifname "net" meta l4proto { tcp, udp } counter name beside
    }
}
E
beside() { at d nft list counter inet beside beside | awk '/packets/ {print $2}'; }
laptop() { # today-nm | today-quick | both
    at d ip link del wg0 2>/dev/null; out d; at d ip link add wg0 type wireguard
    local all=0.0.0.0/0; [ $1 = today-nm ] || all=0.0.0.0/0,::/0
    at d wg set wg0 private-key <(echo "${KEY[d]}") peer "${PUB[a]}" endpoint 203.0.113.1:51820 persistent-keepalive 25 allowed-ips "$all" \
        peer "${PUB[b]}" endpoint 203.0.113.2:51820 persistent-keepalive 25 allowed-ips "10.8.0.2/32$([ $1 = both ] && echo ",$U::2/128")"
    at d ip addr add 10.8.3.9/32 dev wg0; [ $1 != both ] || at d ip addr add $U:3::9/128 dev wg0 nodad
    at d ip link set wg0 up mtu 1376; at d ip route replace default dev wg0 src 10.8.3.9
    [ $1 = today-nm ] || at d ip -6 route add default dev wg0 metric 1
    at d ping -q -c1 -W3 10.8.0.1 >/dev/null; at d nft reset counter inet beside beside >/dev/null; }
echo "== 1 a machine has one pair of addresses, on both masters' interfaces; a name has the same answers at both masters"
at x ip -br addr show | awk '$1 ~ /^mesh/ {print "   " $1, $3, $4}'
for m in a b; do for _ in 1 2 3 4; do at x ping -6 -q -c1 -W3 -I mesh-$m $U::$([ $m = a ] && echo 1 || echo 2) >/dev/null 2>&1 && break; done; done
laptop both; watch_x
for m in 1 2; do echo "   lime.home at master $m: $(at d dig +short +time=2 +tries=1 @$U::$m lime.home A lime.home AAAA | tr '\n' ' ')"; done
echo "   the laptop to lime.home: $(ask d "$U::1 10.8.0.1" lime.home)"
echo "== 2 today, a laptop with everything through the VPN, on a line that has IPv6"
laptop today-nm
echo "   IPv4 only in the tunnel, IPv6 left alone. dual.test: $(ask d 10.8.0.1 dual.test)"
echo "      v6.test: $(ask d 10.8.0.1 v6.test); packets that left beside the tunnel: $(beside)"
laptop today-quick
echo "   IPv4 only in the tunnel, ::/0 routed into it. dual.test: $(ask d 10.8.0.1 dual.test)"
echo "      v6.test: $(ask d 10.8.0.1 v6.test); beside the tunnel: $(beside)"
echo "      dual.test with curl (it tries both families at once): $(as d 10.8.0.1 curl -s -m 8 -o /dev/null -w 'over %{remote_ip} after %{time_total} s' http://dual.test/)"
echo "== 3 the proposal: both families in the tunnel, IPv6 leaves through the master (NAT66)"
laptop both
for h in v4.test v6.test dual.test; do echo "   $h: $(ask d "$U::1 10.8.0.1" $h)"; done
echo "   packets that left beside the tunnel, the questions for names among them: $(beside)"
at a nft insert rule inet kiwi forward iifname wg0 oifname net meta nfproto ipv6 reject with icmpv6 no-route
echo "   a master whose exit has no IPv6 says so. v6.test: $(ask d "$U::1 10.8.0.1" v6.test)"
echo "      dual.test: $(ask d "$U::1 10.8.0.1" dual.test)"
at a nft delete rule inet kiwi forward handle "$(at a nft -a list chain inet kiwi forward | awk '/no-route/ {print $NF}')"
echo "== 4 a line with one family only: the other family is there inside the tunnel"
at d ip -6 addr flush dev net scope global
echo "   the laptop on a line with IPv4 only. v6.test: $(ask d "$U::1 10.8.0.1" v6.test)"
plug q pub net 2001:db8:0:1::60/64; at q ip -6 route add default via 2001:db8:0:1::fe
at q ip link add wg0 type wireguard; at q wg set wg0 private-key <(echo "${KEY[q]}") peer "${PUB[a]}" endpoint 203.0.113.1:51820 persistent-keepalive 25 allowed-ips 0.0.0.0/0,::/0 \
    peer "${PUB[b]}" endpoint "[2001:db8:0:1::2]:51820" persistent-keepalive 25 allowed-ips "10.8.0.2/32,$U::2/128"
at q ip addr add 10.8.3.14/32 dev wg0; at q ip addr add $U:3::14/128 dev wg0 nodad; at q ip link set wg0 up mtu 1280
at q ip route add default dev wg0 src 10.8.3.14; at q ip -6 route add default dev wg0 metric 1
at q ping -q -c1 -W2 10.8.0.1 >/dev/null 2>&1; shake q wg0 "${PUB[a]}" && echo "   a phone on a line with IPv6 only, the master by its IPv4 address: connected" || echo "   a phone on a line with IPv6 only, the master by its IPv4 address: no connection"
at q wg set wg0 peer "${PUB[a]}" endpoint "[2001:db8:0:1::1]:51820"; at q ping -q -c1 -W2 10.8.0.1 >/dev/null 2>&1
shake q wg0 "${PUB[a]}" && echo "   the master by its IPv6 address: connected" || echo "   the master by its IPv6 address: no connection"
for h in v4.test v6.test lime.home; do echo "      $h: $(ask q "$U::1 10.8.0.1" $h)"; done
echo "== 5 one address through either master (the phone has one interface: a range goes to one master)"
home() { # a | b: where the phone's ranges and its Internet go (what Kiwi does when a master is gone; the plain app cannot)
    local o=$([ $1 = a ] && echo b || echo a) i=$([ $1 = a ] && echo 2 || echo 1)
    at q wg set wg0 peer "${PUB[$o]}" allowed-ips "10.8.0.$i/32,$U::$i/128" peer "${PUB[$1]}" allowed-ips 0.0.0.0/0,::/0; }
echo "   master a is there. lime.home: $(ask q "$U::1 $U::2" lime.home 2)"
gone a; sleep 4
echo "   master a is gone, the phone as the plain app leaves it. lime.home: $(ask q "$U::1 $U::2" lime.home 2)"
home b; echo "   its ranges moved to master b. lime.home: $(ask q "$U::2 $U::1" lime.home 2)"
echo "      and 10.8.0.5: $(ask q - 10.8.0.5 2)"
back a; home a; sleep 4
at q bash -s "$U" "${PUB[a]}" "${PUB[b]}" <<'E' &
miss=0; while sleep 1; do if ping -6 -q -c1 -W1 $1::1 >/dev/null 2>&1; then miss=0; else miss=$((miss + 1)); fi
    [ $miss -lt 2 ] || { wg set wg0 peer "$2" allowed-ips "10.8.0.1/32,$1::1/128" peer "$3" allowed-ips 0.0.0.0/0,::/0; exit 0; }; done
E
( sleep 3; gone a ) & echo "   a download from lime.home's IPv6 address while master a goes away: $(at q python3 $W/get.py $U::5 14 10)"
back a; sleep 4
echo "   master a is back and the machine prefers it; the phone stays on b. lime.home: $(ask q "$U::2" lime.home 2)"
at x nft -f - <<'E'
table inet back {
    chain prerouting { type filter hook prerouting priority -150;
        iifname "mesh-a" ct state new ct mark set 1
        iifname "mesh-b" ct state new ct mark set 2
    }
    chain output { type route hook output priority -150;
        ct mark 1 meta mark set 1
        ct mark 2 meta mark set 2
    }
}
E
for i in 1 2; do m=$([ $i = 1 ] && echo a || echo b); for f in -4 -6; do at x ip $f rule add fwmark $i table 20$i; at x ip $f route add default dev mesh-$m table 20$i; done; done
echo "   the same, and the machine answers through the master a question came through. lime.home: $(ask q "$U::2" lime.home 2)"
home a
echo "== 6 a site behind the carrier's NAT (DS-Lite): what a master sees, and who gets through a gate by address (the Tang port)"
at a python3 $W/web.py 7601 &
gate() { local e; at a nft flush set inet kiwi gate4; at a nft flush set inet kiwi gate6
    e=$(at a wg show wg0 endpoints | awk -v p="${PUB[x]}" '$1 == p {print $2}')
    case $e in \[*) e=${e#[}; e=${e%%]*}; at a nft add element inet kiwi gate6 "{ $(python3 -c 'import ipaddress, sys; print(ipaddress.ip_network(sys.argv[1] + "/64", strict=False))' "$e") }" ;;
        *) at a nft add element inet kiwi gate4 "{ ${e%:*} }" ;; esac; }
knock() { local n=$1; shift; at $n python3 -c 'import socket, sys
s = socket.socket(socket.AF_INET6 if ":" in sys.argv[1] else socket.AF_INET); s.settimeout(3)
if len(sys.argv) > 2: s.bind((sys.argv[2], 0))
try: s.connect((sys.argv[1], 7601)); print("let in")
except OSError as e: print("refused")' "$@" 2>&1; }
at x wg set mesh-a peer "${PUB[a]}" endpoint 203.0.113.1:51820; at x ping -q -c2 -W2 -I mesh-a 10.8.0.1 >/dev/null; sleep 1; gate
echo "   over IPv4 the master sees the machine at $(at a wg show wg0 endpoints | awk -v p="${PUB[x]}" '$1 == p {print $2}') (the carrier's address)"
echo "      the machine's boot system: $(knock x 203.0.113.1); the neighbour: $(knock n 203.0.113.1)"
at x wg set mesh-a peer "${PUB[a]}" endpoint "[2001:db8:0:1::1]:51820"; at x ping -q -c2 -W2 -I mesh-a 10.8.0.1 >/dev/null; sleep 1; gate
echo "   over IPv6 at $(at a wg show wg0 endpoints | awk -v p="${PUB[x]}" '$1 == p {print $2}') (the site's own prefix; the gate takes its /64)"
at x ip addr add 2001:db8:51::b007/64 dev lan nodad
echo "      the boot system, from another address of the site: $(knock x 2001:db8:0:1::1 2001:db8:51::b007); the neighbour: $(knock n 2001:db8:0:1::1), and over IPv4: $(knock n 203.0.113.1)"
echo "== 7 the site's gateway and a device without a VPN"
cat > $W/ra-r.conf <<'E'
interface lan { AdvSendAdvert on; MinRtrAdvInterval 3; MaxRtrAdvInterval 5; AdvDefaultPreference medium;
    prefix 2001:db8:51::/64 { }; };
E
cat > $W/ra-e.conf <<'E'
interface lan { AdvSendAdvert on; MinRtrAdvInterval 3; MaxRtrAdvInterval 5; AdvDefaultPreference high;
    prefix 2001:db8:bad::/64 { }; };
E
at r radvd -n -C $W/ra-r.conf -p $W/ra-r.pid -m stderr >/dev/null 2>&1 &
# the gateway as today: what its LAN sends leaves through the masters, IPv4 only
at x sysctl -qw net.ipv4.ip_forward=1; at x ip rule add iif lan table 128; at x ip route add default dev mesh-a table 128
at x nft -f - <<E
table inet gw {
    counter renamed { }
    chain forward { type filter hook forward priority 0; policy accept;
        iifname "lan" oifname "lan" drop
    }
    chain postrouting { type nat hook postrouting priority 100;
        oifname "mesh-*" ip saddr 192.168.1.0/24 masquerade
        oifname "mesh-*" ip6 saddr != $U::/48 counter name renamed masquerade
    }
}
E
plug p lan lan 192.168.1.50/24; at p ip route add default via 192.168.1.20
at p sysctl -qw net.ipv6.conf.lan.accept_ra=1 net.ipv6.conf.lan.autoconf=1; again() { at p ip link set lan down; at p ip link set lan up; at p ip route replace default via 192.168.1.20; }; again
routers() { at p ip -6 route show default | awk '{printf "%s(%s) ", $3, $NF}'; }
settle() { local i; for i in $(seq 20); do [ "$(at p ip -6 route show default | wc -l)" -ge $1 ] && break; sleep 0.5; done; sleep 2; }
settle 1
echo "   today (the gateway routes IPv4, the site's router advertises IPv6). 198.51.100.80: $(ask p - 198.51.100.80)"
echo "      2001:db8:80::80: $(ask p - 2001:db8:80::80)"
# the proposal: the gateway advertises a /64 of the network's prefix with a high preference and routes it through the masters
at x sysctl -qw net.ipv6.conf.all.forwarding=1; at x ip addr add $U:1001::1/64 dev lan nodad
at x ip -6 rule add iif lan table 128; at x ip -6 route add default dev mesh-a table 128
at x dnsmasq --conf-file=/dev/null --keep-in-foreground --port=0 --user=root --interface=lan --bind-interfaces --enable-ra \
    --dhcp-range=$U:1001::,ra-only,64,10m --ra-param=lan,high,4,1800 --dhcp-leasefile=$W/leases >/dev/null 2>&1 &
settle 2
echo "   the gateway advertises too; the device's routers: $(routers)"
echo "      2001:db8:80::80: $(ask p - 2001:db8:80::80)"
echo "      connections that came from the router's prefix and left from the gateway's address: $(at x nft list counter inet gw renamed | awk '/packets/ {print $2}')"
pa=$(at p ip -6 -o addr show dev lan scope global | awk -v u="$U:1001:" 'index($4, u) == 1 {sub(/\/.*/, "", $4); print $4; exit}')
echo "      the device has $pa, and the laptop elsewhere reaches it there: $(at d ping -6 -q -c2 -W2 "$pa" >/dev/null 2>&1 && echo yes || echo no)"
at e sysctl -qw net.ipv6.conf.all.forwarding=1; plug e lan lan 2001:db8:51::66/64; at e ip -6 route add default via 2001:db8:51::1
at e nft -f - <<'E'
table inet took {
    counter took { }
    chain forward { type filter hook forward priority 0;
        counter name took
    }
}
E
at e radvd -n -C $W/ra-e.conf -p $W/ra-e.pid -m stderr >/dev/null 2>&1 &
settle 3
echo "   a third machine advertises itself with a high preference; the device's routers: $(routers)"
tries ask p - 2001:db8:80::80 2
echo "      packets the third machine carried: $(at e nft list counter inet took took | awk '/packets/ {print $2}')"
# nobody signs a router advertisement: the third machine sends one in the gateway's name that says "no router any more"
cat > $W/ra0.py <<'P'
import socket, struct, sys, time
s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6); i = socket.if_nametoindex(sys.argv[1])
s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255); s.bind((sys.argv[2], 0, 0, i))
while True: s.sendto(struct.pack("!BBHBBHII", 134, 0, 0, 64, 0, 0, 0, 0), ("ff02::1", 0, 0, i)); time.sleep(0.2)
P
at e sysctl -qw net.ipv6.ip_nonlocal_bind=1
at e python3 $W/ra0.py lan "$(at x ip -6 -o addr show dev lan scope link | awk '{sub(/\/.*/, "", $4); print $4; exit}')" & sleep 2
echo "   it also withdraws the gateway in the gateway's name; the device's routers: $(routers)"
tries ask p - 2001:db8:80::80 2
echo "      packets the third machine carried: $(at e nft list counter inet took took | awk '/packets/ {print $2}')"
# a managed machine: router advertisements only from the site's gateway
at p nft -f - <<E
table inet ra {
    set others { type ether_addr; flags dynamic; }
    chain input { type filter hook input priority -10;
        icmpv6 type nd-router-advert ether saddr != $(mac x lan) add @others { ether saddr } drop
    }
}
E
again; settle 1; sleep 6
echo "   the device takes router advertisements from the gateway only; its routers: $(routers)"
tries ask p - 2001:db8:80::80 2
echo "      others it saw advertise: $(at p nft list set inet ra others | grep -o '[0-9a-f:]\{17\}' | tr '\n' ' ')(the site's router $(mac r lan), the third machine $(mac e lan))"
echo "== 8 today, a group of the LAN that may open nothing on a machine (kiwi-stack's table kiwi_lan)"
if [ -r "$SRC/roles/common/lib.sh" ]; then
    ( . "$SRC/roles/common/lib.sh"; KS_STACK_LAN_RULES=("192.168.1.48/28 none"); ks_lan_nft ) | at x nft -f -
    try() { at p python3 -c 'import socket, sys
try: socket.create_connection((sys.argv[1], 8000), 2).close(); print("open")
except OSError: print("closed")' "$1"; }
    echo "   the machine's port 8000 for 192.168.1.50: over IPv4 $(try 192.168.1.20), over IPv6 $(try 2001:db8:51::20)"
else echo "   (roles/common/lib.sh is not here: left out)"; fi
kill $(jobs -p) 2>/dev/null; for n in $N; do for pid in $(ip netns pids $n 2>/dev/null); do kill $pid 2>/dev/null; done; ip netns del $n; done; rm -rf "$W"; exit 0
