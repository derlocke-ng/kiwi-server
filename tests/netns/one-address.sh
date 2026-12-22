#!/bin/bash
# One address per machine (docs/design/one-address.md), tried with the kernel's WireGuard in network namespaces (as root, on a
# machine that is thrown away): two masters a and b with a firewall that knows connections, a site (its router masquerades) with
# the machines x and y and a phone p without a VPN, a computer d and a phone q elsewhere (q has the plain
# WireGuard app: one interface, a peer per master). The Internet has 20 ms each way.
set -u
N="net a b r x y p d q"; for n in $N; do ip netns del $n 2>/dev/null; ip netns add $n; ip -n $n link set lo up; done
at() { local n=$1; shift; ip netns exec "$n" "$@"; }
for s in inet lan; do ip -n net link add $s type bridge; ip -n net link set $s up; done
plug() { ip link add "v$1$2" type veth peer name "$2" netns "$1"; ip link set "v$1$2" netns net; ip -n net link set "v$1$2" master "$2" up
         ip -n "$1" link set "$2" up; ip -n "$1" addr add "$3" dev "$2"; }
plug a inet 203.0.113.1/24; plug b inet 203.0.113.2/24; plug d inet 203.0.113.50/24; plug q inet 203.0.113.60/24; plug r inet 203.0.113.9/24; plug r lan 192.168.1.1/24
plug x lan 192.168.1.20/24; plug y lan 192.168.1.21/24; plug p lan 192.168.1.50/24
for n in a b d r q; do at $n tc qdisc add dev inet root netem delay 10ms; done          # 20 ms there and back, each hop
for n in x y p; do ip -n $n route add default via 192.168.1.1; done
for n in a b r x y; do at $n sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=2 net.ipv4.conf.all.promote_secondaries=1; done
at r iptables -t nat -A POSTROUTING -o inet -j MASQUERADE
declare -A K P; for n in a b x y d q; do K[$n]=$(wg genkey); P[$n]=$(wg pubkey <<<"${K[$n]}"); done
ip4=([5]=x [6]=y [9]=d [50]=q)
for m in a b; do                                                                       # the masters: a peer for everyone
    ip -n $m link add wg0 type wireguard; at $m wg set wg0 private-key <(echo "${K[$m]}") listen-port 51820
    for i in 5 6 9 50; do at $m wg set wg0 peer "${P[${ip4[$i]}]}" allowed-ips "10.8.0.$i/32,10.9.0.$i/32"; done
    [ $m = a ] && ip -n a addr add 10.8.0.1/16 dev wg0 || { ip -n b addr add 10.9.0.1/16 dev wg0; ip -n b addr add 10.8.0.2/32 dev wg0; }
    ip -n $m link set wg0 up mtu 1380; [ $m = a ] || ip -n b route add 10.8.0.0/16 dev wg0
    at $m iptables -P FORWARD DROP; at $m iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    at $m iptables -A FORWARD -p icmp -j ACCEPT; at $m iptables -A FORWARD -p tcp --dport 8000 -j ACCEPT
done
# b translates its own range to the one the machines have, for a phone that can only tell the masters apart by range
at b iptables -t nat -A PREROUTING -i wg0 -d 10.9.0.1 -j RETURN; at b iptables -t nat -A PREROUTING -i wg0 -d 10.9.0.0/16 -j NETMAP --to 10.8.0.0/16
join() { # NAME LAST: one address on both masters' interfaces, the first master's route before the second's
    local n=$1 i=$2 m; for m in a b; do
        ip -n $n link add mesh-$m type wireguard; at $n wg set mesh-$m private-key <(echo "${K[$n]}") peer "${P[$m]}" \
            endpoint "203.0.113.$([ $m = a ] && echo 1 || echo 2):51820" persistent-keepalive 25 allowed-ips 10.8.0.0/16,10.9.0.0/16
        ip -n $n addr add 10.8.0.$i/32 dev mesh-$m || echo "NO: the same address on $m"; ip -n $n link set mesh-$m up mtu 1380
        ip -n $n route add 10.8.0.0/16 dev mesh-$m src 10.8.0.$i metric $([ $m = a ] && echo 10 || echo 20); done
    ip -n $n route add 10.9.0.0/16 dev mesh-b src 10.8.0.$i; ip -n $n route add 10.8.0.2/32 dev mesh-b src 10.8.0.$i; }
join x 5; join y 6; join d 9
ip -n q link add wg0 type wireguard; at q wg set wg0 private-key <(echo "${K[q]}") peer "${P[a]}" endpoint 203.0.113.1:51820 allowed-ips 10.8.0.0/16 \
    peer "${P[b]}" endpoint 203.0.113.2:51820 allowed-ips 10.9.0.0/16
for m in 8 9; do ip -n q addr add 10.$m.0.50/32 dev wg0; done; ip -n q link set wg0 up mtu 1380; for m in 8 9; do ip -n q route add 10.$m.0.0/16 dev wg0 src 10.$m.0.50; done
direct() { # NAME OTHER LAST LAN: the other machine of the site, at the address it has in the LAN now
    ip -n $1 link show site >/dev/null 2>&1 || { ip -n $1 link add site type wireguard; at $1 wg set site private-key <(echo "${K[$1]}") listen-port 51830; ip -n $1 addr add "$5/32" dev site; ip -n $1 addr add "fe80::${5##*.}/64" dev site nodad; ip -n $1 link set site up mtu 1420; }
    at $1 wg set site peer "${P[$2]}" allowed-ips "10.8.0.$3/32,fe80::$3/128" endpoint "$4:51830" persistent-keepalive 10; ip -n $1 route replace "10.8.0.$3/32" dev site src "$5"; }
# the watch each machine runs: a way that does not answer goes, and comes again when it does. The direct way is asked at an address
# that exists there only: asked at 10.8.0.x, the other one answers through a master once it gave the way up too, and it never comes back
watch() { local n=$1 me=$2 other=${3:-}; at $n bash -s "$me" "$other" <<'W' &
me=$1 other=$2; miss=0; sm=0
while :; do
  if ping -q -c1 -W1 -I mesh-a 10.8.0.1 >/dev/null 2>&1; then miss=0; ip route replace 10.8.0.0/16 dev mesh-a src $me metric 10
  else miss=$((miss+1)); [ $miss -ge 2 ] && ip route del 10.8.0.0/16 dev mesh-a metric 10 2>/dev/null; fi
  if [ -n "$other" ]; then if ping -6 -q -c1 -W1 fe80::${other##*.}%site >/dev/null 2>&1; then sm=0; ip route replace $other/32 dev site src $me
  else sm=$((sm+1)); [ $sm -ge 2 ] && ip route del $other/32 dev site 2>/dev/null; fi; fi
  sleep 1
done
W
}
sent() { at a wg show wg0 transfer | awk '{s+=$3} END {print s}'; }
rtt() { at "$1" ping -c 5 -i 0.2 -q "$2" | awk -F/ '/^rtt/ {printf "%.1f ms", $5}'; }
at x ping -c1 -W3 10.8.0.1 >/dev/null; at x ping -c1 -W3 -I mesh-b 10.9.0.1 >/dev/null; at y ping -c1 -W3 10.8.0.1 >/dev/null; at d ping -c1 -W3 10.8.0.1 >/dev/null
echo "== 1 one address on both masters' interfaces"; at x ip -br -4 addr show | grep mesh
echo "== 2 two machines at one site: through the master $(rtt x 10.8.0.6)"
direct x y 6 192.168.1.21 10.8.0.5; direct y x 5 192.168.1.20 10.8.0.6; at x ping -c1 -W3 10.8.0.6 >/dev/null
s=$(sent); echo "   directly $(rtt x 10.8.0.6); bytes the master sent meanwhile: $(( $(sent) - s ))"
cat > /tmp/serve.py <<'P'
import socket, time
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("0.0.0.0", 8000)); s.listen(8)
import threading
def one(c):
    n = 0
    try:
        while True: c.sendall(b"%08d" % n); n += 1; time.sleep(0.1)
    except OSError: pass
while True: threading.Thread(target=one, args=(s.accept()[0],), daemon=True).start()
P
cat > /tmp/get.py <<'P'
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
at x python3 /tmp/serve.py & at y python3 /tmp/serve.py & sleep 0.5
watch x 10.8.0.5 10.8.0.6; watch y 10.8.0.6 10.8.0.5; watch d 10.8.0.9; sleep 2
lose() { ( sleep 3; ip -n a link set inet down ) & at d python3 /tmp/get.py 10.8.0.5 "$1" "$2" | sed 's/^/   /'; ip -n a link set inet up; sleep 4; }
echo "== 3 a download from d to x while master a goes away, the masters' firewall as today"; lose 11 8
for m in a b; do at $m iptables -A FORWARD -p tcp --sport 8000 ! --syn -j ACCEPT; done
echo "== 4 the same, and the answers of a service may pass without a known connection"; lose 11 8
echo "== 5 y gets another address in the LAN (DHCP) during a transfer x reads from y"
( sleep 2; ip -n y addr add 192.168.1.77/24 dev lan; ip -n y addr del 192.168.1.21/24 dev lan; ip -n y route replace default via 192.168.1.1 ) & at x python3 /tmp/get.py 10.8.0.6 6 5 | sed 's/^/   /'
echo "   x's way to y now: $(at x wg show site endpoints | cut -f2), $(rtt x 10.8.0.6)"
echo "== 6 the direct way breaks (the LAN lets no UDP through) during a transfer"
( sleep 2; for n in x y; do at $n iptables -I INPUT -p udp --dport 51830 -j DROP; done ) & at x python3 /tmp/get.py 10.8.0.6 9 8 | sed 's/^/   /'
echo "   now $(rtt x 10.8.0.6) through a master"; for n in x y; do at $n iptables -D INPUT -p udp --dport 51830 -j DROP; done; for i in $(seq 20); do sleep 1; [ -n "$(ip -n x route show 10.8.0.6)" ] && break; done; echo "   and after $i s again directly: $(rtt x 10.8.0.6)"
echo "== 7 a device without a VPN reaches the one address over the site's gateway (here y), unencrypted, answered directly"
ip -n p route add 10.8.0.0/16 via 192.168.1.77; ip -n y route add 192.168.1.20 dev lan 2>/dev/null
at y ip rule add from 192.168.1.0/24 to 10.8.0.5 table 77 pref 100; at y ip route add 10.8.0.5 via 192.168.1.20 dev lan table 77
at p timeout 9 python3 /tmp/get.py 10.8.0.5 2 5 | sed 's/^/   /'; at p ping -c 3 -q 10.8.0.5 | awk -F/ '/^rtt/ {print "   " $5 " ms"}'
echo "== 8 a name asked at the second master: by a machine (at 10.8.0.2), by a phone (at 10.9.0.1)"
ip -n b addr del 10.8.0.2/32 dev wg0; ip -n b addr add 10.8.0.2/16 dev wg0
echo -e "10.8.0.5 lime.home\n10.9.0.5 lime.home" > /tmp/names; at b dnsmasq --no-daemon --no-resolv --no-hosts --addn-hosts=/tmp/names --localise-queries --bind-dynamic --interface=wg0 >/dev/null 2>&1 & sleep 1
echo "   a machine: $(at d dig +short +time=2 +tries=1 @10.8.0.2 lime.home | tr '\n' ' ')a phone: $(at q dig +short +time=2 +tries=1 @10.9.0.1 lime.home | tr '\n' ' ')"
echo "== 9 the phone with the plain app, x has 10.8.0.5 only: over a, over b, and over b with a gone"
for t in 10.8.0.5 10.9.0.5; do at q python3 /tmp/get.py $t 1 3 | sed "s/^/   $t: /"; done
ip -n a link set inet down; sleep 3; at q python3 /tmp/get.py 10.9.0.5 2 4 | sed 's/^/   10.9.0.5, a gone: /'
kill $(jobs -p) 2>/dev/null; for n in $N; do ip netns pids $n | xargs -r kill 2>/dev/null; ip netns del $n; done; exit 0
