#!/bin/bash
# Is a port that podman publishes for a container reached over IPv6 (docs/design/ipv6.md)? A master's VPN server is a
# container on the stack network, and its WireGuard port is published (modules/vpn-server/docker-compose.yml.j2). Tried
# with podman inside a container without a network: its netavark writes the same rules as on a machine.
#   podman save -o alpine.tar docker.io/library/alpine:3.25
#   podman run --rm --privileged --network none -v "$PWD":/src:ro,z -v "$PWD/alpine.tar":/alpine.tar:ro,z IMAGE bash /src/tests/netns/ipv6-publish.sh
# IMAGE: Fedora with podman netavark aardvark-dns crun nftables iproute python3 util-linux.
set -u; [ -e /etc/resolv.conf ] || echo "nameserver 192.0.2.53" > /etc/resolv.conf
P="podman --storage-driver vfs --cgroup-manager cgroupfs"
$P load -q -i "${1:-/alpine.tar}" >/dev/null 2>&1 || { echo "no image: see the head of this script"; exit 1; }
ip link add pub type veth peer name c0; ip netns add client; ip link set c0 netns client
ip addr add 203.0.113.1/24 dev pub; ip addr add 2001:db8::1/64 dev pub nodad; ip link set pub up
C="nsenter --net=/run/netns/client --"
$C ip link set lo up; $C ip addr add 203.0.113.9/24 dev c0; $C ip addr add 2001:db8::9/64 dev c0 nodad; $C ip link set c0 up
try() { $C python3 -c 'import socket, sys
s = socket.socket(socket.AF_INET6 if ":" in sys.argv[1] else socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(2)
try: s.sendto(b"hi", (sys.argv[1], 51820)); print("answer:", s.recv(64).decode().strip())
except OSError as e: print("no answer (%s)" % (e.strerror or type(e).__name__))' "$1"; }
echo "podman $(podman --version | awk '{print $3}'), netavark $(/usr/libexec/podman/netavark --version 2>/dev/null | awk '{print $2}')"
for kind in "IPv4 only, as today" "IPv4 and IPv6"; do
    $P rm -fa >/dev/null 2>&1; $P network rm -f knet >/dev/null 2>&1
    case $kind in *today) $P network create --subnet 172.64.0.0/24 knet >/dev/null ;;
        *) $P network create --subnet 172.64.0.0/24 --ipv6 --subnet fd00:6b69:7769::/64 knet >/dev/null ;; esac
    $P run -d --cgroups=disabled --network knet -p 51820:51820/udp docker.io/library/alpine:3.25 \
        sh -c 'while :; do nc -u -l -p 51820 -e /bin/echo hello; done' >/dev/null 2>/tmp/err || { echo "the container did not start: $(tail -n 2 /tmp/err)"; continue; }
    sleep 2
    echo "== the stack network has $kind"
    echo "   rules that hand the port on: $(nft list ruleset 2>/dev/null | grep -c 'dport 51820 .*dnat ip to') for IPv4, $(nft list ruleset 2>/dev/null | grep -c 'dport 51820 .*dnat ip6 to') for IPv6"
    echo "   from outside over IPv4: $(try 203.0.113.1)"; echo "   from outside over IPv6: $(try 2001:db8::1)"
done
$P rm -fa >/dev/null 2>&1; ip netns del client; exit 0
