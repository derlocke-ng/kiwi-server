#!/bin/bash
# join-outside.sh CLOSED…: what a phone's one-time VPN key reaches from outside the LAN: the control page and nothing else. As root on a
# Linux computer outside (a VM behind another router is enough), with the phone's code (the link behind the QR code, or its kiwi:// form)
# on stdin, so that it is on no command line and in no file on a disk. CLOSED: ADDRESS:PORT of what has to stay shut, for example the
# control node's 22, a master's 443, another machine's 443, somebody's phone.
# MASTER=2: through the second master of the code instead of the first.
# Nothing joins: the code stays unused; withdraw it afterwards (Controllers, or DELETE /api/invites/ID).
# Run 23 Dec 2026 against two masters: 11 ok. Before it no phone could join from outside, and no test said so (the group's rule named a page by its machine).
set -u
command -v wg >/dev/null && command -v curl >/dev/null && command -v python3 >/dev/null || { echo "needs wg, curl and python3" >&2; exit 77; }
[ "$(id -u)" = 0 ] || { echo "as root: it makes a network namespace" >&2; exit 77; }
umask 077; D=$(mktemp -d /run/join-outside.XXXXXX) N=join-outside W=jo0 bad=0
end() { ip netns del $N 2>/dev/null; ip link del $W 2>/dev/null; rm -rf "$D"; }
trap end EXIT; trap 'exit 1' INT TERM
python3 -c '
import base64, re, sys, urllib.parse, zlib
url, _, frag = sys.stdin.read().strip().partition("#")
f = dict(x.split("=", 1) for x in frag.split("&") if "=" in x)
conf = zlib.decompress(base64.urlsafe_b64decode(f["vpn"] + "=" * (-len(f["vpn"]) % 4))).decode()
get = lambda k: (re.search(r"(?m)^%s *= *(.+)$" % k, conf) or [0, ""])[1].strip()
d = sys.argv[1]
keep = "\n".join(l for l in conf.splitlines() if not re.match(r"(Address|DNS|MTU|Table|PostUp|PreDown)\b", l))
# one master, and everything into its tunnel whatever the config says: what the network refuses is to be seen, not what a phone
# would not ask
head, *peers = re.split(r"(?m)^(?=\[Peer\])", keep)
peer = peers[int(sys.argv[2]) - 1]
open(d + "/wg.conf", "w").write(head + re.sub(r"(?m)^AllowedIPs *=.*$", "AllowedIPs = 0.0.0.0/0", peer) + "\n")
open(d + "/say", "w").write("%s\n%s\n%s\n" % (re.sub(r"^\w+://", "", url).split("/")[0].split(":")[0],
                                             get("Address").split(",")[0].split("/")[0], (get("DNS").split(",") + [""] * 2)[int(sys.argv[2]) - 1].strip() or get("DNS").split(",")[0].strip()))
' "$D" "${MASTER:-1}" || { echo "no phone code with a one-time VPN on stdin" >&2; exit 2; }
{ read -r page; read -r own; read -r dns; } < "$D/say"
ip netns add $N && ip link add $W type wireguard && wg setconf $W "$D/wg.conf" && ip link set $W netns $N || exit 3
ip -n $N link set lo up; ip -n $N addr add "$own/32" dev $W; ip -n $N link set $W mtu 1280 up; ip -n $N route add default dev $W
inside() { ip netns exec $N "$@"; }
ok() { if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: $2, not $3"; bad=$((bad + 1)); fi; }
# (asked by hand: getent would ask the computer's own resolver, outside this namespace)
asks() { inside python3 -c '
import socket, struct, sys
q = struct.pack(">6H", 7, 0x100, 1, 0, 0, 0) + b"".join(bytes([len(x)]) + x.encode() for x in sys.argv[2].split(".")) + b"\0\0\1\0\1"
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(2); s.sendto(q, (sys.argv[1], 53)); a = s.recv(1500)
if struct.unpack(">H", a[6:8])[0]:
    print(socket.inet_ntoa(a[-4:]))
' "$dns" "$page" 2>/dev/null; }
at=; for _ in $(seq 10); do at=$(asks); [ -n "$at" ] && break; sleep 0.5; done
ok "the tunnel is up, and $page has an address" "$([ -n "$at" ] && echo yes || echo no)" yes
[ -n "$at" ] || { inside ip -br addr; inside wg show $W latest-handshakes | awk '{print "last handshake:", $2}'; exit 1; }
code() { inside curl -sk -m 8 -o /dev/null -w '%{http_code}' --resolve "$1:443:$at" "https://$1/$2"; }
ok "the control page answers" "$(code "$page" login)" 200
other=$(code "not-the-page.${page#*.}" ""); case $other in 200|30?) ok "another name on its machine" "$other" refused ;; *) ok "another name on its machine: refused" y y ;; esac
for x in "$@"; do
    inside timeout 4 bash -c "exec 3<>/dev/tcp/${x%:*}/${x##*:}" 2>/dev/null && r=open || r=closed
    ok "$x stays closed" $r closed
done
inside timeout 4 bash -c "exec 3<>/dev/tcp/1.1.1.1/443" 2>/dev/null && r=open || r=closed
ok "no way to the Internet" $r closed
[ $bad = 0 ] && echo "all as it should be" || echo "$bad wrong"
exit $((bad > 0))
