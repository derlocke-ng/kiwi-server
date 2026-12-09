#!/usr/bin/env bash
# wg-easy 15 on the lab's second master gateb (docs/design/wg-easy-15.md): the devices that came over from wg-easy 7,
# a device in a group with its rules, a phone's own WireGuard key, a one-time VPN key's end. Run against a copy of
# the lab network (KIWI_LAB_DIR, its secret store opened with its own XDG_RUNTIME_DIR) whose gateb has
# vpn-server.wg_easy: 15, so that the lab's own network data stays as it is. On ctl everything happens in a network
# namespace of its own (w15), which has only the tunnel's routes, as on a phone.
#
#   wg-easy-15-lab.sh state               gateb: its image, its server's public key, each device's address, key and
#                                         last handshake (wg show), wg-easy's own list (no private key printed)
#   wg-easy-15-lab.sh ownkey              a WireGuard key made on ctl (/run/w15.key there, root only): its public key
#   wg-easy-15-lab.sh up NAME [own]       NAME's config (secrets/devices/NAME@gateb.conf) in namespace w15 on ctl;
#                                         `own`: its private key is /run/w15.key (the config has an empty one)
#   wg-easy-15-lab.sh reach               from w15: gateb's ping and DNS, an app (pastebin.lab), a node's ping and SSH,
#                                         gateb's admin page; each line says what it got
#   wg-easy-15-lab.sh down                the namespace gone, /run/w15.key too
#
# Lab values only; nothing of it on the home LAN.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
L=${KIWI_LAB_DIR:?the copy of the lab network}
B=${LAB_GATEB:-192.168.122.251}
CTL=${LAB_CTL:-10.79.0.20}
on() { bash "$here/engine-lab.sh" on "$@"; }

case ${1:-} in
state)
    on "$B" 'sudo sh -s' <<'S'
podman ps --format '{{.Names}} {{.Image}} {{.Status}}' | grep vpn-server
podman exec km-vpn-server sh -c 'wg show wg0 | grep -E "public key|peer:|allowed ips|latest handshake"'
out=$(podman exec km-vpn-server sh -c '[ -f /etc/wireguard/kiwi-wg15.mjs ] && node /etc/wireguard/kiwi-wg15.mjs export' 2>/dev/null)
[ -n "$out" ] || { echo "(not wg-easy 15)"; exit 0; }
printf '%s' "$out" | python3 -c 'import json,sys
s=json.load(sys.stdin)
print("server", s["server"]["publicKey"], s["server"]["address"])
for c in s["clients"].values():
    print(" ", c["id"], c["name"], c["address"], c["publicKey"][:12] + "…", "own key" if not c["privateKey"] else "key here",
          "on" if c["enabled"] else "OFF", ("ends " + c["expiresAt"]) if c.get("expiresAt") else "")'
S
    ;;
ownkey)
    on "$CTL" 'sudo sh -c "umask 077; [ -s /run/w15.key ] || wg genkey > /run/w15.key; wg pubkey < /run/w15.key"' ;;
up)
    name=${2:?a device on gateb}
    conf="$L/secrets/devices/$name@gateb.conf"
    [ -f "$conf" ] || conf="$L/secrets/devices/$name.conf"
    addrs=$(awk -F' = ' '/^Address/ {print $2}' "$conf" | tr -d ' ' | tr ',' ' ')
    mtu=$(awk -F' = ' '/^MTU/ {print $2}' "$conf")
    if [ "${3:-}" = own ]; then strip='^(Address|DNS|MTU|PrivateKey) '; else strip='^(Address|DNS|MTU) '; fi
    # the config goes by stdin, never onto ctl's disk
    grep -v -E "$strip" "$conf" | on "$CTL" "set -e
command -v wg >/dev/null && command -v dig >/dev/null && command -v nc >/dev/null || sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -q wireguard-tools bind9-dnsutils netcat-openbsd </dev/null >/dev/null
sudo ip netns del w15 2>/dev/null || true
sudo ip netns add w15; sudo ip link add w15wg type wireguard; sudo ip link set w15wg netns w15
sudo ip netns exec w15 wg setconf w15wg /dev/stdin
$([ "${3:-}" = own ] && echo 'sudo ip netns exec w15 wg set w15wg private-key /run/w15.key')
for a in $addrs; do sudo ip netns exec w15 ip addr add \$a dev w15wg; done
sudo ip netns exec w15 ip link set lo up; sudo ip netns exec w15 ip link set w15wg mtu ${mtu:-1280} up
sudo ip netns exec w15 ip route add default dev w15wg
sudo ip netns exec w15 ip -br a | grep w15wg" ;;
reach)
    on "$CTL" "sudo ip netns exec w15 bash -s" <<'PROBE'
one() { printf '%-40s %s\n' "$1" "$2"; }
t0=$(date +%s); ok=no
for i in $(seq 1 20); do ping -c1 -W2 10.60.0.1 >/dev/null 2>&1 && { ok=yes; break; }; sleep 1; done
one "gateb's ping (10.60.0.1)" "$ok after $(( $(date +%s) - t0 )) s"
a=$(dig +short +time=2 +tries=2 @10.60.0.1 pastebin.lab 2>/dev/null | grep -E '^[0-9.]+$' | tail -n 1)
one "gateb's DNS: pastebin.lab" "${a:-no answer}"
one "an app: https://pastebin.lab" "HTTP $(curl -sk -o /dev/null -w '%{http_code}' --max-time 6 --resolve pastebin.lab:443:${a:-10.60.0.2} https://pastebin.lab/ 2>/dev/null)"
one "a node's ping (${a:-10.60.0.2})" "$(ping -c1 -W2 ${a:-10.60.0.2} >/dev/null 2>&1 && echo answers || echo refused)"
one "a node's SSH (${a:-10.60.0.2}:22)" "$(nc -z -w 3 ${a:-10.60.0.2} 22 2>/dev/null && echo open || echo refused)"
one "gateb's admin page (10.60.0.1:51821)" "$(nc -z -w 3 10.60.0.1 51821 2>/dev/null && echo open || echo refused)"
PROBE
    ;;
down)
    on "$CTL" 'sudo ip netns del w15 2>/dev/null; sudo rm -f /run/w15.key; echo gone' ;;
*) sed -n '2,20p' "$0"; exit 2 ;;
esac
