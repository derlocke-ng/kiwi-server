#!/usr/bin/env bash
# The lab proof of two masters, both in use (docs/design/two-masters.md): master A is the lab's gate
# (WireGuard, mesh 10.59.0.0/16), master B is gateb (the machine's own kernel WireGuard, mesh 10.60.0.0/16,
# dnsmasq answering the lab's names with B's addresses). A node (deb2) gets a kernel WireGuard interface
# with a peer on each master; a desktop (desk1) a second connection to B. Then a name is reached through B
# while A is off.
#
#   two-masters-lab.sh master-b        B's WireGuard and DNS (keys made there; the peers' public keys given)
#   two-masters-lab.sh node            deb2's kernel interface kiwi-mesh, both peers (systemd-networkd)
#   two-masters-lab.sh desktop         desk1's second connection, to B
#   two-masters-lab.sh check           a name from desk1 with both on, A's VPN server stopped, then B's
#   two-masters-lab.sh phone DEVICE    a phone stand-in: the device's one config (both masters, one key, from
#                                      `kiwi-server enroll`) in a network namespace of its own on ctl
#   two-masters-lab.sh phone-check     a name from there with both on, A's VPN server stopped, then B's
#   two-masters-lab.sh phone-back      A's VPN server started again: how long until A's range answers again
#   two-masters-lab.sh phone-off       the namespace gone
#   two-masters-lab.sh desk-exit [reset]  desk1 sending everything through the VPN: its exit's VPN server stopped, its
#                                      Internet moves to the other master by itself; started again, it comes back (EXIT=, EXIT_VPN=: the exit)
#   two-masters-lab.sh control-both    desk1 reaches the control node's API through each master (its address in each
#                                      range; 8 Dec 2026: after ctl moved to the mesh part, gate's path was dead)
#   (master-b, node and desktop are the hand-made proof; since step 2 of the design, gateb is a master of the lab
#   network, deb2 runs the mesh part and desk1's agent makes the second connection: only `check` is needed)
#
# Lab values only (LAB_PASSWORD, the lab's RAM folder); nothing of it on the local network.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
L=${KIWI_LAB_DIR:-/run/user/1000/kiwi-lab}
DESK=${LAB_DESK:-10.79.0.172}
PUBS=${LAB_PUBS:-}
pub() { awk -v n="$1" '$1 == n {print $2}' "${PUBS:?LAB_PUBS: a file with the lines "deb2k PUBKEY" and "desk1 PUBKEY"}"; }
CTL=${LAB_CTL:-10.79.0.20}
labsh() { LAB_PASSWORD=${LAB_PASSWORD:?} bash "$here/lab-vm.sh" sh "$@"; }
desk() { ssh -o ControlMaster=no -o ControlPath=none -o BatchMode=yes -o ConnectTimeout=15 -o ProxyJump=sh3 -o IdentitiesOnly=yes \
    -i "$L/secrets/admin_ed25519" -o UserKnownHostsFile="$L/desk_known" -o StrictHostKeyChecking=accept-new "kiwi@$DESK" "$@"; }

case ${1:-} in
master-b)
    labsh 192.168.122.251 "set -e
umask 077; mkdir -p /etc/systemd/network
[ -s /etc/systemd/network/kiwi-b.key ] || wg genkey > /etc/systemd/network/kiwi-b.key
chown root:systemd-network /etc/systemd/network/kiwi-b.key; chmod 0640 /etc/systemd/network/kiwi-b.key
cat > /etc/systemd/network/50-kiwi-b.netdev <<N
[NetDev]
Name=kiwi-b
Kind=wireguard
[WireGuard]
PrivateKeyFile=/etc/systemd/network/kiwi-b.key
ListenPort=51820
[WireGuardPeer]
PublicKey=$(pub deb2k)
AllowedIPs=10.60.0.21/32
[WireGuardPeer]
PublicKey=$(pub desk1)
AllowedIPs=10.60.5.2/32
N
printf '[Match]\nName=kiwi-b\n[Network]\nAddress=10.60.0.1/16\nIPv4Forwarding=yes\n' > /etc/systemd/network/50-kiwi-b.network
chmod 0644 /etc/systemd/network/50-kiwi-b.network; chown root:systemd-network /etc/systemd/network/50-kiwi-b.netdev; chmod 0640 /etc/systemd/network/50-kiwi-b.netdev
sysctl -qw net.ipv4.ip_forward=1
networkctl reload; sleep 2
printf 'interface=kiwi-b\nbind-dynamic\nno-resolv\nserver=192.168.122.1\naddress=/pastebin.lab/10.60.0.21\n' > /etc/dnsmasq.d/kiwi-b.conf
systemctl restart dnsmasq
wg show kiwi-b public-key; ip -4 -o addr show kiwi-b | awk '{print \$4}'" ;;
node)
    k=$(sed -n 's/^PrivateKey *= *//p' "$L/secrets/devices/deb2k.conf"); psk=$(sed -n 's/^PresharedKey *= *//p' "$L/secrets/devices/deb2k.conf")
    apub=$(sed -n 's/^PublicKey *= *//p' "$L/secrets/devices/deb2k.conf"); a=$(sed -n 's/^Address *= *\([0-9.]*\).*/\1/p' "$L/secrets/devices/deb2k.conf")
    bpub=$(labsh 192.168.122.251 "wg show kiwi-b public-key" 2>/dev/null | tail -n 1)
    printf '%s\n%s\n' "$k" "$psk" | bash "$here/engine-lab.sh" on 10.79.0.21 "set -e; read -r k; read -r psk; umask 077; sudo mkdir -p /etc/systemd/network
printf '%s' \"\$k\" | sudo tee /etc/systemd/network/kiwi-mesh.key >/dev/null; printf '%s' \"\$psk\" | sudo tee /etc/systemd/network/kiwi-mesh-a.psk >/dev/null
sudo chown root:systemd-network /etc/systemd/network/kiwi-mesh.key /etc/systemd/network/kiwi-mesh-a.psk; sudo chmod 0640 /etc/systemd/network/kiwi-mesh.key /etc/systemd/network/kiwi-mesh-a.psk
printf '[NetDev]\nName=kiwi-mesh\nKind=wireguard\n[WireGuard]\nPrivateKeyFile=/etc/systemd/network/kiwi-mesh.key\n[WireGuardPeer]\nPublicKey=$apub\nPresharedKeyFile=/etc/systemd/network/kiwi-mesh-a.psk\nEndpoint=192.168.122.250:51820\nAllowedIPs=10.59.0.0/16\nPersistentKeepalive=25\n[WireGuardPeer]\nPublicKey=$bpub\nEndpoint=192.168.122.251:51820\nAllowedIPs=10.60.0.0/16\nPersistentKeepalive=25\n' | sudo tee /etc/systemd/network/50-kiwi-mesh.netdev >/dev/null
# each master's range from the node's address in it (a master drops what comes from the other's range);
# 10.59.0.0/16 also leads through the node's gluetun while it runs: that route stays first
printf '[Match]\nName=kiwi-mesh\n[Network]\nAddress=$a/32\nAddress=10.60.0.21/32\n[Route]\nDestination=10.59.0.0/16\nPreferredSource=$a\nMetric=500\n[Route]\nDestination=10.60.0.0/16\nPreferredSource=10.60.0.21\n' | sudo tee /etc/systemd/network/50-kiwi-mesh.network >/dev/null
sudo chmod 0644 /etc/systemd/network/50-kiwi-mesh.network
sudo chown root:systemd-network /etc/systemd/network/50-kiwi-mesh.netdev; sudo chmod 0640 /etc/systemd/network/50-kiwi-mesh.netdev
sudo networkctl reload; sleep 3; ip -4 -o addr show kiwi-mesh | awk '{print \$4}'; ping -c1 -W3 10.60.0.1 >/dev/null && echo 'B answers'; ping -c1 -W3 10.59.0.1 >/dev/null && echo 'A answers'" ;;
desktop)
    k=$(sed -n 's/^PrivateKey *= *//p' "$L/secrets/devices/desk1.conf")
    bpub=$(labsh 192.168.122.251 "wg show kiwi-b public-key" 2>/dev/null | tail -n 1)
    printf '%s\n' "$k" | desk "set -e; read -r k; t=\$(mktemp -d); umask 077
printf '[Interface]\nPrivateKey = %s\nAddress = 10.60.5.2/32\nDNS = 10.60.0.1\n[Peer]\nPublicKey = $bpub\nEndpoint = 192.168.122.251:51820\nAllowedIPs = 10.60.0.0/16\nPersistentKeepalive = 25\n' \"\$k\" > \$t/kiwi-lab-b.conf
sudo nmcli connection delete kiwi-lab-b >/dev/null 2>&1 || true
sudo nmcli connection import type wireguard file \$t/kiwi-lab-b.conf >/dev/null; rm -rf \$t
sudo nmcli connection modify kiwi-lab-b ipv4.dns 10.60.0.1 ipv4.dns-search '~lab' ipv4.dns-priority -50 ipv4.never-default yes; sudo nmcli connection up kiwi-lab-b >/dev/null
sleep 3; ping -c1 -W3 10.60.0.1 >/dev/null && echo 'B answers from the desktop'" ;;
check)
    say() { printf '%s %s\n' "$(date +%H:%M:%S)" "$*"; }
    # by name, tried for up to a minute: a master that restarted learns a peer's address again only at the peer's
    # next keepalive (25 s); what is said is the answer, the status and how long it took
    one() { desk "t0=\$(date +%s); for i in \$(seq 1 12); do sudo resolvectl flush-caches; a=\$(resolvectl query -4 pastebin.lab 2>/dev/null | awk '/pastebin.lab:/ {print \$2; exit}'); c=\$(curl -sk -o /dev/null -w '%{http_code}' --max-time 5 https://pastebin.lab/); [ \"\$c\" = 200 ] && break; sleep 2; done; echo \"pastebin.lab -> \$a, HTTP \$c after \$(( \$(date +%s) - t0 )) s\""; }
    say "A and B on: $(one)"
    bash "$here/engine-lab.sh" on 192.168.122.250 'sudo systemctl stop km-vpn-server.service' >/dev/null 2>&1 || true
    sleep 5
    say "A's VPN server stopped: $(one)"
    bash "$here/engine-lab.sh" on 192.168.122.250 'sudo systemctl start km-vpn-server.service' >/dev/null 2>&1 || true
    sleep 10
    say "A on again: $(one)"
    bash "$here/engine-lab.sh" on 192.168.122.251 'sudo systemctl stop km-vpn-server.service' >/dev/null 2>&1 || true
    sleep 5
    say "B's VPN server stopped: $(one)"
    bash "$here/engine-lab.sh" on 192.168.122.251 'sudo systemctl start km-vpn-server.service' >/dev/null 2>&1 || true
    sleep 10
    say "B on again: $(one)" ;;
phone)
    # the interface is made in the VM's own namespace (its socket stays there, so it reaches the masters as the
    # VM does) and moved into an empty one: only the tunnel's routes, as on a phone. The key goes by stdin.
    conf="$L/secrets/devices/${2:?a device enrolled on both masters}.conf"
    addrs=$(awk -F' = ' '/^Address/ {print $2}' "$conf" | tr -d ' ' | tr ',' ' ')
    mtu=$(awk -F' = ' '/^MTU/ {print $2}' "$conf")
    grep -v -E '^(Address|DNS|MTU) ' "$conf" | bash "$here/engine-lab.sh" on "$CTL" "set -e
command -v wg >/dev/null && command -v dig >/dev/null || sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -q wireguard-tools bind9-dnsutils </dev/null >/dev/null
sudo ip netns del ph 2>/dev/null || true
sudo ip netns add ph; sudo ip link add phwg type wireguard; sudo ip link set phwg netns ph
sudo ip netns exec ph wg setconf phwg /dev/stdin
for a in $addrs; do sudo ip netns exec ph ip addr add \$a dev phwg; done
sudo ip netns exec ph ip link set lo up; sudo ip netns exec ph ip link set phwg mtu ${mtu:-1280} up
sudo ip netns exec ph ip -br a; sudo ip netns exec ph ip route" ;;
phone-check)
    say() { printf '%s %s\n' "$(date +%H:%M:%S)" "$*"; }
    dns=$(awk -F' = ' '/^DNS/ {print $2}' "$L"/secrets/devices/"${LAB_PHONE:-phone1}".conf | tr -d ' ' | tr ',' ' ')
    # as a phone's resolver: the first DNS server, the next when it does not answer; then the site, and the
    # address the answer leaves from
    one() { bash "$here/engine-lab.sh" on "$CTL" "sudo ip netns exec ph bash -s" <<PROBE
t0=\$(date +%s)
for i in \$(seq 1 30); do
  a=; for d in $dns; do a=\$(dig +short +time=2 +tries=1 @\$d pastebin.lab 2>/dev/null | grep -E '^[0-9.]+\$' | tail -n 1); [ -n "\$a" ] && break; done
  c=\$(curl -sk -o /dev/null -w '%{http_code}' --max-time 5 --resolve pastebin.lab:443:\$a https://pastebin.lab/ 2>/dev/null)
  [ "\$c" = 200 ] && break; sleep 2
done
echo "pastebin.lab -> \$a, HTTP \$c after \$(( \$(date +%s) - t0 )) s, \$(ip route get \$a 2>/dev/null | grep -o 'src [0-9.]*')"
PROBE
    }
    say "A and B on: $(one)"
    bash "$here/engine-lab.sh" on 192.168.122.250 'sudo systemctl stop km-vpn-server.service' >/dev/null 2>&1 || true
    sleep 5
    say "A's VPN server stopped: $(one)"
    bash "$here/engine-lab.sh" on 192.168.122.250 'sudo systemctl start km-vpn-server.service' >/dev/null 2>&1 || true
    sleep 10
    say "A on again: $(one)"
    bash "$here/engine-lab.sh" on 192.168.122.251 'sudo systemctl stop km-vpn-server.service' >/dev/null 2>&1 || true
    sleep 5
    say "B's VPN server stopped: $(one)"
    bash "$here/engine-lab.sh" on 192.168.122.251 'sudo systemctl start km-vpn-server.service' >/dev/null 2>&1 || true
    sleep 10
    say "B on again: $(one)" ;;
phone-back)
    # only through A (its DNS server, its address of the site), from the moment its VPN server is up again
    bash "$here/engine-lab.sh" on 192.168.122.250 'sudo systemctl restart km-vpn-server.service' >/dev/null 2>&1 || true
    bash "$here/engine-lab.sh" on "$CTL" "sudo ip netns exec ph bash -s" <<'PROBE'
t0=$(date +%s)
for i in $(seq 1 90); do
  a=$(dig +short +time=2 +tries=1 @10.59.0.1 pastebin.lab 2>/dev/null | grep -E '^[0-9.]+$' | tail -n 1)
  c=$(curl -sk -o /dev/null -w '%{http_code}' --max-time 3 --resolve "pastebin.lab:443:${a:-10.59.0.3}" https://pastebin.lab/ 2>/dev/null)
  [ "$c" = 200 ] && break; sleep 1
done
echo "A started again: pastebin.lab -> $a, HTTP $c after $(( $(date +%s) - t0 )) s"
PROBE
    ;;
desk-exit)
    # the exit: A by default; a group's exit on B (walks/group-exit.py): EXIT=192.168.122.251 EXIT_VPN=10.60.0.1
    ex=${EXIT:-192.168.122.250} exv=${EXIT_VPN:-10.59.0.1}
    look() { desk "printf '%s %s %s\\n' \"\$(ip route get 1.1.1.1 | grep -o 'dev [a-z0-9-]*' | cut -c5-)\" \"\$(ping -c 2 -W 2 1.1.1.1 >/dev/null 2>&1 && echo ok || echo none)\" \"\$(sudo ping -c 1 -W 2 -I kiwi-lab $exv >/dev/null 2>&1 && echo up || echo down)\"" 2>/dev/null; }
    wait_for() {    # WANT (a pattern of "DEVICE PING A") SECONDS: how long until it is so
        local t0=$SECONDS r
        # shellcheck disable=SC2254   # WANT is a pattern on purpose
        while [ $((SECONDS - t0)) -lt "$2" ]; do r=$(look); case $r in $1) echo "$r after $((SECONDS - t0)) s"; return 0 ;; esac; sleep 5; done
        echo "not after $2 s: $r"; return 1
    }
    if [ "${2:-}" = reset ]; then   # connections made anew by the agent (a preshared key a reapply dropped comes back)
        desk 'sudo nmcli connection delete kiwi-lab kiwi-lab-b >/dev/null 2>&1; sudo rm -f /var/lib/kiwi-client/vpn.sum /var/lib/kiwi-client/vpn-b.sum /var/lib/kiwi-client/profile.sum /var/lib/kiwi-client/exit; sudo systemctl start kiwi-client-agent.service'
    fi
    say() { printf '%s %s\n' "$(date +%H:%M:%S)" "$*"; }
    say "before: $(wait_for 'kiwi-lab ok up' 180)"
    bash "$here/engine-lab.sh" on "$ex" 'sudo systemctl stop km-vpn-server.service' >/dev/null 2>&1 || true
    say "the exit's VPN server stopped: $(wait_for 'kiwi-lab-b ok *' 240)"
    sleep 30
    bash "$here/engine-lab.sh" on "$ex" 'sudo systemctl start km-vpn-server.service' >/dev/null 2>&1 || true
    say "the exit's VPN server started: $(wait_for 'kiwi-lab ok up' 300)" ;;
control-both)
    # the control node on both masters (ctl with the mesh part): its API answers through gate's range and gateb's,
    # each asked by its address there (CTL_A, CTL_B); 405 is the API refusing a GET, so the path is there
    desk "for a in ${CTL_A:-10.59.0.2} ${CTL_B:-10.60.0.3}; do printf '%s: ' \$a; curl -sk -o /dev/null -w '%{http_code} in %{time_total} s\\n' --max-time 10 --resolve control.ctl.lab:443:\$a https://control.ctl.lab/api/client-report; done" ;;
phone-off)
    bash "$here/engine-lab.sh" on "$CTL" 'sudo ip netns del ph 2>/dev/null; echo gone' ;;
*) sed -n '2,19p' "$0"; exit 2 ;;
esac
