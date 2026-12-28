#!/bin/bash
# kiwi-server: the mesh app opens the same ports as the VPN client. What may be opened on this machine from the VPN: its web
# server, SSH, what its apps name (`firewall:` with scope vpn-client in their module.yaml) and what a person added
# (mesh.vpn_ports). Answers and ping come through, and what the machine and its containers open themselves is not looked at.
# One nftables table for IPv4 and IPv6, replaced in one step, before the VPN's interfaces are up (kn-vpn-ports.service) and
# with every apply. Rules that do not load change nothing: those before stay, also over a restart ($last). A machine that
# has none yet opens SSH only (nothing with mesh_ssh off). Either way this ends with an error, and so does the apply.
set -euo pipefail
last=${KIWI_VPN_PORTS_LAST:-/var/lib/kiwi-mesh/vpn-ports.nft}
# nftables gets its rules through a pipe, never from a file: at boot no disk can be written yet, and under SELinux (Fedora,
# CoreOS, uCore) nft, started by a unit, may not read a file in /run
load() { printf '%s\n' "$1" | nft -f -; }
# Before the forwarding of a container's published port, as the LAN groups' rules (kiwi_lan): both look at the port that was
# asked
rules=$(cat <<'N'
table inet kiwi_vpn_ports
delete table inet kiwi_vpn_ports
table inet kiwi_vpn_ports {
    chain pre {
        type filter hook prerouting priority -158; policy accept;
        iifname != { "kiwi-mesh-a", "kiwi-mesh-b", "kiwi-mesh-site" } accept
        ct state established,related accept
        fib daddr type local jump open
        counter drop
    }
    chain open {
        meta l4proto { icmp, ipv6-icmp } accept
        meta nfproto ipv4 tcp dport { 80, 443 } accept comment "reverse-proxy"
        meta nfproto ipv4 tcp dport { 22 } accept comment "ssh"
    }
    chain to {
        type nat hook prerouting priority -109; policy accept;
        iifname != { "kiwi-mesh-a", "kiwi-mesh-b", "kiwi-mesh-site" } accept
        fib daddr type != local accept
    }
}
N
)
if load "$rules"; then
    if [ "$rules" != "$(cat "$last" 2>/dev/null)" ]; then
        { mkdir -p "${last%/*}" && printf '%s\n' "$rules" > "$last.new" && sync "$last.new" && mv -f "$last.new" "$last"; } \
            || echo "the ports open on the VPN: they are in force, and could not be kept as the last good ones" >&2
    fi
    exit 0
fi
if nft list table inet kiwi_vpn_ports >/dev/null 2>&1; then
    echo "the ports open on the VPN: the new rules do not load, those before stay" >&2
elif [ -s "$last" ] && load "$(cat "$last")"; then
    echo "the ports open on the VPN: the new rules do not load, the last good ones are back" >&2
elif nft -f - <<'N'
table inet kiwi_vpn_ports {
    chain pre {
        type filter hook prerouting priority -158; policy accept;
        iifname != { "kiwi-mesh-a", "kiwi-mesh-b", "kiwi-mesh-site" } accept
        ct state established,related accept
        meta l4proto { icmp, ipv6-icmp } accept
        meta nfproto ipv4 tcp dport { 22 } accept
        counter drop
    }
}
N
then
    echo "the ports open on the VPN: the rules do not load, only SSH is open" >&2
else
    echo "the ports open on the VPN: nftables takes no rules on this machine, nothing is closed" >&2
fi
exit 1
