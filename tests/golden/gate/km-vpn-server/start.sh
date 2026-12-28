#!/usr/bin/env sh
# wg0's PostUp inside the WireGuard server of gate.home.
# Even a start without links ends the previous lookups. A worker holds this lock only to give WireGuard a number,
# never while it asks for a name. Once the new start has the lock no old answer can change the new wg-fed.
fed_loop="$$ $(cat /proc/uptime)"
( flock 9 && echo "$fed_loop" > /run/kiwi-fed.loop ) 9>>/run/kiwi-fed.loop || exit 1
log=/dev/null; if ( : >> /proc/1/fd/1 ) 2>/dev/null; then log=/proc/1/fd/1; fi
# Our image chose the backend for all commands before wg0 came up. In other images prefer
# iptables-nft where the image has it: on an nf_tables host (Debian 13, Fedora) the
# legacy xtables calls fail inside the container with "Permission denied" on every
# table, the nft ones work — found on the first master (kiwi-server, problem 42)
if ! command -v kiwi-iptables >/dev/null 2>&1 && command -v iptables-nft >/dev/null 2>&1; then iptables() { command iptables-nft "$@"; }; fi
restore() {
    # (the legacy one waits for the lock of another that writes, 5 s at most: without, the load failed and the Tang gate stayed closed)
    if ! command -v kiwi-iptables >/dev/null 2>&1 && command -v iptables-nft-restore >/dev/null 2>&1; then iptables-nft-restore --noflush; else iptables-restore -w 5 --noflush; fi
}
sleep 2

# MTU: wg0 carries what the client configs say; left alone, wg-quick
# sizes it from the stack network (bridge - 80).
ip link set dev wg0 mtu 1376

# no TCP segment bigger than the tunnels carry: their MTU less 40 bytes of IPv4 and
# TCP headers, on every SYN both ways. Not --clamp-mss-to-pmtu: it reads only the
# interface a SYN leaves by, and the way back can be narrower (the v1 master: wg0
# 1352, the exit tunnel 1344, every first full-size upload segment bounced).
# --set-mss never raises a smaller MSS.
iptables -t mangle -A FORWARD -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1336

# clients never reach the docker network behind the server; the answers to what the
# master and its containers start towards the mesh still have to get back (below, NAT)
iptables -A FORWARD -s 10.8.0.0/16 -d 172.64.0.0/24 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A FORWARD -s 10.8.0.0/16 -d 172.64.0.0/24 -j DROP

# the groups, and what each may reach: groups.rules beside this script. The rules stand in chains of their own, before the wg0
# accept-all below (iptables stops at the first match). The file is loaded as a whole, and again whenever it changes: a machine
# added to the network, or another rule for a group, counts within seconds, and nobody's VPN is cut for it
groups=/etc/wireguard/groups.rules
load_groups() { restore < "$groups"; }
if ! load_groups; then      # not as a whole: line by line, so one rule this kernel refuses does not take the others with it
    echo "vpn-server: $groups did not load as a whole: its rules are set one by one" >&2
    for c in KIWI_GROUPS_IN KIWI_GROUPS_FWD; do iptables -N $c 2>/dev/null || iptables -F $c; done
    iptables -t nat -N KIWI_GROUPS_NAT 2>/dev/null || iptables -t nat -F KIWI_GROUPS_NAT
    ( set -f      # a rule is words, never the names of files in this directory
    while read -r rule; do
        # shellcheck disable=SC2086 # a rule is words
        case $rule in "-A KIWI_GROUPS_NAT "*) iptables -t nat $rule ;; "-A "*) iptables $rule ;; esac
    done < "$groups" )
fi
iptables -A INPUT -i wg0 -j KIWI_GROUPS_IN
iptables -A FORWARD -j KIWI_GROUPS_FWD
iptables -t nat -A POSTROUTING -j KIWI_GROUPS_NAT
[ -e /run/kiwi-groups.pid ] && kill "$(cat /run/kiwi-groups.pid)" 2>/dev/null
( have=$(sha256sum < "$groups"); said=
  while sleep 5; do
      now=$(sha256sum < "$groups" 2>/dev/null) || continue
      [ "$now" = "$have" ] && continue
      if load_groups; then have=$now; echo "vpn-server: the groups' rules are the ones of now"
      elif [ "$now" != "$said" ]; then said=$now; echo "vpn-server: the new groups.rules do not load: the rules from before stay"; fi
  done ) </dev/null >> "$log" 2>&1 &
echo $! > /run/kiwi-groups.pid

# the nodes this master hands visitors on to ask its port 80 for the addresses the network's own
# machines come from (fail2ban there never bans them): port 80 has nothing else but redirects
# the admin pages for clients outside every group (the plain mesh, 10.8.0.0/24)

# This master's DNS server at one more address, the same on every master of the network (kiwi-server
# docs/design/one-address.md): who asks 10.8.254.53 is answered by the master its VPN goes through, and has nothing to change
# when that is another one (Android ends every connection of a VPN whose name servers change). It is on this interface
# only and no master sends it on. Names and ping, nothing else of this master.
ip addr add 10.8.254.53/32 dev wg0 2>/dev/null || true
for proto in udp tcp; do iptables -I INPUT 1 -i wg0 -d 10.8.254.53 -p $proto ! --dport 53 -j REJECT; done

# Once the group rules are in place, let the VPN clients through.
iptables -t nat -A POSTROUTING -s 10.8.0.0/24 -o eth0 -j MASQUERADE
iptables -A INPUT -p udp -m udp --dport 51820 -j ACCEPT
iptables -A INPUT -p tcp -m tcp --dport 80 -j ACCEPT
iptables -A FORWARD -i wg0 -j ACCEPT
iptables -A FORWARD -o wg0 -j ACCEPT
# the master itself and its containers reach the nodes as the server's mesh address
iptables -t nat -A POSTROUTING -s 172.64.0.0/24 -o wg0 -j MASQUERADE
# The interface route can cover just the server's /24. Answers to the other groups must go through wg0 too.
ip route replace 10.8.0.0/16 dev wg0

# the double hop: everything leaves through the VPN client …
ip route del default
ip route add default via 172.64.0.2

# … except the server's own ports, which must answer on the real interface
grep -q novpn /etc/iproute2/rt_tables 2>/dev/null || echo "201 novpn" >> /etc/iproute2/rt_tables
ip rule add fwmark 65 table novpn
ip route add default via 172.64.0.1 dev eth0 table novpn
ip route flush cache
iptables -t mangle -A OUTPUT -p udp --sport 51820 -j MARK --set-mark 65
iptables -t mangle -A OUTPUT -p tcp --sport 80 ! -d 10.8.0.0/16 -j MARK --set-mark 65
