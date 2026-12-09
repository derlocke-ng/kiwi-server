#!/usr/bin/env bash
# What a VPN group reaches of a master (kiwi-modules 0.158.0, per-group master rules), tried in the engine's lab
# (engine-lab.sh): a device is made in the group on the master by the control node, its WireGuard config goes on
# stdin into a throwaway wg-easy container on the other master (a tmpfs, never on a disk), and from there the
# master's VPN address is asked: DNS, ping, the Pi-hole and wg-easy admin ports, 443 and 80, and the control
# page through its name. The device is taken off the VPN again at the end.
#
#   master-ports-lab.sh GROUP [MASTER] [PROBE_HOST]   e.g. kiwi-join or guests; MASTER gate (10.59.0.1), probing
#                                                     from gateb (192.168.122.251)
#
# A group of people without admin pages should see "dns:ok ping:ok 8081:-- 51821:-- 443:-- 80:-- control-page:ok".
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
group=${1:?a VPN group}; master=${2:-gate}; probe=${3:-192.168.122.251}
vip=${MASTER_VPN:-10.59.0.1}; ctl=${LAB_CTL:-10.79.0.20}
name=probe-${group//[^a-z0-9]/}
lab() { bash "$here/engine-lab.sh" "$@"; }
kc() { lab on "$ctl" "sudo podman exec -w /fleet kn-control python3 -m kiwiserver $*"; }
trap 'kc enroll /fleet/fleet.yaml "$name" --remove --master "$master" >/dev/null 2>&1 || echo "$name: NOT taken off, do it by hand" >&2' EXIT
kc enroll /fleet/fleet.yaml "$name" --group "$group" --split --master "$master" 2>&1 | grep -v -i -e privatekey -e presharedkey | tail -n 2
read -r -d '' check <<SH || true
sed '/^DNS/d' > /etc/wireguard/p.conf; chmod 600 /etc/wireguard/p.conf
grep -q '^\[Peer\]' /etc/wireguard/p.conf || { echo "no WireGuard config came"; exit 1; }
wg-quick up p >/dev/null 2>&1 || { echo "wg-quick failed"; exit 1; }
sleep 2; M=$vip
r() { if "\$@" >/dev/null 2>&1; then echo -n "ok "; else echo -n "-- "; fi; }
ip=\$(nslookup control.ctl.lab \$M 2>/dev/null | awk '/^Address/ && \$NF !~ /#/ {a=\$NF} END{print a}')
echo -n "dns:"; [ -n "\$ip" ] && echo -n "ok(\$ip) " || echo -n "-- "
echo -n "ping:"; r ping -c1 -W3 \$M
for p in 8081 51821 443 80; do echo -n "\$p:"; r nc -z -w4 \$M \$p; done
echo -n "control-page:"; [ -n "\$ip" ] && r nc -z -w4 \$ip 443 || echo -n "?? "
echo
SH
# the first master's config is NAME.conf, another master's NAME@MASTER.conf (8 Dec 2026: gateb's was not found,
# and an empty config gave answers that meant nothing)
lab on "$ctl" "sudo podman exec kn-control sh -c 'cat /fleet/secrets/devices/$name@$master.conf 2>/dev/null || cat /fleet/secrets/devices/$name.conf'" \
    | lab on "$probe" "sudo podman run --rm -i --cap-add NET_ADMIN --tmpfs /etc/wireguard:mode=0700 --entrypoint sh docker.io/weejewel/wg-easy:7 -c $(printf %q "$check")" \
    | sed "s/^/$group from $probe to $master ($vip): /"
