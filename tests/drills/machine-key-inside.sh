#!/bin/bash
# shellcheck disable=SC2034     # (the KS_ names are read by kiwi-stack's library)
# Inside machine-key-netns.sh's container (systemd as its init, no network): this machine is the container itself, with
# systemd-networkd and kiwi-stack's library; its master is a network namespace that runs vpn-server's run.sh.
set -u
L=/lab; S=/srv/stack; bad=0; export KIWI_WG_SILENT=4       # (150 s on a machine)
ok() { local want=$1 what=$2 got=no; shift 2; "$@" && got=yes; [ "$got" = "$want" ] && echo "ok    $what" || { echo "FAIL  $what ($got)"; bad=1; }; }
gets_in() { local end=$(($(date +%s) + $1)); while [ "$(date +%s)" -le "$end" ]; do ping -c 1 -W 1 -I kiwi-mesh-a 10.8.0.1 >/dev/null 2>&1 && return 0; sleep 0.3; done; return 1; }
key_is() { [ "$(wg show kiwi-mesh-a public-key)" = "$1" ]; }
ip netns add master; ip link add wan type veth peer name eth0 netns master
ip addr add 192.0.2.5/24 dev wan; ip link set wan up
there() { nsenter --net=/run/netns/master "$@"; }        # (ip netns exec mounts a /sys of its own, which a container refuses)
there ip addr add 192.0.2.1/24 dev eth0; there ip link set eth0 up; there ip link set lo up
mkdir -p /etc/wireguard "$S/kiwi/mesh" /etc/kiwi-server
printf 'STACK_DIR=%s\nSTACK_RUNTIME=podman\nSTACK_VPN_CONTAINER=\n' "$S" > /etc/kiwi-server/stack.env
cp "$L/mesh.sh" "$S/kiwi/mesh.sh"; echo true > /etc/wireguard/start.sh
srv=$(wg genkey); k1=$(wg genkey); p1=$(wg genpsk); p2=$(wg genpsk); P1=$(wg pubkey <<< "$k1")
master() {      # [NEXT PUBLIC]: the master's wg0.conf, as wgplain.server_conf writes it
    { printf '[Interface]\nPrivateKey = %s\nAddress = 10.8.0.1/24\nListenPort = 51820\nPostUp = bash /etc/wireguard/start.sh\n' "$srv"
      printf '\n# deb.lab (1)\n[Peer]\nPublicKey = %s\nPresharedKey = %s\nAllowedIPs = 10.8.0.5/32\n' "$P1" "$p1"
      if [ -n "${1:-}" ]; then printf '\n# Next = %s %s 10.8.0.5/32\n[Peer]\nPublicKey = %s\nPresharedKey = %s\n' "$P1" "$1" "$1" "$p2"; fi
    } > /etc/wireguard/wg0.new; mv /etc/wireguard/wg0.new /etc/wireguard/wg0.conf; }
serve() { (there bash "$L/run.sh" >> /srv/master.log 2>&1) & }
starts_again() {        # the master, with the wg0.conf it has now: it has heard nobody yet
    pkill -f "$L/run.sh"; sleep 1; there ip link delete wg0 2>/dev/null; rm -f /run/kiwi-next; serve; sleep 2; }
config() {      # NAMED PRIVATE PSK
    echo "[Interface]"; [ -z "$1" ] || echo "# PublicKey = $1"
    printf 'PrivateKey = %s\nAddress = 10.8.0.5/24\nDNS = 10.8.0.1\n\n[Peer]\nPublicKey = %s\nPresharedKey = %s\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25\nEndpoint = 192.0.2.1:51820\n' "$2" "$(wg pubkey <<< "$srv")" "$3"; }
arrives() {     # what `kiwi-stack apply` does with a tunnel's config, and with mesh.sh
    ( set -euo pipefail; export KS_BUNDLE_DIR=/srv/bundle; . "$L/lib.sh"; KS_BUNDLE_DIR=/srv/bundle KS_STACK_DIR=$S KS_STACK_PREFIX=kn
      KS_STACK_FILES=(kiwi/mesh/a.conf:0600); ks_wg_preflight; ks_wg_put kiwi/mesh/a.conf 0600 ) || return 1
    bash "$S/kiwi/mesh.sh" >/dev/null; networkctl reload; sleep 1; }
bundle() { mkdir -p /srv/bundle/kiwi/mesh; config "$@" > /srv/bundle/kiwi/mesh/a.conf; }
look() { /usr/local/lib/kiwi-stack/wg-key.sh watch; }
trial() { [ -s /etc/kiwi-server/wireguard/trial/mesh-a/dest ]; }

master; serve
sleep 2; bundle "" "$k1" "$p1"; arrives
ok yes "the first key, from the network's data" gets_in 5
# (kiwi-stack wg-key make)
P2=$( . "$L/lib.sh"; ks_wg_install >/dev/null 2>&1; "$KS_WG_SCRIPT" make | tail -n 1 )
ok yes "the machine made a key, and only its public half came out" test "${#P2}" = 44
systemctl stop kiwi-wg-key.timer 2>/dev/null          # (looked at by hand here, with short waits)
# the config first, and the master does not know the key: silent, and back to the one it had
bundle "$P2" "" "$p2"; arrives; systemctl stop kiwi-wg-key.timer
ok yes "a key the master does not know: the interface has it" key_is "$P2"
ok no  "... and the master does not answer" gets_in 3
ok yes "... both configs are kept" trial
look; sleep 5; look
ok yes "... silent: the machine has its first key again" key_is "$P1"
ok yes "... and is in" gets_in 20
look; ok no "... and stays with it" trial
# now as it should be: the master has the pair first
cp /etc/wireguard/wg0.conf /srv/before.conf; master "$P2"; sleep 11
ok yes "both keys on the master: the first one works on" gets_in 3
# the spare control node takes over: it has both keys (it got them before the machine did), and each master starts with that
cp /etc/wireguard/wg0.conf /srv/both.conf
starts_again; ok yes "a takeover before the machine is told: its first key works" gets_in 40
arrives; systemctl stop kiwi-wg-key.timer
ok yes "the config with the new key" key_is "$P2"
ok yes "... is in" gets_in 10
sleep 3; ok yes "the master heard the new key" grep -q ' new$' /run/kiwi-next
look; ok no "the machine keeps the new key" trial
P1=$P2 p1=$p2; master; sleep 12
ok yes "the old key is out, the new one in" gets_in 5
cp /etc/wireguard/wg0.conf /srv/after.conf; cp /srv/both.conf /etc/wireguard/wg0.conf
starts_again; ok yes "a takeover when the machine is done: the spare's both keys let it in" gets_in 40
cp /srv/before.conf /etc/wireguard/wg0.conf; starts_again
ok no "... with the network's data from before the job it would be out" gets_in 10
cp /srv/after.conf /etc/wireguard/wg0.conf; starts_again; ok yes "... and in again with its own key" gets_in 40
ok yes "the config here has its private half, the one from the network has none" bash -c "grep -Eq '^PrivateKey = .{44}$' $S/kiwi/mesh/a.conf && grep -Eq '^PrivateKey = $' /srv/bundle/kiwi/mesh/a.conf"
# the machine starts again with what is on its disk
ip link delete kiwi-mesh-a; systemctl restart systemd-networkd; ok yes "after a restart of the machine's network" gets_in 20
# installed anew: it does not hold the key, and nothing is changed
cp "$S/kiwi/mesh/a.conf" /srv/was; rm /etc/kiwi-server/wireguard/*.key
ok no "a key this machine does not hold is refused" arrives 2>/dev/null
ok yes "... and nothing was changed" cmp -s /srv/was "$S/kiwi/mesh/a.conf"
[ $bad = 0 ] || tail -5 /srv/master.log
exit $bad
