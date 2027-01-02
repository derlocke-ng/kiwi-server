#!/bin/bash
# kiwi-server: this machine's place on the VPN (docs/design/one-address.md), by the kernel's WireGuard. The machine has
# one VPN address. It is on an interface per master in use (kiwi-mesh-a, kiwi-mesh-b: systemd-networkd files from the
# configs the masters issued), and the VPN subnet is routed through the first master that answers. The machines that
# report from the same site are its peers on a third interface (kiwi-mesh-site), each at the address it has in the LAN
# now; a neighbour that answers there is reached directly. A PC at home on its site's LAN is a peer there too, and is
# answered where it was heard last. The machine's own Internet stays as it is. Run before the
# stack (kn-mesh.service) and again with every apply; the watch (kn-mesh-watch.service) moves the routes.
set -euo pipefail
net=${KIWI_MESH_NETWORKD:-/etc/systemd/network}
dir=${KIWI_MESH_DIR:-/home/user/docker/kiwi/mesh}
sys=${KIWI_MESH_SYS:-/sys/class/net}
conf4=${KIWI_MESH_CONF4:-/proc/sys/net/ipv4/conf}
conf6=${KIWI_MESH_CONF6:-/proc/sys/net/ipv6/conf}
subnet="10.8.0.0/16"
# the second master's range for phones with the plain WireGuard app: that master translates it to the VPN subnet, and a
# phone that came this way is answered through it
phones=""
declare -A MASTER=([a]="10.8.0.1" [b]="") METRIC=([a]=10 [b]=20)
# the tables the VPN subnet's route is in: the machine's own
TABLES="main"
# A question is answered through the master it came through: the other one has never seen that connection, and may not
# reach who asked at all. Each packet that comes in through a master marks its connection with that master (a part of
# the connection's mark of its own); what this machine and its containers send on a marked connection looks first in
# that master's table, which holds the VPN subnet while that master answers, and the neighbours' direct routes.
declare -A WAY=([a]=151 [b]=152 [pc]=153 [out]=154) MARK=([a]=0x00a10000 [b]=0x00b10000 [pc]=0x00c10000 [out]=0x00d10000)
MARKS=0x00ff0000
# A gateway node carries the PCs that are at home (kiwi-server docs/design/pc-at-home.md): what they send into the VPN looks in table
# 154 (out), which knows the masters only, and what they send to the Internet in the LAN's table 128
CARRIES=
# The one name server of a phone on the VPN, the same on every master (kiwi-server docs/design/one-address.md). For whom this machine
# carries its own DNS server answers there (DNS_OWN, a container's address) while it does; else the question goes on to a master
DNS_AT="" DNS_OWN=""
# Where the first master answers, then each of its standby masters: address:WireGuard port:SSH port. A standby master has
# its master's WireGuard key and VPN address (kiwi-server docs/design/standby.md). Which one the tunnel goes to now is
# kept across a restart: the master may still be away then
ENDS=()
MANY=0; for _ in "${ENDS[@]}"; do MANY=$(( MANY + 1 )); done
at=${KIWI_MESH_AT:-/var/lib/kiwi-mesh/standby}
SITE=kiwi-mesh-site
# the machines and PCs at this site, and the masters that stand here (kiwi-server's machine agent keeps the file)
near=${KIWI_MESH_NEAR:-/var/lib/kiwi-server/engine/site/peers}
SITE_PORT=51830
DIRECT=1

cards() {   # the physical ones, and each VLAN, bond or bridge on one. Not: bridges for VMs and containers only, tunnels
    local x n i list=()
    for x in "$sys"/*/device; do if [ -e "$x" ]; then x=${x%/device}; list+=("${x##*/}"); fi; done
    for (( i = 0; i < ${#list[@]}; i++ )); do
        for x in "$sys/${list[i]}"/upper_*; do
            n=${x##*/upper_}
            [ -e "$x" ] && [[ " ${list[*]} " != *" $n "* ]] || continue
            case $(cat "$sys/$n/uevent" 2>/dev/null) in *DEVTYPE=vxlan*) ;; *) list+=("$n") ;; esac
        done
    done
    if [ -n "${list[*]}" ]; then printf '%s\n' "${list[@]}" | nameable | LC_ALL=C sort; fi
}
nameable() { # the names on stdin that nftables can take, in quotes; the kernel allows nearly every character
    local n
    while IFS= read -r n; do
        case $n in
            *[\"\\[:cntrl:]]*|*'*') echo "the card $n: nftables cannot take this name. Rename it, or its LAN gets into the VPN" >&2 ;;
            *) printf '%s\n' "$n" ;;
        esac
    done
}
field() {   # SECTION KEY FILE: a value of the config
    awk -v s="[$1]" -v k="$2" '/^\[/ {in_s = ($0 == s)} in_s && $1 == k {sub(/^[^=]*=[ \t]*/, ""); print; exit}' "$3"
}
address() { # this machine's one VPN address: its config's on the first master it has one from
    local x a
    for x in a b; do
        [ -s "$dir/$x.conf" ] || continue
        a=$(field Interface Address "$dir/$x.conf"); a=${a%%/*}; a=${a%%,*}
        if [[ $a =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]]; then echo "$a"; return 0; fi
    done
    return 1
}
check_of() { # VPN-ADDRESS: where a machine answers on the direct connection only (10.8.0.5: fe80::a08:5)
    local -a o; IFS=. read -r -a o <<<"$1"
    printf 'fe80::%x:%x\n' $(( o[0] * 256 + o[1] )) $(( o[2] * 256 + o[3] ))
}
inside() {  # ADDRESS SUBNET: is the IPv4 address in it
    local -a a n; local bits=${2#*/}
    IFS=. read -r -a a <<<"$1"; IFS=. read -r -a n <<<"${2%/*}"
    [[ $bits =~ ^[0-9]{1,2}$ && ${n[3]:-} =~ ^[0-9]{1,3}$ ]] && (( bits >= 1 && bits <= 32 )) || return 1
    (( ( (10#${a[0]} << 24 | 10#${a[1]} << 16 | 10#${a[2]} << 8 | 10#${a[3]}) >> (32 - bits) )
       == ( (10#${n[0]} << 24 | 10#${n[1]} << 16 | 10#${n[2]} << 8 | 10#${n[3]}) >> (32 - bits) ) ))
}
private() { [[ $1 =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] && { inside "$1" 10.0.0.0/8 || inside "$1" 172.16.0.0/12 || inside "$1" 192.168.0.0/16 || inside "$1" 100.64.0.0/10; }; }   # ADDRESS: an IPv4 one of a LAN
standby() { # which of ENDS the first master's tunnel goes to: 0, the master itself
    local i; i=$(cat "$at" 2>/dev/null) || i=0
    if [[ $i =~ ^[0-9]{1,2}$ ]] && (( 10#$i < MANY )); then echo $(( 10#$i )); else echo 0; fi
}
place() {   # LETTER: HOST:PORT its tunnel goes to: what the master's config says, or the standby master's
    local i=0; if [ "$1" = a ]; then i=$(standby); fi
    if [ "$i" = 0 ]; then field Peer Endpoint "$dir/$1.conf"; else echo "${ENDS[$i]%:*}"; fi
}
numbered() { [[ $1 =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ || $1 == \[*\] ]]; }      # HOST: an address, no name
answers_of() { # HOST: its addresses in one line, IPv4 first as before, IPv6 in the brackets WireGuard takes
    # shellcheck disable=SC2086
    timeout 8 ${KIWI_MESH_RESOLVER:-getent ahosts} "$1" 2>/dev/null | awk '
        !($1 in had) {had[$1] = 1; if ($1 ~ /:/) six = six "[" $1 "] "; else printf "%s ", $1}
        END {printf "%s", six}' || true
}
# The machine connects its tunnels itself: systemd-networkd's files name no endpoint. It would connect at boot before the
# clock is right, look a master's name up once, and know no standby master.
goes_to() { # LETTER: ADDRESS:PORT its tunnel goes to now; nothing: nowhere
    wg show "kiwi-mesh-$1" endpoints 2>/dev/null | awk -v k="$(field Peer PublicKey "$dir/$1.conf")" '$1 == k && $2 != "(none)" {print $2; exit}' || true
}
connect() { # LETTER ADDRESS:PORT. The peer is made anew there: another machine knows nothing of the session there was, and drops
    # all of it until WireGuard gives it up after 15 s; a new peer shakes hands at once. (Only the peer its config names:
    # `wg set` would make one of any other key)
    local pub allowed; pub=$(field Peer PublicKey "$dir/$1.conf")
    allowed=$(wg show "kiwi-mesh-$1" allowed-ips 2>/dev/null | awk -F '\t' -v k="$pub" '$1 == k {gsub(/ /, ",", $2); print $2; exit}')
    [ -n "$allowed" ] && [ "$allowed" != "(none)" ] || return 1
    local -a psk=(); if [ -s "$net/kiwi-mesh-$1.psk" ]; then psk=(preshared-key "$net/kiwi-mesh-$1.psk"); fi
    wg set "kiwi-mesh-$1" peer "$pub" remove \
        peer "$pub" ${psk[@]+"${psk[@]}"} endpoint "$2" allowed-ips "$allowed" persistent-keepalive 25 2>/dev/null
}
# Fedora CoreOS and uCore have no systemd-networkd: there this script makes the two interfaces itself, from the same files
netd=1; [ -x "$(command -v networkctl 2>/dev/null)" ] || netd=''
set_up() {  # INTERFACE: as its files say. systemd-networkd's part, or by hand: the interface, its key and peer, its address
    # and its routes. A peer that is connected stays connected (`wg set` leaves its endpoint alone)
    if [ -n "$netd" ]; then networkctl reconfigure "$1" >/dev/null 2>&1; return; fi
    local nd=$net/50-$1.netdev nw=$net/50-$1.network psk dst src metric table
    [ -f "$nd" ] && [ -f "$nw" ] || { ip link delete "$1" 2>/dev/null || true; return 0; }
    said() { sed -n "s/^$1=//p" "$2" | head -n 1; }
    ip link show "$1" >/dev/null 2>&1 || ip link add "$1" type wireguard || return 1
    psk=$(said PresharedKeyFile "$nd")
    wg set "$1" private-key "$(said PrivateKeyFile "$nd")" peer "$(said PublicKey "$nd")" ${psk:+preshared-key "$psk"} \
        allowed-ips "$(said AllowedIPs "$nd")" persistent-keepalive "$(said PersistentKeepalive "$nd")" || return 1
    ip addr replace "$(said Address "$nw")" dev "$1" && ip link set "$1" mtu "$(said MTUBytes "$nw")" up || return 1
    while read -r dst src metric table; do
        [ "$metric" != - ] || metric=0
        [ "$table" != - ] || table=main
        if [ "$src" = - ]; then ip route replace "$dst" dev "$1" proto static metric "$metric" table "$table"
        else ip route replace "$dst" dev "$1" proto static src "$src" metric "$metric" table "$table"; fi || return 1
    done < <(awk 'function out() { if (d != "") print d, s, m, t }
        /^\[/ { out(); d = ""; s = m = t = "-"; r = ($0 == "[Route]"); next }
        r && /^Destination=/ { d = substr($0, 13) } r && /^PreferredSource=/ { s = substr($0, 17) }
        r && /^Metric=/ { m = substr($0, 8) } r && /^Table=/ { t = substr($0, 7) } END { out() }' "$nw")
}
loose() {   # INTERFACE: what comes from an address the machine reaches another way is let in. A neighbour's packet may
    # come through a master while this machine reaches it directly, and one address is reached through either master
    { echo 2 > "$conf4/$1/rp_filter"; } 2>/dev/null || true
}
pc_rule() {     # (the ones from before)
    local x; for x in 153 154 155; do for _ in 1 2 3 4 5 6 7 8; do ip rule del pref "$x" 2>/dev/null || break; done; done
}
pc_clean() {    # the PCs' rules, sets and routes. A watch may have died before its own end, or the machine is no gateway any more
    nft delete table inet kiwi_mesh_pc 2>/dev/null || true
    nft flush set inet kiwi_mesh pcs 2>/dev/null || true
    nft flush set inet kiwi_mesh back 2>/dev/null || true
    iptables -w 5 -t mangle -D PREROUTING -i "$SITE" -j KIWI_HOME 2>/dev/null || true
    iptables -w 5 -t mangle -F KIWI_HOME 2>/dev/null || true
    iptables -w 5 -t mangle -X KIWI_HOME 2>/dev/null || true
    pc_rule
    ip route flush table "${WAY[pc]}" 2>/dev/null || true
}
site_off() {    # kiwi-mesh-site goes. 1: it is still there, or that cannot be told. Closed then: no peer on it, and no way through it
    local x
    ip link delete "$SITE" 2>/dev/null || true
    if [ -e "$sys/lo" ] && [ ! -e "$sys/$SITE" ]; then return 0; fi
    while read -r x; do wg set "$SITE" peer "$x" remove 2>/dev/null || true; done < <(wg show "$SITE" peers 2>/dev/null)
    for x in $TABLES "${WAY[@]}"; do ip route flush table "$x" dev "$SITE" 2>/dev/null || true; done
    echo "mesh: $SITE could not be taken away: no peer on it any more, and the rules for the PCs at home stay"
    return 1
}
# `clean`: kn-mesh-watch.service's stop. A watch begins with it too. The PCs' rules go after the interface they stand at, never before
stuck=''                        # 1: the interface did not go, and its rules are there
if [ "${1:-}" = clean ] || [ "${1:-}" = watch ]; then
    if site_off; then pc_clean; else stuck=1; fi
    [ "$1" != clean ] || exit "${stuck:-0}"
fi
if [ "${1:-}" = watch ]; then
    # kn-mesh-watch.service. Every second a packet to each master and to each neighbour:
    # - A master that did not answer twice loses the VPN subnet's route while the other one answers, and has it back
    #   after three answers. An open connection goes on through the other master.
    # - A neighbour is asked at its check address, which exists on the direct connection only, with a packet as big as
    #   the tunnel carries (a small one passes a LAN stretch that drops the big ones of a transfer). One that answers
    #   is reached directly; after two misses through a master again. Asked at its VPN address, it would answer through
    #   a master once both sides gave the direct connection up, and that connection never came back.
    # - WireGuard shakes hands anew when what it sent gets no answer within 15 s; keepalives alone do not count. A
    #   master whose VPN server started again knows no session and, for a machine behind a NAT, no address: without
    #   these packets it waits for the machine's next key renewal (up to 2 minutes, lab 7 Dec 2026).
    # Every ten seconds:
    # - An interface that should be there and is not (gone, down, without its address) is set up again after three looks:
    #   nobody reaches a machine whose VPN is down to do that (a drill, 19 Dec 2026). Off on purpose: stop this service first
    # - While a master is about to stop (it says so, kiwi-stack 0.9.85) or does not answer, what this machine and its
    #   containers ask of that master's DNS server goes to the other one's. systemd-resolved waited 5 s for it before it asked
    #   the other, and a container's every lookup took 3.4 s for as long as the master was away (22 Dec 2026)
    # And where the masters are:
    # - A tunnel that goes nowhere is connected within a second (systemd-networkd started again forgets where).
    # - A master that is named is looked up every minute, and every five seconds while it does not answer. Only then
    #   does the tunnel try the other addresses of its name.
    # - The first master away for three minutes: its tunnel goes to the next of its standby masters, and back once the
    #   master's machine has answered for ten minutes. A return that fails doubles the wait for the next one, up to
    #   a quarter of an hour, until the master has answered for that long.
    # - A master that stands at this site (kiwi-server docs/design/master-at-home.md) is dialled at its LAN address: many
    #   routers do not send their own public address back into the LAN. After two misses there, its public endpoint again,
    #   and the LAN address is tried anew after a minute, then after twice as long each time, up to a quarter of an hour,
    #   until it has answered there for that long. A try that gets no answer is no miss of the master: the VPN's route stays.
    # When this service ends, however it ends, kiwi-mesh-site goes (its unit's ExecStopPost too): never a direct route
    # that nobody checks.
    names=${KIWI_MESH_NAMES:-/etc/systemd/resolved.conf.d/92-kiwi-names.conf}
    state=${KIWI_MESH_STATE:-/run/kiwi-mesh/site}
    every=${KIWI_MESH_EVERY:-10}      # the looks between two slow ones
    q=$(mktemp); out=''; silent=''
    looks=$(mktemp -d)              # what the lookups in the background found (a name may take longer than a second)
    # in seconds: the first master away for so long, back for so long, the longest wait, and how long until it is as new
    DOWN=${KIWI_MESH_DOWN:-180} BACK=${KIWI_MESH_BACK:-600} BACK_MOST=900 STEADY=${KIWI_MESH_STEADY:-900} PROBE=${KIWI_MESH_PROBE:-30}

    asks() {        # ADDRESS NAME: how many answers its DNS server has for NAME; nothing said: it did not reply.
        # Over TCP: the redirect below takes UDP only, so this always asks the master itself
        local t='\113\127\001\000\000\001\000\000\000\000\000\000' l n=17
        for l in ${2//./ }; do t+=$(printf '\\%03o' "${#l}")$l; n=$((n + ${#l} + 1)); done
        # shellcheck disable=SC2059
        printf "$(printf '\\%03o\\%03o' $((n / 256)) $((n % 256)))$t"'\000\000\001\000\001' > "$q"
        # shellcheck disable=SC2016
        timeout 3 bash -c 'exec 6<>"/dev/tcp/$1/$2" && cat "$3" >&6 && head -c 10 <&6' _ "$1" "${KIWI_MESH_DNS_PORT:-53}" "$q" \
            2>/dev/null | od -An -tu1 | awk 'NF >= 10 {print $9 * 256 + $10}' || true
    }
    # A question by DNS stays in Pi-hole's log for 91 days (48 MB for each machine at one every 10 s): a master is asked only
    # when it did not answer the ping (it does not while it is about to stop, kiwi-stack 0.9.86) or its DNS port is closed
    well() {        # ADDRESS
        # shellcheck disable=SC2016
        case $pinged in *" $1 "*) timeout 2 bash -c 'exec 6<>"/dev/tcp/$1/$2"' _ "$1" "${KIWI_MESH_DNS_PORT:-53}" 2>/dev/null ;; *) return 1 ;; esac
    }
    names_back() { nft delete table ip kiwi_mesh_dns 2>/dev/null || true; out=''; }
    names_aside() { # MASTER...: the one that is about to stop, or did not answer twice, while another one answers
        local dom m o n why quiet=''
        dom=$(awk -F '=~' '$1 == "Domains" {print $2; exit}' "$names" 2>/dev/null || true)
        if [ -n "$out" ]; then
            case " $* " in *" $out "*) [ -z "$dom" ] || well "$out" || return 0 ;; esac
            echo "mesh: the DNS server $out answers again"; names_back; return 0
        fi
        [ -n "$dom" ] && command -v nft >/dev/null || return 0
        for m in "$@"; do
            well "$m" && continue
            n=$(asks "$m" "_kiwi-leaving.$dom"); why="stops in a moment"
            if [ -z "$n" ]; then
                quiet="$quiet $m "; why="does not answer"
                case $silent in *" $m "*) ;; *) continue ;; esac
            elif [ "$n" = 0 ]; then continue; fi
            for o in "$@"; do
                [ "$o" != "$m" ] && well "$o" || continue
                nft -f - <<N || return 0
table ip kiwi_mesh_dns {
    chain out { type nat hook output priority -110; ip daddr $m udp dport 53 dnat to $o; }
    chain pre { type nat hook prerouting priority -110; ip daddr $m udp dport 53 dnat to $o; }
    chain post { type nat hook postrouting priority 90; ct original ip daddr $m udp dport 53 ip daddr $o masquerade; }
}
N
                out=$m; echo "mesh: the DNS server $m $why: names are asked at $o until it is back"
                return 0
            done
        done
        silent=$quiet
    }
    own=$(address) || own=''
    # how long an answer may take: 0.7 s where this ping takes parts of a second, so that two misses are found within 3 s
    wait_for=1; if ping -c 1 -W 0.7 127.0.0.1 >/dev/null 2>&1; then wait_for=0.7; fi
    # ---- the VPN subnet's route: through each master that answers, the first one first -----------------------------------
    declare -A away=([a]=0 [b]=0) miss=([a]=0 [b]=0) good=([a]=3 [b]=3) up=([a]=1 [b]=1) routed=([a]=on [b]=on) since=([a]=0 [b]=0)
    # - The first master's tunnel at its standby master while the second one answers: the subnet stays with the second.
    #   Every machine is there, and at the standby master only those that lost the first one too. (A machine that lost only
    #   its own way to the first master would reach nobody through the standby.)
    route_to() {    # LETTER on|off|aside: in the machine's tables, and in the master's own (what came through it is answered
        # there). aside: in its own only
        local t
        for t in $TABLES ${CARRIES:+${WAY[out]}} ${WAY[$1]}; do
            if [ "$2" = off ] || { [ "$2" = aside ] && [ "$t" != "${WAY[$1]}" ]; }; then ip route del table "$t" "$subnet" dev "kiwi-mesh-$1" 2>/dev/null || true
            elif [ "$t" = 128 ] || [ "$t" = "${WAY[out]}" ]; then ip route replace table "$t" "$subnet" dev "kiwi-mesh-$1" proto static metric "${METRIC[$1]}" 2>/dev/null || true
            else ip route replace table "$t" "$subnet" dev "kiwi-mesh-$1" proto static src "$own" metric "${METRIC[$1]}" 2>/dev/null || true; fi
        done
    }
    # A master that this machine does not reach is asked for at its own address through the other one, which sends it on over
    # the link between the two (vpn-server's masters.sh). The packet a second still goes into the master's own tunnel
    declare -A by=([a]=a [b]=b)
    one_way() {     # TABLE ADDRESS LETTER [src ADDRESS]: through that tunnel and not the other. systemd-networkd puts a route of
        # its own behind one that is there (it adds, it does not replace) when it sets an interface up again. The kernel then
        # refuses to replace the first with what the second is already, and everything went the first one's way for good:
        # the second master through the first one, 50 ms instead of 0.5, its pages closed (kiwi2, 24 Dec 2026)
        local t=$1 to=$2 x=$3 o=a; shift 3; if [ "$x" = a ]; then o=b; fi
        ip route replace table "$t" "$to" dev "kiwi-mesh-$x" proto static "$@" 2>/dev/null && return
        ip route del table "$t" "$to" dev "kiwi-mesh-$o" 2>/dev/null || true
        ip route replace table "$t" "$to" dev "kiwi-mesh-$x" proto static "$@" 2>/dev/null
    }
    master_by() {   # LETTER LETTER: the first one's own address goes through the second one's tunnel
        if one_way main "${MASTER[$1]}/32" "$2" src "$own"; then by[$1]=$2; fi
        [ -z "$CARRIES" ] || one_way "${WAY[out]}" "${MASTER[$1]}/32" "$2" || true
    }
    # ---- where the masters are -----------------------------------------------------------------------------------------
    # A finding lies in its file of $looks until it is read; an empty file is none
    found() { local f=$looks/$1; [ -s "$f" ] || return 1; cat "$f"; : > "$f"; }          # NAME: what was found, once
    finds() { local f=$looks/$1; { printf '%s\n' "$2" > "$f.new"; } 2>/dev/null && mv -f "$f.new" "$f" || true; }      # NAME TEXT (the watch may have ended)
    declare -A known=([a]='' [b]='') looking=([a]='' [b]='') nowhere=([a]=0 [b]=0) tried=([a]='' [b]='') turn=([a]=-1000 [b]=-1000)
    look_up() {     # LETTER: its master's name in the background; one at a time
        local host; host=$(place "$1"); host=${host%:*}
        if [ -z "$host" ] || numbered "$host"; then return 0; fi
        if [ -n "${looking[$1]}" ] && kill -0 "${looking[$1]}" 2>/dev/null; then return 0; fi
        finds "$1" "$host $(answers_of "$host")" &
        looking[$1]=$!
    }
    follow() {      # LETTER: its tunnel goes where its master is
        local to host port now ip ips got round next
        local -a choices
        command -v wg >/dev/null 2>&1 || return 0
        to=$(place "$1"); host=${to%:*}; port=${to##*:}; now=$(goes_to "$1")
        [ -n "$to" ] || return 0
        if [ -n "${lan_at[$1]}" ]; then lan_kept "$1" "$now" "$host"; return 0; fi
        # (left at the LAN address, with no address of the public endpoint to go to yet: as nowhere)
        if [ -n "$now" ] && [ "$now" = "${lan_left[$1]}" ]; then now=''; fi
        if numbered "$host"; then
            if [ -z "$now" ] && connect "$1" "$to"; then lan_left[$1]=''; echo "mesh: kiwi-mesh-$1 went nowhere: connected to $to"; fi
            return 0
        fi
        if [ -z "$now" ]; then      # nowhere: the address it had, until the name is looked up
            if [ -n "${known[$1]}" ] && connect "$1" "${known[$1]}:$port"; then lan_left[$1]=''; fi
            if (( nowhere[$1] % 5 == 0 )); then look_up "$1"; fi
            nowhere[$1]=$(( ${nowhere[$1]} + 1 ))
        else nowhere[$1]=0; fi
        got=$(found "$1") || return 0
        read -r to ips <<<"$got" || true
        [ "$to" = "$host" ] && [ -n "$ips" ] || return 0        # (looked up before the tunnel moved; no answer: as it was)
        ip=${now%:*}
        if [ -n "$ip" ] && [ "${miss[$1]}" -lt 5 ]; then
            if [[ " $ips " == *" $ip "* ]]; then known[$1]=$ip; return 0; fi
            # WireGuard may follow an answer from another address (a NAT), or DNS give only some of the answers.
            if [ -n "${known[$1]}" ] && [[ " $ips " == *" ${known[$1]} "* ]]; then return 0; fi
            if [ -n "${MASTER[$1]}" ] && command -v ping >/dev/null && { [ "$1" != a ] || [ "$ip" != "$left" ]; }; then return 0; fi
        fi
        # A name may give its addresses in another order each time. Each has its turn, IPv4 first, and 15 seconds to answer.
        # After the last one it begins again: a master that was only restarted answers where it was asked before.
        if [ -n "$ip" ] && (( tick - turn[$1] < ${KIWI_MESH_TURN:-15} )); then return 0; fi
        if [ -n "$ip" ] && [[ " ${tried[$1]} " != *" $ip "* ]]; then tried[$1]+=" $ip"; fi
        read -r -a choices <<<"$ips"
        for round in 1 2; do
            for next in "${choices[@]}"; do
                [[ " ${tried[$1]} " != *" $next "* ]] || continue
                if connect "$1" "$next:$port"; then
                    known[$1]=$next; lan_left[$1]=''; turn[$1]=$tick
                    echo "mesh: the master $host is asked at $next${now:+, not at $ip any more}"
                    return 0
                fi
            done
            tried[$1]=" $ip"
        done
    }
    # ---- a master at this site, at its LAN address -------------------------------------------------------------------
    # The file's lines `@master VPN-ADDRESS LAN-ADDRESS:PORT` (kiwi-server's near.py, masters_here): the control node names a master
    # in use there for the machines that report from its site, by the two reports and never by an address. Read with direct
    # connections off too; not after PC_LIFE without the control node saying them (as a PC's line), nor without ping (an answer
    # there could not be told). lan_end: where it is dialled in the LAN; lan_at: the tunnel goes there now; lan_try: no answer
    # there yet; lan_left: the LAN address it was left at while the public one was not known. Times in looks (a second each).
    # A try never costs the tunnel that works: the address it went to before is kept ($kept_at.LETTER, also for a watch that starts
    # again in the middle of one, and for the gateway's way out to it) and taken again once the LAN address is silent twice.
    # A tunnel that works at a LAN address stays there while the master answers there, also once the file names it no more
    LAN_WAIT=${KIWI_MESH_LAN_WAIT:-60}
    kept_at=${state%/*}/public
    declare -A lan_end=([a]='' [b]='') lan_at=([a]='' [b]='') lan_try=([a]='' [b]='') lan_left=([a]='' [b]='') lan_miss=([a]=0 [b]=0) \
        lan_next=([a]=0 [b]=0) lan_since=([a]=0 [b]=0) lan_wait=([a]=$LAN_WAIT [b]=$LAN_WAIT)
    lan_sum=''
    octets='^((25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])$'
    lan_ends() {    # the file as it is now
        local kind vpn end rest x ip sum first='' old='' pings=1
        local -A got=([a]='' [b]='')
        sum=none; if [ -r "$near" ]; then sum=$(sha256sum < "$near") || sum=none; fi
        if [ "$sum" != none ] && (( EPOCHSECONDS - $(stat -c %Y "$near" 2>/dev/null || echo 0) > PC_LIFE )); then old=1; fi
        command -v ping >/dev/null 2>&1 || pings=''
        [ "$sum $old $pings" != "$lan_sum" ] || return 0
        [ -n "$lan_sum" ] || first=1
        lan_sum="$sum $old $pings"
        if [ -z "$pings" ] && [ "$sum" != none ] && grep -q '^@master ' "$near" 2>/dev/null; then
            echo "mesh: no ping on this machine: a master at this site is dialled at its public endpoint (an answer in the LAN cannot be told)"
        fi
        while read -r kind vpn end rest; do
            [ "$kind" = @master ] || continue
            ip=${end%:*}; x=${end##*:}
            if [ -n "$rest" ] || [ "$ip" = "$end" ] || ! [[ $ip =~ $octets && $x =~ ^[0-9]{1,5}$ ]] || (( 10#$x < 1 || 10#$x > 65535 )) \
                    || ! private "$ip" \
                    || inside "$ip" "$subnet" || { [ -n "$phones" ] && inside "$ip" "$phones"; }; then
                echo "mesh: a line of $near is no master's LAN address: left out (${vpn:0:40})"; continue
            fi
            for x in a b; do if [ -n "${MASTER[$x]}" ] && [ "$vpn" = "${MASTER[$x]}" ]; then got[$x]=$end; fi; done
        done < <([ "$sum" = none ] || [ -n "$old" ] || [ -z "$pings" ] || cat "$near")
        for x in a b; do
            [ "${got[$x]}" != "${lan_end[$x]}" ] || continue
            if [ -n "${got[$x]}" ]; then echo "mesh: the master ${MASTER[$x]} stands at this site: dialled at ${got[$x]} while it answers there"
            elif [ -n "${lan_at[$x]}" ] && [ -z "${lan_try[$x]}" ]; then
                echo "mesh: the master ${MASTER[$x]} is not named at this site any more: its tunnel stays at ${lan_at[$x]} while it answers there"
            elif [ -n "${lan_end[$x]}" ]; then echo "mesh: the master ${MASTER[$x]} is not named at this site any more: dialled at its public endpoint"; fi
            # (a try ends; a tunnel that works stays, unless the master is named at another LAN address)
            if [ -n "${lan_at[$x]}" ] && { [ -n "${lan_try[$x]}" ] || { [ -n "${got[$x]}" ] && [ "${got[$x]}" != "${lan_at[$x]}" ]; }; }; then
                lan_back "$x"
            fi
            lan_end[$x]=${got[$x]}; lan_next[$x]=0; lan_wait[$x]=$LAN_WAIT
            # (a watch before this one left the tunnel there: it counts once the master answers)
            if [ -n "${got[$x]}" ] && [ -s "$dir/$x.conf" ] && [ "$(goes_to "$x")" = "${got[$x]}" ]; then lan_at[$x]=${got[$x]}; lan_try[$x]=1; lan_miss[$x]=0; fi
        done
        # (... at a LAN address the file does not name: as a try, which stays while the master answers there. WireGuard
        # follows a master that answers from another address, a LAN address too. Without ping: to the public endpoint)
        for x in a b; do
            [ -n "$first" ] && [ -z "${got[$x]}" ] && [ -s "$dir/$x.conf" ] || continue
            ip=$(goes_to "$x"); end=$(public "$x")
            if [ -n "$ip" ] && [ "$ip" != "$end" ] && { [ "$x" != a ] || [ "$placed" = 0 ]; } && private "${ip%:*}"; then
                if [ -n "$pings" ]; then lan_at[$x]=$ip; lan_try[$x]=1; lan_miss[$x]=0; else lan_left[$x]=$ip; fi
            fi
        done
    }
    lan_from() {    # LETTER: the address the tunnel went to before its try at the LAN address, if it is one of the Internet
        local to; to=$(head -n 1 "$kept_at.$1" 2>/dev/null) || return 0
        if numbered "${to%:*}" && [[ ${to##*:} =~ ^[0-9]{1,5}$ ]] && ! private "${to%:*}"; then echo "$to"; fi
    }
    public() {      # LETTER: ADDRESS:PORT of its public endpoint as known now; nothing: its name was not looked up yet, and no
        # try at the LAN address kept where the tunnel was
        local to; to=$(place "$1")
        if numbered "${to%:*}"; then echo "$to"; elif [ -n "${known[$1]}" ]; then echo "${known[$1]}:${to##*:}"; else lan_from "$1"; fi
    }
    lan_back() {    # LETTER [WHY]: to its public endpoint. The LAN address is tried again after LAN_WAIT, twice as long after each
        # return, up to BACK_MOST; as new once it had answered there for STEADY
        local x=$1 to
        if [ -z "${lan_try[$x]}" ] && (( tick - lan_since[$x] >= STEADY )); then lan_wait[$x]=$LAN_WAIT; fi
        lan_left[$x]=${lan_at[$x]}; lan_at[$x]=''; lan_try[$x]=''; lan_miss[$x]=0
        lan_next[$x]=$(( tick + lan_wait[$x] ))
        to=$(public "$x")
        if [ -n "$to" ] && connect "$x" "$to"; then lan_left[$x]=''; rm -f "$kept_at.$x"; else to=''; look_up "$x"; fi
        [ -z "${2:-}" ] || echo "mesh: the master ${MASTER[$x]} $2: dialled at ${to:-its public endpoint} again, the LAN address in ${lan_wait[$x]} s"
        lan_wait[$x]=$(( lan_wait[$x] * 2 > BACK_MOST ? BACK_MOST : lan_wait[$x] * 2 ))
    }
    lan_kept() {    # LETTER NOW HOST: the tunnel at the LAN address stays there, connected again when it went nowhere; what its
        # master's name says is kept for the way back. Moved elsewhere meanwhile: it is not there any more
        local got to ips
        if [ -z "$2" ]; then
            if connect "$1" "${lan_at[$1]}"; then echo "mesh: kiwi-mesh-$1 went nowhere: connected to ${lan_at[$1]}"; fi
        elif [ "$2" != "${lan_at[$1]}" ]; then
            # (to an address of the Internet: an apply that made the interface anew, and the LAN address is tried again at once.
            # WireGuard that follows the master's packets: as a return)
            lan_at[$1]=''; lan_try[$1]=''; lan_next[$1]=$(( tick + lan_wait[$1] )); if ! private "${2%:*}"; then lan_next[$1]=$tick; fi
            return 0
        fi
        got=$(found "$1") || return 0
        read -r to ips <<<"$got" || true
        if [ "$to" = "$3" ] && [ -n "$ips" ] && { [ -z "${known[$1]}" ] || [[ " $ips " != *" ${known[$1]} "* ]]; }; then known[$1]=${ips%% *}; fi
    }
    lan_switch() {  # every second: a master with a LAN address is dialled there once its wait is over, where the tunnel went
        # before kept first. Not the first master's tunnel while it goes to a standby master: that one does not stand here
        local x now
        command -v wg >/dev/null 2>&1 || return 0
        for x in a b; do
            [ -n "${lan_end[$x]}" ] && [ -z "${lan_at[$x]}" ] && [ -e "$sys/kiwi-mesh-$x" ] && (( tick >= lan_next[$x] )) || continue
            [ "$x" != a ] || [ "$placed" = 0 ] || continue
            now=$(goes_to "$x")
            if [ -n "$now" ] && numbered "${now%:*}" && ! private "${now%:*}"; then
                { mkdir -p "${kept_at%/*}" && echo "$now" > "$kept_at.$x.new" && mv -f "$kept_at.$x.new" "$kept_at.$x"; } 2>/dev/null || true
            fi
            if connect "$x" "${lan_end[$x]}"; then lan_at[$x]=${lan_end[$x]}; lan_try[$x]=1; lan_miss[$x]=0
            else lan_next[$x]=$(( tick + lan_wait[$x] )); fi
        done
    }
    # ---- the first master and its standby masters ----------------------------------------------------------------------
    placed=$(standby); down=0; back=0; wait_back=$BACK; returned=0; steady=0; met=1; probing=''
    # The first master and its standby masters have one WireGuard key. One that this machine left still has a session with it
    # and shakes hands anew while something is left to send; WireGuard then follows that one, and the tunnel is where nobody
    # chose it to be. So what comes to this tunnel from the others is dropped: ENDS' addresses, and the one it left.
    left=''; shut=none
    shut_out() {
        local i ip port now='' rules=''
        [ "$MANY" -ge 2 ] && command -v nft >/dev/null 2>&1 || return 0
        port=$(wg show kiwi-mesh-a listen-port 2>/dev/null) || port=''
        [[ $port =~ ^[1-9][0-9]*$ ]] || return 0
        now=$(goes_to a); now=${now%:*}; ip=$(place a); if numbered "${ip%:*}"; then now=${ip%:*}; elif [ -n "${known[a]}" ]; then now=${known[a]}; fi
        for (( i = 0; i <= MANY; i++ )); do
            if [ "$i" = "$MANY" ]; then ip=$left; elif [ "$i" = "$placed" ]; then continue; else ip=${ENDS[$i]%:*}; ip=${ip%:*}; fi
            [ -n "$ip" ] && [ "$ip" != "$now" ] && numbered "$ip" || continue
            case $ip in \[*) rules+="ip6 saddr ${ip//[\[\]]/} udp dport $port drop;" ;; *) rules+="ip saddr $ip udp dport $port drop;" ;; esac
        done
        [ "$rules" != "$shut" ] || return 0
        nft -f - <<N 2>/dev/null || return 0
table inet kiwi_mesh_left
delete table inet kiwi_mesh_left
table inet kiwi_mesh_left {
    chain in { type filter hook input priority raw; policy accept; $rules }
}
N
        shut=$rules
    }
    machine_answers() { # HOST SSH-PORT: its sshd greets
        local ip=$1; if ! numbered "$ip"; then ip=$(answers_of "$ip"); ip=${ip%% *}; fi
        [ -n "$ip" ] || return 1
        ip=${ip#\[}; ip=${ip%\]}           # ([2001:db8::1]: /dev/tcp takes the address without its brackets)
        # shellcheck disable=SC2016
        timeout 5 bash -c 'exec 3<>"/dev/tcp/$1/$2" && head -c 4 <&3' _ "$ip" "$2" 2>/dev/null | grep '^SSH-' >/dev/null
    }
    move_to() {     # INDEX in ENDS
        local to
        mkdir -p "${at%/*}" && echo "$1" > "$at.new" && mv -f "$at.new" "$at" || return 0
        # (another machine: it counts once it has answered three times, until then the VPN goes through the second master)
        left=$(goes_to a); left=${left%:*}
        placed=$1; to=$(place a); known[a]=''; tried[a]=''; down=0; back=0; good[a]=0; lan_at[a]=''; lan_try[a]=''; lan_left[a]=''; shut_out
        if [ "${up[a]}" = 1 ]; then up[a]=0; since[a]=$EPOCHSECONDS; fi
        echo "mesh: the first master's tunnel goes to $to now"
        if numbered "${to%:*}"; then connect a "$to" || true; else looking[a]=''; look_up a; fi
    }
    standbys() {    # every second
        local i got first=${ENDS[0]:-}
        local addr=${first%:*}; addr=${addr%:*}     # (the first master's address: 192.0.2.7 or [2001:db8::1], before its two ports)
        [ "$MANY" -ge 2 ] && [ -e "$sys/kiwi-mesh-a" ] && command -v wg >/dev/null 2>&1 || return 0
        i=$(standby); shut_out
        if [ "${miss[a]}" = 0 ]; then
            down=0; steady=$(( steady + 1 ))
            if [ "$i" = 0 ] && [ "$steady" -ge "$STEADY" ]; then wait_back=$BACK; returned=0; fi
        else down=$(( down + 1 )); steady=0; fi
        if [ "${up[a]}" = 1 ]; then met=1; fi
        # (back at the master, and its VPN has not come up: the standby master had answered, so not the whole time again)
        if [ "$down" -ge "$DOWN" ] || { [ "$returned" = 1 ] && [ "$met" = 0 ] && [ "$down" -ge $(( DOWN / 6 )) ]; }; then
            echo "mesh: no answer from ${MASTER[a]} through ${ENDS[$i]%:*} for $down s"
            if [ "$i" = 0 ] && [ "$returned" = 1 ] && [ "$wait_back" -lt "$BACK_MOST" ]; then
                wait_back=$(( wait_back * 2 > BACK_MOST ? BACK_MOST : wait_back * 2 ))      # back too soon: its machine answered, its VPN did not
                echo "mesh: the next return to the master waits $(( wait_back / 60 )) minutes"
            fi
            returned=0
            move_to $(( (i + 1) % MANY ))
        elif [ "$i" != 0 ]; then
            if got=$(found ssh); then
                if [ "$got" = 1 ]; then back=$(( back + PROBE )); else back=0; fi
            fi
            if [ "$back" -ge "$wait_back" ]; then
                echo "mesh: the master's machine ($addr) has answered for $wait_back s: back to it"
                move_to 0; returned=1; steady=0; met=0
            elif (( tick % PROBE == 0 )) && ! { [ -n "$probing" ] && kill -0 "$probing" 2>/dev/null; }; then
                { if machine_answers "$addr" "${first##*:}"; then finds ssh 1; else finds ssh 0; fi; } &
                probing=$!
            fi
        fi
    }
    # ---- the neighbours (kiwi-server's machine agent keeps the file; the control node signs what is in it) ---------------
    # A line: NAME PUBLIC-KEY PRE-SHARED-KEY VPN-ADDRESS LAN-ADDRESS:PORT. The peers of kiwi-mesh-site are exactly these,
    # each for its one address in the VPN subnet and nothing else. A wrong LAN address does no harm: WireGuard answers
    # nobody without the key.
    # A PC at home has `-` as its LAN address: it connects to this machine, never the other way. Which way it takes is the
    # PC's choice, and WireGuard there drops what comes the other way, so it is answered where it was heard last
    # (pc_table): on kiwi-mesh-site after a packet from there, through a master after one from there, or when nothing of it
    # came to kiwi-mesh-site for a minute (it says something every 25 s while it is there). But a connection it opened to
    # this machine's address in the second master's range, before it came, stays with that master: only there is its answer
    # given that address again (a PC reaches the second master's range alone through it). Its line counts for an hour
    # after the control node last said it (the machine's agent touches the file): a PC that was removed is out by then,
    # also while the control node cannot be reached.
    # On a gateway node every PC of the network is a peer, and its line goes on: `full` or `split`, and the nodes at this site that take
    # the PC's address from here (`-`: none). Such a node has the gateway node's line with the PCs' addresses at its end (n_from). The
    # lines `-A ...` say what the PCs' groups may reach: the masters' own rules (home_rules). Without them no PC is carried.
    declare -A n_line=() n_pub=() n_vpn=() n_miss=() n_direct=() n_pc=() n_rx=() n_heard=() n_from=() n_full=() n_lan=()
    PC_LIFE=${KIWI_MESH_PC_LIFE:-3600} PC_QUIET=${KIWI_MESH_PC_QUIET:-60}
    key_re='^[A-Za-z0-9+/]{43}=$'; near_sum=''; pc_on=''
    site_down() {   # 1: it is still there: closed, the PCs' rules stay, and every slow look tries again
        rm -f "$state"
        n_line=(); n_pub=(); n_vpn=(); n_miss=(); n_direct=(); n_pc=(); n_rx=(); n_heard=(); n_from=(); n_full=(); n_lan=()
        site_off || { stuck=1; return 1; }
        if [ -n "$stuck" ]; then pc_on=1; stuck=''; fi      # (rules of a watch before this one too)
        pc_none
    }
    home_rules() {  # what the PCs' groups may reach, from the file's lines `-A ...` (kiwi-server took them from the master's own
        # groups.rules): in a chain of its own, before this machine's address is given to a container. 1: not set, no PC then
        local rules
        rules=$(sed -n 's/^-A /-A KIWI_HOME /p' "$near" 2>/dev/null) || return 1
        [ -n "$rules" ] && ! grep -qvE '^-A KIWI_HOME( [A-Za-z0-9./:,!_-]+)+$' <<<"$rules" || return 1
        # (every group asks the network's names, as at a master: before a narrow group's rules, which close the rest of the VPN)
        [ -z "$DNS_AT" ] || rules=$(printf -- '-A KIWI_HOME -d %s -p %s --dport 53 -j RETURN\n' "$DNS_AT" udp "$DNS_AT" tcp)$'\n'$rules
        if [ "$rules" = "$home_had" ] && iptables -t mangle -C PREROUTING -i "$SITE" -j KIWI_HOME 2>/dev/null; then return 0; fi
        home_had=''
        iptables-restore -w 5 --noflush 2>/dev/null <<<"$(printf '*mangle\n:KIWI_HOME - [0:0]\n%s\nCOMMIT' "$rules")" || return 1
        iptables -w 5 -t mangle -C PREROUTING -i "$SITE" -j KIWI_HOME 2>/dev/null || iptables -w 5 -t mangle -I PREROUTING 1 -i "$SITE" -j KIWI_HOME 2>/dev/null || return 1
        home_had=$rules
    }
    home_had='' again='' unmade=''  # again: they were not set, or a PC is no peer (unmade: said once), and are tried again at the next slow look
    gate_set() {    # SET ELEMENTS: whom the rule below lets through this machine (kiwi_mesh, the main run's table)
        nft -f - 2>/dev/null <<<"flush set inet kiwi_mesh $1
$( [ -z "$2" ] || echo "add element inet kiwi_mesh $1 { $2 }")"
    }
    pc_sets() {     # the sets of now, all at once: the PCs, those that come from a gateway node, the pairs of PC and node, full tunnels
        local x y all='' from='' lan='' full='' answers=''
        for x in "${!n_pc[@]}"; do
            all+="${n_vpn[$x]}, "
            [ "${n_full[$x]:-}" != full ] || full+="${n_vpn[$x]}, "
            for y in ${n_lan[$x]//,/ }; do lan+="${n_vpn[$x]} . $y, "; answers+="$y . ${n_vpn[$x]}, "; done
        done
        for x in "${!n_from[@]}"; do for y in ${n_from[$x]//,/ }; do from+="$y, "; done; done
        if [ "$all|$from|$lan|$full" = "$pc_said" ]; then return 0; fi
        nft -f - 2>/dev/null <<N || return 1
flush set inet kiwi_mesh_pc pcs
flush set inet kiwi_mesh_pc from
flush set inet kiwi_mesh_pc lan
flush set inet kiwi_mesh_pc full
$( [ -z "$all" ] || echo "add element inet kiwi_mesh_pc pcs { ${all%, } }"
   [ -z "$from" ] || echo "add element inet kiwi_mesh_pc from { ${from%, } }"
   [ -z "$lan" ] || echo "add element inet kiwi_mesh_pc lan { ${lan%, } }"
   [ -z "$full" ] || echo "add element inet kiwi_mesh_pc full { ${full%, } }" )
N
        if [ -n "$CARRIES" ]; then gate_set pcs "${all%, }" && gate_set back "${answers%, }" || return 1; fi
        pc_said="$all|$from|$lan|$full"
    }
    pc_said=none dns_said=none
    dns_here() {    # is this machine's own DNS server there for whom it carries? Its TCP port says so, and nothing is asked that it would log
        local x=''
        [ -n "$pc_on" ] && [ -n "$DNS_AT" ] && [ -n "$DNS_OWN" ] || return 0
        # shellcheck disable=SC2016
        if timeout 1 bash -c 'exec 6<>"/dev/tcp/$1/$2"' _ "$DNS_OWN" "${KIWI_MESH_DNS_PORT:-53}" 2>/dev/null; then x=$DNS_AT; fi
        [ "$x" != "$dns_said" ] || return 0
        nft -f - 2>/dev/null <<<"flush set inet kiwi_mesh_pc dns
$( [ -z "$x" ] || echo "add element inet kiwi_mesh_pc dns { $x }")" || return 0
        case $dns_said-$x in none-|*-"$DNS_AT") ;; *) echo "mesh: the DNS server here does not answer: a phone at home asks a master's" ;; esac
        dns_said=$x
    }
    declare -A n_left=()            # the keys of PCs that were taken off, until the interface is seen without them
    pcs_gone() {    # 1: one of them is a peer still, or that cannot be told. Taken off again
        local x now
        [ -n "${!n_left[*]}" ] || return 0
        if [ -e "$sys/lo" ] && [ ! -e "$sys/$SITE" ]; then n_left=(); return 0; fi
        now=$(wg show "$SITE" peers 2>/dev/null) || return 1
        for x in "${!n_left[@]}"; do
            if grep -qxF -- "$x" <<<"$now"; then wg set "$SITE" peer "$x" remove 2>/dev/null || true; fi
        done
        now=$(wg show "$SITE" peers 2>/dev/null) || return 1
        for x in "${!n_left[@]}"; do grep -qxF -- "$x" <<<"$now" || unset "n_left[$x]"; done
        [ -z "${!n_left[*]}" ]
    }
    pc_held=''                      # 1: a PC could not be taken off, so the rules it stands under are there still
    pc_none() {     # (nothing to take away while there was no PC. What a watch before this one left went at its start.) The peers first:
        # no PC is one without its group's rules, nor with an interface that did not go. All is tried again at the next slow look
        local x
        [ -n "$pc_on" ] && [ -z "$stuck" ] || return 0
        for x in "${!n_pc[@]}"; do gone "$x"; again=1; done
        for x in "${!n_from[@]}"; do if [ -n "${n_from[$x]}" ]; then n_line[$x]="again ${n_line[$x]##* }"; again=1; fi; done    # (the gateway node's PCs too)
        pc_said=none
        if ! pcs_gone; then
            [ -n "$pc_held" ] || echo "mesh: a PC at home could not be taken off $SITE: the rules for the PCs stay until it is"
            pc_held=1; again=1; return 0
        fi
        pc_on=''; pc_held=''; dns_said=none; home_had=''
        pc_clean
    }
    pc_table() {    # the PCs' own table: which PCs there are (pcs: peers here; from: they come from the site's gateway node), and which were
        # heard on kiwi-mesh-site last (here). What this machine, its containers and its LAN send to one of those leaves there. One
        # that comes from the gateway node is here for three seconds after each packet: the way back through a master is right
        # wherever it is, and nobody tells this machine that it left. 1: it was not set, and there is no PC then
        local carry='' x
        if [ -n "$pc_held" ]; then pc_none; [ -z "$pc_held" ] || return 1; fi
        [ -n "$pc_on" ] && nft list table inet kiwi_mesh_pc >/dev/null 2>&1 && return 0
        if [ -n "$CARRIES" ]; then carry="
    # What a PC sends on is passed on as it is: no connection is kept of it, so nothing translates it, and one that was opened elsewhere
    # goes on. Into the VPN through the masters, to a node here that takes it from this one over the LAN; to the Internet as the LAN's,
    # with a full tunnel. It never leaves by any other card: not into this LAN, not to a container
    chain passes {
        type filter hook prerouting priority raw + 1; policy accept;
        iifname \"$SITE\" ip saddr @pcs ip daddr @dns meta l4proto { tcp, udp } th dport 53 accept
        iifname \"kiwi-mesh-*\" ip saddr @pcs ip daddr != $own notrack
        iifname \"kiwi-mesh-*\" ip daddr @pcs ip saddr != $own notrack
    }
    chain on {
        type filter hook prerouting priority mangle + 3; policy accept;
        iifname { \"kiwi-mesh-a\", \"kiwi-mesh-b\" } ip daddr @pcs meta mark set meta mark and $(( ~MARKS & 0xffffffff )) or ${MARK[pc]} return
        iifname != \"$SITE\" return
        ip daddr @pcs ip daddr @here meta mark set meta mark and $(( ~MARKS & 0xffffffff )) or ${MARK[pc]} return
        ip saddr != @pcs return
        ip daddr $own return
        ip daddr @dns meta l4proto { tcp, udp } th dport 53 return
        # (its other addresses, on the LAN and to its containers, and broadcasts: the groups' rules do not name them)
        ip saddr @pcs fib daddr type != unicast drop
        ip saddr . ip daddr @lan return
        meta mark set meta mark and $(( ~MARKS & 0xffffffff )) or ${MARK[out]}
    }$( [ -z "$DNS_OWN" ] || echo "
    chain names {
        type nat hook prerouting priority -110; policy accept;
        iifname \"$SITE\" ip saddr @pcs ip daddr @dns meta l4proto { tcp, udp } th dport 53 dnat ip to $DNS_OWN
    }")
    chain only {
        type filter hook forward priority filter - 1; policy accept;
        iifname != \"$SITE\" return
        ct state != untracked return
        ip saddr @pcs oifname != \"kiwi-mesh-*\" drop
        ip saddr @full return
        ip daddr $subnet return
        $( [ -z "$phones" ] || echo "ip daddr $phones return" )
        # (a linked network: the master knows them, and who may go there)
        ip daddr { 10.0.0.0/8, 100.64.0.0/10, 172.16.0.0/12, 192.168.0.0/16 } return
        ip saddr @pcs drop
    }"; fi
        nft -f - 2>/dev/null <<N || return 1
table inet kiwi_mesh_pc
delete table inet kiwi_mesh_pc
table inet kiwi_mesh_pc {
    set pcs { type ipv4_addr; }
    set from { type ipv4_addr; }
    set full { type ipv4_addr; }
    set lan { type ipv4_addr . ipv4_addr; }
    set dns { type ipv4_addr; }
    set here { type ipv4_addr; size 4096; flags dynamic,timeout; }
    chain came {
        type filter hook prerouting priority mangle + 2; policy accept;
        iifname "$SITE" ip saddr @pcs ip saddr != @here add @here { ip saddr }
        iifname "$SITE" ip saddr @from update @here { ip saddr timeout 3s }
        iifname "kiwi-mesh-a" ip saddr @here delete @here { ip saddr }
        iifname "kiwi-mesh-b" ct state new ip saddr @here delete @here { ip saddr }
        iifname != "kiwi-mesh-*" ip daddr @here ct mark and $MARKS != ${MARK[b]} meta mark set meta mark and $(( ~MARKS & 0xffffffff )) or ${MARK[pc]}
    }
    chain goes {
        type route hook output priority mangle + 2; policy accept;
        ip daddr @here ct mark and $MARKS != ${MARK[b]} meta mark set meta mark and $(( ~MARKS & 0xffffffff )) or ${MARK[pc]}
    }$carry
}
N
        pc_on=1; pc_said=none; dns_said=none; pc_rule
        ip rule add pref "${WAY[pc]}" fwmark "${MARK[pc]}/$MARKS" lookup "${WAY[pc]}" 2>/dev/null || { pc_none; return 1; }
        if [ -n "$CARRIES" ]; then      # (no route in either table: nowhere. The machine's own table leads out of its own line)
            { ip rule add pref "${WAY[out]}" fwmark "${MARK[out]}/$MARKS" lookup "${WAY[out]}" && ip rule add pref 155 fwmark "${MARK[out]}/$MARKS" lookup 128; } 2>/dev/null || { pc_none; return 1; }
        fi
        pc_sets || { pc_none; return 1; }
    }
    ports_said='' cards_seen=- ports_looks=0
    ports_look() {  # the rules of vpn-ports.sh: back when somebody took them away (`flush ruleset` of nftables.service), and with a
        # bridge, bond or VLAN made since, whose LAN gets no way into the VPN either (not on a gateway node). Those of the last time stay
        # listed for its first 30 looks, five minutes: after a restart a bridge may come up later than the watch
        local ports=${KIWI_VPN_PORTS:-/home/user/docker/kiwi/vpn-ports.sh} now said='' keep=''
        [ -r "$ports" ] && command -v nft >/dev/null 2>&1 || return 0
        if ! nft list table inet kiwi_vpn_ports >/dev/null 2>&1; then
            if said=$(/bin/bash "$ports" nft 2>&1); then echo "mesh: the rules for the ports open on the VPN were gone: loaded again"; fi
            cards_seen=-
        else
            if (( ports_looks < 30 )); then keep=keep; ports_looks=$(( ports_looks + 1 )); fi
            now="$keep $(cards 2>&1)"       # (with what it warns of: a name nftables cannot take)
            if [ "$now" != "$cards_seen" ] && said=$(/bin/bash "$ports" cards $keep 2>&1); then cards_seen=$now; fi
        fi
        [ -z "$said" ] || [ "$said" = "$ports_said" ] || echo "$said" >&2
        ports_said=$said
    }
    pc_quiet() {    # a PC of which nothing came to kiwi-mesh-site for a minute is not there: through a master again
        local x pub rx
        local -A now=()
        [ -n "${!n_pc[*]}" ] || return 0
        while read -r pub rx _; do now[$pub]=$rx; done < <(wg show "$SITE" transfer 2>/dev/null)
        for x in "${!n_pc[@]}"; do
            rx=${now[${n_pub[$x]}]:-0}
            if [ "$rx" != "${n_rx[$x]:-0}" ]; then n_rx[$x]=$rx; n_heard[$x]=$EPOCHSECONDS
            elif [ "$rx" != 0 ] && (( EPOCHSECONDS - ${n_heard[$x]:-0} >= PC_QUIET )); then
                nft delete element inet kiwi_mesh_pc here "{ ${n_vpn[$x]} }" 2>/dev/null || true
            fi
        done
    }
    able() {        # may this machine have direct connections at all? Only with the rule that keeps the VPN's addresses off
        # its other cards (the main run's nftables table): without it a stranger on the LAN could send as a neighbour. And
        # with the one that lets a peer there reach this machine's own address alone: the main run sets it, but not
        # while the machine had no address yet, so it is looked for and set here
        [ -n "$DIRECT" ] && [ -n "$own" ] && command -v nft >/dev/null 2>&1 || return 1
        # (on a gateway node: what a PC at home sends goes on, and what a node that takes it from this one answers)
        local but=(); [ -z "$CARRIES" ] || but=(ip saddr != @pcs ip saddr . ip daddr != @back)
        nft list chain inet kiwi_mesh in 2>/dev/null | grep -F "iifname \"$SITE\" ip daddr != $own ${but[*]:+${but[*]} }drop" >/dev/null && return 0
        if [ -n "$CARRIES" ]; then
            { nft add set inet kiwi_mesh pcs '{ type ipv4_addr; }' && nft add set inet kiwi_mesh back '{ type ipv4_addr . ipv4_addr; }'; } 2>/dev/null || return 1
        fi
        nft add rule inet kiwi_mesh in iifname "\"$SITE\"" ip daddr != "$own" ${but[@]+"${but[@]}"} drop 2>/dev/null
    }
    own_key() { cat "$net/kiwi-mesh-a.key" 2>/dev/null || cat "$net/kiwi-mesh-b.key" 2>/dev/null || true; }     # this machine's WireGuard key
    site_mtu=1280; why=''; keyed=''; key_now=''
    site_up() {     # the interface with this machine's WireGuard key, its VPN address and its check address. 1: not made ($why)
        local k='' x m
        # (a machine's key can be another one meanwhile: the interface is made anew with it, as the masters' are)
        if [ -n "$stuck" ] || { [ -n "$keyed" ] && [ "$keyed" != "$key_now" ]; }; then
            site_down || { why="the $SITE there was could not be taken away"; return 1; }
        fi
        if ip link show "$SITE" >/dev/null 2>&1; then return 0; fi
        for x in a b; do if [ -s "$net/kiwi-mesh-$x.key" ]; then k=$net/kiwi-mesh-$x.key; break; fi; done
        if [ -z "$k" ] || [ -z "$own" ]; then why="this machine has no WireGuard key or VPN address yet"; return 1; fi
        if ! able; then why="nothing keeps the VPN's addresses off this machine's other cards (no nftables rule: is nft installed?)"; return 1; fi
        # as big as the masters' tunnels, so that a connection fits both ways; never under 1280, which IPv6 needs
        m=$(cat "$sys/kiwi-mesh-a/mtu" 2>/dev/null || cat "$sys/kiwi-mesh-b/mtu" 2>/dev/null || echo 1376)
        case $m in ''|*[!0-9]*) m=1376 ;; esac
        site_mtu=$(( m < 1280 ? 1280 : m ))
        if ! ip link add "$SITE" type wireguard 2>/dev/null; then why="its kernel made no WireGuard interface"; return 1; fi
        { echo 0 > "$conf6/$SITE/disable_ipv6"; } 2>/dev/null || true
        # its VPN address here too: what leaves through this interface masqueraded (a container's, a LAN client's behind
        # a gateway) takes the interface's address, and a neighbour's WireGuard takes this machine's VPN address only
        if wg set "$SITE" private-key "$k" listen-port "$SITE_PORT" 2>/dev/null \
                && ip addr add "$own/32" dev "$SITE" 2>/dev/null \
                && ip -6 addr add "$(check_of "$own")/64" dev "$SITE" nodad 2>/dev/null \
                && ip link set "$SITE" mtu "$site_mtu" up 2>/dev/null; then
            loose "$SITE"; keyed=$key_now; return 0
        fi
        why="its kernel took no IPv6 address for the check, or the port $SITE_PORT is taken"
        site_off || stuck=1
        return 1
    }
    way() {         # NAME direct|master: the neighbour's VPN address through kiwi-mesh-site, or as the VPN subnet goes.
        # In the masters' own tables too: a connection that went through a master meanwhile is direct again with the rest
        local t
        for t in $TABLES ${WAY[a]} ${WAY[b]}; do
            if [ "$2" = master ]; then ip route del table "$t" "${n_vpn[$1]}/32" dev "$SITE" 2>/dev/null || true
            elif [ "$t" = main ]; then ip route replace table main "${n_vpn[$1]}/32" dev "$SITE" proto static src "$own" 2>/dev/null || return 1
            elif [ "$t" = 128 ]; then ip route replace table "$t" "${n_vpn[$1]}/32" dev "$SITE" proto static 2>/dev/null || true
            else ip route replace table "$t" "${n_vpn[$1]}/32" dev "$SITE" proto static src "$own" 2>/dev/null || true; fi
        done
    }
    gone() {        # NAME: no peer any more
        if [ -n "${n_pc[$1]:-}" ]; then
            nft "delete element inet kiwi_mesh_pc here { ${n_vpn[$1]} }" 2>/dev/null || true
            ip route del table "${WAY[pc]}" "${n_vpn[$1]}/32" 2>/dev/null || true
            n_left[${n_pub[$1]}]=1
        else way "$1" master; fi
        wg set "$SITE" peer "${n_pub[$1]}" remove 2>/dev/null || true
        unset "n_line[$1]" "n_pub[$1]" "n_vpn[$1]" "n_miss[$1]" "n_direct[$1]" "n_pc[$1]" "n_rx[$1]" "n_heard[$1]" "n_from[$1]" "n_full[$1]" "n_lan[$1]"
    }
    neighbours() {  # the file as it is now
        local name pub psk vpn lan rest line sum same pc full more x ok carry=''
        local -A seen=()
        sum=none
        if [ -n "$DIRECT" ] && [ -s "$near" ]; then sum=$(sha256sum < "$near" 2>/dev/null) || sum=none; fi
        [ "$sum" = none ] || sum="$sum ${can:-0} $key_now ${pcs_count:-0}"     # (looked at again when the rule below comes or goes, or its key changes, or the PCs' lines are too old)
        [ "$sum" != "$near_sum" ] || return 0
        near_sum=$sum
        if [ "$sum" = none ]; then
            if ip link show "$SITE" >/dev/null 2>&1; then echo "mesh: no neighbour at this site: $SITE goes"; fi
            site_down || true; return 0
        fi
        if [ -z "$can" ]; then      # the rule is not there, or went (kn-mesh.service stopped): nothing direct without it
            if [ -n "$stuck" ] || ip link show "$SITE" >/dev/null 2>&1; then site_down || true; fi
            why="nothing keeps the VPN's addresses off this machine's other cards (no nftables rule: is nft installed?)"
            if [ -z "$own" ]; then why="this machine has no VPN address yet"; fi
            echo "mesh: no direct connections: $why. Its neighbours are reached through a master"
            return 0
        fi
        if ! site_up; then
            echo "mesh: no direct connections: $why. Its neighbours are reached through a master"
            return 0
        fi
        again=''
        if [ -n "$CARRIES" ] && [ "${pcs_count:-0}" = 1 ]; then
            if home_rules; then carry=1; elif again=1; grep -q ' - ' "$near"; then echo "mesh: what the PCs at home may reach is not known or was not set: none comes through this machine"; fi
        fi
        while read -r name pub psk vpn lan full more rest; do
            case $name in ''|'#'*|-A|@master) continue ;; esac      # (@master: lan_ends)
            # NAME KEY KEY VPN-ADDRESS LAN-ADDRESS:PORT [the PCs that come from this gateway node], or a PC on a gateway node:
            # NAME KEY KEY VPN-ADDRESS - full|split [the nodes here that take it from this one]
            if [ "$lan" != - ]; then rest=$more$rest; more=$full; full=''; fi
            if [ "$more" = - ]; then more=''; fi
            ok=1; case ${full:-none} in full|split|none) ;; *) ok='' ;; esac
            for x in ${more//,/ }; do if ! [[ $x =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || ! inside "$x" "$subnet" || [ "$x" = "$own" ] || [ "$x" = "$vpn" ] || [ "$x" = "${MASTER[a]}" ] || [ "$x" = "${MASTER[b]}" ]; then ok=''; fi; done
            if [ -z "$ok" ] || ! [[ $name =~ ^[A-Za-z0-9][A-Za-z0-9.-]*$ && $pub =~ $key_re && $psk =~ $key_re && -z $rest
                    && $vpn =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ && $lan =~ ^([0-9]{1,3}(\.[0-9]{1,3}){3}:[0-9]{1,5}|-)$ ]] \
                    || ! inside "$vpn" "$subnet" || [ "$vpn" = "$own" ] || [ "$vpn" = "${MASTER[a]}" ] || [ "$vpn" = "${MASTER[b]}" ] \
                    || [ -n "${seen[$name]:-}" ]; then
                echo "mesh: a line of $near is not a neighbour: left out (${name:0:40})"; continue
            fi
            pc=''; if [ "$lan" = - ]; then pc=1; [ "${pcs_count:-0}" = 1 ] || continue; [ -z "$CARRIES" ] || [ -n "$carry" ] || continue
            elif [ "${pcs_count:-0}" != 1 ]; then more=''; fi
            if [ -n "$pc" ]; then n_full[$name]=$full; n_lan[$name]=$more; fi
            seen[$name]=1; line="$name $pub $psk $vpn ${pc:+$lan}${pc:-$more $lan}"
            [ "${n_line[$name]:-}" != "$line" ] || continue
            same=''
            if [ -n "${n_line[$name]:-}" ]; then        # another key or VPN address: the peer it was goes first
                if [ "${n_pub[$name]}" = "$pub" ] && [ "${n_vpn[$name]}" = "$vpn" ] && [ "${n_pc[$name]:-}" = "$pc" ]; then same=${n_line[$name]##* }; else gone "$name"; fi
            fi
            if [ -n "$pc" ]; then           # a PC at home: for its one address, and nobody looks for it
                if pc_table && ip route replace table "${WAY[pc]}" "$vpn/32" dev "$SITE" proto static src "$own" 2>/dev/null \
                        && wg set "$SITE" peer "$pub" preshared-key <(printf '%s\n' "$psk") allowed-ips "$vpn/32" 2>/dev/null; then
                    n_pc[$name]=1; n_line[$name]=$line; n_pub[$name]=$pub; n_vpn[$name]=$vpn; unset "n_left[$pub]"
                else
                    n_pc[$name]=1; n_pub[$name]=$pub; n_vpn[$name]=$vpn; gone "$name"; again=1
                    case " $unmade " in *" $name "*) ;; *) unmade+=" $name"; echo "mesh: $name could not be made a peer of $SITE: it reaches this machine through a master" ;; esac
                fi
                continue
            fi
            # (the endpoint only when it is another than the one named before: WireGuard follows a neighbour's new
            # address itself, and the one in the file is from its last report)
            # shellcheck disable=SC2046
            x=''; for ok in ${more//,/ }; do x+=",$ok/32"; done
            if [ -n "$more" ] && ! pc_table; then x=''; more=''; line="again $lan"; again=1; fi
            if wg set "$SITE" peer "$pub" preshared-key <(printf '%s\n' "$psk") allowed-ips "$vpn/32,$(check_of "$vpn")/128$x" \
                    $( [ "$same" = "$lan" ] || echo "endpoint $lan" ) 2>/dev/null; then
                if [ -z "$same" ]; then n_miss[$name]=0; n_direct[$name]=0; fi
                n_line[$name]=$line; n_pub[$name]=$pub; n_vpn[$name]=$vpn; n_from[$name]=$more; unset "n_left[$pub]"
                for ok in ${more//,/ }; do ip route replace table "${WAY[pc]}" "$ok/32" dev "$SITE" proto static src "$own" 2>/dev/null || true; done
            else
                if [ -n "$same" ]; then gone "$name"; fi
                echo "mesh: $name could not be made a peer of $SITE: reached through a master"
            fi
        done < "$near"
        for name in "${!n_line[@]}"; do
            if [ -z "${seen[$name]:-}" ]; then gone "$name"; echo "mesh: $name is no neighbour any more"; fi
        done
        if [ -z "${!n_line[*]}" ]; then site_down || true; elif [ -n "$pc_on" ]; then pc_sets || pc_none; fi
    }
    says() {        # for kiwi-server, which reads this file with each look at the machine:
        # - "away ADDRESS SINCE": a master that does not answer here while the other one does
        # - the port and each neighbour's way now. Neither where this machine has no direct connections: the control node
        #   then names it to nobody
        local name x o tmp
        mkdir -p "${state%/*}" 2>/dev/null || return 0
        tmp=$(mktemp "$state.XXXXXX" 2>/dev/null) || return 0
        {
            for x in a b; do
                o=b; if [ "$x" = b ]; then o=a; fi
                if [ "${up[$x]}" = 0 ] && [ "${up[$o]}" = 1 ] && [ -e "$sys/kiwi-mesh-$x" ] && [ -e "$sys/kiwi-mesh-$o" ]; then
                    echo "away ${MASTER[$x]} ${since[$x]}"
                fi
            done
            if [ -n "$can" ]; then
                echo "port $SITE_PORT"
                for name in "${!n_line[@]}"; do
                    [ -z "${n_pc[$name]:-}" ] || continue
                    if [ "${n_direct[$name]}" = 1 ]; then echo "$name direct"; else echo "$name master"; fi
                done | LC_ALL=C sort
            fi
        } > "$tmp"
        if [ ! -s "$tmp" ]; then rm -f "$tmp" "$state"
        elif [ -f "$state" ] && [ "$(<"$tmp")" = "$(<"$state")" ]; then rm -f "$tmp"; else chmod 0644 "$tmp"; mv -f "$tmp" "$state"; fi
    }
    names_back                      # (what a watch before this one left)
    # (the network had a standby master, and what came from it was dropped: it may be the master now)
    [ "$MANY" -ge 2 ] || nft delete table inet kiwi_mesh_left 2>/dev/null || true
    rm -f "$state"                  # the peers and routes are made anew from the file (its interface went at the start)
    trap 'names_back; site_down || true; rm -f "$q"; rm -rf "${looks:?}"' EXIT; trap 'exit 0' TERM INT
    tick=0; can=''; pcs_count=1
    while :; do
        if [[ -v EPOCHREALTIME ]]; then
            began=${EPOCHREALTIME/[.,]/}
        else
            began=$(date +%s%6N)   # Bash 4.4
            EPOCHSECONDS=$(( began / 1000000 ))
        fi
        if [ -z "$own" ]; then own=$(address) || own=''; fi
        if (( tick % every == 0 )); then
            if able; then can=1; else can=''; fi; key_now=$(own_key | sha256sum)
            [ -z "$again$stuck" ] || near_sum=''
            pcs_count=1; if [ -e "$near" ] && (( EPOCHSECONDS - $(stat -c %Y "$near" 2>/dev/null || echo 0) > PC_LIFE )); then pcs_count=0; fi
            pcs_gone || true
            if [ -n "$pc_on" ] && [ -z "$stuck" ] && ! pc_table; then pcs_count=0; fi
            if [ -n "$CARRIES" ] && [ -n "${!n_pc[*]}${!n_left[*]}" ] && ! home_rules; then pcs_count=0; fi       # (nor a PC here without its group's rules)
         # (somebody took the table away, and it does not come back)
            pc_quiet; dns_here; lan_ends
            ports_look
        fi
        neighbours
        [ "$dns_said" != none ] || dns_here
        # ---- one packet to each master and each neighbour, all at once ----
        pids=(); who=()
        for x in a b; do
            [ -n "${MASTER[$x]}" ] && [ -e "$sys/kiwi-mesh-$x" ] || continue
            if command -v ping >/dev/null; then ping -c 1 -W "$wait_for" -I "kiwi-mesh-$x" "${MASTER[$x]}" >/dev/null 2>&1 &
            else { (echo > "/dev/udp/${MASTER[$x]}/9") 2>/dev/null || true; } & fi
            pids+=($!); who+=("m $x")
        done
        for name in "${!n_line[@]}"; do
            [ -z "${n_pc[$name]:-}" ] || continue
            ping -6 -c 1 -W "$wait_for" -s "$(( site_mtu - 48 ))" -M do -I "$SITE" "$(check_of "${n_vpn[$name]}")" >/dev/null 2>&1 &
            pids+=($!); who+=("n $name")
        done
        pinged=' '
        for i in "${!pids[@]}"; do
            if wait "${pids[$i]}"; then ok=1; else ok=0; fi
            read -r kind x <<<"${who[$i]}"
            if [ "$kind" = m ]; then
                if [ -n "${lan_try[$x]}" ]; then        # (no answer at the LAN address yet: a miss there is none of the master)
                    if [ "$ok" = 1 ]; then
                        lan_try[$x]=''; lan_since[$x]=$tick; lan_left[$x]=''; lan_miss[$x]=0
                        echo "mesh: the master ${MASTER[$x]} answers at ${lan_at[$x]} in the LAN: dialled there"
                    else
                        lan_miss[$x]=$(( ${lan_miss[$x]} + 1 ))
                        if [ "${lan_miss[$x]}" -ge 2 ]; then lan_back "$x" "does not answer at ${lan_at[$x]} in the LAN"; fi
                        continue
                    fi
                elif [ -n "${lan_at[$x]}" ]; then
                    if [ "$ok" = 1 ]; then lan_miss[$x]=0; else lan_miss[$x]=$(( ${lan_miss[$x]} + 1 )); fi
                    if [ "${lan_miss[$x]}" -ge 2 ]; then lan_back "$x" "did not answer twice at ${lan_at[$x]} in the LAN"; fi
                fi
                if [ "$ok" = 1 ]; then miss[$x]=0; tried[$x]=''; good[$x]=$(( ${good[$x]} + 1 )); pinged+="${MASTER[$x]} "
                else good[$x]=0; miss[$x]=$(( ${miss[$x]} + 1 )); fi
                if [ "${up[$x]}" = 1 ] && [ "${miss[$x]}" -ge 2 ]; then up[$x]=0; since[$x]=$EPOCHSECONDS
                elif [ "${up[$x]}" = 0 ] && [ "${good[$x]}" -ge 3 ]; then up[$x]=1; fi
            elif [ -n "${n_line[$x]:-}" ]; then
                if [ "$ok" = 1 ]; then
                    n_miss[$x]=0
                    if [ "${n_direct[$x]}" != 1 ] && way "$x" direct; then n_direct[$x]=1; echo "mesh: $x is reached directly"; fi
                else
                    n_miss[$x]=$(( ${n_miss[$x]} + 1 ))
                    if [ "${n_direct[$x]}" = 1 ] && [ "${n_miss[$x]}" -ge 2 ]; then
                        way "$x" master; n_direct[$x]=0; echo "mesh: $x did not answer on the LAN twice: reached through a master"
                    fi
                fi
            fi
        done
        # ---- where the masters are: first, so that a tunnel that goes nowhere is connected before the next look ----
        for x in a b; do
            [ -s "$dir/$x.conf" ] && [ -e "$sys/kiwi-mesh-$x" ] || continue
            if (( tick % 60 == 0 )) || { [ "${miss[$x]}" -ge 5 ] && (( tick % 5 == 0 )); }; then look_up "$x"; fi
            follow "$x"
        done
        standbys
        lan_switch
        # ---- the VPN subnet through a master that answers: one that does not loses the route while the other answers ----
        if [ -n "$own" ]; then
            for x in a b; do
                [ -e "$sys/kiwi-mesh-$x" ] || continue
                o=b; if [ "$x" = b ]; then o=a; fi
                # (a master tried at its LAN address: through the other one meanwhile, while that one answers)
                trying=''; if [ -n "${lan_try[$x]}" ] && [ -z "${lan_try[$o]}" ] && [ "${up[$o]}" = 1 ] && [ -e "$sys/kiwi-mesh-$o" ]; then trying=1; fi
                want=on; if { [ "${up[$x]}" = 0 ] || [ -n "$trying" ]; } && [ "${up[$o]}" = 1 ] && [ -e "$sys/kiwi-mesh-$o" ]; then want=off
                elif [ "$x" = a ] && [ "$placed" != 0 ] && [ "${up[b]}" = 1 ] && [ -e "$sys/kiwi-mesh-b" ]; then want=aside; fi
                if [ "${routed[$x]}" != "$want" ]; then
                    case ${routed[$x]}-$want in
                        *-on) echo "mesh: the master ${MASTER[$x]} answers again: the VPN goes through it" ;;
                        *-aside) echo "mesh: the standby master of ${MASTER[$x]} answers: the VPN stays with ${MASTER[$o]}" ;;
                        on-off) if [ -n "$trying" ]; then echo "mesh: the master ${MASTER[$x]} is tried at its LAN address: the VPN goes through ${MASTER[$o]} meanwhile"
                                else echo "mesh: the master ${MASTER[$x]} did not answer twice: the VPN goes through ${MASTER[$o]}"; fi ;;
                    esac
                fi
                # (again every ten seconds, and every second while it is not on: systemd-networkd puts its routes back)
                if [ "${routed[$x]}" != "$want" ] || [ "$want" != on ] || (( tick % every == 0 )); then route_to "$x" "$want"; fi
                routed[$x]=$want
                if [ -n "${MASTER[$x]}" ]; then
                    over=$x; if [ "$want" = off ]; then over=$o; fi
                    if [ "${by[$x]}" != "$over" ] || (( tick % every == 0 )); then master_by "$x" "$over"; fi
                fi
            done
        fi
        # Retire the old link only once the remaining master answers.
        if [ -n "$netd" ] && [ -e "$sys/kiwi-mesh-b" ] && [ ! -e "$dir/b.conf" ] && [ -s "$dir/a.conf" ] &&
            [[ -n ${MASTER[a]} && $pinged = *" ${MASTER[a]} "* ]] && command -v ping >/dev/null; then
            ip link delete kiwi-mesh-b 2>/dev/null || true
        fi
        says
        if (( tick % every == 0 )); then
            for name in "${!n_line[@]}"; do          # (a route the gateway's own script flushed)
                if [ "${n_direct[$name]:-}" = 1 ]; then way "$name" direct || true; fi
            done
            masters=()
            for x in a b; do
                ifc=kiwi-mesh-$x
                if [ -n "${MASTER[$x]}" ] && [ -e "$sys/$ifc" ]; then masters+=("${MASTER[$x]}"); fi
                [ -f "$net/50-$ifc.netdev" ] || { away[$x]=0; continue; }
                f=$(cat "$sys/$ifc/flags" 2>/dev/null || echo 0)
                if (( f & 1 )) && [ -n "$(ip -4 -o addr show dev "$ifc" 2>/dev/null)" ]; then
                    away[$x]=0; loose "$ifc"
                    # (the one route of it that nothing else here puts back, a gateway node's for the PCs at home too: gone when the
                    # interface was down for a moment)
                    if [ -z "$netd" ] && [ "$x" = b ] && [ -n "$phones" ]; then
                        ip route replace "$phones" dev "$ifc" proto static src "$own" 2>/dev/null || true
                        [ -z "$CARRIES" ] || ip route replace table "${WAY[out]}" "$phones" dev "$ifc" proto static 2>/dev/null || true
                    fi
                    continue
                fi
                away[$x]=$(( ${away[$x]} + 1 ))
                (( ${away[$x]} % 3 == 0 )) || continue
                echo "mesh: $ifc is not up: set up again"
                [ -z "$netd" ] || networkctl reload >/dev/null 2>&1 || true
                set_up "$ifc" || true
            done
            [ "${masters[1]:-}" = "" ] && [ -z "$out" ] || names_aside "${masters[@]:-}"
        fi
        tick=$(( tick + 1 ))
        # (the rest of this second: a look takes as long as its slowest answer)
        if [[ -v EPOCHREALTIME ]]; then spent=$(( ${EPOCHREALTIME/[.,]/} - began ))
        else spent=$(( $(date +%s%6N) - began )); fi
        if (( spent < 1000000 )); then sleep "0.$(printf '%06d' $(( 1000000 - spent )))"; fi
    done
fi
reload=$net/.kiwi-reload
pending() {
    touch "$reload" "$@"
    sync "$reload" "$@" "$net"
}
put() {     # FILE MODE GROUP: the text on stdin, written only when it is another
    local tmp
    tmp=$(mktemp "$1.XXXXXX")
    install -m "$2" -o root -g "$3" /dev/stdin "$tmp" || { rm -f "$tmp"; return 1; }
    if [ -f "$1" ] && [ "$(<"$tmp")" = "$(<"$1")" ]; then rm -f "$tmp"; return 0; fi
    case $1 in
        *.key|*.psk|*.netdev) pending "$remake" ;;
        *.conf) pending ;;
        *.network) if [ -n "$netd" ]; then pending; else pending "$remake"; fi ;;
    esac
    sync "$tmp" && mv -f "$tmp" "$1" || { rm -f "$tmp"; return 1; }
}
own=$(address) || own=''
one() {     # LETTER
    local c=$dir/$1.conf ifc=kiwi-mesh-$1 key psk pub ep addr mtu allowed=$subnet routes
    local remake=$net/.$ifc-remake
    if [ ! -s "$c" ] || [ -z "$subnet" ]; then
        if [ -e "$net/50-$ifc.netdev" ] || [ -e "$net/50-$ifc.network" ]; then pending; fi
        rm -f "$net/50-$ifc.netdev" "$net/50-$ifc.network" "$net/$ifc.key" "$net/$ifc.psk"
        return 0
    fi
    key=$(field Interface PrivateKey "$c"); addr=$(field Interface Address "$c"); addr=${addr%%/*}; addr=${addr%%,*}
    pub=$(field Peer PublicKey "$c"); psk=$(field Peer PresharedKey "$c"); ep=$(field Peer Endpoint "$c")
    # (without wireguard-tools nobody here could connect it: systemd-networkd does, to what the config says)
    local named=''; if ! command -v wg >/dev/null 2>&1; then named="Endpoint=$ep"; fi
    # the tunnel's MTU: the config's, else the network's (wg_mtu)
    mtu=$(field Interface MTU "$c"); case $mtu in ''|*[!0-9]*) mtu=1376 ;; esac
    [ -n "$key" ] && [ -n "$addr" ] && [ -n "$pub" ] && [ -n "$ep" ] && [ -n "$own" ] || { echo "mesh: $c is not a WireGuard client config" >&2; return 1; }
    # one address on every master: the first config's
    if [ "$addr" != "$own" ]; then echo "mesh: $c names the address $addr, and this machine's is $own: $own is used on every master" >&2; fi
    routes=$(printf '[Route]\nDestination=%s\nPreferredSource=%s\nMetric=%s' "$subnet" "$own" "${METRIC[$1]}")
    # the master itself always through its own tunnel: the watch asks it there, and its DNS server answers there
    if [ -n "${MASTER[$1]}" ]; then routes+=$(printf '\n[Route]\nDestination=%s/32\nPreferredSource=%s' "${MASTER[$1]}" "$own"); fi
    if [ "$1" = b ] && [ -n "$phones" ]; then
        allowed+=",$phones"; routes+=$(printf '\n[Route]\nDestination=%s\nPreferredSource=%s' "$phones" "$own")
    fi
    # its own table: where the answers to what came through this master look first
    routes+=$(printf '\n[Route]\nDestination=%s\nPreferredSource=%s\nTable=%s' "$subnet" "$own" "${WAY[$1]}")
    put "$net/$ifc.key" 0640 systemd-network < <(printf '%s' "$key")
    if [ -n "$psk" ]; then put "$net/$ifc.psk" 0640 systemd-network < <(printf '%s' "$psk")
    elif [ -e "$net/$ifc.psk" ]; then pending "$remake"; rm -f "$net/$ifc.psk"; fi
    put "$net/50-$ifc.netdev" 0640 systemd-network <<N
[NetDev]
Name=$ifc
Kind=wireguard
[WireGuard]
PrivateKeyFile=$net/$ifc.key
[WireGuardPeer]
PublicKey=$pub
$( [ -n "$psk" ] && echo "PresharedKeyFile=$net/$ifc.psk" )
$named
AllowedIPs=$allowed
PersistentKeepalive=25
N
    put "$net/50-$ifc.network" 0644 root <<N
[Match]
Name=$ifc
[Link]
MTUBytes=$mtu
[Network]
Address=$own/32
$routes
N
    # Finish both files before replacing a link. networkd can change routes in place.
    if [ -e "$remake" ] && [ -e "$sys/$ifc" ]; then
        ip link delete "$ifc" || [ ! -e "$sys/$ifc" ]       # (gone meanwhile is as good)
    fi
}
# (the ports it opens on the VPN first: kn-vpn-ports.service has them loaded, unless somebody took them away)
ports=${KIWI_VPN_PORTS:-/home/user/docker/kiwi/vpn-ports.sh}
if [ -r "$ports" ] && command -v nft >/dev/null 2>&1 && ! nft list table inet kiwi_vpn_ports >/dev/null 2>&1; then /bin/bash "$ports" nft || true; fi
mkdir -p "$net"
# (a card, bridge, bond or VLAN that was not there at boot. One may still come: those of the last time stay listed until the watch looks)
new_cards() { if [ -r "$ports" ] && command -v nft >/dev/null 2>&1; then /bin/bash "$ports" cards keep || true; fi; }
new_cards
one a
one b
# NetworkManager (CoreOS, desktops) leaves these interfaces to systemd-networkd, and kiwi-mesh-site to the watch
if [ -d /etc/NetworkManager/conf.d ]; then
    printf '[keyfile]\nunmanaged-devices=interface-name:kiwi-mesh-*\n' | put /etc/NetworkManager/conf.d/kiwi-mesh.conf 0644 root
fi
if [ -n "$netd" ]; then
    systemctl is-enabled -q systemd-networkd 2>/dev/null || systemctl enable -q systemd-networkd
    systemctl is-active -q systemd-networkd || systemctl start systemd-networkd
    if [ -e "$reload" ]; then networkctl reload; fi
elif ! command -v wg >/dev/null 2>&1; then
    echo "mesh: this machine has neither systemd-networkd nor wireguard-tools: nothing here can set up its VPN" >&2; exit 1
elif [ -d /etc/NetworkManager/conf.d ] && [ -e "$reload" ]; then
    nmcli general reload conf >/dev/null 2>&1 || true       # (before the interfaces are there: it would take them on)
fi
failed=''
for x in a b; do
    if [ -z "$netd" ]; then
        # (the other master's goes on, and so do the rules below: the error is this script's end)
        if set_up "kiwi-mesh-$x"; then rm -f "$net/.kiwi-mesh-$x-remake"       # (each by itself: the next run would take a tunnel down that works)
        else echo "mesh: kiwi-mesh-$x could not be set up" >&2; failed=1; fi
    elif ip link show "kiwi-mesh-$x" >/dev/null 2>&1; then set_up "kiwi-mesh-$x" || true; fi
    loose "kiwi-mesh-$x"
done
if [ -z "$failed" ] && [ -e "$reload" ]; then
    sync "$net"
    rm -f "$net"/.kiwi-mesh-{a,b}-remake
    sync "$net"
    rm -f "$reload"
fi
# (the network had a standby master, and what came from it was dropped: it may be the master now. Before the tunnel goes
# there: WireGuard asks again only 5 s after an answer that was dropped, and once more after the next)
[ "$MANY" -ge 2 ] || nft delete table inet kiwi_mesh_left 2>/dev/null || true
# The tunnels are connected once the clock is right: a master remembers the time of a machine's last handshake, so one
# made while the clock was ahead shuts the machine out until that time has come. A minute and a half at most, once a boot
clock=${KIWI_MESH_CLOCK:-/run/kiwi-mesh/clock}
if command -v wg >/dev/null 2>&1; then
    if [ ! -e "$clock" ]; then
        for (( n = ${KIWI_MESH_CLOCK_WAIT:-90}; n > 0; n-- )); do
            [ "$(timedatectl show -p NTPSynchronized --value 2>/dev/null)" != yes ] || break
            (( n % 10 )) || new_cards
            sleep 1
        done
        [ "$n" -gt 0 ] || echo "mesh: the clock is not synchronized yet: going on"
        mkdir -p "${clock%/*}"; : > "$clock"
    fi
    n=${KIWI_MESH_LINK_WAIT:-20}
    for x in a b; do
        [ -s "$dir/$x.conf" ] && [ -n "$subnet" ] || continue
        # (systemd-networkd makes the interface a moment after it is asked; what is not there yet the watch connects)
        while [ "$n" -gt 0 ] && ! ip link show "kiwi-mesh-$x" >/dev/null 2>&1; do sleep 0.25; n=$(( n - 1 )); done
        # (one that goes there already keeps its session; another place, as in a config issued anew, counts at once)
        to=$(place "$x"); now=$(goes_to "$x"); host=${to%:*}
        # (one at the LAN address of a master at this site stays there: the watch took it there, and takes it away when it is silent)
        if [ -n "$now" ] && grep -qxF "@master ${MASTER[$x]} $now" "$near" 2>/dev/null; then continue; fi
        if ! numbered "$host"; then
            # The watch can tell whether the tunnel still answers. An apply alone cannot.
            if [ -n "$now" ] && [ "${now##*:}" = "${to##*:}" ] && [ -n "${MASTER[$x]}" ] && command -v ping >/dev/null; then continue; fi
            host=$(answers_of "$host")
            if [ -n "$now" ] && [[ " $host " == *" ${now%:*} "* ]]; then host=${now%:*}; else host=${host%% *}; fi
        fi
        [ -z "$host" ] || [ "$now" = "$host:${to##*:}" ] || connect "$x" "$host:${to##*:}" || true
    done
fi
# Nothing with an address of the VPN as its source comes in on another card. The access rules decide by the VPN address,
# and on the LAN the machines are peers by WireGuard: whoever sends there as one of them, without the key, is dropped
# before anything looks at the packet. (It stays while the interfaces are there: kn-mesh.service's Gone.) Without it the watch makes
# no direct connection.
# One way in besides: a machine installed over the VPN (kiwi-server's install.over_vpn) is set up through its one-time
# tunnel, kiwi-join, over SSH from the control node's address on the VPN, until it answers at its own. What comes in there
# is TCP to the tunnel's own address at the SSH ports (22, and admin.ssh_port once the setup moved it there): that passes,
# everything else from the tunnel is dropped by the rule below it (WireGuard lets in only sources of the VPN there). Only
# the control node gets answers: the masters let the one-time key's group answer it and nobody else. The rule is set while
# the tunnel's file is there; the setup's end empties its set with the tunnel (kiwi-server's join.OFF), and a run of this
# script after it sets neither (lab, 26 Dec 2026: without it the control node lost the machine the moment this table came)
join=$(sed -n '/^[[:space:]]*Address[[:space:]]*=/{s/^[^=]*=[[:space:]]*\([0-9.]*\).*/\1/p;q}' "${KIWI_MESH_JOIN:-/etc/wireguard/kiwi-join.conf}" 2>/dev/null) || join=''
[[ $join =~ ^((25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])$ ]] || join=''
if [ -z "$subnet" ]; then :
elif ! command -v nft >/dev/null 2>&1; then
    echo "mesh: no nft on this machine (nftables is not installed). Nothing keeps the VPN's addresses off its other cards, so it gets no direct connections to the machines at its site; and an answer leaves as its routes say, not through the master its question came through" >&2
else
    nft -f - <<N || echo "mesh: the rule that drops the VPN's addresses on other cards was not set: no direct connections to the machines at this site" >&2
table inet kiwi_mesh
delete table inet kiwi_mesh
table inet kiwi_mesh {
$( [ -z "$join" ] || echo "    set join { type ipv4_addr; elements = { $join }; }" )
    chain in {
        type filter hook prerouting priority raw; policy accept;
        $( [ -z "$join" ] || echo "iifname \"kiwi-join\" ip daddr @join tcp dport { 22 } accept" )
        iifname != "lo" iifname != "kiwi-mesh-*" ip saddr { $subnet$( [ -z "$phones" ] || echo ", $phones" ) } drop
        # Who is a peer here asks this machine and nothing behind it: not its containers' addresses, not its LAN, not
        # another machine or PC. A master sends only what goes to this address too
        $( [ -z "$own" ] || echo "iifname \"$SITE\" ip daddr != $own drop" )
    }
}
N
    # What a container or a LAN client behind this machine sends into the VPN leaves from the machine's VPN address, set
    # here and not by the masquerade rules of podman and the gateway app, which come after: the kernel drops a masqueraded
    # connection when its way out becomes another interface, so an open one stood still for good whenever the route moved
    # between the masters, or between a master and the direct connection.
    [ -z "$own" ] || nft -f - <<N || echo "mesh: the rule for the source address was not set: an open connection of a container stops when its way through the VPN changes" >&2
table ip kiwi_mesh_src
delete table ip kiwi_mesh_src
table ip kiwi_mesh_src {
    chain post {
        type nat hook postrouting priority 99; policy accept;
        oifname "kiwi-mesh-*" ip saddr != $own snat to $own
    }
}
N
    # A question is answered through the master it came through (above). A table of its own: where this nft does not take
    # the marks, the rule above stays. On kiwi-mesh-site the mark goes: a neighbour is answered as the routes say.
    if nft -f - <<N
table inet kiwi_mesh_way
delete table inet kiwi_mesh_way
table inet kiwi_mesh_way {
    chain came {
        type filter hook prerouting priority mangle; policy accept;
        iifname "kiwi-mesh-a" ct mark set ct mark and $(( ~MARKS & 0xffffffff )) or ${MARK[a]}
        iifname "kiwi-mesh-b" ct mark set ct mark and $(( ~MARKS & 0xffffffff )) or ${MARK[b]}
        iifname "$SITE" ct mark set ct mark and $(( ~MARKS & 0xffffffff ))
        iifname != "kiwi-mesh-*" ct mark and $MARKS == ${MARK[a]} meta mark set meta mark and $(( ~MARKS & 0xffffffff )) or ${MARK[a]}
        iifname != "kiwi-mesh-*" ct mark and $MARKS == ${MARK[b]} meta mark set meta mark and $(( ~MARKS & 0xffffffff )) or ${MARK[b]}
    }
    chain goes {
        type route hook output priority mangle; policy accept;
        ct mark and $MARKS == ${MARK[a]} meta mark set meta mark and $(( ~MARKS & 0xffffffff )) or ${MARK[a]}
        ct mark and $MARKS == ${MARK[b]} meta mark set meta mark and $(( ~MARKS & 0xffffffff )) or ${MARK[b]}
    }
}
N
    then
        for x in a b; do
            for _ in 1 2 3 4 5 6 7 8; do ip rule del pref "${WAY[$x]}" 2>/dev/null || break; done      # (the ones from before)
            ip rule add pref "${WAY[$x]}" fwmark "${MARK[$x]}/$MARKS" lookup "${WAY[$x]}" 2>/dev/null || true
        done
    else
        echo "mesh: the marks for answers through the master a question came through were not set: answers go as the routes say" >&2
    fi
    # A phone or a machine that went to the other master is heard there with its next packet. One that only receives sends
    # none: WireGuard drops what comes from the master it left, so no ACK goes out, and both sides would wait for good.
    # So what a TCP connection sends while nothing came back for a second or two (`silent`: it is sent again anyway) goes
    # through the other master as well. Whatever arrives is answered, and that answer sets the mark above. The first packet
    # of a connection too: a machine that lost only its own way to the first master is asked through that one by the others.
    # Who answered through the other master is asked through both from the first packet on, until an answer comes the usual way
    # or for five minutes (`beside`): each new connection to such a machine would wait that second again. A master that does
    # not know where the machine is answers "host unreachable", which ends a connection that is being opened: it counts once
    # both masters have said it. (With the other master away, such a machine is said by the connection's own time limit.)
    # Not for a phone with the plain WireGuard app: it is seen in the second master's range, and has one master only.
    # (A copy goes to the master's address, which has a route of its own; the master sends it on to the packet's destination.)
    if [ -n "${MASTER[a]}" ] && [ -n "${MASTER[b]}" ]; then
        nft -f - <<N || echo "mesh: the rules for a silent connection were not set: one on which the other side only receives stops when that side changes the master" >&2
table ip kiwi_mesh_try
delete table ip kiwi_mesh_try
table ip kiwi_mesh_try {
    set heard { typeof ct id; flags dynamic,timeout; size 65535; timeout 1s; }
    set silent { typeof ct id; flags dynamic,timeout; size 65535; timeout 5m; }
    set asked { typeof ct id; flags dynamic,timeout; size 65535; timeout 900ms; }
    set beside { typeof ip saddr; flags dynamic,timeout; size 65535; timeout 5m; }
    set unknown_a { typeof ct id; flags dynamic,timeout; size 65535; timeout 1m; }
    set unknown_b { typeof ct id; flags dynamic,timeout; size 65535; timeout 1m; }
    chain came {
        type filter hook prerouting priority mangle + 1; policy accept;
        iifname { "kiwi-mesh-a", "kiwi-mesh-b" } icmp type destination-unreachable icmp code host-unreachable jump unknown
        iifname { "kiwi-mesh-a", "kiwi-mesh-b" } tcp flags & (syn | ack) == (syn | ack) jump opened
        iifname "kiwi-mesh-*" meta l4proto tcp ct id != @heard add @heard { ct id } delete @silent { ct id }
    }
    chain unknown {
        ct id != @silent return
        iifname "kiwi-mesh-a" add @unknown_a { ct id }
        iifname "kiwi-mesh-b" add @unknown_b { ct id }
        ct id @unknown_a ct id @unknown_b return
        drop
    }
    chain opened {
        iifname "kiwi-mesh-a" fib saddr oifname "kiwi-mesh-a" delete @beside { ip saddr } return
        iifname "kiwi-mesh-b" fib saddr oifname "kiwi-mesh-b" delete @beside { ip saddr } return
        ct id @silent update @beside { ip saddr }
    }
    chain other {
        oifname "kiwi-mesh-a" dup to ${MASTER[b]}
        oifname "kiwi-mesh-b" dup to ${MASTER[a]}
    }
    chain left {
        type filter hook postrouting priority srcnat + 10; policy accept;
        oifname != { "kiwi-mesh-a", "kiwi-mesh-b" } return
        ip daddr != $subnet return
        meta l4proto != tcp return
        ct state != { new, established } return
        ct id @heard return
        ct state new ct id != @silent ip daddr @beside add @silent { ct id } add @asked { ct id } goto other
        ct id != @silent add @silent { ct id } add @asked { ct id } return
        ct id @asked return
        goto other
    }
}
N
    else
        nft delete table ip kiwi_mesh_try 2>/dev/null || true
    fi
fi
echo "mesh: $(ip -4 -o addr show 2>/dev/null | awk '$2 ~ /^kiwi-mesh-/ {printf "%s %s  ", $2, $4}')"
[ -z "$failed" ]
