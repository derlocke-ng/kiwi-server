#!/usr/bin/env sh
# The firewall, the routes and the links of the WireGuard server of gate.home: wg0's PostUp.
#
# Close before wg0 comes up. Keep DNS, the control node and SSH while the routes and tables change.
# One filter commit opens the VPN. A retry only adds what was missing.
#
#   start.sh          a start
#   start.sh closed   before wg0 is there (run.sh): closed, and nothing else
#   start.sh again    a start, unless one came to its end meanwhile (run.sh, after one that did not)
log=/dev/null; if ( : >> /proc/1/fd/1 ) 2>/dev/null; then log=/proc/1/fd/1; fi
rules_file=/etc/wireguard/groups.rules spare=/etc/wireguard/groups.spare     # (kiwi-server writes both, the same text)
# Our image chose the backend for all commands before wg0 came up. In other images prefer
# iptables-nft where the image has it: on an nf_tables host (Debian 13, Fedora) the
# legacy xtables calls fail inside the container with "Permission denied" on every
# table, the nft ones work — found on the first master (kiwi-server, problem 42)
ipt=iptables; if ! command -v kiwi-iptables >/dev/null 2>&1 && command -v iptables-nft >/dev/null 2>&1; then ipt=iptables-nft; fi

# ---- one start at a time ------------------------------------------------------------------------------------------------------
# A start holds the lock from here to its end, and what it leaves behind takes it for each change and looks first whether its start is
# still the newest: nothing of an older one changes anything any more
exec 9>>/run/kiwi-start.lock
flock -w 60 9 || { echo "vpn-server: The firewall lock was busy. Nothing changed." >&2; exit 1; }
locked() { { flock 9 && current && "$@"; } 9>>/run/kiwi-start.lock; }
current() { [ "$(cat /run/kiwi-start 2>/dev/null)" = "$start" ]; }
# Kiwi-server reads the last completed load. Until /run agrees, run.sh can retry.
state() {
    since=$(date +%s) || return 1
    if read -r word second rest 2>/dev/null < /etc/wireguard/firewall.state && [ "$word $rest" = "$1 $2" ]; then since=$second; fi
    echo "$1 $since${2:+ $2}" > /run/kiwi-firewall.new || return 1
    if [ "$1" != starting ]; then
        cp /run/kiwi-firewall.new /etc/wireguard/firewall.state.new && chmod 0644 /etc/wireguard/firewall.state.new &&
            mv -f /etc/wireguard/firewall.state.new /etc/wireguard/firewall.state || return 1
    fi
    mv -f /run/kiwi-firewall.new /run/kiwi-firewall
}
again=${1:-}
if [ "$again" = again ] && grep -q '^open ' /run/kiwi-firewall 2>/dev/null; then exit 0; fi
state starting '' || exit 1
# The VPN carries IPv4 only: WireGuard takes no other address from a peer. These rules say it once more. A kernel without IPv6
# refuses them, and the VPN starts all the same
no_ipv6() { ip6tables -w 5 -C "$@" -j DROP 2>/dev/null || { hook=$1; shift; ip6tables -w 5 -I "$hook" 1 "$@" -j DROP 2>/dev/null; }; }
if [ -e /proc/net/if_inet6 ] && command -v ip6tables >/dev/null 2>&1; then
    { no_ipv6 INPUT -i wg+ && no_ipv6 FORWARD -i wg+ && no_ipv6 FORWARD -o wg+; } ||
        echo "vpn-server: The kernel refused the IPv6 rules. WireGuard itself takes no IPv6 from the VPN." >&2
fi

# ---- rules, and a load of them ------------------------------------------------------------------------------------------------
# Rules are lines "TABLE RULE" here, each in chains of our own; KIWI_INPUT is the one INPUT jumps to first, and so on. The last line
# is `whole`: what has none was cut off, and is not loaded.
# What gives something or only refines stands in a part: from `part NAME` to `part`. One that the kernel refuses is left out ($left),
# and what stands behind `else` counts instead. A peer block also needs that partner's routes.
# What refuses stands in no part, always in the filter table
left=''
leave() { case " $left " in *" $1 "*) ;; *) left="$left $1"; echo "vpn-server: The firewall left out $1." >&2 ;; esac; }
is_left() { case " $left " in *" $1 "*) ;; *) return 1 ;; esac; }
but() { for i in $left; do case $i in $1) ;; *) printf ' %s' "$i" ;; esac; done; }
restore() {     # (the legacy one waits for the lock of another that writes, 5 s at most)
    if [ "$ipt" = iptables ]; then iptables-restore -w 5 --noflush; else "$ipt-restore" --noflush; fi
}
load() {        # TABLE CHAIN...: stdin's rules for this table in one commit. CHAIN and all they name are emptied and filled anew
    table=$1; shift
    text=$( { for chain; do
            case $chain in KIWI_INPUT|KIWI_FORWARD|KIWI_OUTPUT|KIWI_PREROUTING|KIWI_POSTROUTING)
                "$ipt" -w 5 -t "$table" -C "${chain#KIWI_}" -j "$chain" 2>/dev/null || echo "$table -I ${chain#KIWI_} 1 -j $chain" ;;
            esac; done; cat; } | awk -v table="$table" -v names="$*" -v left=" $left " \
        -v state="$state_match" -v ping="$no_ping" -v reject="$no_reject" -v marks="$no_connmark" '
        state && / -m conntrack / {
            if (/ --ctdir | --ctorig| --ctstate DNAT/) next
            sub(/-m conntrack --ctstate /, "-m state --state ")
        }
        ping && / --icmp-type / {
            if (/-j ACCEPT$/) next
            sub(/ --icmp-type [^ ]+/, "")
        }
        reject && / -j REJECT/ { sub(/ -j REJECT.*/, " -j DROP") }
        marks && part == "wg-masters" && / -j CONNMARK | -m connmark / { next }
        marks && / -o wg-fed .* -m connmark / { next }
        $1 == "peer" { missing = NF > 1 && index(left, " peer:" $2 " "); next }
        missing { next }
        $1 == "part" { part = $2; other = 0; next }
        $1 == "else" { other = 1; next }
        $1 == table && other == (part != "" && index(left, " " part " ") > 0) { sub(/^[a-z]+ /, ""); line[++n] = $0; names = names " " $0 }
        { last = $1 }
        END {
            print "*" table
            m = split(names, name, " ")
            for (i = 1; i <= m; i++) if (name[i] ~ /^KIWI_/ && !(name[i] in is)) { is[name[i]]; print ":" name[i] " - [0:0]" }
            for (i = 1; i <= n; i++) print line[i]
            if (last == "whole") print "COMMIT"
        }')
    case $text in *COMMIT) printf '%s\n' "$text" | restore ;; *) return 1 ;; esac
}
parts() {       # TABLE: the parts of $rules that have a rule in it
    printf '%s\n' "$rules" | awk -v table="$1" -v left=" $left " '$1 == "peer" { missing = NF > 1 && index(left, " peer:" $2 " "); next } missing { next }
        $1 == "part" { part = $2 } $1 == "else" { part = "" } $1 == table && part != "" && !said[part]++ { print part }'
}
tidy() {        # the chains in which sift tried something, also those of a start that was cut off there
    for table in nat mangle filter; do for do in -F -X; do
        for c in $("$ipt" -w 5 -t $table -S 2>/dev/null | awk '/^-N KIWI_TRY_/ {print $2}'); do "$ipt" -w 5 -t $table $do "$c"; done
    done; done
}
sift() {        # each part of $rules by itself, in chains that nobody uses: which ones does the kernel refuse?
    for table in nat mangle filter; do for part in $(parts $table); do
        is_left "$part" && continue
        printf '%s\nwhole\n' "$rules" | awk -v want="$part" -v table="$table" -v left=" $left " '
            $1 == "peer" { missing = NF > 1 && index(left, " peer:" $2 " "); next } $1 == "whole" { print; next } missing { next }
            $1 == "part" { part = $2 } $1 == "else" { part = "" }
            part == want && $1 == table { print "part " want; gsub(/KIWI_/, "KIWI_TRY_"); print }' | load $table 2>/dev/null || leave "$part"
    done; done
    tidy
}
put() { printf '%s\n' "$rules" | load "$@"; }
lacks() {       # TABLE: this kernel has no such table, and no rule needs it once the parts that stay out are gone
    ! "$ipt" -w 5 -t "$1" -S >/dev/null 2>&1 && printf '%s\n' "$rules" | awk -v table="$1" -v left=" $left " '
        $1 == "peer" { missing = NF > 1 && index(left, " peer:" $2 " "); next } missing { next }
        $1 == "part" { part = $2; other = 0; next }
        $1 == "else" { other = 1; next }
        $1 == table && other == (part != "" && index(left, " " part " ") > 0) { exit bad = 1 }
        END { exit bad }'
}

probe() {       # TABLE NAME RULE: no hook reaches this chain
    printf '*%s\n:KIWI_TRY_%s - [0:0]\n-A KIWI_TRY_%s %s\nCOMMIT\n' "$1" "$2" "$2" "$3" | restore 2>/dev/null
}
features() {
    state_match='' no_ping='' no_reject='' no_connmark=''
    if ! probe filter CT '-m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT'; then
        probe filter STATE '-m state --state ESTABLISHED,RELATED -j ACCEPT' || return 1
        state_match=1
    fi
    probe filter PING '-p icmp --icmp-type echo-request -j ACCEPT' || no_ping=1
    probe filter REJECT '-j REJECT' || no_reject=1
    no_cgroup=''
    probe filter CGROUP '-m cgroup --path / -j ACCEPT' || no_cgroup=1
}

whole_file() {
    awk 'NR == 1 { bad = $2 != "groups:"; for (i = 3; i <= NF; i++) want[$i] }
        end && NF { bad = 1 }
        /^# sum / { sum[$3] = $4 }
        /^#/ || !NF || /^:KIWI_GROUPS_(IN|FWD) - \[0:0\]$/ { next }
        $0 == "*filter" { table = 1; next }
        $0 == "COMMIT" { end = 1; next }
        table && $1 == "-A" && $2 ~ /^KIWI_GROUPS_(IN|FWD)$/ {
            if ($3 == "-s" && $4 in want) { want[$4] = 1; next }
            if ($3 == "-d" && $NF == "ACCEPT" && "answers" in sum) next
        }
        { bad = 1 }
        END { for (net in want) if (!want[net] || !(net in sum)) bad = 1; exit bad || !end }'
}
# Only the source with a missing or damaged rule is closed. A whole entry can still be from before a block or a device's own groups:
# this script knows the checksums of those. Not for a live file: it is newer than the script
check_groups() {        # TEXT live|minimum|''
    printf '%s\n' "$1" | awk -v kind="$2" '/^# sum / { sum[$3] = $4 }
        END {
            if (kind != "live") sum["10.8.239.0/24"] = kind == "minimum" ? "b340285c40e2046d17d1cbc9e977b837a5e625b3b7dd75cafc1afc8d77148f21" : "4caa2a8cc040737c267596bd0047135d5de54873ec3c21e374acd2c6fb0c214d"
            for (net in sum) print net, sum[net]
        }' | while read -r net expected; do
        lines=$(printf '%s\n' "$1" | awk -v net="$net" '$1 == "-A" && ($3 == "-s" ? $4 : "answers") == net') || return 1
        sum=$(printf '%s\n' "$lines" | sha256sum) || return 1
        if [ "${sum%% *}" != "$expected" ]; then echo "$net"
        elif printf '%s\n' "$lines" | grep -q ' -m cgroup '; then
            # A cgroup path can disappear even on a kernel that knows the match.
            [ -z "$no_cgroup" ] && printf '%s\n' "$lines" | awk '{$2="KIWI_TRY_CGROUP"; print "filter " $0} END {print "whole"}' | load filter 2>/dev/null || echo "$net"
        fi
    done
}
from_spare() {          # Keep the primary order and checksums, including the translated links before the groups.
    printf '%s\n' "$backup" "$groups" | awk -v bad="$bad" '
        BEGIN { n = split(bad, names); for (i=1; i<=n; i++) replace[names[i]] }
        /^# groups:/ { copy++; group="" }
        /^# group / { group=$3 }
        $1 == "-A" {
            net = $3 == "-s" ? $4 : "answers"
            if (net in replace) {
                k = group SUBSEP net
                if (copy == 1) { lines[k] = lines[k] $0 "\n"; available[net] }
                else if (!(net in available)) print
                else if (lines[k]) { printf "%s", lines[k]; lines[k] = "" }
                next
            }
        }
        copy == 2'
}
keep() { [ "$1" = live ] && [ -n "$allowed" ] && rights=$allowed; }
read_groups() {
    groups=$(cat "$rules_file" 2>/dev/null) || groups=''
    shut='' rights='' have=''
    if printf '%s\n' "$groups" | whole_file; then
        bad=$(check_groups "$groups" "$1") || return 1
        if [ -z "$bad" ]; then have=$(printf '%s\n' "$groups" | sha256sum) || return 1; fi
    else
        shut=all; bad=all; groups=''
        # The spare can be older than the last successful live update.
        if keep "$1"; then return 0; fi
    fi
    if [ -n "$bad" ]; then
        backup=$(cat "$spare" 2>/dev/null) || backup=''
        if printf '%s\n' "$backup" | whole_file; then
            if [ "$shut" = all ]; then groups=$backup               # (its names: every group stays closed until a good file is there)
            else
                # Only a damaged entry: a whole one that this script does not know can be newer than the spare's.
                bad=$(check_groups "$groups" live) || return 1
                repaired=$(from_spare) || return 1
                if printf '%s\n' "$repaired" | whole_file; then groups=$repaired; fi
            fi
            bad=$(check_groups "$groups" "$1") || return 1
        fi
    fi
    for net in $bad; do
        case $net in all|answers) shut=all; continue ;; esac
        leave "group:$net"
        # A file from before a device's own groups: closed ahead of the range it is in.
        case $groups in *" -s $net "*) ;; *) groups="# group $net ($net)
-A KIWI_GROUPS_FWD -s $net -j DROP
$groups" ;; esac
    done
    if [ -n "$bad" ]; then
        source=$(cat /etc/wireguard/groups.minimum 2>/dev/null) || source=''
        # A previous minimum can give back a right the new file took away.
        if [ -n "$groups" ] && [ "$(printf '%s\n' "$groups" | grep '^# minimum ')" != "$(printf '%s\n' "$source" | grep '^# minimum ')" ]; then source=''; fi
        if ! printf '%s\n' "$source" | whole_file || ! missing=$(check_groups "$source" "${1:-minimum}") || [ -n "$missing" ]; then
            keep "$1" || leave group:rights
            return 0
        fi
    else source=$groups; fi
    rights=$(printf '%s\n' "$source" | awk '
        $2 == "KIWI_GROUPS_FWD" && $3 == "-s" && !/ -o | icmp / {
            $2 = "KIWI_SHUT_MAY"; sub(/^RETURN$/, "ACCEPT", $NF); print "filter " $0
        } END { print "filter -A KIWI_SHUT_MAY -j ACCEPT" }')
}
cut_off() {
    [ -s /etc/wireguard/cut-keys ] || return 0
    addresses=$(bash /etc/wireguard/run.sh cut-addresses) || return 1
    for address in $addresses; do echo "filter -A KIWI_CUT -s $address -j DROP" || return 1; done
}

# The rights below, each source by itself. One with a rule that the kernel refuses has less: a blocked port closes the whole address, and
# no single port is given. When that is refused too, it has nothing
by_source() {
    awk 'BEGIN { print "filter -A KIWI_SHUT_NO -j DROP" }
        $4 != "-s" { print; next }
        { net = $5; less = $0; sub(/_MAY /, "_LESS ", less); print "part group:rights:" net; print }
        !said[net]++ {
            print "else"; print "filter -A KIWI_SHUT_MAY -s " net " -j KIWI_SHUT_LESS"
            print "part group:less:" net; print "else"; print "filter -A KIWI_SHUT_LESS -s " net " -j KIWI_SHUT_NO"
        }
        / -[pm] / { if (/ACCEPT$/) less = ""; else sub(/ -[pm] .*/, " -j DROP", less) }
        { print "part group:less:" net; print less; print "part" }'
}
# What works while it is closed, and for a group whose rules are refused: the names; for the control node and the admin groups the way to the
# control node and SSH, as far as the groups' own rules (read_groups: $rights) give it. So closed never gives what open refuses
minimum() {
    printf '%s\n' "$gone" || return 1
    cat <<'RULES'
filter -A KIWI_SHUT_IN -i wg0 -p udp --dport 53 -j ACCEPT
filter -A KIWI_SHUT_IN -i wg0 -p tcp --dport 53 -j ACCEPT
filter -A KIWI_SHUT_IN -j DROP
filter -A KIWI_SHUT -i wg0 -o wg0 -j KIWI_SHUT_VPN
filter -A KIWI_SHUT -j DROP
filter -A KIWI_SHUT_VPN -d 10.8.240.0/20 -j DROP
# answers first, whoever gives them
filter -A KIWI_SHUT_VPN -p tcp --sport 22 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
# With no control address, let the group rules decide who can reach the page and API.
filter -A KIWI_SHUT_VPN -p tcp --sport 443 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
filter -A KIWI_SHUT_VPN -d 10.8.0.0/16 -p tcp --dport 443 -j KIWI_SHUT_WHO
filter -A KIWI_SHUT_VPN -p tcp --sport 8740 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
filter -A KIWI_SHUT_VPN -d 10.8.0.0/16 -p tcp --dport 8740 -j KIWI_SHUT_WHO
filter -A KIWI_SHUT_VPN -p icmp -j DROP
filter -A KIWI_SHUT_VPN -d 10.8.0.0/16 -p tcp --dport 22 -j KIWI_SHUT_WHO
filter -A KIWI_SHUT_VPN -j DROP
filter -A KIWI_SHUT_WHO -s 10.8.3.0/24 -j KIWI_SHUT_MAY
filter -A KIWI_SHUT_WHO -s 10.8.0.0/24 -j KIWI_SHUT_MAY
filter -A KIWI_SHUT_WHO -j DROP
RULES
    if ! is_left group:rights; then printf '%s\n' "$rights" | by_source; return; fi
    by_source <<'RULES'
# No usable file. Decide each device before its range, including the plain VPN subnet.
filter -A KIWI_SHUT_MAY -s 10.8.3.0/24 -d 10.8.0.0/16 -j ACCEPT
filter -A KIWI_SHUT_MAY -s 10.8.0.0/24 -j ACCEPT
filter -A KIWI_SHUT_MAY -j DROP
RULES
}
guards() {
    cat <<'RULES'
filter -A KIWI_INPUT -i wg0 -j KIWI_CUT
filter -A KIWI_FORWARD -i wg0 -j KIWI_CUT
RULES
}
closed() {
    minimum && guards && cat <<'RULES'

filter -A KIWI_INPUT -i wg+ -j KIWI_SHUT_IN
filter -A KIWI_FORWARD -j KIWI_SHUT
whole
RULES
}

# ---- open: the rules of this master itself ------------------------------------------------------------------------------------
own_rules() {
    cat <<'RULES'

# no TCP segment bigger than the tunnels carry: their MTU less 40 bytes of IPv4 and
# TCP headers, on every SYN both ways. Not --clamp-mss-to-pmtu: it reads only the
# interface a SYN leaves by, and the way back can be narrower (the v1 master: wg0
# 1352, the exit tunnel 1344, every first full-size upload segment bounced).
# --set-mss never raises a smaller MSS.
part mss
mangle -A KIWI_FORWARD -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1336
part
# the VPN's clients on the Internet. One line translates for every group in the VPN's subnet: who has no Internet is refused by
# its group's rules
part internet
nat -A KIWI_POSTROUTING -s 10.8.0.0/16 -o eth0 -j MASQUERADE
else
filter -A KIWI_FORWARD -i wg0 -o eth0 ! -d 172.64.0.0/24 -j DROP
part containers
# the master itself and its containers reach the nodes as the server's mesh address
nat -A KIWI_POSTROUTING -s 172.64.0.0/24 -o wg0 -j MASQUERADE
part
# This master's DNS server at one more address, the same on every master of the network (kiwi-server
# docs/design/one-address.md): who asks 10.8.254.53 is answered by the master its VPN goes through, and has nothing to change
# when that is another one (Android ends every connection of a VPN whose name servers change). It is on this interface
# only and no master sends it on. Names and ping, nothing else of this master.
filter -A KIWI_INPUT -i wg0 -d 10.8.254.53 -p udp ! --dport 53 -j REJECT
filter -A KIWI_INPUT -i wg0 -d 10.8.254.53 -p tcp ! --dport 53 -j REJECT
# clients never reach the docker network behind the server; the answers to what the
# master and its containers start towards the mesh still have to get back (below, NAT)
filter -A KIWI_FORWARD -s 10.8.0.0/16 -d 172.64.0.0/24 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
filter -A KIWI_FORWARD -s 10.8.0.0/16 -d 172.64.0.0/24 -j DROP
# the groups, and what each may reach: groups.rules beside this script
filter -A KIWI_INPUT -i wg0 -j KIWI_GROUPS_IN
filter -A KIWI_FORWARD -j KIWI_GROUPS_FWD
# the nodes this master hands visitors on to ask its port 80 for the addresses the network's own
# machines come from (fail2ban there never bans them): port 80 has nothing else but redirects
filter -A KIWI_INPUT -p udp -m udp --dport 51820 -j ACCEPT
filter -A KIWI_INPUT -p tcp -m tcp --dport 80 -j ACCEPT
filter -A KIWI_FORWARD -i wg0 -j ACCEPT
filter -A KIWI_FORWARD -o wg0 -j ACCEPT
# the double hop (below): the server's own ports answer on the real interface
part marks
mangle -A KIWI_OUTPUT -p udp --sport 51820 -j MARK --set-mark 65
mangle -A KIWI_OUTPUT -p tcp --sport 80 ! -d 10.8.0.0/16 -j MARK --set-mark 65
part
RULES
}

# ---- open: the groups, and what each may reach --------------------------------------------------------------------------------
# groups.rules is loaded as a whole, and again whenever it changes: a machine added to the network, or another rule for a group,
# counts within seconds, and nobody's VPN is cut for it. Each group is a part. One that is left out stays as it is while the VPN is closed. shut=all: there is no good file, so every client does but those
# of 10.8.0.0/24 outside the groups
group_rules() {
    if [ "$shut" = all ]; then cat <<'RULES'
filter -A KIWI_GROUPS_IN -i wg0 ! -s 10.8.0.0/24 -j KIWI_SHUT_IN
filter -A KIWI_GROUPS_FWD -i wg0 ! -s 10.8.0.0/24 -j KIWI_SHUT
RULES
    else printf '%s\n' "$groups" | awk '
        $1 != "-A" { next }
        $3 != "-s" { print "part"; print "filter " $0; next }
        { print "part group:" $4 }
        !said[$4]++ { print "else"; print "filter -A KIWI_GROUPS_IN -s " $4 " -j KIWI_SHUT_IN"; print "filter -A KIWI_GROUPS_FWD -s " $4 " -j KIWI_SHUT"; print "part group:" $4 }
        { print "filter " $0 }
        END { print "part" }'
    fi
}

# ---- open: the links to other masters -----------------------------------------------------------------------------------------

# ---- the routes, the addresses and the links -----------------------------------------------------------------------------------
# Single commands, and one that fails says so in the log. What cannot do without one goes by way: it is left out then. The policy rules have
# places of their own, and one that is there stays: 80 and 81 the link to the other master, 90 a translated link, 100 the local table behind
# those, 110 the real interface. 111, a linked network as the exit, is made anew: another group may have it now
way() {         # PART COMMAND...
    name=$1; shift
    "$@" || {
        echo "vpn-server: The command '$*' failed." >&2
        [ "$name" = peer ] || leave "$name"   # fed_peers names the failed partner
        return 1
    }
}
rule() { said=$(ip rule add pref "$@" 2>&1) || case $said in *exists*) ;; *) echo "$said" >&2; return 1 ;; esac; }
own_ways() {    # what the names and the way to the admins need, before anything else
    # The interface route can cover just the server's /24. Answers to the other groups must go through wg0 too.
    ip route replace 10.8.0.0/16 dev wg0
    ip addr replace 10.8.254.53/32 dev wg0
    real_way
    # MTU: wg0 carries what the client configs say; left alone, wg-quick
    # sizes it from the stack network (bridge - 80).
    ip link set dev wg0 mtu 1376
}
real_way() {
    # the server's own ports, WireGuard's first of all, answer on the real interface
    way exit ip route replace default via 172.64.0.1 dev eth0 table 201
    way exit rule 110 fwmark 65 table 201
}
exit_way() {    # the double hop: everything else leaves through the VPN client, once those ports have their own way. Without it the clients have no Internet
    if is_left exit || is_left marks; then leave internet
    elif way internet ip route replace default via 172.64.0.2; then
        real=''
        ip route del default via 172.64.0.1 2>/dev/null
    else retry_route=1
    fi
}

# ---- the start ----------------------------------------------------------------------------------------------------------------
filter_chains="KIWI_INPUT KIWI_FORWARD KIWI_CUT"
shut_down() { rules=$(closed) && { put filter $filter_chains || { sift; put filter $filter_chains; }; }; }
features && read_groups && gone=$(cut_off) || exit 1
tidy
if [ "$again" = closed ]; then : > /run/kiwi-start && shut_down; exit; fi
start="$$ $(cat /proc/uptime)"
echo "$start" > /run/kiwi-start || exit 1
if ! shut_down; then
    echo "vpn-server: The firewall refused the closed rules." >&2
    exit 1
fi
own_ways

all_rules() {
    guards && own_rules && minimum && group_rules && echo whole
}
nat() { put nat KIWI_PREROUTING KIWI_OUTPUT KIWI_POSTROUTING; }
marks() { put mangle KIWI_PREROUTING KIWI_FORWARD KIWI_OUTPUT && marked=1; }
tables() {
    # WireGuard must still answer if the next commit removes its mark.
    [ -n "$real" ] || ip route replace default via 172.64.0.1 || return 1
    real=1
    for table in marks nat; do
        if ! "$table"; then
            [ "$1" = last ] || return 1
            if [ "$table" = marks ]; then missing=$(parts mangle); else missing=$(parts nat); fi
            for part in $missing; do
                if ! is_left "$part"; then leave "$part"; anew="$anew $part"; fi
            done
            "$table" || lacks "$([ "$table" = marks ] && echo mangle || echo nat)" || return 1
        fi
    done
    exit_way
    put filter $filter_chains
}
open_up() {
    anew='' real='' retry_route=''
    rules=$(all_rules) || return 1
    tables first || { sift; tables last; }
}
if ! open_up; then
    state closed ''
    echo "vpn-server: The firewall is closed. DNS, the control node and SSH remain available to administrators. It will try again in a minute." >&2
    exit 0
fi
stands() {
    names='' without=''
    if [ "$shut" = all ]; then names=all
    else names=$(printf '%s\n' "$groups" | awk -v left=" $left " '/^# group / {net = $4; gsub(/[():]/, "", net); if (index(left, " group:" net " ")) {printf "%s%s", c, $3; c = ","}}'); fi
    set -- ${names:+"groups=$names"}
    for i in $left; do case $i in group:*) ;; peer:*) ;; wg-*) set -- "$@" "$i" ;; *) without="$without${without:+,}$i" ;; esac; done
    set -- "$@" ${without:+"without=$without"}
    publish=1
    state open "$*" && publish=''
}

# ---- what goes on after it ------------------------------------------------------------------------------------------------------
change() {
    state starting '' || return 1
    "$@"; result=$?
    stands && return "$result"
}
group_load() { put filter KIWI_GROUPS_IN KIWI_GROUPS_FWD KIWI_CUT; }
load_groups() {
    old=$left previous=$groups was=$shut allowed=$rights
    left=$(but 'group:*')
    if [ -n "$have" ]; then live=live; fi
    if read_groups "$live" && rules=$(minimum && group_rules && echo whole) && { group_load || { sift; group_load; }; }; then
        case "$left" in *group:*) have='' ;; esac
    else
        left=$old groups=$previous shut=$was rights=$allowed have=''
        return 1
    fi
}
cut_load() { printf '%s\nwhole\n' "$now" | load filter KIWI_CUT; }
try_again() {       # Only add missing parts. The working rules, links and default route stay in use.
    old=$left
    for part in $anew; do case $part in wg-*) ;; *) left=$(but "$part") ;; esac; done
    if is_left exit; then left=$(but exit); real_way; is_left exit || is_left marks || retry_route=1; fi
    case " $anew " in *" marks "*) retry_route=1 ;; esac
    if [ -n "$retry_route" ] && ! is_left exit && ! is_left marks; then left=$(but internet); fi
    if [ "$old" = "$left" ]; then return; fi
    if ! rules=$(all_rules) || ! marks; then left=$old; return 1; fi
    if ! nat; then left=$old; marks; return 1; fi
    case " $old " in *" internet "*)
        if ! is_left internet; then
            exit_way
            if is_left internet && ! nat; then left=$old; nat && marks; return 1; fi
        fi ;;
    esac
    if ! put filter $filter_chains; then
        left=$old
        if is_left marks; then ip route replace default via 172.64.0.1 || return 1; fi
        nat && marks
        return 1
    fi
    anew=''
    is_left internet || retry_route=''
}
watch() {
    n=0 live=''
    case "$left" in *group:*) have='' ;; esac
    while sleep 5 && current; do
        n=$((n + 1))
        [ -z "$publish" ] || locked stands
        if now=$(cut_off) && [ "$now" != "$gone" ] && locked cut_load; then gone=$now; fi
        now=$(sha256sum 2>/dev/null < "$rules_file") || now=missing
        if [ "$now" != "$have" ]; then locked change load_groups || echo "vpn-server: The group update failed. It will be retried."; fi
        if [ $((n % 12)) = 0 ]; then
            case " $left " in
                *" wg-fed "*|*" wg-masters "*|*" peer:"*|*" exit "*) locked change try_again ;;
                *) [ -z "$anew$retry_route" ] || locked change try_again ;;
            esac
        fi
    done
}
( watch ) </dev/null >> "$log" 2>&1 9>&- &       # (a function without the brackets keeps a copy of 9, the lock, in busybox)
stands
exec 9>&-
