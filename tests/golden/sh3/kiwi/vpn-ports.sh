#!/bin/bash
set -euo pipefail
last=${KIWI_VPN_PORTS_LAST:-/var/lib/kiwi-mesh/vpn-ports.nft}

# An accept in our table still goes through firewalld. The VPN client forwards to the machine with the VPN source intact.
# Neither path needs a change of zone. Remember the zone we wrote to, since the default can change between applies.
fw() {
    # If the daemon stops answering halfway through, do not wait another five seconds for each remaining port.
    [ -z "$silent" ] || return 124
    local rc=0
    if [ "$1" = --get-default-zone ]; then
        reply=$(timeout -k 1 5 firewall-cmd "$@" 2>/dev/null) || rc=$?
    else
        # A second add succeeds with ALREADY_ENABLED on stderr. Only the zone above is ever used as data.
        reply=$(timeout -k 1 5 firewall-cmd "$@" 2>&1) || rc=$?
    fi
    case $rc in 124|137) silent=1 ;; esac
    return "$rc"
}
firewalld() {       # STATE [RULE ...]. With no rules, close only what is still ours, also when the unit goes.
    local state=$1 zone scope rule entry pair rc reply silent=
    shift
    local -A wanted=() ours=() pairs=() present=()
    local -a opt
    fw --state || { [ "$?" = 252 ] && return 0; return 1; }    # 252: firewalld is not running
    if [ "$#" != 0 ]; then
        fw --get-default-zone && [[ $reply =~ ^[a-zA-Z0-9._-]+$ ]] || return 1
        zone=$reply
        for rule; do wanted["$zone $rule"]=1; pairs["$zone $rule"]=1; done
        # Gone has only the unit by the time the bundle leaves. Keep the very same check beside the record.
        { declare -f fw firewalld set_ports && echo 'set_ports "$@"'; } > "$state.sh.new" && sync "$state.sh.new" && mv -f "$state.sh.new" "$state.sh" || return 1
    fi
    if [ -s "$state" ]; then
        while read -r scope zone rule; do
            pairs["$zone $rule"]=1
            ours["$scope $zone $rule"]=1
        done < "$state" || return 1
    fi
    : > "$state.new" || return 1
    for pair in "${!pairs[@]}"; do
        read -r zone rule <<< "$pair"
        # A reload replaces the running list. Check both copies before touching either, even for an old zone.
        for scope in --permanent runtime; do
            opt=(); if [ "$scope" = --permanent ]; then opt=(--permanent); fi
            rc=0
            fw "${opt[@]}" --zone="$zone" --query-rich-rule="$rule" || rc=$?
            present[$scope]=$rc
            if [ "$rc" = 1 ]; then ours["$scope $pair"]=''
            elif [ "$rc" != 0 ]; then echo "firewalld: could not check the VPN port: $scope $pair" >&2; fi
        done
        for scope in --permanent runtime; do
            entry="$scope $pair"
            opt=(); if [ "$scope" = --permanent ]; then opt=(--permanent); fi
            if [ -n "${wanted[$pair]:-}" ] && [ "${present[$scope]}" = 1 ]; then
                if ! fw "${opt[@]}" --zone="$zone" --add-rich-rule="$rule"; then echo "firewalld: could not open the VPN port: $entry" >&2
                elif [[ $reply != *ALREADY_ENABLED* ]]; then ours["$entry"]=1
                else present[$scope]=0; fi
            fi
            # A person's permanent rule owns the running copy too, even if we added it before the reload.
            if [ "$scope" = runtime ] && [ "${present[--permanent]}" = 0 ] && [ -z "${ours["--permanent $pair"]:-}" ]; then continue; fi
            [ -n "${ours[$entry]:-}" ] || continue
            if [ -z "${wanted[$pair]:-}" ] && (( present[runtime] <= 1 && present[--permanent] <= 1 )); then
                if fw "${opt[@]}" --zone="$zone" --remove-rich-rule="$rule"; then continue; fi
                echo "firewalld: could not close the VPN port: $entry" >&2
            fi
            echo "$entry" >> "$state.new" || return 1
        done
    done
    sync "$state.new" && mv -f "$state.new" "$state" || return 1
    if [ ! -s "$state" ]; then rm -f "$state" "$state.sh"; fi
}
ufw_ports() {
    local state=$1 status
    shift
    status=$(LC_ALL=C LANGUAGE='' timeout -k 1 5 ufw status 2>&1) || return 1
    if [ "$status" = 'Status: inactive' ]; then
        [ -s "$state" ] || return 0
    elif [ "${status%%$'\n'*}" != 'Status: active' ]; then return 1; fi
    if [ "$#" != 0 ]; then
        { declare -f ufw_ports set_ports && echo 'set_ports "$@"'; } > "$state.sh.new" && sync "$state.sh.new" && mv -f "$state.sh.new" "$state.sh" || return 1
    fi
    # ufw allow can replace a deny or change somebody's comment. Read and write under ufw's own lock, as kiwi-stack does.
    LC_ALL=C LANGUAGE='' /usr/bin/python3 - "$state" "$@" 3<<<"$status" >&2 2>/dev/null <<'PY' || return 1
import gettext, os, shutil, signal, sys
from ipaddress import ip_network
from pathlib import Path
from ufw.common import UFWRule
from ufw.frontend import UFWFrontend
from ufw.util import create_lock, hex_encode

gettext.install("ufw")
sys.argv[0] = shutil.which("ufw")       # ufw checks the program and the directories above it
state = Path(sys.argv[1])
mark = hex_encode("kiwi vpn-ports")
# Bound the wait for the lock and for each change. A long list can take longer than one of those waits.
signal.alarm(5)
lock = create_lock()
fw = UFWFrontend(False).backend
# If the list changed while we waited, or ufw warned about a rule it skipped, leave it for the next apply.
status = os.fdopen(3).read().rstrip("\n")
active = status != "Status: inactive"
if fw.is_enabled() != active or fw.get_status().rstrip("\n") != status:
    sys.exit(1)

def rule(key):
    iface, source, port, proto = key
    r = UFWRule("allow", proto, port, src=source, comment=mark)
    r.set_interface("in", iface)
    r.normalize()
    return r

# A saved rule with a changed comment, action or scope belongs to the person who changed it.
saved = {tuple(line.split()) for line in state.read_text().splitlines()} if state.exists() else set()
ours, other = {}, []
for r in fw.get_rules_ipv4():
    if r.forward or r.direction != "in":
        continue
    key = r.interface_in, r.src, r.dport, r.protocol
    if r.comment == mark and key in saved and r.match(rule(key)) == 0:
        ours[key] = r
    else:
        other.append(r)

def ends(port):
    a, _, b = port.partition(":")
    return int(a), int(b or a)

wanted, said = set(), set()
for entry in sys.argv[2:]:
    iface, source, port, proto = entry.split()
    low, high = ends(port)
    # ufw has already resolved profiles. Leave the rest of a range open on either side of a person's port.
    parts = [(low, high)]
    for r in other:
        if r.protocol not in ("any", proto):
            continue
        on = r.interface_in
        if on and on != iface and not (on.endswith("+") and iface.startswith(on[:-1])):
            continue
        if not ip_network(source).overlaps(ip_network(r.src)):
            continue
        if r.dport == "any":
            parts = []
            break
        for p in r.dport.split(","):
            a, b = ends(p)
            parts = [(x, y) for start, end in parts
                     for x, y in ((start, min(end, a - 1)), (max(start, b + 1), end)) if x <= y]
    if parts != [(low, high)] and (port, proto) not in said:
        print("ufw: leaving existing rules for %s/%s in place" % (port, proto))
        said.add((port, proto))
    for a, b in parts:
        r = rule((iface, source, str(a) if a == b else "%d:%d" % (a, b), proto))
        wanted.add((iface, r.src, r.dport, proto))

def save(keys):
    tmp = Path(str(state) + ".new")
    with tmp.open("w") as f:            # on the disk before ufw's own file: a rule nobody has listed counts as a person's
        f.write("".join(" ".join(k) + "\n" for k in sorted(keys)))
        f.flush()
        os.fsync(f.fileno())
    tmp.replace(state)
    folder = os.open(state.parent, os.O_RDONLY)
    os.fsync(folder)
    os.close(folder)

# Disabled ufw keeps user.rules for the next enable. Only take back stale rules while it is off.
if not active:
    wanted.intersection_update(ours)
# If interrupted, Gone can still find every rule we wrote. Never ask ufw to reload the user's chains.
save(wanted | ours.keys())
for key in sorted(wanted - ours.keys()):
    signal.alarm(5)
    fw.set_rule(rule(key), allow_reload=False)
for key in sorted(ours.keys() - wanted):
    signal.alarm(5)
    ours[key].remove = True
    fw.set_rule(ours[key], allow_reload=False)
save(wanted)
PY
    if [ ! -s "$state" ]; then rm -f "$state" "$state.sh"; fi
}
set_ports() (      # apply|gone|retry STATE [RULE ...]
    local action=$1 state=$2 unit=$2.service name=${2##*.} check=firewalld cmd=firewall-cmd
    if [ "$name" = ufw ]; then check=ufw_ports; cmd=ufw; fi
    shift 2
    [ -s "$state" ] || { [ "$#" != 0 ] && command -v "$cmd" >/dev/null 2>&1; } || return 0
    umask 077
    mkdir -p "${state%/*}" && exec 8<"${state%/*}" && flock 8 || return 1
    # A new apply takes over from a pending retry under the same lock.
    if [ "$action" = retry ] && [ ! -e "$unit" ]; then return 0; fi
    if command -v "$cmd" >/dev/null 2>&1; then
        "$check" "$state" "$@" || echo "$name: could not set the ports open on the VPN" >&2
    elif [ "$#" = 0 ]; then
        # The firewall was uninstalled. There is nothing to retry.
        rm -f "$state" "$state.sh"
    fi
    if [ "$#" != 0 ] || [ ! -s "$state" ]; then
        if [ -f "$unit" ]; then
            systemctl disable "${unit##*/}" || echo "$name: could not turn off the retry" >&2
            rm -f "$unit"
        fi
    elif [ "$action" = retry ]; then
        return 1
    elif [ ! -e "$unit" ]; then
        # With the module gone there may be no next apply. The retry must last over a reboot with the firewall still down.
        printf '%s\n' '[Unit]' "After=$name.service" "ConditionPathExists=$unit" '[Service]' \
            "ExecStart=/bin/bash $state.sh retry $state" 'Restart=on-failure' 'RestartSec=1min' '[Install]' 'WantedBy=multi-user.target' > "$unit" || return 1
        if systemctl enable "$unit"; then systemctl start --no-block "${unit##*/}"
        else rm -f "$unit"; echo "$name: could not arrange another try" >&2; fi
    fi
)
open_ports() {
    local rules=() ports=()
    set_ports apply "${last%/*}/vpn-ports.firewalld" "${rules[@]}" || echo "firewalld: could not set the ports open on the VPN" >&2
    set_ports apply "${last%/*}/vpn-ports.ufw" "${ports[@]}" || echo "ufw: could not set the ports open on the VPN" >&2
}

if [ "${1:-}" = firewalld ]; then open_ports; exit 0; fi
# kiwi-server: the mesh app opens the same ports as the VPN client. What may be opened on this machine from the VPN: its web
# server, SSH, what its apps name (`firewall:` with scope vpn-client in their module.yaml) and what a person added
# (mesh.vpn_ports). Answers and ping come through, and what the machine and its containers open themselves is not looked at.
# One nftables table for IPv4 and IPv6, replaced in one step, before the VPN's interfaces are up (kn-vpn-ports.service) and
# with every apply. Rules that do not load change nothing: those before stay, also over a restart ($last). A machine that
# has none yet opens SSH only (nothing with mesh_ssh off). Either way this ends with an error, and so does the apply.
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
    if [ "${1:-}" != nft ]; then open_ports; fi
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
