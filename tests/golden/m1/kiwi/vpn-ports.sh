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
    command -v firewall-cmd >/dev/null 2>&1 || return 0
    fw --state || { [ "$?" = 252 ] && return 0; return 1; }    # 252: firewalld is not running
    if [ "$#" != 0 ]; then
        fw --get-default-zone && [[ $reply =~ ^[a-zA-Z0-9._-]+$ ]] || return 1
        zone=$reply
        for rule; do wanted["$zone $rule"]=1; pairs["$zone $rule"]=1; done
        # Gone has only the unit by the time the bundle leaves. Keep the very same check beside the record.
        { declare -f fw firewalld set_ports && echo 'set_ports "$@"'; } > "$state.sh.new" && mv -f "$state.sh.new" "$state.sh" || return 1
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
    mv -f "$state.new" "$state" || return 1
    if [ ! -s "$state" ]; then rm -f "$state" "$state.sh"; fi
}
set_ports() (      # apply|gone|retry STATE [RULE ...]
    local action=$1 state=$2 unit=$2.service
    shift 2
    [ -s "$state" ] || { [ "$#" != 0 ] && command -v firewall-cmd >/dev/null 2>&1; } || return 0
    umask 077
    mkdir -p "${state%/*}" && exec 8<"${state%/*}" && flock 8 || return 1
    # A new apply takes over from a pending retry under the same lock.
    if [ "$action" = retry ] && [ ! -e "$unit" ]; then return 0; fi
    firewalld "$state" "$@" || echo "firewalld: could not set the ports open on the VPN" >&2
    if [ "$#" != 0 ] || [ ! -s "$state" ]; then
        if [ -f "$unit" ]; then
            systemctl disable "${unit##*/}" || echo "firewalld: could not turn off the retry" >&2
            rm -f "$unit"
        fi
    elif [ "$action" = retry ]; then
        return 1
    elif [ ! -e "$unit" ]; then
        # With the module gone there may be no next apply. The retry must last over a reboot with firewalld still down.
        printf '%s\n' '[Unit]' 'After=firewalld.service' "ConditionPathExists=$unit" '[Service]' \
            "ExecStart=/bin/bash $state.sh retry $state" 'Restart=on-failure' 'RestartSec=1min' '[Install]' 'WantedBy=multi-user.target' > "$unit" || return 1
        if systemctl enable "$unit"; then systemctl start --no-block "${unit##*/}"
        else rm -f "$unit"; echo "firewalld: could not arrange another try" >&2; fi
    fi
)
open_ports() {
    local rules=(
    )
    set_ports apply "${last%/*}/vpn-ports.firewalld" "${rules[@]}" || echo "firewalld: could not set the ports open on the VPN" >&2
}

open_ports
