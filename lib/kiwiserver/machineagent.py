"""The agent on every machine (docs/design/scale.md; not agent.py, which is the app's own
kiwi-server that stays running on a person's computer): once a minute it tells the control node how
the machine is. It runs the same script the control node used to log in for (facts.SCRIPT) and
sends its output over the network's own HTTPS, signed with a key of the machine's own that
derives from the seed. The control node then knows a machine is up the moment it starts, and
looks at it without a login.

The agent runs signed orders and fetches changes to its bundles, the network's names and its VPN peers.
"""
import base64
import hashlib
import hmac
import os
import re
import secrets as pysecrets
import time

from . import applyask, atrest, facts, linkinfo, luks, modules as modmod, names as namesmod, remote, spare, unitsh, updateskip, util
from .util import KiwiError

DIR = "/etc/kiwi-server/agent"
SCRIPT_PATH = "/usr/local/sbin/kiwi-agent"
UNIT = "kiwi-agent"
FRESH = 150         # seconds a report counts as how the machine is now (it comes every minute)
SKEW = 300          # seconds a report's own time may be off the control node's
LIMIT = 512 * 1024  # bytes of a report

APPLY_LOCK = "/run/kiwi-apply.lock"     # held by whatever applies on the machine: an apply over SSH, the agent's pieces
ENGINE = "/var/lib/kiwi-server/engine"  # the pieces the agent ran, and what became of the ones that did not apply
# after an apply over SSH that went through: pieces of the agent's that had failed are tried anew, and `current` is what ran before that
# apply, so pieces of that name count as others too (by-ssh). Without this a person's answer over SSH left the agent with its question,
# and a change back to what it had run before was never made (29 Dec 2026)
OVER_SSH = "if [ -d %(e)s ]; then : > %(e)s/by-ssh && rm -f %(e)s/failed %(e)s/asks %(e)s/answer; fi" % {"e": ENGINE}
ORDERS = ("restart", "start", "stop", "update", "held", "again", "answer")   # what the agent takes; nothing else, never a command
ORDER_AGE = 900     # seconds an order counts; older ones are answered "too old" and not run

# How an agent finds the control node, this one and a desktop's (clientagent.py): shell, both scripts begin with it
WAYS = r'''
# the ways to the control node: its page's name, and its addresses (AT, addresses() in machineagent.py) for where the name
# does not resolve or leads nowhere. The way that answered is kept while it does. A web server without the page behind it
# (404, 421, 50x) is no answer
at=$(cat "$st/at" 2>/dev/null)
case " ${AT:-} " in *" ${at:-none} "*) ;; *) at= ;; esac
way() {         # [ADDRESS]: ask $URL there; none: by its name
    local n=${URL#https://}
    case $n in *:*) ;; *) n=$n:443 ;; esac
    at=${1:-}; lan_opt=()
    [ -z "$at" ] || lan_opt=(--connect-timeout 4 --resolve "$n:$at")
}
way "$at"
by() {          # SEND: a function that asks $URL with "${lan_opt[@]}" and prints the HTTP code; into $out, by a way that works
    local was=$at w first
    out=$("$1"); first=$out
    case $out in 404|421|50[234]) ;; [1-5][0-9][0-9]) return 0 ;; esac
    for w in name ${AT:-}; do
        [ "$w" != name ] || w=
        [ "$w" != "$was" ] || continue
        way "$w"; out=$("$1")
        case $out in
            404|421|50[234]) ;;
            [1-5][0-9][0-9]) if [ -n "$at" ]; then printf '%s\n' "$at" > "$st/at"; else rm -f "$st/at"; fi; return 0 ;;
        esac
        [ -z "${quick:-}" ] || break        # going down: seconds are left
    done
    way "$was"; out=$first
}
kiwi_header() {      # FIELD HEADERS: HTTP field names ignore case, and spaces and tabs around the value do not count
    LC_ALL=C awk -v field="x-kiwi-$1:" 'index(tolower($0), field) == 1 { sub(/^[^:]*:[ \t]*/, ""); sub(/[ \t]*\r?$/, ""); value=$0 } END { print value }' "$2"
}
'''

SCRIPT = r'''#!/bin/bash
# kiwi-server: this machine's machine agent (docs/design/scale.md). Every minute it tells the control node
# how this machine is: what the control node used to log in for. Signed with a key of this
# machine's own, sent over the network's own HTTPS. The control node's answer may carry orders for
# it, signed with the same key: restart, start or stop one of the stack's services, or run the
# update now. Nothing else: never a command, never a service outside the stack.
d=${KIWI_AGENT_DIR:-/etc/kiwi-server/agent}
. "$d/conf" || exit 0
st=${KIWI_AGENT_STATE:-/var/lib/kiwi-server/agent}; mkdir -p -m 0700 "$st" 2>/dev/null
''' + WAYS.strip("\n") + "\n" + atrest.OWN_DISKS + r'''body=$(mktemp) || exit 0; head=$(mktemp) || exit 0; resp=$(mktemp) || exit 0; trap 'rm -f "$body" "$head" "$resp"' EXIT
''' + unitsh.HMAC.strip("\n") + r'''
sig() { kiwi_hmac "$d/key" 2>/dev/null; }      # (the key never on a command line: unitsh.HMAC)
# from install media: a key of the media's own (media-key, media-id), good for this once. The control node answers it
# with the machine's own key, sealed and signed with the media's; the media's key goes, and a second use of the same
# media is refused there and said (docs/design/engine.md, "A new machine"; the security scan of 20 Dec 2026)
first_key() {
    [ -s "$d/media-key" ] && [ -s "$d/media-id" ] || return 1
    local now boot id sign out at s sealed rest
    now=$(date +%s); boot=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null); id=$(cat "$d/media-id")
    sign=$(printf 'first-key\n%s\n%s\n%s\n%s' "$NAME" "$now" "$boot" "$id" | kiwi_hmac "$d/media-key" 2>/dev/null)
    [ -n "$sign" ] || return 1
    fk_send() {
        curl -sS "${lan_opt[@]}" --max-time 20 --cacert "$d/ca.pem" -o "$resp" -w '%{http_code}' -X POST \
            -H "X-Kiwi-Host: $NAME" -H "X-Kiwi-Time: $now" -H "X-Kiwi-Boot: $boot" -H "X-Kiwi-Media: $id" \
            -H "X-Kiwi-Sign: $sign" "$URL/api/agent/first-key" 2>&1 | tail -1
    }
    by fk_send
    if [ "$out" != 200 ]; then logger -t kiwi-agent "its own key: the control node said $out $(head -c 200 "$resp" 2>/dev/null)"; return 1; fi
    read -r _ at s sealed rest < <(grep '^kiwi-key ' "$resp" | head -n 1)
    if ! [[ $at =~ ^[0-9]{1,12}$ ]] || (( now - 10#$at > 300 || 10#$at - now > 300 )); then
        logger -t kiwi-agent "its own key: the answer has no time or is too far from this machine's clock"; return 1
    fi
    if [ -z "$sealed" ] || [ -z "$rest" ] || [ "$(printf 'kiwi-key\n%s\n%s\n%s\n%s\n%s' "$NAME" "$at" "$boot" "$sign" "$sealed" | kiwi_hmac "$d/media-key" 2>/dev/null)" != "$rest" ] \
            || [ "$(printf 'kiwi-key\n%s\n%s\n%s' "$NAME" "$at" "$sealed" | kiwi_hmac "$d/media-key" 2>/dev/null)" != "$s" ]; then
        logger -t kiwi-agent "its own key: the answer is not signed by the control node"; return 1
    fi
    (umask 077; printf '%s' "$sealed" | base64 -d 2>/dev/null \
        | openssl enc -d -aes-256-ctr -pbkdf2 -md sha256 -iter 10000 -pass "file:$d/media-key" -out "$d/key.new" 2>/dev/null) \
        && [ -s "$d/key.new" ] && sync "$d/key.new" 2>/dev/null || { rm -f "$d/key.new"; return 1; }
    mv -f "$d/key.new" "$d/key" && sync "$d" && rm -f "$d/media-key" "$d/media-id" && logger -t kiwi-agent "its own key came: the install media's is gone"
}
[ -s "$d/key" ] || first_key || exit 0
''' + updateskip.CHECK + r'''# Zincati is already running between windows. Its service condition covers a boot.
# Check again on every agent tick, even when the control node cannot be reached.
zincati_off() { case $(LC_ALL=C systemctl is-active zincati.service 2>/dev/null) in inactive|failed|dead|unknown) ;; *) return 1 ;; esac; }
skip_check() {
    if skip_until=$(kiwi_skipped); then
        # (while it runs on, or nobody can say, the control node does not hear that this window is left out)
        zincati_off || { timeout 30 systemctl stop zincati.service 2>/dev/null; zincati_off; } || skip_until=0
    elif [ -f "$skip_file" ]; then
        skip_clear
    fi
}
skip_clear() {
    local is
    is=$(LC_ALL=C systemctl is-enabled zincati.service 2>&1)
    case $is in
        enabled*)
            # The condition must see the cleared time before the service starts.
            : > "$skip_file" && sync "$skip_file" || return 1
            # The empty file goes only when it runs: until then every tick tries again.
            timeout 30 systemctl start zincati.service 2>/dev/null
            systemctl is-active -q zincati.service 2>/dev/null || return 1 ;;
        disabled*|masked*|static|indirect|linked*|alias|generated|transient|not-found|*"No such file"*|*"does not exist"*) ;;    # not there, or switched off by a person
        *) return 1 ;;                                                              # no telling now: the next tick asks again
    esac
    rm -f "$skip_file" && sync "$st"
}
skip_take() {
    local kind until at sign want now
    while read -r kind until at sign; do
        [ "$kind" = updates-skip ] || continue
        [[ $until =~ ^(0|[1-9][0-9]{0,10})$ && $at =~ ^[1-9][0-9]{0,10}$ ]] || continue
        want=$(printf 'updates-skip\n%s\n%s\n%s' "$NAME" "$until" "$at" | sig)
        [ -n "$want" ] && [ "$want" = "$sign" ] || continue
        now=$(date +%s) || return
        (( now - at <= 900 && at - now <= 300 )) || continue
        if (( until > now && until <= now + 15 * 86400 )); then
            [ "$until" != "$skip_until" ] || return
            (umask 077; echo "$until" > "$skip_file.new") && chmod 0600 "$skip_file.new" &&
                sync "$skip_file.new" && mv -f "$skip_file.new" "$skip_file" && sync "$st" || return 1
            skip_check
        elif [ -f "$skip_file" ]; then
            skip_clear
        fi
        return
    done < "$1"
}
disk_due() {
    local at now
    now=$(date +%s) || return 1
    at=$(cat "$st/disk.at" 2>/dev/null)
    [[ ! $at =~ ^[1-9][0-9]{0,10}$ ]] || (( now < at || now - at >= 86400 ))
}
disk_check() {
    # Only from the signed reply to today's request (which says most days that none is due). The password goes from
    # openssl straight to cryptsetup, never through a shell variable or file.
    local kind tag sealed dev status now result=unknown
    read -r kind tag sealed < <(grep '^disk-check ' "$1" | head -n 1) || return
    now=$(date +%s) || return
    if [[ $tag =~ ^[0-9a-f]{64}$ ]]; then
        dev=$(own_disks)
        if [[ $dev == /dev/* && $dev != *$'\n'* && $sealed != - ]]; then
            apply_lock || return    # (an apply may change the password right now: tried with the next report)
            ulimit -c 0
            # it can take half the machine's memory for two seconds: where that is not there, this ends and no app does
            echo 1000 > /proc/self/oom_score_adj
            printf '%s' "$sealed" | base64 -d |
                openssl enc -d -aes-256-ctr -pbkdf2 -md sha256 -iter 10000 -pass "file:$d/key" |
                timeout 60 cryptsetup open --test-passphrase --key-file=- "$dev" >/dev/null
            status="${PIPESTATUS[*]}"
            case "$status" in
                "0 0 0 0") result=yes ;;
                "0 0 0 2") result=no ;;
            esac
        fi
        echo "kiwi-engine disk-tried $tag $result $now" >> "$st/told" || return
    elif [ "$tag" != - ]; then return
    fi
    echo "$now" > "$st/disk.at"
}
orders() {      # the control node's answer: lines "order ID WHAT TARGET AT SIGNATURE"
    local kind id what target at sign want now services said rc
    while read -r kind id what target at sign; do
        [ "$kind" = order ] || continue
        case $id in ""|*[!A-Za-z0-9-]*) continue ;; esac
        case $at in ""|*[!0-9]*) continue ;; esac
        grep -qx "$id" "$st/done" 2>/dev/null && continue            # done once, never again
        want=$(printf 'order\n%s\n%s\n%s\n%s\n%s' "$NAME" "$id" "$what" "$target" "$at" | sig)
        if [ -z "$want" ] || [ "$want" != "$sign" ]; then logger -t kiwi-agent "order $id is not signed by the control node: left"; continue; fi
        echo "$id" >> "$st/done"                                    # before it runs: a run cut off never repeats it
        now=$(date +%s)
        if [ $((now - at)) -gt 900 ] || [ $((at - now)) -gt 300 ]; then echo "kiwi-done $id 2 too old" >> "$st/told"; continue; fi
        services=" $(sed -n 's/^STACK_SERVICES="\(.*\)"$/\1/p' /etc/kiwi-server/stack.env 2>/dev/null) "
        case $what in
            restart|start|stop)
                case $services in *" $target "*) ;; *) echo "kiwi-done $id 2 no such service here: $target" >> "$st/told"; continue ;; esac
                # (an app that waits for its warm standby's word: systemd skips its start and says nothing)
                if [ "$what" != stop ] && "${KIWI_GATE_BIN:-/usr/local/sbin/kiwi-standby}" lines 2>/dev/null | grep -Eq "^[^ ]+ closed .* $target( |\$)"; then
                    echo "kiwi-done $id 2 $target waits for a word from its warm standby" >> "$st/told"; continue
                fi
                said=$(timeout 180 systemctl "$what" "$target.service" 2>&1); rc=$? ;;
            update)
                # A backup and a pull can take longer than the time between reports. The unit leaves its
                # answer for the next report, and keeps the whole log in its journal. ($$ is a $ for systemd, which
                # fills in ${NAME} of a unit command itself)
                said=$(systemd-run --quiet --collect --property=SuccessExitStatus=75 --unit="kiwi-order-$id" bash -c '
                    f=$$1/update-$$2
                    "$$3" update 2>&1 | tee "$$f.log"
                    rc=$${PIPESTATUS[0]}
                    echo "kiwi-done $$2 $$rc $$(tail -n 1 "$$f.log")" > "$$f.new" && mv "$$f.new" "$$f.done"
                    rm -f "$$f.log"
                    exit "$$rc"
                ' bash "$st" "$id" "$stack" 2>&1); rc=$?
                [ $rc != 0 ] || continue ;;
            held)       # what waits for the update window restarts now: a person said so
                said=$(timeout 600 "${KIWI_STACK_BIN:-/usr/local/bin/kiwi-stack}" held 2>&1); rc=$? ;;
            again)      # pieces that failed three times are tried once more: a person said so
                rm -f "${KIWI_ENGINE_DIR:-/var/lib/kiwi-server/engine}/failed"; said="it tries them again"; rc=0 ;;
            answer)     # pieces that stopped with a question are tried once more with what a person answered (applyask.py): these
                # pieces alone, once, within the order's time (answer_take). $target is in what the order's signature covers
                said=$(answer_keep "$target" "$at" 2>&1); rc=$? ;;
            *) echo "kiwi-done $id 2 not an order this agent takes: $what" >> "$st/told"; continue ;;
        esac
        logger -t kiwi-agent "order $id from the control node: $what $target: exit $rc"
        echo "kiwi-done $id $rc $(printf '%s' "$said" | tr '\n' ' ' | cut -c1-200)" >> "$st/told"
    done < "$1"
    if [ -f "$st/done" ]; then tail -n 200 "$st/done" > "$st/done.new" && mv -f "$st/done.new" "$st/done"; fi
}
# ---- a question an apply stopped with (applyask.py): what a person answered, for the pieces that asked, for one apply
''' + applyask.SCAN + r'''answer_keep() { # ANSWERS AT
    local e=${KIWI_ENGINE_DIR:-/var/lib/kiwi-server/engine} plain secret rest
    printf '%s\n' "$1" | grep -Eqx "(without-backup:$app_re|data-from:$app_re:(docker|podman))(,(without-backup:$app_re|data-from:$app_re:(docker|podman)))*" \
        || { echo "not an answer this agent takes"; return 2; }
    [ -s "$e/failed" ] && [ -s "$e/asks" ] || { echo "nothing here waits for an answer"; return 2; }
    read -r plain secret rest < "$e/failed"
    (umask 077; echo "$plain $secret $2 $1" > "$e/answer.new") && mv -f "$e/answer.new" "$e/answer" || return 1
    echo "it applies them again with that answer"
}
app_re='[a-z0-9][a-z0-9-]{0,62}'
answer_take() { # PLAIN SECRET NOW: $answered, for these pieces, and what kiwi-stack reads: $no_backup, $data_from
    local plain secret at said x
    answered= no_backup= data_from=
    [ -s "$eng/answer" ] || return 0
    read -r plain secret at said < "$eng/answer"
    case $at in ""|*[!0-9]*) at=0 ;; esac
    if [ "$plain $secret" != "$1 $2" ] || [ $(($3 - at)) -gt 900 ]; then rm -f "$eng/answer"; return 0; fi
    answered=$said
    for x in $(printf '%s' "$said" | tr ',' ' '); do
        case $x in
            without-backup:*) no_backup="$no_backup${no_backup:+ }${x#*:}" ;;
            data-from:*) data_from="$data_from${data_from:+ }${x#*:}" ;;
        esac
    done
}
# ---- an app of this machine that another one keeps ready (partstandby.py, "Never twice"): the control node's answer to a
# report that says "gate=APP closed" (after a boot), the line "standby APP may|no AT SIGNATURE": it still runs here, or it
# was started on its warm standby meanwhile. Said in this answer or not at all: one that is minutes old says nothing.
# "may" counts for 60 seconds after this machine asked, by its own uptime, whatever the two clocks say: its standby takes the app
# after 180 seconds of silence at the earliest (partstandby.QUIET). "no" always stops it
asked=$(cut -d. -f1 /proc/uptime)
standby_word() {
    local kind part what at sign want now gate=${KIWI_GATE_BIN:-/usr/local/sbin/kiwi-standby} pull=${KIWI_PULL_BIN:-/usr/local/sbin/kiwi-standby-pull}
    while read -r kind part what at sign; do
        [ "$kind" = standby ] || continue
        case $part in ""|*[!a-z0-9-]*) continue ;; esac
        case $at in ""|*[!0-9]*) continue ;; esac
        want=$(printf 'standby\n%s\n%s\n%s\n%s' "$NAME" "$part" "$what" "$at" | sig)
        if [ -z "$want" ] || [ "$want" != "$sign" ]; then logger -t kiwi-agent "whether $part runs here is not signed by the control node: left"; continue; fi
        now=$(date +%s)
        if [ $((now - at)) -gt 300 ] || [ $((at - now)) -gt 300 ]; then continue; fi
        case $what in
            leave:*) [ ! -x "$pull" ] || "$pull" --leave "$part" "${what#leave:}" </dev/null >/dev/null 2>&1 ;;     # (the app went on from there)
            may|no:*:*) [ -x "$gate" ] || continue ;;&
            may) if [ $(($(cut -d. -f1 /proc/uptime) - asked)) -le 60 ] && [ $((now - at)) -le 120 ]; then "$gate" open "$part" "said by the control node"; fi ;;
            no:*:*) what=${what#no:}; "$gate" close "$part" "said by the control node" "${what%%:*}" "${what#*:}" ;;     # no:SINCE:WHERE
        esac
    done < "$1"
}
# ---- the pieces this machine runs (docs/design/engine.md): the control node's answer names two
# checksums, of its stack's folder without its secrets and of the secrets; what differs from what runs
# here is fetched, checked, unpacked beside the folder that runs and applied (kiwi-stack apply DIR)
eng=${KIWI_ENGINE_DIR:-/var/lib/kiwi-server/engine}
stack=${KIWI_STACK_BIN:-/usr/local/bin/kiwi-stack}
pending=${KIWI_PENDING_FILE:-/etc/kiwi-server/restart-pending}      # what kiwi-stack holds for the update window
fetch() {       # KIND CHECKSUM FILE: one piece from the control node, signed for this machine, the one asked for
    local kind=$1 sum=$2 out=$3 when s code told have
    when=$(date +%s)
    s=$(printf 'pieces\n%s\n%s\n%s' "$NAME" "$when" "$kind" | sig)
    code=$(curl -sS "${lan_opt[@]}" --max-time 300 --cacert "$d/ca.pem" -o "$out.got" -D "$out.head" -w '%{http_code}' \
        -H "X-Kiwi-Host: $NAME" -H "X-Kiwi-Time: $when" -H "X-Kiwi-Sign: $s" "$URL/api/pieces/$kind" 2>/dev/null)
    if [ "$code" != 200 ]; then engine_said="the control node did not give the $kind piece ($code): $(head -c 160 "$out.got" 2>/dev/null | tr '\n' ' ')"; return 1; fi
    told=$(kiwi_header sign "$out.head")
    have=$(sig < "$out.got")
    if [ -z "$told" ] || [ "$told" != "$have" ]; then engine_said="the $kind piece is not signed by the control node"; return 1; fi
    if [ "$kind" = secret ] || [ "$kind" = near ]; then
        openssl enc -d -aes-256-ctr -pbkdf2 -md sha256 -iter 10000 -pass "file:$d/key" -in "$out.got" -out "$out" 2>/dev/null \
            || { engine_said="the $kind piece did not open"; return 1; }
    else
        mv -f "$out.got" "$out"
    fi
    [ "$(sha256sum "$out" | cut -d' ' -f1)" = "$sum" ] || { engine_said="the $kind piece is not the one asked for"; return 1; }
}
in_window() {   # "Sun,Sat@03:30+90": is it one of those days, within that many minutes after that time?
    local w=$1 days at len start now s d
    kiwi_skipped >/dev/null && return 1
    case $w in *@*+*) ;; *) return 1 ;; esac
    days=${w%%@*}; at=${w#*@}; len=${at#*+}; at=${at%+*}
    case $len in ""|*[!0-9]*) return 1 ;; esac
    start=$(date -d "today $at" +%s 2>/dev/null) || return 1
    now=$(date +%s)
    for d in 0 86400; do            # (a window that began yesterday and runs past midnight counts)
        s=$((start - d))
        if [ "$now" -ge "$s" ] && [ "$now" -lt $((s + len * 60)) ]; then
            case ",$days," in *",$(LC_ALL=C date -d "@$s" +%a),"*) return 0 ;; esac
        fi
    done
    return 1
}
whole() {       # DIR PREV: does DIR bring another role than the folder PREV that runs, or the first one?
    [ -f "$1/role.sh" ] || return 1
    [ -n "$2" ] && [ -s "$eng/$2/role.sum" ] && [ "$(cat "$1/role.sum" 2>/dev/null)" = "$(cat "$eng/$2/role.sum")" ] && return 1
    return 0
}
apply_lock() {  # an apply over SSH runs (cli.run_role takes this lock too): what the agent applies waits a minute
    # an app changes machines right now (cli.hold_agents, at most half an hour): pieces from before it would stop the app
    # where it just started, or start it again where it just stopped (Nextcloud on kiwi2, 18 Dec 2026)
    [ -z "$(find "${KIWI_AGENT_RUN:-/run}/kiwi-server/switching" -mmin -30 2>/dev/null)" ] || return 1
    exec 7>"${KIWI_AGENT_RUN:-/run}/kiwi-apply.lock" && flock -n 7
}
# This machine's own records of its apps with a warm standby (partstandby.py), their containers behind them. Pieces that do not fit are
# from before that (a control node that lost its last change, or was restored from an older network backup) and are left. The app it
# took over (state/APP.taken): they only keep it ready here, or do not have it at all, and would stop it. (One that went elsewhere
# since then: the control node said so before, and its gate ended the record. Without a gate here nobody can say it: they count.) The
# app that went from here (state/APP.went): they bring it back. An apply over SSH does that, and ends the record first
before_take() { # DIR
    local f c p on=${KIWI_STANDBY_DIR:-/etc/kiwi-server/standby} ready runs
    ready=" $(sed -n 's/^KS_STACK_READY=(\(.*\))$/\1/p' "$1/stack.sh" 2>/dev/null | tr -d "'\"") "
    runs=" $(sed -n 's/^KS_STACK_SERVICES=(\(.*\))$/\1/p' "$1/stack.sh" 2>/dev/null | tr -d "'\"") "
    for f in "$on"/state/*.taken; do
        [ -s "$f" ] || continue
        p=$(basename "$f" .taken)
        for c in $(cut -d' ' -f3- "$f"); do
            case $ready in *" $c "*) engine_said="they are from before $p was started here"; return 0 ;; esac
            case $runs in *" $c "*) ;; *) if grep -q "^$p " "$on/gate.conf" 2>/dev/null; then engine_said="they are from before $p was started here"; return 0; fi ;; esac
        done
    done
    for f in "$on"/state/*.went; do
        [ -s "$f" ] || continue
        for c in $(cut -d' ' -f3- "$f"); do
            case $runs in *" $c "*) engine_said="they are from before $(basename "$f" .went) went to $(cut -d' ' -f1 "$f")"; return 0 ;; esac
        done
    done
    return 1
}
apply_pieces() {     # Only the role and kiwi-stack apply give 76 this meaning, not the agent installer.
    "$@" && return 0
    local rc=$?
    [ "$rc" = 76 ] || return "$rc"
    logger -t kiwi-agent "Applied. Some apps still wait. The machine tries again."
    return 0
}
''' + linkinfo.GOODBYE.strip("\n") + r'''
run_pieces() {  # DIR PREV HOLD: the whole role when the machine's own part is another, else its stack alone
    if whole "$1" "$2"; then
        echo "kiwi-agent: the whole role (the machine's own part is another than before, or this is its first)"
        KS_HOLD_RESTARTS=$3 apply_pieces ${KIWI_ROLE_BASH:-bash} "$1/role.sh" --force || return $?
        # the agent itself, as this release has it: it takes this script's place, and the next run is the new one
        if [ -f "$1/role/agent.sh" ] && [ -f "$1/role/agent.key" ]; then
            ${KIWI_ROLE_BASH:-bash} "$1/role/agent.sh" < "$1/role/agent.key" || return $?
        fi
    else
        [ -x "$stack" ] || { echo "kiwi-stack is not on this machine, and these pieces bring no role"; return 1; }
        of_stack() { sed -n "s/^KS_STACK_$1=//p" "$2/stack.sh" | tr -d "'\""; }
        [ ! -s "$1/$(of_stack PREFIX "$1")-vpn-server/start.sh" ] || link_goodbye "$(of_stack DIR "$1")" "$(of_stack PREFIX "$1")" "$(of_stack RUNTIME "$1")" \
            < <(cat "$1/$(of_stack PREFIX "$1")-vpn-server/fed-link/fed-link.json" 2>/dev/null) || true
        KS_HOLD_RESTARTS=$3 apply_pieces "$stack" apply "$1" || return $?
        # its maintenance window, a step of its own beside the stack's (roles.window_lines; a window moved alone)
        if [ -f "$1/role.sh" ]; then ${KIWI_ROLE_BASH:-bash} "$1/role.sh" --window || true; fi
    fi
}
ssh_cert() {    # the SSH host certificate its pieces bring (sshca.host_cert), and the network's user CA, into sshd
    local d c u k
    [ -s "$eng/current" ] || return 0
    d="$eng/$(tr ' ' '-' < "$eng/current")/kiwi/ssh"; c="$d/host-cert.pub"; u="$d/user-ca.pub"
    [ -s "$c" ] && [ -s "$u" ] && [ -r /etc/ssh/ssh_host_ed25519_key.pub ] || return 0
    cmp -s "$c" /etc/ssh/ssh_host_ed25519_key-cert.pub && cmp -s "$u" /etc/ssh/kiwi-user-ca.pub \
        && [ -f /etc/ssh/sshd_config.d/40-kiwi-ca.conf ] && return 0
    # only a certificate for this machine's own key (one made for its key before it was installed anew waits)
    k=$(ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub 2>/dev/null | cut -d' ' -f2)
    [ -n "$k" ] && ssh-keygen -Lf "$c" 2>/dev/null | grep -q "Public key: ED25519-CERT $k\$" || return 0
    mkdir -p /etc/ssh/sshd_config.d
    install -m 0644 "$c" /etc/ssh/ssh_host_ed25519_key-cert.pub.new && install -m 0644 "$u" /etc/ssh/kiwi-user-ca.pub.new || return 0
    printf 'HostCertificate /etc/ssh/ssh_host_ed25519_key-cert.pub\nTrustedUserCAKeys /etc/ssh/kiwi-user-ca.pub\n' \
        > /etc/ssh/sshd_config.d/40-kiwi-ca.conf.new
    mv -f /etc/ssh/ssh_host_ed25519_key-cert.pub.new /etc/ssh/ssh_host_ed25519_key-cert.pub
    mv -f /etc/ssh/kiwi-user-ca.pub.new /etc/ssh/kiwi-user-ca.pub
    mv -f /etc/ssh/sshd_config.d/40-kiwi-ca.conf.new /etc/ssh/sshd_config.d/40-kiwi-ca.conf
    if ! sshd -t 2>/dev/null; then
        rm -f /etc/ssh/sshd_config.d/40-kiwi-ca.conf
        logger -t kiwi-agent "sshd refused its SSH host certificate's settings: left out"; return 0
    fi
    systemctl reload sshd 2>/dev/null || systemctl reload ssh 2>/dev/null
    logger -t kiwi-agent "its SSH host certificate from the control node is in sshd"
}
''' + luks.TANG_ROOM + r'''# One sum and retry time per disk. Only a full header needs an Apply.
ring_bind() {   # DEV FILE SUM [system: the disk it starts from]
    local dev=$1 f=$2 sum=$3 listing slots slot want_t want_u want_w have_t have_u have_w want_s have_s tmp fresh
    local tried=${3%.sum}.tried last delay why tree count same= first=
    # (without Self-unlock's own slot, which goes with the next start: selfunlock.py)
    listing=$(clevis luks list -d "$dev" 2>/dev/null | grep -v '^[0-9]*: tpm2 ')
    slots=$(printf '%s\n' "$listing" | sed -n 's/^\([0-9]*\): .*/\1/p' | tr '\n' ' ')
    count=$(printf '%s' "$slots" | wc -w)
    have_t=$(printf '%s\n' "$listing" | head -n 1 | sed -n "s/^[0-9]*: sss '{\"t\":\([0-9]*\).*/\1/p")
    have_u=$(printf '%s\n' "$listing" | grep -o '"url":"[^"]*"' | sort -u | tr '\n' ' ')
    want_t=$(sed -n 's/.*"t":\([0-9]*\)}$/\1/p' "$f" | tail -n 1)          # (sorted keys: the outer threshold is last)
    want_u=$(grep -o '"url":"[^"]*"' "$f" | sort -u | tr '\n' ' ')
    # The tree last proven here. Older pieces named only thumbprints and had no exchange keys to compare.
    want_s=$(tr -d '\n' < "$f" | sha256sum | cut -c1-32); have_s=$(cat "$sum" 2>/dev/null)
    # and the way as a whole (how many of which must answer, the emergency key beside them), which Clevis's list does not show: as
    # the apply or the agent that bound it left it
    want_w=$(cat "${f%/*}/way" 2>/dev/null); have_w=$(cat "${sum%.sum}.way" 2>/dev/null)
    if [ "$count" = 1 ] && [ "$have_t" = "$want_t" ] && [ "$have_u" = "$want_u" ] \
            && { [ -z "$have_w" ] || [ -z "$want_w" ] || [ "$have_w" = "$want_w" ]; } \
            && { [ "$have_s" = "$want_s" ] || { [ -z "$have_s" ] && ! grep -q '"adv"' "$f"; }; }; then
        [ -n "$have_s" ] || echo "$want_s" > "$sum"
        rm -f "$tried"
        return 0
    fi
    # Boot SSH is not known to be there, or was taken out here (unlock.BOOT_SSH_OUT): new keys for exactly the way it is bound now, and
    # nothing else
    [ "$count" = 1 ] && [ "$have_t" = "$want_t" ] && [ "$have_u" = "$want_u" ] && [ -n "$want_w" ] \
        && [ "$have_w" = "$want_w" ] && same=1
    if [ -n "${4:-}" ] && [ -z "$same" ] && { [ "${f##*/}" = keys.json ] || [ -e "$eng/boot-ssh.out" ]; }; then
        ring_why="Its Tang binding changes, and its Boot SSH is not confirmed. Run Apply: it looks at Boot SSH first."
        return 1
    fi
    read -r last delay why 2>/dev/null < "$tried" || delay=
    [ "$last" = "$want_s" ] || { delay=; why=; }
    ring_why=${why:-The disk keeps its old Tang binding for now. The agent tries again.}
    [ "$delay" != full ] && apply_lock || return 1
    if [ -n "$delay" ]; then
        [ -z "$(find "$tried" -mmin "-$delay")" ] || return 1
        delay=$((delay < 720 ? delay * 2 : 1440))
    fi
    delay=${delay:-15}
    echo "$want_s $delay $ring_why" > "$tried"
    tmp=$(mktemp -d -p "${KIWI_AGENT_RUN:-/run}" kiwi-rings.XXXXXX) || return 1
    chmod 0700 "$tmp"
    for slot in $slots; do
        # (the last line: cryptsetup's warning on a machine low on memory comes before the key, unlock.ADD_KEY_SCRIPT)
        clevis luks pass -d "$dev" -s "$slot" 2>/dev/null > "$tmp/said" && tail -n 1 "$tmp/said" > "$tmp/key" && [ -s "$tmp/key" ] && break
        : > "$tmp/key"
    done
    if [ ! -s "$tmp/key" ]; then
        ring_why="Its new Tang binding waits: the old one does not open the disk now. Until it does, a restart needs its LUKS password."
        rm -rf "$tmp"; echo "$want_s $delay $ring_why" > "$tried"; return 1
    fi
    tree=$(cat "$f")
    # Like unlock._sig and _jwe_sig, compare each threshold and its children, including each URL's exchange keys.
    # Clevis uses jose on both Debian and CoreOS. Keep the token on stdin and discard diagnostics on any parse error.
    matches_slot() (
        set -o pipefail
        export LC_ALL=C
        fmt() { jose fmt -j- "$@"; }
        tang_key() {
            local url adv keys key ops found=
            url=$(fmt -g url -S -o- <<< "$1") && adv=$(fmt -g adv -O -o- <<< "$1") || return 1
            if fmt -g payload <<< "$adv"; then adv=$(fmt -g payload -y -o- <<< "$adv") || return 1; fi
            keys=$(fmt -g keys -A -f- <<< "$adv") || return 1
            while IFS= read -r key; do
                ops=$(fmt -g key_ops -A -f- <<< "$key") || return 1
                grep -qx '"deriveKey"' <<< "$ops" || continue
                found=1
                fmt -g crv -S -o- -U -g x -S -o- -U -g y -S -o- <<< "$key" || return 1
                echo
            done <<< "$keys"
            [ -n "$found" ] && echo "url $url"
        }
        pin_sum() {
            case $1 in
                tang) tang_key "$2" | sort | sha256sum ;;
                sss) policy "$2" "$3" | sha256sum ;;
                *) return 1 ;;
            esac
        }
        token_sum() {
            local header kind pin
            [[ $1 =~ ^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$ ]] || return 1
            header=$(fmt -y -g clevis -o- <<< "\"${1%%.*}\"") || return 1
            kind=$(fmt -g pin -S -u- <<< "$header") || return 1
            pin=$(fmt -g "$kind" -O -o- <<< "$header") || return 1
            pin_sum "$kind" "$pin" slot
        }
        children() {
            local groups kind group parts part
            if [ "$2" = tree ]; then
                groups=$(fmt -g pins -O -f- <<< "$1") || return 1
                while IFS='=' read -r kind group; do
                    parts=$(fmt -A -f- <<< "$group") || return 1
                    while IFS= read -r part; do pin_sum "$kind" "$part" tree || return 1; done <<< "$parts"
                done <<< "$groups"
            else
                parts=$(fmt -g jwe -A -f- <<< "$1") || return 1
                while IFS= read -r part; do
                    token_sum "${part:1:-1}" || return 1     # jose fmt -f quotes each compact JWE
                done <<< "$parts"
            fi
        }
        policy() {
            fmt -g t -I -o- <<< "$1" && children "$1" "$2" | sort
        }
        jwe=$(bash -c '. clevis-luks-common-functions && clevis_luks_read_slot "$1" "$2"' - "$1" "$2" </dev/null) || exit 1
        have=$(token_sum "$jwe") && want=$(pin_sum sss "$tree" tree) && [ "$have" = "$want" ]
    )
    if [ "$count" = 1 ] && matches_slot "$dev" "$slot" >/dev/null 2>&1 \
        && cryptsetup open --test-passphrase --key-slot "$slot" --key-file="$tmp/key" "$dev" >/dev/null 2>&1 && required_open "$dev" "$slot"; then
        echo "$want_s" > "$sum"
        [ -z "$want_w" ] || echo "$want_w" > "${sum%.sum}.way"
        rm -rf "$tmp"; rm -f "$tried"
        return 0
    fi
    tang_fits "$dev" "$tree" || {
        if [ "$?" = 4 ]; then delay=full; ring_why="$no_room The old binding stays. Run Apply."
        else ring_why="$unknown_room The old binding stays. The agent will try again."; fi
        rm -rf "$tmp"; echo "$want_s $delay $ring_why" > "$tried"; return 1
    }
    # (before it changes: this start was not opened by the binding that is there from then on, unlock.OPENED_BY_TANG)
    [ -z "${4:-}" ] || [ -e "$KIWI_BOUND_ANEW" ] || first=1
    [ -z "${4:-}" ] || { mkdir -p "${KIWI_BOUND_ANEW%/*}" && : > "$KIWI_BOUND_ANEW"; } || { rm -rf "$tmp"; return 1; }
    # (and Boot SSH may just have begun to go, by the start that the old one opened: whoever takes it out writes that first, then looks here)
    if [ -n "${4:-}" ] && [ -z "$same" ] && [ -e "$eng/boot-ssh.out" ]; then
        [ -z "$first" ] || rm -f "$KIWI_BOUND_ANEW"
        ring_why="Its Tang binding changes, and its Boot SSH is not confirmed. Run Apply: it looks at Boot SSH first."
        rm -rf "$tmp"; echo "$want_s $delay $ring_why" > "$tried"; return 1
    fi
    rm -f "${sum%.sum}.way"
    if ! LC_ALL=C clevis luks bind -y -k "$tmp/key" -d "$dev" sss "$tree" > "$tmp/log" 2>&1; then
        if grep -Eiq 'no free (key|token) ?slot|all key ?slots (are )?full|header (is )?full|no space for (a )?new keyslot|not enough space in (the )?(LUKS )?(header|metadata)' "$tmp/log"; then
            delay=full; ring_why="$no_room The old binding stays. Run Apply."
        else ring_why="The new Tang binding failed. The old binding stays. The agent will try again."; fi
        [ -z "$have_w" ] || echo "$have_w" > "${sum%.sum}.way"
        rm -rf "$tmp"; echo "$want_s $delay $ring_why" > "$tried"; return 1
    fi
    fresh=$(new_sss_slot "$dev" "$slots")
    if [ -z "$fresh" ] || ! clevis luks pass -d "$dev" -s "$fresh" 2>/dev/null > "$tmp/said" || ! tail -n 1 "$tmp/said" > "$tmp/key" \
        || ! cryptsetup open --test-passphrase --key-slot "$fresh" --key-file="$tmp/key" "$dev" >/dev/null 2>&1 || ! required_open "$dev" "$fresh"; then
        [ -z "$fresh" ] || clevis luks unbind -f -d "$dev" -s "$fresh" >/dev/null 2>&1
        ring_why="Its new Tang binding waits: the new Tang servers do not open the disk from this machine now."
        [ -z "$have_w" ] || echo "$have_w" > "${sum%.sum}.way"
        rm -rf "$tmp"; echo "$want_s $delay $ring_why" > "$tried"; return 1
    fi
    echo "$want_s" > "$sum"
    [ -z "$want_w" ] || echo "$want_w" > "${sum%.sum}.way"
    rm -rf "$tmp"                   # (the key was in /run, RAM, for these seconds only)
    rm -f "$tried"
    for slot in $slots; do
        clevis luks unbind -f -d "$dev" -s "$slot" >/dev/null 2>&1 || logger -t kiwi-agent "its old Tang binding in slot $slot stays: clevis luks unbind failed"
    done
    ring_bound=1
    logger -t kiwi-agent "$dev is bound to the Tang servers its pieces name: $want_u"
}
rings() {
    local f dev devs uuid name at way ring_bound= ring_why late= want table=${KIWI_DATA_TABLE:-/etc/kiwi-server/disks/table}
    local KIWI_BOUND_ANEW=${KIWI_BOUND_ANEW:-/run/kiwi-server/bound-anew}
    [ -s "$eng/current" ] || return 0
    f="$eng/$(tr ' ' '-' < "$eng/current")/kiwi/unlock/tree.json"
    [ -s "$f" ] || f="${f%/*}/keys.json"        # (cli.ring_tree_files: no other way than the one it is bound now)
    [ -s "$f" ] || { rm -f "$eng/rings" "$eng"/rings*.tried; return 0; }
    command -v clevis >/dev/null 2>&1 || { echo "waits Clevis is missing on this machine." > "$eng/rings"; return 0; }
    devs=""         # (its data disks are not among these: they follow below)
    for dev in $(own_disks); do
        clevis luks list -d "$dev" 2>/dev/null | grep -q '^[0-9]*: sss ' && devs="$devs $dev"
    done
    set -- $devs
    if [ $# -ne 1 ]; then
        if [ $# -eq 0 ]; then echo "waits The disk has no Tang binding yet. Run Apply." > "$eng/rings"
        else echo "waits More than one system disk has a Tang binding." > "$eng/rings"; fi
        return 0
    fi
    ring_bind "$1" "$f" "$eng/rings.sum" system || { echo "waits $ring_why" > "$eng/rings"; return 0; }
    # its data disks follow the same tree. The Tang servers before keep answering while one of them still needs them
    want=$(tr -d '\n' < "$f" | sha256sum | cut -c1-32)
    if [ -s "$table" ]; then
        while read -r name uuid at way; do
            [ "$way" = tang ] || continue
            if ! dev=$(blkid -c /dev/null -U "$uuid" 2>/dev/null </dev/null); then
                [ "$(cat "$eng/rings.$uuid.sum" 2>/dev/null)" = "$want" ] || late="The data disk at $at is missing. Its old Tang servers keep answering."
            elif ! ring_bind "$dev" "$f" "$eng/rings.$uuid.sum" </dev/null; then late="$ring_why ($at)"; fi
        done < "$table"
    fi
    if [ -n "$late" ]; then echo "waits $late" > "$eng/rings"; return 0; fi
    if [ -n "$ring_bound" ]; then echo "bound $(date +%s)" > "$eng/rings"
    else [ "$(cut -d' ' -f1 "$eng/rings" 2>/dev/null)" = bound ] || echo ok > "$eng/rings"; fi
}
engine() {      # the control node's answer: the line "want PLAIN SECRET AT HOW WINDOW SIGNATURE"
    local kind plain secret at how window sign want now tries new rc prev x why applied=0 hold=0 answered no_backup data_from
    while read -r kind plain secret at how window sign; do
        [ "$kind" = want ] || continue
        case "$plain$secret" in ""|*[!0-9a-f]*) continue ;; esac
        case $at in ""|*[!0-9]*) continue ;; esac
        want=$(printf 'want\n%s\n%s\n%s\n%s\n%s\n%s' "$NAME" "$plain" "$secret" "$at" "$how" "$window" | sig)
        if [ -z "$want" ] || [ "$want" != "$sign" ]; then logger -t kiwi-agent "the pieces to run are not signed by the control node: left"; return 0; fi
        now=$(date +%s)
        if [ $((now - at)) -gt 900 ] || [ $((at - now)) -gt 300 ]; then return 0; fi
        mkdir -p "$eng" 2>/dev/null; chmod 0700 "$eng" 2>/dev/null
        echo "$window" > "$eng/window"
        [ "$(cat "$eng/current" 2>/dev/null)" = "$plain $secret" ] && [ ! -e "$eng/by-ssh" ] && return 0        # it runs them
        # an effect of a change elsewhere: what restarts for it waits for this machine's update window. Not
        # its first pieces, and not a change a person made to this machine's own settings (how: now)
        [ "$how" = hold ] && [ -s "$eng/current" ] && hold=1
        tries=0
        [ "$(cut -d' ' -f1,2 "$eng/failed" 2>/dev/null)" = "$plain $secret" ] && tries=$(cut -d' ' -f3 "$eng/failed")
        case $tries in ""|*[!0-9]*) tries=0 ;; esac
        had_tries=$tries
        answer_take "$plain" "$secret" "$now"
        # (a person answered: tried once more, and nothing of it waits for the window. `kiwi-stack held` would want the backup again)
        [ -z "$answered" ] || { tries=0; hold=0; }
        [ "$tries" -ge 3 ] && return 0          # these failed three times: it waits for other ones
        # These pieces already asked. An answer or an explicit retry resets tries above.
        [ "$tries" -ge 1 ] && asks_person "$eng/asks" && return 0
        apply_lock || { logger -t kiwi-agent "an apply over SSH runs: its pieces wait for the next report"; return 0; }
        new="$eng/$plain-$secret"
        rm -rf "$new.new"; mkdir -m 0700 "$new.new" || return 0
        prev=""; [ -s "$eng/current" ] && prev=$(tr ' ' '-' < "$eng/current")
        # after an apply over SSH the folder of `current` may not be what runs: these pieces bring their whole role, and so does the way back
        than=$prev; [ ! -e "$eng/by-ssh" ] || than=""
        engine_said=""; rc=1
        if fetch plain "$plain" "$eng/plain.tgz" && fetch secret "$secret" "$eng/secret.tgz"; then
            if tar -xzf "$eng/plain.tgz" -C "$new.new" --no-same-owner 2>/dev/null \
                    && tar -xzf "$eng/secret.tgz" -C "$new.new" --no-same-owner 2>/dev/null && ! before_take "$new.new"; then
                applied=1; rc=0
                rm -f "$eng/answer"         # (gone before it runs: it counts for one apply, also when that one is cut off)
                [ -z "$answered" ] || logger -t kiwi-agent "a person's answer goes with these pieces: $answered"
                { [ -z "$answered" ] || echo "kiwi-server: answered $answered"
                  KIWI_NO_BACKUP_FOR=$no_backup KIWI_DATA_FROM=$data_from run_pieces "$new.new" "$than" "$hold"; } > "$eng/last.log" 2>&1 || rc=$?
                # (the role's own tee writes its last lines a moment after it ended)
                for x in 1 2 3 4 5 6 7 8 9 10; do [ "$rc" != 0 ] && ! grep -q '^error: ' "$eng/last.log" || break; sleep 0.3; done
                # (the error it ended with: what it puts back after that is said later, Docker switched off again for one)
                why=$(grep '^error: ' "$eng/last.log" | tail -n 1)
                [ "$rc" = 0 ] || engine_said="applying them ended with $rc: $(printf '%s' "${why:-$(tail -n 1 "$eng/last.log")}" | tr -d '\r' | cut -c1-160)"
            elif [ -z "$engine_said" ]; then
                engine_said="the pieces did not unpack"
            fi
        fi
        rm -f "$eng"/plain.tgz* "$eng"/secret.tgz*
        if [ "$rc" = 0 ]; then
            rm -rf "$new"; mv "$new.new" "$new"
            echo "$plain $secret" > "$eng/current.new" && mv -f "$eng/current.new" "$eng/current" && rm -f "$eng/by-ssh"
            rm -f "$eng/failed" "$eng/asks"
            for x in "$eng"/*/; do      # the folder it runs and the one before, for a way back; older ones go
                x=${x%/}               # (names: the network's zone, zone_take; site: its neighbours, near_take)
                case ${x##*/} in "$plain-$secret"|"$prev"|names|site) ;; *) rm -rf "$x" ;; esac
            done
            logger -t kiwi-agent "runs the pieces $plain $secret"
        else
            # only an apply that ran and failed counts as a try: pieces that could not be fetched (the control
            # node locked or away, a proxy in between) are asked for again with the next report
            if [ "$applied" = 1 ]; then tries=$((tries + 1)); else tries=$had_tries; fi
            echo "$plain $secret $tries $engine_said" > "$eng/failed"
            # what it asked, before the way back writes into the log (facts.sh says it)
            if [ "$applied" = 1 ]; then (umask 077; asks_of < "$eng/last.log" > "$eng/asks"); [ -s "$eng/asks" ] || rm -f "$eng/asks"; fi
            logger -t kiwi-agent "the pieces $plain $secret did not apply: $engine_said"
            # an apply that stopped halfway: back to the folder it ran before, which is still here (its whole
            # role, when the ones that failed brought another). What was held for the update window stays held on the way back.
            # KS_WAY_BACK: that role takes no data disk out, it may be older than the disk (roles.mount_lines)
            if [ "$applied" = 1 ] && [ -n "$prev" ] && [ -f "$eng/$prev/stack.sh" ]; then
                if whole "$new.new" "$than" && [ -f "$eng/$prev/role.sh" ]; then
                    KS_WAY_BACK=1 KS_HOLD_RESTARTS=$hold apply_pieces ${KIWI_ROLE_BASH:-bash} "$eng/$prev/role.sh" --force >> "$eng/last.log" 2>&1 || logger -t kiwi-agent "and the pieces before did not apply again either"
                    if [ -s "${KIWI_DATA_TABLE:-/etc/kiwi-server/disks/table}" ]; then
                        echo "$plain $secret $tries $engine_said; its data disks stayed as they were" > "$eng/failed"
                    fi
                elif [ -x "$stack" ]; then
                    KS_HOLD_RESTARTS=$hold apply_pieces "$stack" apply "$eng/$prev" >> "$eng/last.log" 2>&1 || logger -t kiwi-agent "and the pieces before did not apply again either"
                fi
                [ ! -f "$eng/asks" ] || touch "$eng/asks"       # (no older than the log the way back wrote: applyask.SAYS)
            fi
            rm -rf "$new.new"
        fi
        engine_ran=1
        return 0
    done < "$1"
}
# ---- the network's names (docs/design/names.md, zone.py): the control node's answer to a machine with a
# stack names the zone, the line "names SUM AT SIGNATURE". Fetched as the pieces are, checked against SUM and
# kept beside the one before ($eng/names: zone.tsv, zone.prev.tsv; root's, no secret in it). Taken before the pieces
# apply: a Pi-hole that answers from it has it at once (zone_view)
zone_take() {
    local kind sum at sign want now z=$eng/names engine_said=""
    while read -r kind sum at sign; do
        [ "$kind" = names ] || continue
        case $sum in ""|*[!0-9a-f]*) continue ;; esac
        case $at in ""|*[!0-9]*) continue ;; esac
        want=$(printf 'names\n%s\n%s\n%s' "$NAME" "$sum" "$at" | sig)
        if [ -z "$want" ] || [ "$want" != "$sign" ]; then logger -t kiwi-agent "the network's names are not signed by the control node: left"; return 0; fi
        now=$(date +%s)
        if [ $((now - at)) -gt 900 ] || [ $((at - now)) -gt 300 ]; then return 0; fi
        [ -s "$z/zone.tsv" ] && [ "$(sha256sum < "$z/zone.tsv" | cut -d' ' -f1)" = "$sum" ] && return 0       # it has it
        mkdir -p "$eng" "$z" 2>/dev/null; chmod 0700 "$eng" "$z" 2>/dev/null
        if ! fetch names "$sum" "$z/zone.new"; then
            rm -f "$z"/zone.new*
            logger -t kiwi-agent "the network's names did not come: $engine_said"
            return 0
        fi
        rm -f "$z/zone.new.got" "$z/zone.new.head"; chmod 0600 "$z/zone.new"
        if [ -s "$z/zone.tsv" ]; then mv -f "$z/zone.tsv" "$z/zone.prev.tsv"; fi
        mv -f "$z/zone.new" "$z/zone.tsv"
        logger -t kiwi-agent "takes the network's names $sum"
        return 0
    done < "$1"
}
# ---- its neighbours (docs/design/one-address.md, near.py): the machines that report from the same site, which the mesh
# app makes its WireGuard peers at their LAN addresses. The control node's answer names them, the line "near SUM AT
# SIGNATURE" (SUM "-": none). Fetched as its secrets are (sealed with this machine's key: each line holds the pair's
# pre-shared key), checked against SUM, and kept where the mesh app reads it ($eng/site/peers, root's alone). Written
# beside it and moved over it: a power cut leaves the one before or the new one, never half of one
near_take() {
    local kind sum at sign want now z=$eng/site engine_said=""
    while read -r kind sum at sign; do
        [ "$kind" = near ] || continue
        case $sum in -) ;; ""|*[!0-9a-f]*) continue ;; esac
        case $at in ""|*[!0-9]*) continue ;; esac
        want=$(printf 'near\n%s\n%s\n%s' "$NAME" "$sum" "$at" | sig)
        if [ -z "$want" ] || [ "$want" != "$sign" ]; then logger -t kiwi-agent "its neighbours are not signed by the control node: left"; return 0; fi
        now=$(date +%s)
        if [ $((now - at)) -gt 900 ] || [ $((at - now)) -gt 300 ]; then return 0; fi
        if [ "$sum" = - ]; then
            if [ -e "$z/peers" ]; then rm -f "$z/peers"; logger -t kiwi-agent "no neighbour at its site any more"; fi
            return 0
        fi
        if [ -s "$z/peers" ] && [ "$(sha256sum < "$z/peers" | cut -d' ' -f1)" = "$sum" ]; then     # it has them. (the file's
            # time says when they were last named: the mesh app drops the PCs in it after an hour without that)
            [ -z "$(find "$z/peers" -mmin +10 2>/dev/null)" ] || touch "$z/peers"
            return 0
        fi
        mkdir -p "$eng" "$z" 2>/dev/null; chmod 0700 "$eng" "$z" 2>/dev/null
        if ! (umask 077; fetch near "$sum" "$z/peers.new"); then
            rm -f "$z"/peers.new*
            logger -t kiwi-agent "its neighbours did not come: again with the next report"
            return 0
        fi
        rm -f "$z/peers.new.got" "$z/peers.new.head"; chmod 0600 "$z/peers.new"
        sync "$z/peers.new" 2>/dev/null
        mv -f "$z/peers.new" "$z/peers"
        logger -t kiwi-agent "takes its neighbours at this site ($(grep -c . "$z/peers"))"
        return 0
    done < "$1"
}
# This machine's view of the zone (kiwi-stack names: when its pieces say it answers from it), at every report: a new zone,
# the first pieces that say so, a site's gateway in the range of a master that answers now (backlog 4, 18 Dec 2026).
# What kiwi-stack says is logged when it is new
zone_view() {
    local said z=$eng/names/zone.tsv was
    [ -x "$stack" ] && [ -s "$z" ] || return 0
    if said=$("$stack" names "$z" 2>&1); then
        rm -f "$st/names.said"
        [ -z "$said" ] || logger -t kiwi-agent "$(printf '%s' "$said" | tail -n 1 | cut -c1-160)"
        return 0
    fi
    said="kiwi-stack did not write this machine's view of the names: $(printf '%s' "$said" | tail -n 1 | cut -c1-160)"
    was=$(cat "$st/names.said" 2>/dev/null)
    [ "$said" = "$was" ] || { logger -t kiwi-agent "$said"; printf '%s' "$said" > "$st/names.said"; }
    return 0
}
# ---- its restart for updates (docs/design/unlock.md): a machine whose Tang server the control node forwards at boot restarts
# in its window only while the control node says it is there for it, the line "opens AT SIGNATURE" (unlock.RINGS_ANSWER reads it)
opener_take() {
    local kind at sign want run=${KIWI_RUN:-/run/kiwi-server}
    while read -r kind at sign; do
        [ "$kind" = opens ] || continue
        case $at in ""|*[!0-9]*) continue ;; esac
        want=$(printf 'opens\n%s\n%s' "$NAME" "$at" | sig)
        if [ -z "$want" ] || [ "$want" != "$sign" ]; then logger -t kiwi-agent "the line that the control node opens this disk is not signed by it: left"; return 0; fi
        mkdir -p "$run" && echo "$at" > "$run/opener.new" && mv -f "$run/opener.new" "$run/opener"
        return 0
    done < "$1"
}
# ---- a machine that runs Tang servers: whom they may always answer for, the lines "tang MACHINE CONTAINER NUMBER NAMES SIGNATURE"
# of the control node's answer; the script there checks each signature and number (tangkeys.py, HOST_SCRIPT's take)
tang_take() {
    grep -q '^tang ' "$1" 2>/dev/null || return 0
    [ -x /usr/local/sbin/kiwi-tang-keys ] || return 0
    /usr/local/sbin/kiwi-tang-keys take "$1" 2>&1 | head -n 5 | while read -r said; do logger -t kiwi-agent "Tang: $said"; done
    return 0
}
# ---- netboot (docs/design/local-first.md, 2): on a machine with the netboot app the control node's answer
# names the installers that wait for its LAN's machines (MAC=checksum; MAC=- one to drop). Each one it does
# not hold yet it fetches, signed for this machine and sealed with its key, and hands to the app in memory;
# one no longer named it drops, and keeps its own note of it until the app said it is gone (again with the
# next report otherwise). What it could not take it says in its next report, and does not fetch again while the
# same one is named (a new request names another checksum); only a control node that did not answer, or an app
# that does not run yet, is tried again with the next report. Nothing of it on this disk but MACs and
# checksums: /run is RAM
nb_exec() { if command -v podman >/dev/null 2>&1 && podman container exists kn-netboot 2>/dev/null; then podman exec "$@"; else docker exec "$@"; fi; }
nb_forget() { grep -v "^$1 " "$st/netboot" > "$st/netboot.new"; mv -f "$st/netboot.new" "$st/netboot"; }
netboot() {     # the control node's answer: the line "netboot AT SIGNATURE MAC=SUM,..." ("-": none)
    local kind at sign list want now mac sum x tmp when s code told why up
    while read -r kind at sign list; do
        [ "$kind" = netboot ] || continue
        case $at in ""|*[!0-9]*) continue ;; esac
        want=$(printf 'netboot\n%s\n%s\n%s' "$NAME" "$at" "$list" | sig)
        if [ -z "$want" ] || [ "$want" != "$sign" ]; then logger -t kiwi-agent "the netboot line is not signed by the control node: left"; return 0; fi
        now=$(date +%s)
        if [ $((now - at)) -gt 900 ] || [ $((at - now)) -gt 300 ]; then return 0; fi
        touch "$st/netboot" "$st/netboot.failed"; : > "$st/netboot.failed.new"; up=""
        [ "$list" = - ] && list=""
        for x in $(printf '%s' "$list" | tr ',' ' '); do
            mac=${x%%=*}; sum=${x#*=}
            case $mac in ""|*[!0-9a-f:]*) continue ;; esac
            if [ "$sum" = - ]; then         # it holds one that nothing on the control node names: it goes
                if nb_exec kn-netboot python3 /usr/local/bin/netboot.py drop "$mac" >/dev/null 2>&1; then
                    nb_forget "$mac"; logger -t kiwi-agent "netboot: $mac waits no more here (the control node names it no more)"
                else logger -t kiwi-agent "netboot: $mac could not be dropped: again with the next report"; fi
                continue
            fi
            case $sum in ""|*[!0-9a-f]*) continue ;; esac
            grep -qx "$mac $sum" "$st/netboot" && continue          # it holds this one, or its machine took it
            if grep -q "^$mac $sum " "$st/netboot.failed"; then     # it could not take this one: not again
                grep "^$mac $sum " "$st/netboot.failed" | head -n 1 >> "$st/netboot.failed.new"; continue
            fi
            if [ -z "$up" ]; then           # an app that is (re)starting takes nothing now: again with the next report
                if nb_exec kn-netboot python3 /usr/local/bin/netboot.py lines >/dev/null 2>&1; then up=yes; else up=no; fi
            fi
            if [ "$up" = no ]; then logger -t kiwi-agent "netboot: the netboot app does not answer: $mac with the next report"; continue; fi
            tmp=$(mktemp -p "${KIWI_AGENT_RUN:-/run}" kiwi-netboot.XXXXXX) || continue
            when=$(date +%s); s=$(printf 'netboot-fetch\n%s\n%s\n%s' "$NAME" "$when" "$mac" | sig)
            code=$(curl -sS "${lan_opt[@]}" --max-time 120 --cacert "$d/ca.pem" -o "$tmp.got" -D "$tmp.head" -w '%{http_code}' \
                -H "X-Kiwi-Host: $NAME" -H "X-Kiwi-Time: $when" -H "X-Kiwi-Sign: $s" "$URL/api/netboot/$mac" 2>/dev/null)
            told=$(tr -d '\r' < "$tmp.head" 2>/dev/null | sed -n 's/^[Xx]-[Kk]iwi-[Ss]ign: *//p' | tail -n 1)
            why=""
            if [ "$code" != 200 ]; then why="the control node answered $code: $(head -c 300 "$tmp.got" 2>/dev/null | tr -d '\n{}"' | sed 's/^error: *//')"
            elif [ -z "$told" ] || [ "$told" != "$(sig < "$tmp.got")" ]; then why="its answer is not signed by the control node"
            elif ! openssl enc -d -aes-256-ctr -pbkdf2 -md sha256 -iter 10000 -pass "file:$d/key" -in "$tmp.got" -out "$tmp" 2>/dev/null \
                    || [ "$(sha256sum "$tmp" | cut -d' ' -f1)" != "$sum" ]; then why="it is not the installer named (checksum)"
            elif ! nb_exec -i kn-netboot python3 /usr/local/bin/netboot.py put "$mac" < "$tmp" > "$tmp.log" 2>&1; then
                why="the netboot app: $(tail -n 1 "$tmp.log" 2>/dev/null | cut -c1-160)"
            fi
            if [ -z "$why" ]; then
                { grep -v "^$mac " "$st/netboot"; echo "$mac $sum"; } > "$st/netboot.new"; mv -f "$st/netboot.new" "$st/netboot"
                logger -t kiwi-agent "netboot: $mac waits for its reinstall here"
            else
                case $code in
                    ""|000|5??) logger -t kiwi-agent "netboot: the installer for $mac did not come: $why: again with the next report" ;;
                    *) echo "$mac $sum $why" | tr -s '\t' ' ' | cut -c1-300 >> "$st/netboot.failed.new"
                       logger -t kiwi-agent "netboot: the installer for $mac did not come: $why" ;;
                esac
            fi
            rm -f "$tmp" "$tmp.got" "$tmp.head" "$tmp.log"
        done
        mv -f "$st/netboot.failed.new" "$st/netboot.failed"
        # no longer named as this one (cancelled, its time over, or a new one that did not come): it waits no more.
        # The note of it stays until the app said so: a drop that failed is tried again with the next report
        while read -r mac sum; do
            [ -n "$mac" ] || continue
            case ",$list," in *",$mac=$sum,"*) continue ;; esac
            if nb_exec kn-netboot python3 /usr/local/bin/netboot.py drop "$mac" >/dev/null 2>&1; then
                grep -v "^$mac $sum\$" "$st/netboot" > "$st/netboot.new"; mv -f "$st/netboot.new" "$st/netboot"
                logger -t kiwi-agent "netboot: $mac waits no more here"
            else
                logger -t kiwi-agent "netboot: $mac could not be dropped: again with the next report"
            fi
        done < "$st/netboot"
        return 0
    done < "$1"
}
# ---- a master's new WireGuard key (docs/design/rotate-ca-vpn.md): the pieces name it beside the old one
# (kiwi/wireguard-next: "ADDRESS OLD NEW" a line). While the master at ADDRESS does not answer through a tunnel that
# names one of the two for 150 s, the tunnel takes the other one and starts again: forward when the master switched,
# back when it went back. When its config names another key than the one it last answered with (its pieces brought
# the new one), the tunnel only starts again with it. Nothing is asked of the control node: it may be reachable only
# through that very tunnel
wg_answers() {  # CONFIG ADDRESS
    case $1 in
        */kiwi/mesh/*.conf) local l=${1##*/}; ping -c 2 -W 2 -I "kiwi-mesh-${l%.conf}" "$2" >/dev/null 2>&1 ;;
        *) "${STACK_RUNTIME:-podman}" exec "$STACK_VPN_CONTAINER" ping -c 2 -W 2 "$2" >/dev/null 2>&1 ;;
    esac
}
wg_restart() {  # CONFIG: the tunnel that reads it, started again from it
    case $1 in
        */kiwi/mesh/*.conf)
            local l=${1##*/}; l=${l%.conf}
            # (systemd-networkd keeps a WireGuard interface's peers on a reload: it is made anew)
            ip link delete "kiwi-mesh-$l" 2>/dev/null
            bash "$STACK_DIR/kiwi/mesh.sh" >/dev/null 2>&1; networkctl reload 2>/dev/null; sleep 1
            networkctl reconfigure "kiwi-mesh-$l" >/dev/null 2>&1 ;;
        *)
            if [ -f "${1%.conf}.resolved.conf" ]; then "$stack" endpoint >/dev/null 2>&1 || "$stack" vpn-restart >/dev/null 2>&1
            else "$stack" vpn-restart >/dev/null 2>&1; fi ;;
    esac
}
wg_next() {
    local f addr old new c k to tag now since good
    [ -s "$eng/current" ] || return 0
    f="$eng/$(tr ' ' '-' < "$eng/current")/kiwi/wireguard-next"
    if [ ! -s "$f" ]; then rm -f "$st"/wg-silent.* "$st"/wg-good.*; return 0; fi
    [ -f /etc/kiwi-server/stack.env ] && . /etc/kiwi-server/stack.env
    [ -n "${STACK_DIR:-}" ] || return 0
    while read -r addr old new; do
        case $addr in ""|*[!0-9.]*) continue ;; esac
        case "$old$new" in ""|*[!A-Za-z0-9+/=]*) continue ;; esac
        for c in "$STACK_DIR"/kiwi/mesh/*.conf ${STACK_VPN_CONTAINER:+"$STACK_DIR/$STACK_VPN_CONTAINER/wg0.conf"}; do
            [ -f "$c" ] || continue
            k=$(sed -n 's/^[[:space:]]*PublicKey[[:space:]]*=[[:space:]]*\([A-Za-z0-9+/=]*\).*/\1/p' "$c" | head -n 1)
            [ "$k" = "$old" ] || [ "$k" = "$new" ] || continue
            tag=$(printf '%s' "$c" | sha256sum | cut -c1-12); now=$(date +%s)
            if wg_answers "$c" "$addr"; then echo "$k" > "$st/wg-good.$tag"; rm -f "$st/wg-silent.$tag"; continue; fi
            since=$(cat "$st/wg-silent.$tag" 2>/dev/null)
            case $since in ""|*[!0-9]*) echo "$now" > "$st/wg-silent.$tag"; continue ;; esac
            [ $((now - since)) -ge 150 ] || continue
            echo "$now" > "$st/wg-silent.$tag"                  # the next step only after another 150 s
            good=$(cat "$st/wg-good.$tag" 2>/dev/null)
            if [ -n "$good" ] && [ "$good" != "$k" ]; then
                logger -t kiwi-agent "the master at $addr has not answered for 150 s: its tunnel starts again with the WireGuard key its pieces name"
            else
                to=$new; [ "$k" = "$new" ] && to=$old
                sed -i "s|^\([[:space:]]*PublicKey[[:space:]]*=[[:space:]]*\)$k|\1$to|" "$c"
                logger -t kiwi-agent "the master at $addr has not answered for 150 s: its tunnel takes the master's other WireGuard key (${to:0:8}...) now"
            fi
            wg_restart "$c"
        done
    done < "$f"
}
# ---- what a rotation waits for (docs/design/rotate-ca-vpn.md, "Finish"): the CA it checks the control node with (the
# fingerprints of its certificates), the master keys its tunnels name, the new ones announced to it, and the key its
# own VPN server has in its file and runs with (a master). Public things only
ca_prints() {   # FILE: the SHA-256 fingerprints of the certificates in it, lower case, without colons
    awk '/-----BEGIN CERTIFICATE-----/ {c = ""} {c = c $0 "\n"} /-----END CERTIFICATE-----/ {
        cmd = "openssl x509 -noout -fingerprint -sha256"; printf "%s", c | cmd; close(cmd) }' "$1" 2>/dev/null \
        | sed 's/.*=//; s/://g' | tr 'A-F' 'a-f' | tr '\n' ' '
}
vpn_runs() {    # the key its VPN server runs with, which can be another one than the file's; off; nothing when neither is known
    local rt=${STACK_RUNTIME:-podman} c=${STACK_PREFIX:-km}-vpn-server k
    if k=$(timeout -k 2 10 "$rt" exec "$c" wg show wg0 public-key 2>/dev/null) && [ -n "$k" ]; then echo "$k"
    elif k=$(timeout -k 2 10 "$rt" ps --format '{{.Names}}' 2>/dev/null) && ! printf '%s\n' "$k" | grep -qxF "$c"; then echo off; fi
}
rot_says() {
    local c k all="" nx="" f
    [ -s "$d/ca.pem" ] && echo "kiwi-engine ca $(ca_prints "$d/ca.pem")"
    [ -f /etc/kiwi-server/stack.env ] && . /etc/kiwi-server/stack.env
    [ -n "${STACK_DIR:-}" ] || return 0
    for c in "$STACK_DIR"/kiwi/mesh/*.conf ${STACK_VPN_CONTAINER:+"$STACK_DIR/$STACK_VPN_CONTAINER/wg0.conf"}; do
        [ -f "$c" ] || continue
        k=$(sed -n 's/^[[:space:]]*PublicKey[[:space:]]*=[[:space:]]*\([A-Za-z0-9+/=]*\).*/\1/p' "$c" | head -n 1)
        [ -n "$k" ] && all="$all $k"
    done
    echo "kiwi-engine wg$all"
    # the machine's own keys (their public halves) that its masters answered with (kiwi-stack wg-key)
    echo "kiwi-engine own$("$stack" wg-key state 2>/dev/null | awk '$3 == "works" && $2 ~ /=$/ {printf " %s", $2}')"
    if [ -s "$eng/current" ]; then
        f="$eng/$(tr ' ' '-' < "$eng/current")/kiwi/wireguard-next"
        [ -s "$f" ] && nx=$(awk '{printf " %s", $3}' "$f")
    fi
    echo "kiwi-engine next$nx"
    f="$STACK_DIR/${STACK_PREFIX:-km}-vpn-server/wg0.conf"
    k=$(sed -n 's/^# PublicKey = \([A-Za-z0-9+/=]*\)$/\1/p' "$f" 2>/dev/null | head -n 1)
    if [ -n "$k" ]; then echo "kiwi-engine server $k $(vpn_runs)"; fi
}
# ---- who logged in by SSH since the last report, and the programs they ran with sudo at a terminal (sshlogins.py), from the
# journal. sshd's and logind's lines count only from root's processes (_UID 0, journald's own word: any user writes
# entries that call themselves sshd, with any text). sudo writes with the user id of who called it: its line belongs to a
# login through its session (_SYSTEMD_SESSION, which journald sets from the process's cgroup, so nobody else's entry has
# it). One JSON object a line: a text with blank lines and fields in it is no record of its own, and the cursor is the
# journal's own field. Only this machine's admin and root (ADMIN in conf): the accounts of an app are left out before
# anything is counted. Not the machines' own (root with a forced command: backups, standbys). The sessions that are
# open are kept in $st/logins.sessions. At most 100 lines a report: it stops there, and the next report goes on after
# the last entry read. The cursor moves once the control node has the lines (logins_taken)
logins() {
    local cur="$st/logins.cursor" old="$st/logins.sessions" lost="$st/logins.lost" err="$st/logins.err" from=(--since -1min) at try
    command -v journalctl >/dev/null 2>&1 || return 0
    rm -f "$cur.next"               # (of a report the control node did not take)
    if [ -s "$cur" ]; then from=("--after-cursor=$(cat "$cur")")
    elif [ -s "$lost" ]; then       # (the cursor was dropped, below, and no report was taken since)
        at=$(cat "$lost"); case $at in ''|*[!0-9]*) ;; *) from=(--since "@$at") ;; esac
    fi
    : >> "$old"
    for try in 1 2; do
        timeout 15 journalctl -q "${from[@]}" -t sshd-session -t sshd -t sudo -t systemd-logind --no-pager -o json \
            --output-fields=MESSAGE,SESSION_ID,LEADER,_SYSTEMD_SESSION,_PID,_COMM,_UID,_EXE 2>"$err" \
        | awk -v old="$old" -v cur="$cur.next" -v keep="$old.next" -v admin="${ADMIN:-}" '
            # a string field of one object (flat, as journalctl writes it; a quote inside a text is \", so "KEY":" is found
            # only where a field begins). What is no string (null, bytes as numbers) is "". Line ends in a text become spaces
            function field(line, key,    c, s, out) {
                if (!match(line, "\"" key "\" *: *\"")) return ""     # (older journalctl writes spaces around the colon)
                s = substr(line, RSTART + RLENGTH); out = ""
                while (s != "") {
                    c = substr(s, 1, 1)
                    if (c == "\"") break
                    if (c == "\\") {
                        c = substr(s, 2, 1); s = substr(s, 2)
                        if (c == "n" || c == "t" || c == "r") c = " "
                        else if (c == "u") { c = "?"; s = substr(s, 5) }
                    }
                    out = out c; s = substr(s, 2)
                }
                return out
            }
            BEGIN { while ((getline l < old) > 0) { i = index(l, " "); by[substr(l, 1, i - 1)] = substr(l, i + 1) } }
            {
                if (sent >= 100) exit               # (not read: the next report begins with it)
                # journalctl was stopped inside a line (its 15 seconds): no entry, and its cursor is half a one, which
                # journalctl refuses ever after. A whole line ends its object outside of any text
                t = $0; gsub(/\\./, "", t)
                if ($0 !~ /\}$/ || gsub(/"/, "", t) % 2) next
                m = field($0, "MESSAGE"); s = field($0, "SESSION_ID"); lead = field($0, "LEADER")
                ses = field($0, "_SYSTEMD_SESSION"); pid = field($0, "_PID"); c = field($0, "_COMM"); root = field($0, "_UID") == "0"
                at = field($0, "__REALTIME_TIMESTAMP"); at = substr(at, 1, length(at) - 6)
                last = field($0, "__CURSOR")
                if (root && c ~ /^sshd/ && m ~ /^Root login accepted for forced command/) forced[pid] = 1
                else if (root && c ~ /^sshd/ && m ~ /^Accepted / && !(pid in forced)) {
                    n = split(m, w, " ")            # Accepted METHOD for USER from ADDRESS port N ssh2: TYPE KEY [ID NAME (serial N) CA TYPE KEY]
                    if (w[3] != "for" || w[5] != "from" || at !~ /^[0-9]+$/) next
                    if (admin != "" && w[4] != admin && w[4] != "root") next
                    id = ""
                    if (w[10] ~ /-CERT$/ && match(m, / ID .* \(serial [0-9]+\) CA /)) { id = substr(m, RSTART + 4, RLENGTH - 8); sub(/ \(serial [0-9]+\)$/, "", id) }
                    who = w[4] " " w[6] " " w[2] " " (n > 10 && w[11] ~ /^SHA256:/ ? w[11] : "-") (id != "" ? " " substr(id, 1, 80) : "")
                    came[pid] = who; sent++; print "kiwi-login in " at " " who
                }
                else if (root && c == "systemd-logind" && s ~ /^[A-Za-z0-9_]+$/ && (lead in came)) by[s] = came[lead]
                # sudo writes as the user. The journal may miss the executable if the process has ended.
                else if (c == "sudo" && ses != "" && (ses in by) && m ~ /TTY=/ && at ~ /^[0-9]+$/) {
                    exe = field($0, "_EXE")
                    if (!root && exe != "" && exe !~ /^\/(usr\/)?bin\/sudo( \(deleted\))?$/) next
                    if (!match(m, /COMMAND=[^ ]+/)) next
                    p = substr(m, RSTART + 8, RLENGTH - 8); sub(/.*\//, "", p)
                    if (p != "" && !((ses, p) in ran)) { ran[ses, p] = 1; sent++; print "kiwi-login sudo " at " " substr(p, 1, 40) " " by[ses] }
                }
            }
            END {
                if (last != "") print last > cur
                printf "" > keep
                for (x in by) if ((getline l < ("/run/systemd/sessions/" x)) >= 0) print x " " by[x] >> keep
            }'
        # a cursor journalctl cannot read (its file was cut, the journal is another one) is refused every time, and no login
        # came from this machine again: begin without it, from when it was written, and say so until a report is taken
        [ "${PIPESTATUS[0]}" != 0 ] && [ "$try" = 1 ] && [ -s "$cur" ] && grep -qi cursor "$err" 2>/dev/null || break
        at=$(stat -c %Y "$cur" 2>/dev/null); case $at in ''|*[!0-9]*) at=$(($(date +%s) - 60)) ;; esac
        echo "$at" > "$lost"; rm -f "$cur" "$cur.next"; from=(--since "@$at")
    done
    rm -f "$err"
    [ -f "$old.next" ] && mv -f "$old.next" "$old"
    if [ -s "$lost" ]; then echo "kiwi-login lost $(date +%s)"; fi
}
# the control node took the report with these lines: the next one goes on after them
logins_taken() {
    [ -f "$st/logins.cursor.next" ] && mv -f "$st/logins.cursor.next" "$st/logins.cursor"
    rm -f "$st/logins.lost"
}
boot=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)
if [ "${1:-}" = last ]; then
    # its last report, when the machine goes down (kiwi-agent-last.service stops): why, so that a
    # restart and a crash are no longer the same silence (docs/design/authority.md, step 3). Only
    # while the whole machine stops: a unit restarted by an apply says nothing.
    [ "$(systemctl is-system-running 2>/dev/null)" = stopping ] || exit 0
    jobs=$(systemctl list-jobs --no-legend 2>/dev/null)
    case $jobs in
        *reboot.target*|*kexec.target*) reason=reboot ;;
        *poweroff.target*) reason=poweroff ;;
        *halt.target*) reason=halt ;;
        *) reason=stop ;;
    esac
    why=$(head -c 200 /run/kiwi-server/going-down 2>/dev/null | tr '\n' ' ')
    # The control node may be restarting in the same window. Tell it again from the next boot.
    if [ -n "$boot" ]; then
        printf '%s %s %s\n' "$boot" "$reason" "$why" > "$st/goodbye.new" && sync "$st/goodbye.new" && mv -f "$st/goodbye.new" "$st/goodbye" && sync "$st"
    fi
    printf 'kiwi-last %s %s\n' "$reason" "$why" > "$body"
    wait=8; quick=1
else
    exec 9>"${KIWI_AGENT_RUN:-/run}/kiwi-agent.lock"; flock -n 9 || exit 0
    skip_check
    (wg_next) || true               # (in a subshell: the stack's settings it reads stay there)
    # SSH logins that ended before systemd had made their scope stay listed as failed units, hundreds of them: these alone are cleared
    systemctl reset-failed 'session-*.scope' 2>/dev/null
    timeout 45 bash "$d/facts.sh" > "$body" 2>/dev/null
    echo >> "$body" || exit 1
    # Keep the results until the control node takes them. An update that ends meanwhile goes with the next report.
    updates=()
    for f in "$st"/update-*.done; do
        [ -s "$f" ] || continue
        cat "$f" >> "$body" || exit 1
        updates+=("$f")
    done
    if [ -s "$st/told" ]; then cat "$st/told" >> "$body" || exit 1; fi
    # the pieces it runs, and the ones that did not apply (agent 2: it runs the whole role its pieces bring; agent 3:
    # it says what a rotation of the CA or a master's WireGuard key waits for; agent 4: it binds its disk to the Tang
    # servers its pieces name; agent 5: it takes the network's names, and says which zone it holds; agent 6: it says
    # where the machines at its site reach it, and takes its neighbours; agent 8: it says who logged in by SSH;
    # agent 9: it reports to the control page's address before while a new one does not take its reports;
    # agent 10 and 11: the WireGuard keys its tunnels and its VPN server run with; agent 12: it checks the answer to this report;
    # agent 13: it takes a person's answer to what an apply asked)
    echo "kiwi-engine agent 13" >> "$body"
    ask_disk=
    if disk_due; then ask_disk=yes; echo "kiwi-engine disk-check" >> "$body"; fi
    echo "kiwi-engine updates-skip ${skip_until:-0}" >> "$body"
    goodbye=$(cat "$st/goodbye" 2>/dev/null)
    if [ -n "$boot" ] && [ -n "$goodbye" ] && [ "${goodbye%% *}" != "$boot" ]; then
        printf 'kiwi-goodbye %s\n' "$goodbye" >> "$body"
    elif [ -n "$boot" ] && { [ -n "$goodbye" ] || [ -s /run/kiwi-server/going-down ]; }; then
        case $(systemctl is-system-running 2>/dev/null) in
            running|degraded) rm -f "$st/goodbye" /run/kiwi-server/going-down ;;
        esac
        goodbye=
    fi
    (logins) >> "$body" 2>/dev/null || true
    (rot_says) >> "$body" 2>/dev/null || true
    [ ! -e "$eng/by-ssh" ] && [ -s "$eng/current" ] && echo "kiwi-engine runs $(cat "$eng/current")" >> "$body"
    [ -s "$eng/names/zone.tsv" ] && echo "kiwi-engine names $(sha256sum < "$eng/names/zone.tsv" | cut -d' ' -f1)" >> "$body"
    [ -s "$eng/failed" ] && echo "kiwi-engine failed $(cat "$eng/failed")" >> "$body"
    # where the machines at its site reach it (its mesh app listens for them: kiwi-modules' mesh.sh writes the port and how
    # each neighbour is reached now): the port, and the address it has in its LAN now, DHCP included
    ms=${KIWI_MESH_STATE:-/run/kiwi-mesh/site}
    if [ -s "$ms" ]; then
        sp=$(sed -n 's/^port \([0-9][0-9]*\)$/\1/p' "$ms" | head -n 1)
        sd=$(ip -4 route show default table main 2>/dev/null | awk '$1 == "default" {for (i = 1; i < NF; i++) if ($i == "dev") {print $(i + 1); exit}}')
        sa=$([ -n "$sd" ] && ip -4 -o addr show dev "$sd" scope global 2>/dev/null | awk '{sub(/\/.*/, "", $4); print $4; exit}')
        [ -n "$sp" ] && [ -n "$sa" ] && echo "kiwi-engine site $sp $sa" >> "$body"
        sed -n 's/^\([A-Za-z0-9][A-Za-z0-9-]*\) \(direct\|master\)$/kiwi-engine near \1 \2/p' "$ms" | head -n 64 >> "$body"
    fi
    [ -s "$pending" ] && echo "kiwi-engine held $(tr '\n' ' ' < "$pending")" >> "$body"
    # a netboot node: the installers it holds, whose went lately, what it could not take
    if [ -f "$st/netboot" ]; then
        if nbl=$(nb_exec kn-netboot python3 /usr/local/bin/netboot.py lines 2>/dev/null); then
            echo "kiwi-netboot listed"; [ -n "$nbl" ] && printf '%s\n' "$nbl"
        fi >> "$body"
        [ -s "$st/netboot.failed" ] && sed 's/^/kiwi-netboot failed /' "$st/netboot.failed" >> "$body"
    fi
    # A large disk inventory must not push an otherwise complete report over the control node's limit.
    if [ "$(wc -c < "$body")" -gt ''' + str(LIMIT) + r''' ]; then sed -i '/^disk_health=/d' "$body"; fi
    wait=20
fi
now=$(date +%s); asked=$(cut -d. -f1 /proc/uptime)
sum=$(sha256sum "$body" | cut -d' ' -f1)
sign=$(printf '%s\n%s\n%s\n%s' "$NAME" "$now" "$boot" "$sum" | sig)
send() {
    local code got
    code=$(curl -sS "${lan_opt[@]}" --max-time "$wait" --cacert "$d/ca.pem" -o "$resp" -D "$head" -w '%{http_code}' -X POST \
        -H "Content-Type: text/plain" -H "X-Kiwi-Host: $NAME" -H "X-Kiwi-Time: $now" -H "X-Kiwi-Boot: $boot" \
        -H "X-Kiwi-Sign: $sign" -H "X-Kiwi-Orders: 1" -H "X-Kiwi-Engine: 1" --data-binary @"$body" "$URL/api/report" 2>&1 | tail -1)
    if [ "$code" = 200 ]; then
        got=$(kiwi_header reply "$head")
        if [ -z "$got" ] || [ "$got" != "$(printf 'report-is\n%s\n%s\n%s' "$NAME" "$sign" "$(sha256sum < "$resp" | cut -d' ' -f1)" | sig)" ]; then
            logger -t kiwi-agent "the answer is not signed for this report"; code=000
        fi
    fi
    echo "$code"
}
# The control page's name changed (control_hostname): the control node may be applied last, and its web server does not serve
# the new name until then. The address that took the last report is kept ($st/url), and while the new one does not take a
# report the one before gets it, checked against the same CA; the new one is asked first each time, and counts once it took one
before=$(cat "$st/url" 2>/dev/null)
case $before in https://*[!A-Za-z0-9.:-]*|https://) before= ;; https://*) ;; *) before= ;; esac
if [ -z "$sign" ]; then out="no signature (is openssl there?)"
elif [ -n "$before" ] && [ "$before" != "$URL" ]; then
    now_url=$URL first=000
    [ -n "${quick:-}" ] || { by send; first=$out; }     # (going down: seconds are left, for the one that answered a minute ago)
    if [ "$first" != 200 ]; then
        URL=$before; way "$at"; by send
        [ "$out" = 200 ] || [ -n "${quick:-}" ] || { URL=$now_url; way "$at"; out=$first; }
    fi
else
    by send
fi
if [ "$out" = 200 ] && [ "$URL" != "$before" ]; then printf '%s\n' "$URL" > "$st/url.new" && mv -f "$st/url.new" "$st/url"; fi
[ "${1:-}" = last ] && { logger -t kiwi-agent "last report to $URL ($(cut -d' ' -f2- "$body")): $out"; exit 0; }
if [ "$out" = 200 ]; then
    : > "$st/told"                  # it has them
    [ "${#updates[@]}" = 0 ] || rm -f "${updates[@]}"
    # A report already under way when the machine stops must leave the new goodbye alone.
    if [ -n "$boot" ] && [ -n "$goodbye" ] && [ "$goodbye" = "$(cat "$st/goodbye" 2>/dev/null)" ]; then
        rm -f "$st/goodbye"
    fi
    skip_take "$resp"
    logins_taken
    near_take "$resp"   # the machines and PCs at its site, for the mesh app's direct connections. First: one that lost its
    #                     rights is out now, not after an order or an apply that takes minutes
    standby_word "$resp"    # its apps with a warm standby: may they run here? Before an order that takes minutes
    mkdir -p "${KIWI_RUN:-/run/kiwi-server}" && : > "${KIWI_RUN:-/run/kiwi-server}/heard"       # (since the boot: partstandby.PULL waits for it)
    orders "$resp"
    engine_ran=""
    zone_take "$resp"   # a master or a site's gateway: the network's names
    engine "$resp"      # (a machine from its install media has no kiwi-stack yet: its first pieces bring the role)
    zone_view           # and its view of them, as its pieces say
    opener_take "$resp" # a machine whose disk the control node opens at boot: it is there for it
    tang_take "$resp"   # its Tang servers: whom they answer for
    netboot "$resp"     # a netboot node: the installers that wait for its LAN's machines
    (ssh_cert) || true  # its SSH host certificate, as its pieces bring it
    (rings) || true     # its disk bound to the Tang servers its pieces name
    # what was held restarts in this machine's update window
    if [ -x "$stack" ] && [ -s "$pending" ] && in_window "$(cat "$eng/window" 2>/dev/null)"; then
        logger -t kiwi-agent "the update window: what was held restarts ($(tr '\n' ' ' < "$pending"))"
        if apply_lock; then
            "$stack" held >> "$eng/last.log" 2>&1 || logger -t kiwi-agent "not all of what was held restarted: kiwi-stack status"
        fi
        engine_ran=1
    fi
    if [ "$ask_disk" = yes ]; then (disk_check "$resp") 2>/dev/null || true; fi
    # an order ran, or other pieces were tried: what came of it goes at once, not with the next minute's report (once)
    if { [ -s "$st/told" ] || [ -n "$engine_ran" ]; } && [ -z "${KIWI_AGENT_AGAIN:-}" ]; then
        case $0 in */kiwi-agent) sleep 1; exec 9>&-; KIWI_AGENT_AGAIN=1 exec "$0" ;; esac
    fi
fi
[ "$URL: $out" = "$(cat "${KIWI_AGENT_RUN:-/run}/kiwi-agent.last" 2>/dev/null)" ] || { logger -t kiwi-agent "report to $URL: $out"; echo "$URL: $out" > "${KIWI_AGENT_RUN:-/run}/kiwi-agent.last"; }
'''
SERVICE = ("[Unit]\nDescription=kiwi-server: tell the control node how this machine is\nAfter=network-online.target\n\n"
           "[Service]\nType=oneshot\nExecStart=%s\n" % SCRIPT_PATH)
# its last report: a unit that does nothing while the machine runs and reports when it stops. After the
# network and the stack, so it stops before them (the VPN to the control node is in the stack)
LAST_SERVICE = ("[Unit]\nDescription=kiwi-server: tell the control node when this machine goes down\n"
                "After=network-online.target kiwi-stack.service\nWants=network-online.target\n\n"
                "[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/bin/true\nExecStop=%s last\nTimeoutStopSec=15\n\n"
                "[Install]\nWantedBy=multi-user.target\n" % SCRIPT_PATH)
TIMER = ("[Unit]\nDescription=kiwi-server: report to the control node every minute\n\n[Timer]\nOnBootSec=10s\nOnBootSec=45s\n"
         "OnUnitActiveSec=1min\nAccuracySec=5s\n\n[Install]\nWantedBy=timers.target\n")
INSTALL = "set -eu\n" + unitsh.PRELUDE + r'''
install -d -m 0700 %(dir)s
key=$(cat)
umask 077
case $key in
    "kiwi-media "*)     # from install media: the media's key, for its first contact (first_key in the agent)
        set -- $key
        [ -s %(dir)s/key ] || { printf '%%s' "$2" | kiwi_put %(dir)s/media-id; printf '%%s' "$3" | kiwi_put %(dir)s/media-key; } ;;
    *)  printf '%%s' "$key" | kiwi_put %(dir)s/key
        rm -f %(dir)s/media-key %(dir)s/media-id ;;
esac
kiwi_put %(dir)s/conf <<'KIWI_EOF'
URL=%(url)s
NAME=%(name)s
AT="%(at)s"
ADMIN=%(admin)s
KIWI_EOF
kiwi_put %(dir)s/ca.pem <<'KIWI_EOF'
%(ca)sKIWI_EOF
kiwi_put %(dir)s/salt <<'KIWI_EOF'
%(salt)s
KIWI_EOF
kiwi_put %(dir)s/facts.sh <<'KIWI_FACTS_EOF'
%(facts)s
KIWI_FACTS_EOF
umask 022
# the agent itself: written, executable and on the disk before it takes the old one's place (kiwi_put)
kiwi_put %(path)s 0755 <<'KIWI_EOF'
%(script)sKIWI_EOF
kiwi_unit %(unit)s.service <<'KIWI_EOF'
%(service)sKIWI_EOF
kiwi_unit %(unit)s.timer <<'KIWI_EOF'
%(timer)sKIWI_EOF
timer_new=$kiwi_wrote
kiwi_unit %(unit)s-last.service <<'KIWI_EOF'
%(last)sKIWI_EOF
kiwi_reload
kiwi_enable %(unit)s-last.service
systemctl start %(unit)s-last.service
kiwi_enable %(unit)s.timer
# (the timer anew only when its unit is another one: every apply stopped and started it, 22 Dec 2026)
kiwi_timer %(unit)s.timer "$timer_new"
systemctl start --no-block %(unit)s.service
'''
REMOVE = ("systemctl disable -q %s-last.service 2>/dev/null || true; "
          "systemctl disable --now -q %s.timer 2>/dev/null || true; rm -rf %s %s /etc/systemd/system/%s.service "
          "/etc/systemd/system/%s.timer /etc/systemd/system/%s-last.service; systemctl daemon-reload"
          % (UNIT, UNIT, DIR, SCRIPT_PATH, UNIT, UNIT, UNIT))


def control_host(fleet):
    """The machine the control page runs on (the first that lists the part), or None."""
    for h in fleet.hosts.values():
        if "control" in ((h.role_settings_raw or {}).get("modules") or []) or "control" in (h.modules or []):
            return h
    return None


def url(fleet, ms):
    """Where the agents report: the control page's address on the network, or None without one."""
    c = control_host(fleet)
    if c is None:
        return None
    return "https://%s" % namesmod.name_of(fleet, c, "control", ms if ms is not None else modmod.discover())


def order_signature(key_text, name, oid, what, target, at):
    """What signs an order for a machine: its name, the order's id, what, for what, and when it
    was given. With the machine's own key: only the control node (with the seed) and the machine
    have it. 'order' first: a report's signature can never pass for one."""
    text = "order\n%s\n%s\n%s\n%s\n%s" % (name, oid, what, target, at)
    return hmac.new(key_text.encode(), text.encode(), hashlib.sha256).hexdigest()


def standby_signature(key_text, name, part, what, at):
    """What signs whether an app with a warm standby may run on a machine ("may") or runs elsewhere ("no"): 'standby' first."""
    return hmac.new(key_text.encode(), ("standby\n%s\n%s\n%s\n%s" % (name, part, what, at)).encode(), hashlib.sha256).hexdigest()


def skip_signature(key_text, name, until, at):
    """The machine, the first window it may take (zero for Undo), and when this answer was sent."""
    text = "updates-skip\n%s\n%s\n%s" % (name, until, at)
    return hmac.new(key_text.encode(), text.encode(), hashlib.sha256).hexdigest()


def opens_signature(key_text, name, at):
    """What signs "the control node would open this disk now" for a machine: 'opens' first."""
    return hmac.new(key_text.encode(), ("opens\n%s\n%s" % (name, at)).encode(), hashlib.sha256).hexdigest()


def netboot_signature(key_text, name, at, listed):
    """What signs the installers a netboot node is told to hold (MAC=checksum,...): 'netboot' first."""
    text = "netboot\n%s\n%s\n%s" % (name, at, listed)
    return hmac.new(key_text.encode(), text.encode(), hashlib.sha256).hexdigest()


def netboot_fetch_signature(key_text, name, when, mac):
    """What a netboot node signs to fetch one installer."""
    text = "netboot-fetch\n%s\n%s\n%s" % (name, when, mac)
    return hmac.new(key_text.encode(), text.encode(), hashlib.sha256).hexdigest()


def check_netboot_fetch(key_text, name, when, sign, mac, now):
    """None when the request is this netboot node's and of now; else why not."""
    try:
        t = int(when)
    except (TypeError, ValueError):
        return "no time"
    if abs(now - t) > SKEW:
        return "its clock and this one's are more than 5 minutes apart"
    if not util.same_mark(netboot_fetch_signature(key_text, name, when, mac), str(sign or "").strip().lower()):
        return "the signature is not this machine's"
    return None


def done_lines(body):
    """[(id, exit code, what it said)] of the orders a report says it ran."""
    out = []
    for line in facts.directives(body).decode(errors="replace").splitlines():
        if line.startswith("kiwi-done "):
            parts = line.split(" ", 3)
            if len(parts) >= 3 and parts[2].lstrip("-").isdigit():
                said = parts[3] if len(parts) > 3 else ""
                out.append((parts[1][:64], int(parts[2]), said if said.startswith("images: ") else said[:200]))
    return out


def key(fleet, host):
    """The machine's own key for its reports and its pieces: from the seed, by its name, and another one for each machine
    that gets the name of a removed one (config.Fleet.name_mark)."""
    return fleet.derive_secret(host.hostname, "agent", "key", *fleet.name_mark("machine", host.hostname))


MEDIA_ID = re.compile(r"^[0-9a-f]{16}$")


def media_key(fleet, host, media):
    """The key bare install media carry instead of the machine's own: one of their own (`media`: their id), which the
    control node takes once, for the first contact of the machine they install (Control.first_key)."""
    return fleet.derive_secret(host.hostname, "agent", "media", media, *fleet.name_mark("machine", host.hostname))


def media_install_key(fleet, host, now=None):
    """What install media give the agent's install on its input: "kiwi-media ID KEY", new media each time. The id is
    when they were made (seconds since 1970, 8 hex digits) and 8 random hex digits: the control node refuses media
    older than the newest ones the machine took its key with, or than Control.MEDIA_KEPT."""
    media = "%08x%s" % (int(time.time() if now is None else now) & 0xffffffff, pysecrets.token_hex(4))
    return "kiwi-media %s %s" % (media, media_key(fleet, host, media))


def media_made(media):
    """When install media were made, from their id (media_install_key)."""
    return int(media[:8], 16)


def first_key_signature(key_text, name, when, boot, media):
    text = "first-key\n%s\n%s\n%s\n%s" % (name, when, boot, media)
    return hmac.new(key_text.encode(), text.encode(), hashlib.sha256).hexdigest()


def check_first_key(key_text, name, when, boot, media, sign, now=None):
    """None when the first contact is signed with these media's key and of now; else why not."""
    try:
        t = int(when)
    except (TypeError, ValueError):
        return "no time"
    if abs((time.time() if now is None else now) - t) > SKEW:
        return "its clock is off by more than %d seconds" % SKEW
    if not util.same_mark(first_key_signature(key_text, name, when, boot, media), str(sign or "").strip().lower()):
        return "not signed with its install media's key"
    return None


def key_line(media_key_text, name, at, own_key, boot, nonce):
    """The answer to a first contact: the machine's own key, sealed with the media's key and signed with it."""
    from . import pieces
    sealed = base64.b64encode(pieces.seal(media_key_text, own_key.encode())).decode()
    sign = hmac.new(media_key_text.encode(), ("kiwi-key\n%s\n%d\n%s" % (name, at, sealed)).encode(), hashlib.sha256).hexdigest()
    # The first four words also reach install media made before the answer named the boot.
    bound = hmac.new(media_key_text.encode(), ("kiwi-key\n%s\n%d\n%s\n%s\n%s" % (name, at, boot, nonce, sealed)).encode(), hashlib.sha256).hexdigest()
    return "kiwi-key %d %s %s %s" % (at, sign, sealed, bound)


def reply_signature(key_text, name, nonce, body):
    """The report's signature ties the whole answer, even an empty one, to this report."""
    text = "report-is\n%s\n%s\n%s" % (name, nonce, hashlib.sha256(body).hexdigest())
    return hmac.new(key_text.encode(), text.encode(), hashlib.sha256).hexdigest()


def signature(key_text, name, when, boot, body):
    """What the agent signs: its name, its time, its boot and the fingerprint of what it sends."""
    text = "%s\n%s\n%s\n%s" % (name, when, boot, hashlib.sha256(body).hexdigest())
    return hmac.new(key_text.encode(), text.encode(), hashlib.sha256).hexdigest()


def check(key_text, name, when, boot, sign, body, now=None):
    """None when the report is this machine's and of now; else why not."""
    try:
        t = int(when)
    except (TypeError, ValueError):
        return "no time"
    if abs((now if now is not None else time.time()) - t) > SKEW:
        return "its clock and this one's are more than %d minutes apart" % (SKEW // 60)
    if len(body) > LIMIT:
        return "too big"
    if not util.same_mark(signature(key_text, name, when, boot, body), str(sign or "").strip().lower()):
        return "the signature is not this machine's"
    return None


def fresh_report(folder, name, now=None):
    """The text of a machine's report if one came within FRESH seconds, else None."""
    got = fresh_report_at(folder, name, now)
    return got[0] if got else None


def fresh_report_at(folder, name, now=None, strict=False):
    """(text, when it came) of a machine's report if one came within FRESH seconds, else None. When
    it came is what its time is measured against: its clock is not off by the minute it waited. A report from before
    its last one ("it restarts") says nothing about now."""
    path = os.path.join(folder or "", name + ".txt")
    try:
        came = os.path.getmtime(path)
        last = os.path.join(folder or "", name + ".last")
        if os.path.exists(last) and os.path.getmtime(last) > came:
            return None
        if (now if now is not None else time.time()) - came > FRESH:
            return None
        return util.read_text(path), came
    except FileNotFoundError:
        return None
    except OSError:
        if strict:
            raise
        return None


def lan_address(host):
    """A machine's fixed LAN address, an ipaddress interface; None without one."""
    import ipaddress
    net = host.cfg.get("network") or {}
    if net.get("dhcp", True) or not net.get("address"):
        return None
    try:
        return ipaddress.ip_interface(str(net["address"]))
    except ValueError:
        return None


def vpn_address(host):
    """A machine's VPN address as text; "" while it has none."""
    import ipaddress
    try:
        return str(ipaddress.ip_address(str((host.role_settings or {}).get("vpn_ip") or remote._mesh_address(host) or "").split("/")[0]))
    except ValueError:
        return ""


def places(host):
    """Where a machine answers: its fixed LAN address and its VPN one."""
    lan = lan_address(host)
    return [a for a in (str(lan.ip) if lan is not None else "", vpn_address(host)) if a]


def seen_from(host, other):
    """Where the machine `host` reaches `other`: its fixed LAN address on the same LAN only (the same network, or the same site
    where one of them has no fixed address), then its VPN address. One of another site is somebody else's there."""
    site = lambda h: str((h.cfg.get("network") or {}).get("site") or "home")     # noqa: E731
    mine, theirs = lan_address(host), lan_address(other)
    near = mine.ip in theirs.network if mine is not None and theirs is not None else site(host) == site(other)
    return [a for a in (str(theirs.ip) if theirs is not None and near else "", vpn_address(other)) if a]


def addresses(fleet, host=None):
    """Where an agent asks for the control page when its name gives no answer: the control node's fixed LAN address, then
    its VPN one. `host`: a machine; it gets the LAN address where it stands on that LAN (its own fixed address in the same
    network, or the same site without one), and none for itself. After them the spare control node's, for the day it
    took over: also on the spare's own machine. A desktop is somewhere else every day: it gets both. An
    address that is someone else's on another LAN has no certificate for the page: nothing is said to it. The owner, 13 Dec
    2026: crumble-b, the standby master, never reported: its VPN route leads into its own idle VPN server."""
    c = control_host(fleet)
    if c is None:
        return []
    site = lambda h: str((h.cfg.get("network") or {}).get("site") or "home")     # noqa: E731
    mine, out = lan_address(host) if host is not None else None, []
    for x in (c, spare.machine(fleet)):         # (the spare says "not the control node" until it took over)
        if x is None or (host is not None and host.name == x.name == c.name):
            continue
        theirs = lan_address(x)
        near = host is None or (mine.ip in theirs.network if mine is not None and theirs is not None else site(host) == site(x))
        out += [str(theirs.ip) if theirs is not None and near else "", vpn_address(x)]
    return [a for a in dict.fromkeys(out) if a]


def install_text(fleet, host, ms):
    """What puts the agent on a machine (a script for root, the agent's key on its input), or None for a
    network without a control node: nobody to report to, nothing is asked of the machine."""
    where = url(fleet, ms)
    if not where:
        return None
    ca = util.read_text(fleet.resolve_path("secrets/ca/kiwiCA.pem"))
    from . import clientagent
    admin = str((host.admin or {}).get("user") or "")       # (whose SSH logins its agent tells: logins in SCRIPT)
    return INSTALL % {"dir": DIR, "url": where, "name": host.name, "ca": ca if ca.endswith("\n") else ca + "\n",
                      "at": " ".join(addresses(fleet, host)),
                      "admin": admin if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,31}", admin) else "",
                      "salt": clientagent.salt(fleet),
                      "facts": facts.SCRIPT, "path": SCRIPT_PATH, "script": SCRIPT, "unit": UNIT,
                      "service": SERVICE, "timer": TIMER, "last": LAST_SERVICE}


def after_apply(fleet, host, tgt, ms, runner=None):
    """The machine's agent: installed with its key and where to report, when the network has a
    control node."""
    run = runner or remote.run
    try:
        script = install_text(fleet, host, ms)
        if not script:                  # (an agent left from before logs once that nobody answers)
            return
        where = url(fleet, ms)
        run(tgt, script, key(fleet, host).encode())
        util.say("%s: reports to %s every minute" % (host.name, where))
    except (KiwiError, OSError) as e:
        util.warn("%s: its machine agent was not set up: %s" % (host.name, e))
