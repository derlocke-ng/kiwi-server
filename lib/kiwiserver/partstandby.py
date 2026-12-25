"""A standby for a part (docs/design/scale.md, "Standby"): another machine keeps the part's data
current, minute by minute, and can take the part over.

    hosts:
      quince:
        keep_ready:
          vault: medlar        # medlar keeps quince's vault ready

- The standby machine fetches the part's folders from the machine that runs it, every minute,
  with rsync over SSH: a key of its own that may do nothing on that machine but read those
  folders (a forced command; a folder a database lives in is read with its containers paused).
  Such a folder is fetched twice: once while everything runs, then again with the containers paused,
  which then only has to bring what changed in between. And the longer the pause was all the same, the
  later the next fetch: a part never stands still for more than about 2 % of the time (backlog 238: with
  1.8 GB of database Nextcloud stood still for 26 seconds of every minute).
- The folders land where the part would look for them on the standby machine. The part does
  not run there: it is not in that machine's list.
- `kiwi-server switchover FLEET PART` gives the part to its standby: the fleet file moves it (as a
  move does: its secrets pinned, its name kept), the standby is applied and starts it with the
  data it has, the machines that answer for names learn the new place. The machine it left
  gets the change the moment it answers again (an apply that waits), and then no longer runs it.
- `kiwi-server switchover FLEET PART --gone`: a person starts the part on its standby although the machine
  that runs it does not answer (backlog 291). What was written after the copy is lost.

Never twice. The units of a part are enabled: a machine that comes back starts them at its boot, whatever
happened meanwhile. So the units of a part with a standby have a condition (`kiwi-standby`, GATE): a file in
/run, gone after every boot. It is there again when one of the two that know says that the part is still this
machine's: its standby, with its minute's call, or the control node, in its answer to the machine's report. Neither
says so once the part went to the standby (`taken` there, `standby_taken` in what the network remembers, both on
the disk before the part starts anywhere else). Nobody can be asked: the part waits, and says so; a person on
the machine may start it all the same (`kiwi-standby start PART --anyway`).
What this does not see: a machine that never went down and only lost its connection still runs the part. It stops
it as soon as one of the two reaches it.

Folders and named volumes are both followed. A folder lies at the same place on both machines;
a volume lies where each machine's container runtime keeps it, so each machine looks its own up
(the standby makes the volume if it is not there yet).
"""
import json
import os
import re
import shlex
import subprocess
import time

from . import fleetstate, remote, unitsh, util
from .util import KiwiError

DIR = "/etc/kiwi-server/standby"
SEND_PATH = "/usr/local/sbin/kiwi-standby-send"
PULL_PATH = "/usr/local/sbin/kiwi-standby-pull"
UNIT = "kiwi-standby"
MARK = "kiwi-standby"       # the comment of its lines in root's authorized_keys
SSHD = "/etc/ssh/sshd_config.d/00-kiwi-standby.conf"
# Is the standby still there? Its copy holds an app paused, and one that lost its power says nothing: sshd asks, and ends the session of
# one that does not answer within about a minute. Shorter than rsync's own keepalives (60 s): sshd asks only after an interval in which
# nothing happened, and with Debian's 120 s it never did (the drill, 25 Dec 2026). For root alone, which signs in with a forced command
ALIVE = "Match User root\n    ClientAliveInterval 15\n    ClientAliveCountMax 3\nMatch all\n"
SSHD_CONF = ("# kiwi-server: root may sign in only with a key that has a forced command (the standby link)\n"
             "PermitRootLogin forced-commands-only\n" + ALIVE)
GATE_PATH = "/usr/local/sbin/kiwi-standby"
DROPIN = "50-kiwi-standby.conf"     # the condition of a part's units, in /etc/systemd/system/UNIT.service.d
MAY = "/run/kiwi-server/may"        # a file per part that may run here: in RAM, so none after a boot
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,80}$")      # a container's name, as a shell script may have it
QUIET = 180                 # seconds without a word from a machine before a part of it may start elsewhere: three reports
HEARD = "kiwi-standby heard 2"      # in a gate that answers `heard` as the window's restart reads it (targets.GATE_ASKS)

GATE = r'''#!/bin/bash
# kiwi-server: the apps of this machine that another one keeps ready (partstandby.py, "Never twice"). After a boot such an
# app waits here until its warm standby or the control node says that it still runs on this machine: it may have been
# started there while this one was away, and it must never run twice.
#   kiwi-standby                         each app, and whether it may run here
#   kiwi-standby start APP [--anyway]    a person starts it although nobody could be asked
#   kiwi-standby heard [standby]         did each app hear its standby, or this machine the control node, in the last 3 minutes
# (kiwi-standby heard 2: the window's restart asks a copy with this line, targets.WINDOW_RESTART; 0 yes, 3 no, anything else failed)
# (open: the control node says that it may run here. may: its standby says so. close APP WHO [WHEN] [WHERE]: it runs on WHERE since
# WHEN, on its standby when nothing is said. gate.conf: runtime R, then APP STANDBY UNIT... a line)
# state/APP.went, "WHERE WHEN UNIT...": it went there, on the disk: this machine's own record, which an apply from an older copy of the
# network does not get past. The word of the machine it went to ends it, a person's, or an apply that knows of it
# (partstandby.CLEAR). Not its standby's when it went elsewhere: a standby that was away meanwhile says "may" all the same
d=${KIWI_STANDBY_DIR:-/etc/kiwi-server/standby}
run=${KIWI_GATE_RUN:-/run/kiwi-server}
conf=$d/gate.conf
app=${2:-}
# a container that waits although gate.conf does not name its app (the file is lost, or from before a power cut): it would wait at
# every boot and nobody would hear of it. What its drop-in says is its line
orphans() {
    local f p s u; local -A n=()
    for f in "${KIWI_SYSTEMD_DIR:-/etc/systemd/system}"/*.service.d/50-kiwi-standby.conf; do
        p=$(sed -n 's|^ConditionPathExists=.*/||p' "$f" 2>/dev/null)
        [[ $p =~ ^[a-z0-9-]+$ ]] && ! grep -q "^$p " "$conf" 2>/dev/null || continue
        s=$(sed -n 's/^# .* until \([^ ,]*\), its warm standby.*/\1/p' "$f"); u=${f%.service.d/*}
        n[$p]="${n[$p]:-${s:-nobody}} ${u##*/}"
    done
    for p in "${!n[@]}"; do echo "$p ${n[$p]}"; done
}
rows() { cat "$conf" 2>/dev/null; orphans; }
line() { rows | awk -v a="$app" '$1 == a && $1 != "runtime"' | head -n 1; }
rt=$(awk '$1 == "runtime" {print $2}' "$conf" 2>/dev/null)
[[ -r $d ]] || { echo "kiwi-standby: as root (sudo kiwi-standby)" >&2; exit 1; }
known() {       # sets standby and units; a container's name is taken for its app
    [[ $app == *[!a-zA-Z0-9_.-]* || -n $(line) ]] || app=$(rows | awk -v u="$app" '$1 != "runtime" {for (i = 3; i <= NF; i++) if ($i == u) print $1}' | head -n 1)
    [[ $app =~ ^[a-z0-9-]+$ ]] && read -r _ standby units < <(line) && [[ -n $units ]] && return 0
    echo "kiwi-standby: no app $app with a warm standby on this machine" >&2; exit 1
}
# (docker starts its containers itself at a boot, before anybody can be asked: no gate there, and kiwi-server starts the app
# of such a machine nowhere else while it is away)
closed() { [[ $rt != docker && ! -e $run/may/$app ]]; }
went() { cut -d' ' -f1 "$d/state/$app.went" 2>/dev/null; }      # where it went
runs() {        # any container of it, also one that is on its way down
    local u
    for u in $units; do
        if [[ $rt == docker ]]; then [[ $(docker inspect -f '{{.State.Running}}' "$u" 2>/dev/null) != true ]] || return 0; continue; fi
        case $(systemctl is-active "$u.service" 2>/dev/null) in active|activating|reloading|deactivating) return 0 ;; esac
        case $(timeout 5 podman inspect -f '{{.State.Status}}' "$u" 2>/dev/null) in running|paused|stopping) return 0 ;; esac
    done
    return 1
}
allow() {       # WHO
    local u start=()
    mkdir -p "$run/may" && exec 8>"$run/may/.lock" && flock 8 || return 1
    closed || return 0
    echo "$(date +%s) $1" > "$run/may/$app"
    for u in $units; do [[ -e $run/stopped/$u ]] || start+=("$u.service"); done
    logger -t kiwi-standby "$app may run here ($1): it starts" 2>/dev/null
    # (queued, not waited for: a large app takes minutes, and who said so waits at the other end)
    (( ! ${#start[@]} )) || systemctl start --no-block "${start[@]}"
}
case ${1:-show} in
show|lines)     # (lines: for the machine's report. closed: it may not run here, and nothing of it does)
    while read -r app standby units; do
        [[ -n $units && $app != runtime ]] || continue
        how=open; closed && ! runs && how=closed
        if [[ ${1:-} == lines ]]; then echo "$app $how $standby $units"
        elif [[ $how == open ]] && closed; then echo "$app stops here: it runs on $(went | grep . || echo "$standby") now"
        elif [[ $how == closed ]]; then echo "$app waits: neither $standby, its warm standby, nor the control node said that it runs here"
        else echo "$app may run here (warm standby: $standby)"; fi
    done < <(rows) ;;
open)
    known
    to=$(went); [[ -z $to ]] || { echo "kiwi-standby: $app went to $to: it does not start here with the control node's word alone" >&2; exit 1; }
    allow "${3:-kiwi-server}" ;;
may)
    known; to=$(went)
    [[ -z $to || $to == "$standby" ]] || { echo "kiwi-standby: $app went to $to: the word of $standby does not start it here" >&2; exit 1; }
    rm -f "$d/state/$app.went"
    mkdir -p "$run/heard-standby" && : > "$run/heard-standby/$app"      # (heard: its standby's word, every minute)
    allow "${3:-$standby}" ;;
heard)          # the window's restart asks (targets.WINDOW_RESTART): may the apps here start again after a boot? Yes while the
    # control node's answer came in the last three minutes (partstandby.QUIET; the machine agent's /run/kiwi-server/heard),
    # or each app's warm standby said "may". Else the apps that heard nobody, as APP:STANDBY, and 3. `heard standby`: on the
    # control node itself, whose own answer says nothing about the time after its boot: its apps' standbys alone
    [[ $rt != docker ]] || exit 0       # (docker starts them at a boot without a word: nothing waits)
    now=$(date +%s)
    # (a file ahead of the clock is no answer: the clock went back since)
    fresh() { local t; t=$(stat -c %Y "$1" 2>/dev/null) && (( t - now <= 5 && now - t < 180 )); }
    if [[ $app != standby ]] && fresh "$run/heard"; then exit 0; fi
    bad=''
    while read -r app standby units; do
        [[ -n $units && $app != runtime ]] || continue
        fresh "$run/heard-standby/$app" || bad+="$app:$standby "
    done < <(rows)
    [[ -z $bad ]] || { echo "${bad% }"; exit 3; } ;;
close)          # it runs elsewhere now: never here, until its standby says otherwise. Ends well only when nothing of it runs here
    known; bad=''
    # (that first: a word of the control node's that comes in between is not taken any more)
    at=${4:-}; at=${at#:}; [[ $at =~ ^[0-9]{1,12}$ ]] || at=''
    to=${5:-$standby}; [[ $to =~ ^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$ ]] || to=$standby
    if [[ $(went) != "$to" || ( -n $at && $(cut -d' ' -f2 "$d/state/$app.went") != "$at" ) ]]; then        # (said every minute: written once)
        { mkdir -p "$d/state" && echo "$to ${at:-$(date +%s)} $units" > "$d/state/$app.went.new" && sync "$d/state/$app.went.new" \
            && mv -f "$d/state/$app.went.new" "$d/state/$app.went" && sync "$d/state"; } || bad=1
    fi
    rm -f "$run/may/$app" || bad=1
    if runs; then
        logger -t kiwi-standby "$app runs on $to now (${3:-kiwi-server}): it stops here" 2>/dev/null
        for u in $units; do
            if [[ $rt == docker ]]; then docker stop "$u" >/dev/null 2>&1; else systemctl stop --no-block "$u.service"; fi
        done
    fi
    if [[ -e $d/state/$app.taken ]]; then       # (it took it over itself once: that is over)
        ( flock -n 9 || { trap 'exec 9>&-; systemctl start kiwi-standby.timer' EXIT; systemctl stop kiwi-standby.timer kiwi-standby.service; flock -w 10 9; } \
            && rm -f "$d/state/$app".{taken,tell,run,lines,was-ok} ) 9>/run/kiwi-standby.lock 2>/dev/null || bad=1
    fi
    for ((i = 0; i < ${KIWI_GATE_STOPS:-15}; i++)); do runs || break; sleep 1; done
    if runs; then echo "kiwi-standby: $app still runs here, it does not stop" >&2; exit 1; fi
    exit ${bad:-0} ;;
start)
    known
    if ! closed; then
        echo "$app may run here already. How it is: sudo kiwi-stack status"; exit 0
    fi
    if [[ ${3:-} != --anyway ]]; then
        echo "$app waits: neither $standby, its warm standby, nor the control node said that it still runs here."
        echo "Was it started on $standby while this machine was away? Then it would run twice, each with changes the other"
        echo "does not have, and one side's changes are lost when the two find each other again."
        echo "Sure that it does not run on $standby:  sudo kiwi-standby start $app --anyway"
        exit 1
    fi
    rm -f "$d/state/$app.went"
    allow "a person, without a word from $standby or the control node" && echo "$app starts" ;;
*)
    sed -n '5,7s/^# *//p' "$0"; exit 2 ;;
esac
'''

SEND = r'''#!/bin/bash
# kiwi-server: gives a part's data to the machine that keeps it ready (partstandby.py). This is the
# forced command of that machine's key: with it the key can read the folders in send.conf with
# rsync, one at a time, and do nothing else here. A folder marked "frozen" (a database lives in
# it) is read with its containers paused, unless it is asked for as FOLDER/./ : the first of two reads,
# while everything runs. Where its disk can clone files (XFS, btrfs) they are paused for the clone only, and that is read:
# "clones FOLDER/" asks whether it can.
# Beside that, three words, for the parts that its own machine ($1, from the forced command) keeps ready: "here" (does this
# machine answer?), "may PART" (it does not run the part, so it may run here) and "no PART WHEN" (it runs the part, since then).
set -f
conf=/etc/kiwi-server/standby/send.conf cannot=/run/kiwi-standby-clones-not
cmd=${SSH_ORIGINAL_COMMAND:-}
if [[ $cmd == here ]]; then exit 0; fi
if [[ $cmd =~ ^(may|no)\ ([a-z0-9-]+)(\ ([0-9]{1,12}))?$ ]]; then
    verb=${BASH_REMATCH[1]} part=${BASH_REMATCH[2]} at=${BASH_REMATCH[4]}
    if [[ -z ${1:-} ]] || ! grep -q "^$part $1 " /etc/kiwi-server/standby/gate.conf 2>/dev/null; then
        echo "kiwi-standby: $part is not kept ready by ${1:-this key}" >&2; exit 1
    fi
    if [[ $verb == may ]]; then exec /usr/local/sbin/kiwi-standby may "$part" "said by $1, its warm standby"; fi
    # (since when is that machine's word, by its clock: never more than five minutes from now. A time of the next century was later than
    # anything the network knows, and every apply was refused as one from an older copy)
    now=$(date +%s); [[ -z $at ]] || (( 10#$at <= now + 300 )) || at=$now
    exec /usr/local/sbin/kiwi-standby close "$part" "said by $1, its warm standby" "$at"
fi
# A clone of the folder beside it (FOLDER.kiwi-read) takes no time and no room, whatever its size, where the disk can do it (XFS,
# btrfs): tried with a file of its own. And there is room for all of it to change while the clone is read. One that a power cut
# left goes here, at the next copy's question. Held by one read at a time (fd 7, until it ends): the read of a standby that went
# without a word goes on until sshd ends it, and the next one took its clone away, and it the next one's (the drill, 25 Dec 2026)
clones() { # FOLDER [WAIT]
    local f free size
    exec 7>"/run/kiwi-standby-clone${1//\//_}" && flock -w "${2:-0}" 7 || { exec 7>&-; return 1; }
    rm -rf "$1.kiwi-read"
    ! grep -qxF "$1" "$cannot" 2>/dev/null || { exec 7>&-; return 1; }
    case $(stat -f -c %T "$1" 2>/dev/null) in xfs|btrfs) ;; *) exec 7>&-; return 1 ;; esac        # (others can too: not tried)
    f=$(find "$1" -type f -size +0 -print -quit 2>/dev/null)
    if [[ -z $f ]] || ! cp --reflink=always "$f" "$1.kiwi-read" 2>/dev/null; then rm -f "$1.kiwi-read"; exec 7>&-; return 1; fi
    rm -f "$1.kiwi-read"
    free=$(df --output=avail -k "$1" 2>/dev/null | tail -n 1 | tr -dc 0-9); size=$(du -sk "$1" 2>/dev/null | cut -f1)
    (( ${free:-0} > ${size:-0} + 1048576 )) || { exec 7>&-; return 1; }
}
if [[ $cmd =~ ^clones\ (/[A-Za-z0-9._/-]+)/$ && $cmd != *..* ]]; then
    awk -v f="${BASH_REMATCH[1]}" '$1 == f && $2 == "frozen" {here = 1} END {exit !here}' "$conf" && clones "${BASH_REMATCH[1]}"; exit
fi
# what rsync asks its other side for when it only reads: its flags, and of the long options none but
# these two (--remove-source-files, --files-from and the like are refused with the rest)
if ! [[ $cmd =~ ^rsync\ --server\ --sender\ -[A-Za-z0-9.]+((\ --numeric-ids|\ --timeout=[0-9]+)*)\ \.\ (/[A-Za-z0-9._/-]+/)$ ]] \
        || [[ $cmd == *..* ]]; then
    logger -t kiwi-standby "refused: $cmd" 2>/dev/null
    echo "kiwi-standby: only rsync, reading one of the folders kept ready" >&2
    exit 1
fi
path=${BASH_REMATCH[3]} live=''
if [[ $path == */./ ]]; then live=1; path=${path%./}; fi
rt='' kind='' containers=''
while read -r a b c; do
    if [[ $a == runtime ]]; then rt=$b; continue; fi
    if [[ $a/ == "$path" ]]; then kind=$b; containers=$c; fi
done < "$conf"
[[ -n $kind ]] || { echo "kiwi-standby: $path is not a folder kept ready" >&2; exit 1; }
# its disk is not mounted: the bare folder there, read, would empty the copy on the other machine
said=$(PATH=$PATH:/usr/local/bin kiwi-stack mounted "$path" 2>&1)
if [[ $said == *" is not mounted" ]]; then echo "kiwi-standby: ${said#kiwi-stack: }" >&2; exit 1; fi
paused='' reads='' still=120 note=/run/kiwi-standby-read.$$ clone=''     # (the note: what is paused for this read; NOTE.pid: the rsync that reads)
state() { "$rt" inspect -f '{{.State.Status}}' "$1" 2>/dev/null; }
# on every way out: the read ends first (what it would still bring is of no one moment), then the app goes on. The note stays
# when one is not let go: the guard tries on. The clone goes too
thaw() {
    local x left=''
    trap '' HUP INT TERM PIPE
    [[ -z $reads ]] || kill -KILL "$reads" 2>/dev/null
    for x in $paused; do "$rt" unpause "$x" >/dev/null 2>&1 || [[ $(state "$x") != paused ]] || left=1; done
    [[ -n $left ]] || rm -f "$note" "$note.pid"
}
trap 'thaw; [[ -z $clone ]] || rm -rf "$clone"' EXIT
trap 'exit 1' HUP INT TERM PIPE
held() {        # (let go by someone else meanwhile: what was read is of no one moment)
    local x
    for x in $paused; do [[ $(state "$x") == paused ]] || { echo "kiwi-standby: $x did not stay paused" >&2; return 1; }; done
}
# A standby that is gone without a word (its power, the line) is sshd's to notice (partstandby.ALIVE): the read ends with the
# connection. rsync's own --timeout ends no sender then: the few bytes it writes to keep the connection count for it, and the app
# stood still for more than a quarter of an hour (the drill, 25 Dec 2026). Beside it, in a session of its own, the second net: ends
# the read and lets the app go when this script was killed, when nothing came in and nothing of the data went out for STILL seconds,
# and after LIMIT seconds in any case. What comes in counts however little it is: a standby that builds a big file on a slow disk
# sends no more than a sign of life meanwhile, and is waited for
guard() { # SENDER NOTE RUNTIME STILL LIMIT
    local k v x in out pid names why='' said='' got=0 went=0 at=0 left over=0
    trap '' HUP INT TERM PIPE
    SECONDS=0
    while [[ -e $2 ]]; do
        in=0 out=0 pid=$(cat "$2.pid" 2>/dev/null)
        if [[ -n $pid && -r /proc/$pid/io ]]; then
            while read -r k v; do case $k in rchar:) in=$v ;; wchar:) out=$v ;; esac; done 2>/dev/null < "/proc/$pid/io"
        fi
        if (( in > got || out >= went + 1024 )); then got=$in went=$out at=$SECONDS; fi
        k=Z; { read -r _ _ k _ < "/proc/$1/stat"; } 2>/dev/null         # (Z: killed, and nobody has asked for it yet)
        if [[ $k == Z ]]; then why='its sender was killed' over=$((over + 1))
        elif (( SECONDS - at >= $4 )); then why="nothing moved for $4 seconds"
        elif (( SECONDS >= $5 )); then why="it took longer than $5 seconds"; fi
        if [[ -n $why ]]; then
            names=$(cat "$2" 2>/dev/null)       # (read first: the sender, whose read ends now, lets them go too and takes the note away)
            if [[ -z $names && $k == Z ]]; then rm -f "$2" "$2.pid"; break; fi          # (it came to its own end this moment)
            [[ -z $pid ]] || kill -KILL "$pid" 2>/dev/null
            left=''
            for x in $names; do
                "$3" unpause "$x" >/dev/null 2>&1 || [[ $("$3" inspect -f '{{.State.Status}}' "$x" 2>/dev/null) != paused ]] || left=1
            done
            [[ -n $said || -z $names ]] || logger -t kiwi-standby "the copy of ${names//$'\n'/ } for the warm standby was ended, the app goes on: $why" 2>/dev/null
            said=1
            # (killed while it paused one: that pause may still come)
            if [[ -z $left ]] && (( over > 2 )); then rm -f "$2" "$2.pid"; fi
        fi
        sleep 1
    done
}
read -ra cmd <<<"$cmd"
if [[ $kind == frozen && -n $rt && -z $live && -n $containers ]]; then
    # (at least 2 MB a second, for all of it: the second read brings only what changed since the first one)
    size=$(timeout 60 du -sk "$path" 2>/dev/null | cut -f1); [[ $size =~ ^[0-9]+$ ]] || size=7340032
    # (another read of it still under way: sshd ends it within about a minute)
    if clones "${path%/}" 90; then clone=${path%/}.kiwi-read; sync -f "$path"; fi     # (written out first: the clone waits for that)
    : > "$note" || exit 1
    setsid bash -c "$(declare -f guard); guard \"\$@\"" kiwi-guard $$ "$note" "$rt" "$still" $(( 120 + size / 2048 )) </dev/null >/dev/null 2>&1 7>&- &
    began=$(date +%s%N)
    for x in $containers; do
        paused="$paused $x"; echo "$x" >> "$note"
        if "$rt" pause "$x" >/dev/null 2>&1; then continue; fi
        paused=${paused% *}; printf '%s\n' $paused > "$note"
        # one that does not run is read as it lies. One that runs, or that the backup holds paused at this moment and lets
        # go in the middle of the read: not now, the next minute
        case $(state "$x") in
            running|paused) echo "kiwi-standby: $x could not be paused now (its backup runs, perhaps)" >&2; exit 1 ;;
        esac
    done
    [[ -n $paused ]] || rm -f "$note"
    if [[ -n $clone && -n $paused ]]; then
        # paused for the clone only, and the clone is read. One that could not be made after all (the trial went well), or took more than
        # a minute (a file in very many pieces): not again until a boot, and this copy is given up: read with the app paused, it would
        # stand still for all of it, with no first read before
        if ! cp -a --reflink=always "${path%/}" "$clone" 2>/dev/null || (( $(date +%s%N) - began > 60000000000 )); then
            echo "${path%/}" >> "$cannot"
            logger -t kiwi-standby "${path%/} could not be cloned: it is read with its app paused from now on" 2>/dev/null
            echo "kiwi-standby: ${path%/} could not be cloned; the next copy reads it with its app paused" >&2; exit 1
        fi
        held || exit 1
        sleep 0.02              # (what is written from now on has another time than what was cloned, by the coarsest clock)
        thaw; trap 'exit 1' HUP INT TERM PIPE
        [[ ! -e $note ]] || exit 1          # (one was not let go: the guard tries on)
        paused=''
        echo "kiwi-paused $(( ($(date +%s%N) - began) / 1000000 ))" >&2
        cmd[-1]=$clone/
    fi
fi
"${cmd[@]}" <&0 &
reads=$!
[[ -z $paused ]] || echo "$reads" > "$note.pid"
wait "$reads"
rc=$? reads=''
rm -f "$note.pid"
if [[ -n $paused && $rc == 137 ]]; then
    echo "kiwi-standby: the copy was ended, the app goes on: nothing moved for $still seconds, or it took too long" >&2; exit 1
elif [[ -n $paused && $rc != 0 ]]; then
    logger -t kiwi-standby "the copy of$paused for the warm standby broke off (rsync: $rc), the app goes on" 2>/dev/null
fi
held || exit 1
exit $rc
'''

PULL = r'''#!/bin/bash
# kiwi-server: keeps parts of other machines ready here (partstandby.py): every minute their
# folders are fetched from the machine that runs them, to where the part would look for them
# here. The part does not run here. pull.conf, a line for each folder: PART MACHINE FOLDER FOLDER-HERE KIND
# (KIND: frozen, a database lives in it, or bulk).
#   kiwi-standby-pull              every minute
#   kiwi-standby-pull --last PART  a switchover's last copy of that part, which does not run anywhere now: it waits for a copy
#                                  under way, makes one of its own, and ends with 0 only when that one is whole
#   kiwi-standby-pull --leave PART [MACHINE]
#                                  the part went to another machine than this one: no copy of it any more, and no word that it may run
d=/etc/kiwi-server/standby
if [[ ${1:-} == --leave ]]; then
    part=${2:?which part?} its="^$2 ${3:+$3 }"
    grep -q "$its" "$d/pull.conf" 2>/dev/null || { echo kiwi-gone; exit 0; }
    exec 9>/run/kiwi-standby.lock
    # (a copy under way says every minute that it may run there: it ends first)
    if ! flock -n 9; then
        systemctl stop kiwi-standby.timer kiwi-standby.service 2>/dev/null
        flock -w 180 9 || { systemctl start kiwi-standby.timer 2>/dev/null; echo "kiwi-no another copy still runs"; exit 1; }
    fi
    while read -r _ _ _ here kind; do [[ $kind != frozen || -z $here ]] || rm -rf "$here.kiwi-next"; done < <(grep "$its" "$d/pull.conf")
    if { grep -v "$its" "$d/pull.conf" || true; } > "$d/pull.conf.new" && sync "$d/pull.conf.new" \
            && mv -f "$d/pull.conf.new" "$d/pull.conf" && sync "$d"; then said=kiwi-gone; else said="kiwi-no its state could not be written"; fi
    exec 9>&-; systemctl start kiwi-standby.timer 2>/dev/null
    logger -t kiwi-standby "$part went to another machine: no copy of it is kept here any more" 2>/dev/null
    echo "$said"; [[ $said == kiwi-gone ]]; exit
fi
only=''; [[ ${1:-} != --last ]] || only=${2:?which part?}
exec 9>/run/kiwi-standby.lock
if [[ -n $only ]]; then flock -w 900 9 || { echo "another copy still runs" >&2; exit 1; }
else flock -n 9 || exit 0; fi
mkdir -p "$d/state"
fetch() { # FOLDER-THERE FOLDER-HERE ERRORS [MORE...]
    # (--modify-window=-1: times to the nanosecond. By whole seconds a file written again within the second, at the same
    # size, as a database does all the time, was not fetched again, and the replica was wrong: a review, 20 Dec 2026)
    # (ServerAlive: as sshd asks on the other side, partstandby.ALIVE. The machine went without a word, and this waited for a
    # quarter of an hour, with every other part's copy behind it: rsync's own time limit does not count here either)
    rsync -a --delete --numeric-ids --timeout=120 --modify-window=-1 --exclude='/.kiwi-kept-*' --exclude=/lost+found "${@:4}" \
        -e "ssh -i $d/key -o UserKnownHostsFile=$d/known_hosts -o StrictHostKeyChecking=yes -o BatchMode=yes -o ConnectTimeout=10 -o IdentitiesOnly=yes -o ServerAliveInterval=15 -o ServerAliveCountMax=3" \
        "root@$from:$1" "$2/" 2>"$3"
}
ms() { echo $(( $(date +%s%N) / 1000000 )); }
tell() { # HOST WORD [PART]: one word to the machine that runs a part (its sender knows three)
    timeout 25 ssh -n -i "$d/key" -o UserKnownHostsFile="$d/known_hosts" -o StrictHostKeyChecking=yes -o BatchMode=yes \
        -o ConnectTimeout=10 -o IdentitiesOnly=yes "root@$1" "${@:2}" >/dev/null
}
declare -A there=()
if [[ -z $only ]]; then
    # a part this machine took over while the other one was away (kiwi-server switchover --gone): told until it has heard it,
    # so that it stops the part if it ran on without a connection: until nothing of it runs there any more, not only until it was
    # told. (Only once it has it: the power went between the two files of the take, and nobody else runs the part)
    for f in "$d"/state/*.tell; do
        part=${f##*/}; part=${part%.tell}
        [[ -s $f && -s $d/state/$part.taken ]] || continue
        if tell "$(cat "$f")" no "$part" "$(cut -d' ' -f2 "$d/state/$part.taken")" 2>/dev/null; then
            logger -t kiwi-standby "$part: $(cat "$f") does not run it any more: it runs here"; rm -f "$f"
        fi
    done
    # and a part that is still the other one's: said every minute. After a boot it starts there with this word. After a boot of its own
    # this machine knows only what was so before: it asks whether the other one is there, and says no more until the control node
    # was heard (machineagent: the part may have gone elsewhere, and it says so), or for a minute and a half without it
    words() {
        local part from _ verb; there=()
        verb=may; [[ -e ${KIWI_RUN:-/run/kiwi-server}/heard || $(cut -d. -f1 /proc/uptime) -ge ${KIWI_STANDBY_EARLY:-90} ]] || verb=here
        while read -r part from _; do
            [[ -n $from && -z ${there[$part]:-} && ! -e $d/state/$part.taken ]] || continue
            if { if [[ $verb == here ]]; then tell "$from" here; else tell "$from" may "$part"; fi; } 2>"$d/state/$part.word"; then there[$part]=yes
                echo "$(date +%s) $(cut -d. -f1 /proc/uptime) $(cat /proc/sys/kernel/random/boot_id)" > "$d/state/$part.seen"
            else there[$part]=no; fi
        done < "$d/pull.conf"
    }
    words
    # also while the copies below take long: the timer starts no second run meanwhile, and a machine that came back would wait
    # for its word until another one's big database is here. (It holds the lock like the copies: a take waits for its end)
    ( while sleep "${KIWI_STANDBY_WORDS:-60}" >/dev/null 2>&1 9>&-; do words; done ) & words=$!
    trap 'kill $words 2>/dev/null' EXIT
fi
# A database's folder is made beside the one that is here (FOLDER.kiwi-next; what did not change is linked, not copied) and
# takes its place when the whole part has come. So what is here is of one moment at any time: written in place, a copy that
# broke off, or whose machine died in the middle, left half an old and half a new database (tried 20 Dec 2026: with 1.2 GB
# over a home line that middle is minutes long). A folder that is a disk of its own cannot be exchanged: written in place
swap() { # FOLDER
    [[ -d $1.kiwi-next ]] || return 0
    sync -f "$1.kiwi-next"      # (on the disk before the one it replaces goes: the power may)
    if ! mv --exchange -T "$1.kiwi-next" "$1" 2>/dev/null; then     # (coreutils 9.5 or later, in one step)
        rm -rf "$1.kiwi-old"; mv -T "$1" "$1.kiwi-old" && mv -T "$1.kiwi-next" "$1" || return 1
    fi
    rm -rf "$1.kiwi-next" "$1.kiwi-old"
}
declare -A bad=() seen=() stood=() busy=() swaps=() full=() began_at=()
while read -r part from dir here kind; do
    [[ -n $dir ]] || continue
    [[ -z $only || $part == "$only" ]] || continue
    # taken over here by its permission (lease.py): the folder is the part now, nothing is fetched over it
    if [[ -e $d/state/$part.taken ]]; then [[ $kind != frozen || -z $here ]] || rm -rf "$here.kiwi-next"; continue; fi
    here=${here:-$dir}                  # a volume lies elsewhere on each machine; a folder at the same place
    # (the power went between the two steps of an exchange. A take looks for it too: partstandby.SEAL)
    if [[ ! -e $here && -d $here.kiwi-old ]]; then mv -T "$here.kiwi-old" "$here"; fi
    # (a pause that was long puts the next one off, for the whole part: its database and its files are of one time)
    if [[ -z $only && $(cat "$d/state/$part.next" 2>/dev/null || echo 0) -gt $(date +%s) ]]; then continue; fi
    seen[$part]=1
    # its disk is not mounted here: the copy would go onto the system disk, and be gone once the disk is back
    why=$(PATH=$PATH:/usr/local/bin kiwi-stack mounted "$here" 2>&1); why=${why#kiwi-stack: }
    if [[ $why == *" is not mounted" ]]; then
        bad[$part]=1
        echo "$why" > "$d/state/$part.err"
        [[ $why == "$(cat "$d/state/$part.said" 2>/dev/null)" ]] || { logger -t kiwi-standby "$part: $why"; echo "$why" > "$d/state/$part.said"; }
        continue
    fi
    # The first fetch of a part over a folder that holds data already (this machine ran the part
    # before a switch, and may have written after the copy it now fetches was made): what it holds
    # is kept beside it first, linked, not copied, for 14 days. --delete would take it for good.
    # Once per first fetch (state/PART.keeping, gone with the first whole fetch); a folder that
    # could not be kept is not fetched over. A folder that is a disk of its own keeps it inside:
    # nothing can be linked to another disk (backlog 239: it never got a replica again).
    find "$(dirname "$here")" -maxdepth 1 -name "$(basename "$here").kept-*" -mtime +14 -exec rm -rf {} + 2>/dev/null
    find "$here" -maxdepth 1 -name '.kiwi-kept-*' -mtime +14 -exec rm -rf {} + 2>/dev/null
    if [[ ! -e $d/state/$part.ok && -d $here && -n $(ls -A -I lost+found -I '.kiwi-kept-*' "$here" 2>/dev/null) ]]             && ! grep -qxF "$here" "$d/state/$part.keeping" 2>/dev/null; then
        now=$(date +%Y%m%d-%H%M%S)
        if mountpoint -q "$here"; then
            k="$here/.kiwi-kept-$now"
            mkdir "$k" && find "$here" -mindepth 1 -maxdepth 1 ! -name '.kiwi-kept-*' ! -name lost+found -exec cp -al -t "$k" {} +
        else
            k="$here.kept-$now"
            # (touched: cp -a keeps the folder's own old time, which the clean-up above goes by)
            cp -al "$here" "$k" && touch "$k"
        fi
        if (( $? == 0 )); then
            echo "$here" >> "$d/state/$part.keeping"
            logger -t kiwi-standby "$part: what $here held is kept in $k"
        else
            rm -rf "$k"; bad[$part]=1
            logger -t kiwi-standby "$part: what $here holds could not be kept beside it: it is not fetched over"
            echo "what $here holds could not be kept beside it" > "$d/state/$part.err"
            continue
        fi
    fi
    mkdir -p "$here"
    # files go into their place one by one, each of them whole. What went on the other machine goes here when all that is new has
    # come: a file that was moved there, or a repository's new pack, was on neither side when the copy was cut off in between
    to=$here more=(--delete-delay) start=$(ms)
    if [[ $kind == frozen ]]; then
        more=()
        # beside it, unless that cannot be: a folder that is a disk of its own, or a disk without room for a second copy
        # (all of it may have changed, and the disk's other apps need some, too). What a copy that broke off left beside it is
        # room for this one: counted as used, the next copy went in place on a tight disk, with no whole replica while it ran
        free=$(df --output=avail -k "$here" 2>/dev/null | tail -1 | tr -dc 0-9); size=$(du -sk "$here" 2>/dev/null | cut -f1) left=0
        # (in one du: what is linked to the replica counts once, for the replica)
        [[ ! -d $here.kiwi-next ]] || left=$(du -sk "$here" "$here.kiwi-next" 2>/dev/null | sed -n '2s/\t.*//p')
        if ! mountpoint -q "$here" && (( ${free:-0} + ${left:-0} > ${size:-0} + 1048576 )); then
            to=$here.kiwi-next more=(--link-dest="$here")
            if [[ ! -d $to ]]; then mkdir "$to"; chcon --reference="$here" "$to" 2>/dev/null || true; fi
            swaps[$part]+=$here$'\n'
            # brought up to date while it runs first, so that the pause is short; again when that took long, for what
            # changed meanwhile. How it went does not matter. (Not where it is paused for a clone only)
            running=yes
            if [[ -n $only ]] || { [[ ${there[$part]:-} != no ]] && tell "$from" clones "$dir/" 2>/dev/null; }; then running=''; fi
            for _ in 1 2 3; do
                [[ -n $running ]] || break
                began=$(ms); fetch "$dir/./" "$to" /dev/null "${more[@]}"
                # what was written about then is looked at again with the app paused, whatever its time says: a file
                # written twice within one tick of the clock has one time for both (no file here keeps its own then)
                find "$to" -type f -newermt "@$(( began / 1000 - 60 ))" -exec touch -d @1 {} + 2>/dev/null
                (( $(ms) - began > 15000 )) || break
            done
        else
            rm -rf "$here.kiwi-next"        # (written in place, so never from a running database)
            # cut off in the middle it is half an old and half a new one: marked until a whole one came. A machine that
            # does not answer writes nothing, and is not asked
            if [[ ${there[$part]:-} == no ]]; then
                bad[$part]=1; cp -f "$d/state/$part.word" "$d/state/$part.err" 2>/dev/null
                why=$(tail -1 "$d/state/$part.err" 2>/dev/null); why=${why:-$from does not answer}
                [[ $why == "$(cat "$d/state/$part.said" 2>/dev/null)" ]] || { logger -t kiwi-standby "$part from $from: $why"; echo "$why" > "$d/state/$part.said"; }
                continue
            fi
            # (on the disk before the first byte changes: the power went right after, and half a database passed for a whole one)
            if ! { date +%s > "$d/state/$part.half" && sync "$d/state/$part.half" "$d/state"; }; then
                bad[$part]=1; echo "its state could not be written" | tee "$d/state/$part.err" > "$d/state/$part.said"; continue
            fi
        fi
    fi
    began=$(ms)
    # files are written into their place while the database of before is still here: marked with the time until all of it came, so
    # that a start with this replica says it (no fault: they are newer than the database in any copy)
    if [[ $kind != frozen && ${there[$part]:-} != no ]]; then
        echo "$(( began / 1000 ))$(! grep -q "^$part .* frozen$" "$d/pull.conf" || echo " database")" > "$d/state/$part.files"
        sync "$d/state/$part.files"
    fi
    # (the replica is from the moment its copying began, its first folder's: what was written later may not be in it)
    [[ -n ${began_at[$part]:-} ]] || began_at[$part]=$(( began / 1000 ))
    fetch "$dir/" "$to" "$d/state/$part.err" "${more[@]}"; rc=$?
    # a file that went while a busy folder was read (24) is no fault, where no database is
    if [[ $rc != 0 && ! ( $rc == 24 && $kind != frozen ) ]]; then
        bad[$part]=1
        why=$(tail -1 "$d/state/$part.err")
        if grep -q "No space left" "$d/state/$part.err"; then
            # not again every minute: the disk is full each time, for every app on it
            rm -rf "$here.kiwi-next"; why="no room for another copy of $here"; full[$part]=1
        fi
        [[ $why == "$(cat "$d/state/$part.said" 2>/dev/null)" ]] || { logger -t kiwi-standby "$part from $from: $why"; echo "$why" > "$d/state/$part.said"; }
    elif [[ $to == "$here" ]] && ! sync -f "$here"; then        # (on the disk before it counts as whole; the others: swap)
        bad[$part]=1; echo "$here could not be written to the disk" | tee "$d/state/$part.err" > "$d/state/$part.said"
    fi
    # (a machine that was not reached paused nothing)
    if [[ $kind == frozen && $rc != 255 ]]; then
        still=$(sed -n 's/^kiwi-paused \([0-9]\{1,9\}\)$/\1/p' "$d/state/$part.err" | tail -n 1)
        stood[$part]=$(( ${stood[$part]:-0} + ${still:-$(( $(ms) - began ))} )) busy[$part]=$(( ${busy[$part]:-0} + $(ms) - start ))
    fi
done < "$d/pull.conf"
for part in "${!seen[@]}"; do
    # (taken over here while this ran: it runs on what is here)
    if [[ -e $d/state/$part.taken ]]; then continue; fi
    if [[ -z ${bad[$part]:-} && -n ${swaps[$part]:-} ]]; then
        # (several of them take their place one after the other: marked, or the power goes in between and two times pass for one)
        n=$(grep -c . <<<"${swaps[$part]}")
        if (( n > 1 )) && ! { date +%s > "$d/state/$part.half" && sync "$d/state/$part.half" "$d/state"; }; then
            bad[$part]=1 swaps[$part]=''; echo "its state could not be written" | tee "$d/state/$part.err" > "$d/state/$part.said"
        fi
        while IFS= read -r here; do
            [[ -z $here ]] || swap "$here" || { bad[$part]=1; echo "$here could not be exchanged for the new copy" | tee "$d/state/$part.err" > "$d/state/$part.said"; }
        done <<<"${swaps[$part]}"
    fi
    # the next one when fifty times the pause has passed, and five times what all of it took, in an hour at the latest
    if [[ -n ${stood[$part]:-} && -z $only ]]; then
        wait=$(( ${stood[$part]} * 50 / 1000 )); (( wait > ${busy[$part]} * 5 / 1000 )) || wait=$(( ${busy[$part]} * 5 / 1000 ))
        (( wait < 3600 )) || wait=3600
        echo "${stood[$part]}" > "$d/state/$part.pause"; echo "$wait" > "$d/state/$part.every"
        if (( wait > 60 )); then echo $(( $(date +%s) + wait - 30 )) > "$d/state/$part.next"; else rm -f "$d/state/$part.next"; fi
    fi
    if [[ -n ${full[$part]:-} ]]; then echo $(( $(date +%s) + 3600 )) > "$d/state/$part.next"; fi
    [[ -n ${bad[$part]:-} ]] || { echo "${began_at[$part]}" > "$d/state/$part.ok"; rm -f "$d/state/$part.said" "$d/state/$part.keeping" "$d/state/$part.half" "$d/state/$part.files" "$d/state/$part.was-ok"; }
done
[[ -n $only ]] || exit 0
[[ -n ${seen[$only]:-} ]] || { echo "$only has no replica here" >&2; exit 1; }
[[ -z ${bad[$only]:-} ]] || { tail -n 1 "$d/state/$only.err" 2>/dev/null | grep . >&2 || echo "not all of its data came" >&2; exit 1; }
'''

SERVICE = ("[Unit]\nDescription=kiwi-server: fetch the replicas of the apps this machine is the warm standby of\nAfter=network-online.target\n\n"
           "[Service]\nType=oneshot\nExecStart=%s\n" % PULL_PATH)
TIMER = ("[Unit]\nDescription=kiwi-server: every minute, the replicas of the apps this machine is the warm standby of\n\n[Timer]\n"
         "OnBootSec=1min\nOnUnitActiveSec=1min\nAccuracySec=5s\n\n[Install]\nWantedBy=timers.target\n")

# rsync on both machines: Debian does not bring it
NEED_RSYNC = ('command -v rsync >/dev/null 2>&1 || { command -v apt-get >/dev/null 2>&1 && '
              'DEBIAN_FRONTEND=noninteractive apt-get install -y -q rsync >/dev/null 2>&1; }\n'
              'command -v rsync >/dev/null 2>&1 || { echo "rsync is not installed here, and could not be" >&2; exit 1; }\n')

# the machine that runs the part: the sender, its folders, the standby's key (stdin: the public key lines)
INSTALL_SEND = r'''set -eu
''' + NEED_RSYNC + r'''install -d -m 0700 %(dir)s /root/.ssh
cat > %(dir)s/send.conf.in <<'KIWI_EOF'
%(conf)sKIWI_EOF
# a named volume lies where this machine's container runtime keeps it: looked up here, written
# into send.conf as a folder, and told back (the standby must ask for that folder)
rt=$(sed -n 's/^runtime //p' %(dir)s/send.conf.in)
: > %(dir)s/send.conf.new
while read -r what rest; do
    case "$what" in
        vol:*) at=$("$rt" volume inspect -f '{{.Mountpoint}}' "${what#vol:}" 2>/dev/null) || at=''
               [ -n "$at" ] || { echo "kiwi-standby: no volume ${what#vol:} here" >&2; continue; }
               echo "$at $rest" >> %(dir)s/send.conf.new
               echo "kiwi-volume ${what#vol:} $at" ;;
        *)     echo "$what $rest" >> %(dir)s/send.conf.new ;;
    esac
done < %(dir)s/send.conf.in
# (what a power cut left beside a folder that is not kept ready any more: SEND's clone)
if [ -e %(dir)s/send.conf ]; then
    while read -r what kind _; do
        [ "$kind" != frozen ] || grep -qF "$what frozen" %(dir)s/send.conf.new || rm -rf "$what.kiwi-read"
    done < %(dir)s/send.conf
fi
mv %(dir)s/send.conf.new %(dir)s/send.conf; rm -f %(dir)s/send.conf.in
cat > %(send)s.new <<'KIWI_EOF'
%(script)sKIWI_EOF
chmod 0755 %(send)s.new && mv %(send)s.new %(send)s
touch /root/.ssh/authorized_keys && chmod 600 /root/.ssh/authorized_keys
{ grep -v ' %(mark)s$' /root/.ssh/authorized_keys || true; cat; } > /root/.ssh/authorized_keys.new
chmod 600 /root/.ssh/authorized_keys.new && mv /root/.ssh/authorized_keys.new /root/.ssh/authorized_keys
command -v restorecon >/dev/null 2>&1 && restorecon -R /root/.ssh >/dev/null 2>&1 || true
if [ -d /etc/ssh/sshd_config.d ]; then
    printf '%%s' '%(sshd_conf)s' > %(sshd)s
    systemctl reload sshd 2>/dev/null || systemctl reload ssh 2>/dev/null || true
fi
%(gate_set)s
cat /etc/ssh/ssh_host_ed25519_key.pub
'''
# The gate of the parts named (gate.conf), and none for any other: the condition in each unit's drop-in, which does not
# restart it. A part that has none yet runs here now, as the apply that brings this says: it may, first of all. One that lost
# its standby starts as any other again; when it waited, now ("free": the parts that are this machine's all the same).
SET_GATE = r'''(
umask 022
# what systemd really has for a unit, not what was written: does it wait for its app's permission?
waits() { # UNIT APP
    local at
    at=$(busctl call org.freedesktop.systemd1 /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager LoadUnit s "$1.service" 2>/dev/null | cut -d'"' -f2)
    [ -n "$at" ] && busctl get-property org.freedesktop.systemd1 "$at" org.freedesktop.systemd1.Unit Conditions 2>/dev/null \
        | grep -qF "\"ConditionPathExists\" false false \"$may/$2\""
}
sd=${KIWI_SYSTEMD_DIR:-/etc/systemd/system} may=%(may)s new=
had=$(cut -d' ' -f1 %(dir)s/gate.conf 2>/dev/null)
cat > %(dir)s/gate.conf.new <<'KIWI_EOF' || exit 1
%(gate)sKIWI_EOF
free=" %(free)s "
rt=$(sed -n 's/^runtime //p' %(dir)s/gate.conf.new)
cat > %(path)s.new <<'KIWI_EOF' || exit 1
%(script)sKIWI_EOF
chmod 0755 %(path)s.new && mv -f %(path)s.new %(path)s && mkdir -p "$may" || exit 1
# gate.conf first, on the disk, with what it had beside what it gets: a container that waits must be named there at any moment.
# (The power went between its drop-in and this file: the app stayed down at every boot, and nobody was told)
{ cat %(dir)s/gate.conf.new; grep -v "^runtime " %(dir)s/gate.conf 2>/dev/null | while read -r part rest; do
      grep -q "^$part " %(dir)s/gate.conf.new || echo "$part $rest"; done; } > %(dir)s/gate.conf.all \
    && sync %(dir)s/gate.conf.all && mv -f %(dir)s/gate.conf.all %(dir)s/gate.conf && sync %(dir)s || exit 1
while read -r part standby units; do
    [ -n "$units" ] || continue
    # (the first time, while it runs: it runs on. Not one that this machine knows to have gone to its standby)
    printf '%%s\n' "$had" | grep -qx "$part" || [ -s "%(dir)s/state/$part.went" ] || echo "$(date +%%s) an apply" > "$may/$part"
    [ "$rt" != docker ] || continue
    for u in $units; do
        f=$sd/$u.service.d/%(dropin)s
        text="# kiwi-server: after a boot $part waits here until $standby, its warm standby, or the control node says that it runs here (kiwi-standby)
[Unit]
ConditionPathExists=$may/$part"
        [ "$(cat "$f" 2>/dev/null)" = "$text" ] || { mkdir -p "${f%%/*}" && printf '%%s\n' "$text" > "$f.new" && mv -f "$f.new" "$f"; new=1; }
    done
done < %(dir)s/gate.conf.new
was=
for f in "$sd"/*.service.d/%(dropin)s; do
    [ -e "$f" ] || continue
    u=${f%%.service.d/*}; u=${u##*/}
    [ "$rt" = docker ] || ! grep -Eq "^[^ ]+ [^ ]+ (.* )?$u( |\$)" %(dir)s/gate.conf.new || continue
    p=$(sed -n "s|^ConditionPathExists=$may/||p" "$f")
    case "$free" in *" $p "*) [ -e "$may/$p" ] || was="$was $u.service" ;; esac
    gone="${gone:-} $p"; rm -f "$f"; rmdir "${f%%/*}" 2>/dev/null; new=1
done
[ -z "$new" ] || { sync -f "$sd" 2>/dev/null; systemctl daemon-reload; }
# said to who logs in on the machine, also when it reaches nobody
at=${KIWI_PROFILE_DIR:-/etc/profile.d}/kiwi-standby.sh
if [ "$rt" != docker ] && grep -qv "^runtime " %(dir)s/gate.conf.new; then
    { echo "# kiwi-server: the apps here that wait after a boot until their warm standby or the control node was heard (kiwi-standby)"
      echo 'case $- in *i*) if [ -r /run/kiwi-server ] && [ -x /run/kiwi-server ]; then'
      grep -v "^runtime " %(dir)s/gate.conf.new | while read -r part standby _; do
          echo "[ -e $may/$part ] || echo '$part waits: neither $standby, its warm standby, nor the control node answers. More: sudo kiwi-standby start $part'"
      done
      echo 'fi ;; esac'; } > "$at.new" && mv -f "$at.new" "$at"
else rm -f "$at"; fi
# shellcheck disable=SC2086
[ -z "$was" ] || systemctl start --no-block $was
for p in ${gone:-}; do grep -q "^$p " %(dir)s/gate.conf.new || rm -f "$may/$p"; done
sync %(dir)s/gate.conf.new; mv -f %(dir)s/gate.conf.new %(dir)s/gate.conf || exit 1
[ "$rt" = docker ] || while read -r part standby units; do
    [ -n "$units" ] && [ "$part" != runtime ] || continue
    bad=
    for u in $units; do waits "$u" "$part" || bad="$bad $u"; done
    if [ -z "$bad" ]; then echo "kiwi-gate $part"; else echo "kiwi-ungated $part$bad"; fi
done < %(dir)s/gate.conf
) && gate_done=1 || { gate_done=; echo "kiwi-standby: its gate could not be set" >&2; }
'''
CLEAR_GATE = ("[ -e %(dir)s/gate.conf ] || ls ${KIWI_SYSTEMD_DIR:-/etc/systemd/system}/*.service.d/%(dropin)s >/dev/null 2>&1 || exit 0\n"
              "mkdir -p %(dir)s\n") + SET_GATE + '[ -z "$gate_done" ] || rm -f %(path)s %(dir)s/gate.conf\n'
REMOVE_SEND = ("[ -e %s ] || exit 0; while read -r f kind _; do [ \"$kind\" != frozen ] || rm -rf \"$f.kiwi-read\"; done < %s/send.conf; "
               "rm -f %s %s/send.conf %s; "
               "[ -f /root/.ssh/authorized_keys ] && { grep -v ' %s$' /root/.ssh/authorized_keys > /root/.ssh/authorized_keys.new || true; "
               "chmod 600 /root/.ssh/authorized_keys.new; mv /root/.ssh/authorized_keys.new /root/.ssh/authorized_keys; }; "
               "systemctl reload sshd 2>/dev/null || systemctl reload ssh 2>/dev/null || true"
               % (SEND_PATH, DIR, SEND_PATH, DIR, SSHD, MARK))

# the standby machine: its key (stdin), whose host keys to trust, what to fetch, the timer
# (written, read by systemd, its timer started anew and a fetch started only for what differs: unitsh)
INSTALL_PULL = "set -eu\n" + unitsh.PRELUDE + NEED_RSYNC + r'''install -d -m 0700 %(dir)s %(dir)s/state
rm -f %(dir)s/state/*.next
key=$(cat)
umask 077
printf '%%s\n' "$key" | kiwi_put %(dir)s/key
kiwi_put %(dir)s/known_hosts <<'KIWI_EOF'
%(known)sKIWI_EOF
cat > %(dir)s/pull.conf.in <<'KIWI_EOF'
%(conf)sKIWI_EOF
# a named volume: made here if it is not there yet, and fetched into where this machine keeps it
rt=$(command -v %(runtime)s >/dev/null 2>&1 && echo %(runtime)s || { command -v podman >/dev/null 2>&1 && echo podman || echo docker; })
: > %(dir)s/pull.conf.made
while read -r part from src here kind; do
    case "$here" in
        vol:*) "$rt" volume inspect "${here#vol:}" >/dev/null 2>&1 || "$rt" volume create "${here#vol:}" >/dev/null
               here=$("$rt" volume inspect -f '{{.Mountpoint}}' "${here#vol:}") ;;
    esac
    echo "$part $from $src $here $kind" >> %(dir)s/pull.conf.made
done < %(dir)s/pull.conf.in
# under the lock of the copies, like every look at a take and every change of one. One that is under way goes on when it has
# nothing new to learn, and ends first when it does
exec 9>/run/kiwi-standby.lock
new= held=1
if ! flock -n 9; then
    if cmp -s %(dir)s/pull.conf.made %(dir)s/pull.conf; then held=
    else
        systemctl stop %(unit)s.timer %(unit)s.service 2>/dev/null || true
        flock -w 60 9 || { echo "another copy still runs" >&2; exit 1; }
    fi
fi
if [ -n "$held" ]; then
# a part that was started here (state/PART.taken) is not fetched, whatever this copy of the network says: an apply that knows
# that it went elsewhere since then took the mark away before (partstandby.CLEAR)
for f in %(dir)s/state/*.taken; do
    [ -e "$f" ] || continue; p=${f##*/}; p=${p%%.taken}
    sed -i "/^$p /d" %(dir)s/pull.conf.made
done
# a half made copy of a part that is not kept ready here any more (partstandby.PULL: FOLDER.kiwi-next)
if [ -e %(dir)s/pull.conf ]; then
    while read -r _ _ _ here kind; do
        [ "$kind" != frozen ] || grep -qF " $here frozen" %(dir)s/pull.conf.made || rm -rf "$here.kiwi-next"
    done < %(dir)s/pull.conf
fi
kiwi_put %(dir)s/pull.conf < %(dir)s/pull.conf.made; new=$new$kiwi_wrote
fi
rm -f %(dir)s/pull.conf.in %(dir)s/pull.conf.made
exec 9>&-
umask 022
kiwi_put %(pull)s 0755 <<'KIWI_EOF'
%(script)sKIWI_EOF
new=$new$kiwi_wrote
kiwi_unit %(unit)s.service <<'KIWI_EOF'
%(service)sKIWI_EOF
new=$new$kiwi_wrote
kiwi_unit %(unit)s.timer <<'KIWI_EOF'
%(timer)sKIWI_EOF
timer_new=$kiwi_wrote
kiwi_reload
kiwi_enable %(unit)s.timer
kiwi_timer %(unit)s.timer "$timer_new"
# a fetch at once for what is new; else the timer's, within the minute
[ -z "$new$timer_new" ] || systemctl start --no-block %(unit)s.service
'''
# (a fetch cut off by the end of the standby stayed listed as a failed service without a unit: kiwi2, 18 Dec 2026)
REMOVE_PULL = ("[ -e %s ] || exit 0; systemctl disable --now -q %s.timer 2>/dev/null || true; systemctl stop %s.service 2>/dev/null || true; "
               "exec 9>/run/kiwi-standby.lock; flock -w 60 9 || { echo 'another copy still runs' >&2; exit 1; }; "
               "while read -r _ _ _ h k; do [ \"$k\" != frozen ] || rm -rf \"$h.kiwi-next\"; done < %s/pull.conf 2>/dev/null || true; "
               "rm -rf %s %s/pull.conf %s/key %s/known_hosts /etc/systemd/system/%s.service /etc/systemd/system/%s.timer; "
               "systemctl daemon-reload; systemctl reset-failed %s.service 2>/dev/null || true"
               % (PULL_PATH, UNIT, UNIT, DIR, PULL_PATH, DIR, DIR, DIR, UNIT, UNIT, UNIT))


# ---- a part started on its standby while its machine does not answer (kiwi-server switchover --gone) -----------------
# What the standby knows of its copy, before anything is done: `ok` when the last whole one was fetched, `half` when a
# database is being written in place (it was cut off there), `seen` when the machine last answered its word, `taken` when it
# has the part already; and whether that machine answers it now: its word, a ping, its SSH port
LOOK = r'''d=%(dir)s p=%(part)s
for k in ok half seen taken; do [ -s "$d/state/$p.$k" ] && echo "kiwi-$k $(head -c 60 "$d/state/$p.$k" | cut -d" " -f1)"; done
[ ! -s "$d/state/$p.files" ] || echo "kiwi-files $(head -c 60 "$d/state/$p.files")"
# (put aside by a take: only while there is no newer one)
[ -s "$d/state/$p.ok" ] || [ ! -s "$d/state/$p.was-ok" ] || echo "kiwi-ok $(cat "$d/state/$p.was-ok")"
echo "kiwi-now $(date +%%s)"
'''
# ...and what another machine at its site is asked: does it answer you?
SEES = r'''for a in %(addresses)s; do
    ping -c 2 -W 2 "$a" >/dev/null 2>&1 && { echo kiwi-sees; exit 0; }
    timeout 3 bash -c 'exec 3<>"/dev/tcp/$1/$2"' _ "$a" %(port)d 2>/dev/null && { echo kiwi-sees; exit 0; }
done
exit 0
'''
# Every look at a take and every change of one is under the lock of the copies, which bring the machine its word too: without
# the lock nothing is looked at and nothing changes. A copy that is under way ends first; the next one makes up for it
LOCKED = r'''d=%(dir)s p=%(part)s run=%(run)s
exec 9>/run/kiwi-standby.lock
if ! flock -n 9; then
    systemctl stop %(unit)s.timer %(unit)s.service 2>/dev/null
    flock -w 180 9 || { systemctl start %(unit)s.timer 2>/dev/null; echo "%(locked)s"; exit 0; }
fi
end() { [ -z "$1" ] || echo "$1"; exec 9>&-; systemctl start %(unit)s.timer 2>/dev/null; exit 0; }
'''
# The one step that decides on the standby. A person's start while the machine is away (`gone`): a word from it that arrived a
# moment ago means that it is back and may run the part, and nothing is taken. An ordinary switchover: the part is stopped there
# and its last copy is here. Only a whole copy is taken, whatever was asked before. Then the part is this machine's, on the disk
# (state/PART.taken: FROM WHEN UNIT...), and from then on it never says that word again; its lines wait beside pull.conf for a way back
# `run`: who takes it, a line for each start that builds on this take. A way back (UNSEAL) is for the only one: a second start
# undid the first one's once, and the old machine's data came over the app that ran here (the drill, 25 Dec 2026)
SEAL = LOCKED + r'''from=%(host)s gone=%(gone)s
no() { end "kiwi-no $1"; }
if [ -s "$d/state/$p.taken" ]; then
    # (one from before the app last changed machines is over, and says nothing of what lies here)
    read -r had when _ < "$d/state/$p.taken"
    { [ "$had" = "$from" ] && [ "${when:-0}" -ge %(after)d ]; } || grep -qxF "$run" "$d/state/$p.run" 2>/dev/null \
        || no "it still holds $p from an earlier start, of $had: apply it first"
    grep -qxF "$run" "$d/state/$p.run" 2>/dev/null || echo "$run" >> "$d/state/$p.run" || no "its state could not be written"
    [ -z "$gone" ] || echo "$from" > "$d/state/$p.tell" || no "its state could not be written"
    sync "$d/state/$p.run" "$d/state" || no "its state could not be written"
    end "kiwi-taken $(cut -d' ' -f2 "$d/state/$p.taken")"
fi
if [ -n %(data)s ]; then
    grep -q "^$p $from " "$d/pull.conf" 2>/dev/null || no "it keeps no copy of $p of $from"
    [ ! -s "$d/state/$p.half" ] || no "its replica of $p is broken: it was cut off while the database was copied"
    [ -s "$d/state/$p.ok" ] || [ -s "$d/state/$p.was-ok" ] || no "it has no whole replica of $p yet"
    while read -r _ _ _ here _; do
        [ -n "$here" ] || continue
        [ -e "$here" ] || [ ! -d "$here.kiwi-old" ] || mv -T "$here.kiwi-old" "$here"       # (the power went in the middle of an exchange)
        [ -d "$here" ] || no "its replica of $p is not whole: $here is not there"
    done <<KIWI_EOF
$(grep "^$p $from " "$d/pull.conf")
KIWI_EOF
fi
if [ -n "$gone" ]; then
    seen=0 up='' boot=''; [ ! -s "$d/state/$p.seen" ] || read -r seen up boot < "$d/state/$p.seen"
    quiet=$(( $(date +%%s) - ${seen:-0} ))
    # (by the uptime since then when that is less: a clock that was set forward meanwhile made a moment of it three minutes)
    if [ -n "$boot" ] && [ "$boot" = "$(cat /proc/sys/kernel/random/boot_id)" ]; then
        up=$(( $(cut -d. -f1 /proc/uptime) - up )); [ "$up" -ge "$quiet" ] || quiet=$up
    fi
    if [ "$quiet" -lt %(quiet)d ] || timeout 15 ssh -n -i "$d/key" -o UserKnownHostsFile="$d/known_hosts" \
            -o StrictHostKeyChecking=yes -o BatchMode=yes -o ConnectTimeout=8 -o IdentitiesOnly=yes "root@$from" here 2>/dev/null; then
        no "$from answers again"
    fi
fi
at=$(date +%%s); [ "$at" -gt %(after)d ] || at=$((%(after)d + 1))        # (a clock behind another's: later than what is known of it)
{ mkdir -p "$d/state" && { grep "^$p " "$d/pull.conf" 2>/dev/null || true; } > "$d/state/$p.lines" \
    && { [ ! -e "$d/state/$p.ok" ] || mv -f "$d/state/$p.ok" "$d/state/$p.was-ok"; } \
    && { if [ -n "$gone" ]; then echo "$from" > "$d/state/$p.tell"; else rm -f "$d/state/$p.tell"; fi; } \
    && echo "$run" > "$d/state/$p.run" && echo "$from $at %(units)s" > "$d/state/$p.taken.new" \
    && sync "$d/state/$p.taken.new" "$d/state/$p.run" "$d/state/$p.lines" "$d/state" \
    && mv -f "$d/state/$p.taken.new" "$d/state/$p.taken" && sync "$d/state"; } || no "its state could not be written"
[ ! -e "$d/pull.conf" ] || sed -i "/^$p /d" "$d/pull.conf"
end "kiwi-taken $at"
'''
UNSEAL = LOCKED + r'''[ -e "$d/state/$p.taken" ] || end ""
[ "$(cat "$d/state/$p.run" 2>/dev/null)" = "$run" ] || end kiwi-left
{ grep -q "^$p " "$d/pull.conf" 2>/dev/null || cat "$d/state/$p.lines" >> "$d/pull.conf"; } \
    && { [ ! -e "$d/state/$p.was-ok" ] || mv -f "$d/state/$p.was-ok" "$d/state/$p.ok"; } && sync "$d/pull.conf" "$d/state" \
    && rm -f "$d/state/$p.tell" "$d/state/$p.taken" && rm -f "$d/state/$p.lines" "$d/state/$p.run" && sync "$d/state" || end kiwi-left
end ""
'''


# What a machine itself knows of its apps with a warm standby, on its disk: `taken`: it runs here now, `went`: it runs on its standby
# now, each since when, and the starts that took it. A copy of the network that does not know of it is an older one, and is not
# applied (`outdated`)
RECORDS = r'''for f in %(dir)s/state/*.taken %(dir)s/state/*.went; do
    [ -s "$f" ] || continue; p=${f##*/}
    echo "kiwi-record ${p##*.} ${p%%.*} $(cut -d' ' -f1,2 "$f") $(paste -sd, "${f%%.taken}.run" 2>/dev/null)"
done
'''
# Can the standby still fetch from a machine? Its apply after a switchover takes its key away
FETCHES = "[ -s %(dir)s/key ] && grep -q ^%(host)s' ' %(dir)s/known_hosts 2>/dev/null && echo kiwi-fetches; true"


def recorded(said, what, part, other):
    """When an app went to another machine (`went`) or came from it (`taken`), by a machine's own record: 0 when it has none."""
    return next((int(w[4]) for w in (x.split() for x in (said or "").splitlines())
                 if w[:4] == ["kiwi-record", what, part, other] and len(w) > 4 and w[4].isdigit()), 0)


# ...and what it knew of some of them is over, says a copy of the network that knows of it: the app went elsewhere since then
CLEAR = r'''cd %(dir)s/state || exit 1
exec 9>/run/kiwi-standby.lock
flock -n 9 || { systemctl stop %(unit)s.timer %(unit)s.service 2>/dev/null; flock -w 180 9; } || exit 1
for x in %(over)s; do
    rm -f "$x"; case $x in *.taken) p=${x%%.taken}; rm -f "$p.tell" "$p.run" "$p.lines" "$p.was-ok" ;; esac
done
exec 9>&-; systemctl start %(unit)s.timer 2>/dev/null || true
'''


# Is this machine still the one that keeps the part ready? Not once a switchover has ended here
STILL_FETCHES = "grep -q '^%(part)s ' %(dir)s/pull.conf 2>/dev/null || echo kiwi-not-ready"


def sees_script(addresses, port):
    return SEES % {"addresses": " ".join(shlex.quote(a) for a in addresses), "port": int(port)}


def look_script(part, addresses, port):
    return LOOK % {"dir": DIR, "part": shlex.quote(part)} + sees_script(addresses, port)


def looked(text):
    """{ok (when the copying of the last whole replica began), half, files (when a copy of its files alone was cut off), newer (it has
    a database, older than those), seen, taken, now, sees} of what LOOK prints: times by the standby's clock, None where it has none."""
    out = {"ok": None, "half": None, "files": None, "newer": False, "seen": None, "taken": None, "now": None, "sees": False}
    for line in (text or "").splitlines():
        w = line.split()
        if w == ["kiwi-sees"]:
            out["sees"] = True
        elif w[:1] == ["kiwi-files"] and len(w) > 1 and w[1].isdigit():
            out["files"], out["newer"] = int(w[1]), len(w) > 2
        elif len(w) == 2 and w[0].startswith("kiwi-") and w[0][5:] in out:
            out[w[0][5:]] = int(w[1]) if w[1].isdigit() else w[1] if w[0] == "kiwi-taken" else None
    return out


def seal_script(part, host, units, run, gone=True, data=True, after=0):
    """`gone`: a person's start while its machine is away; else an ordinary switchover. `data`: it has some, so a replica. `after`:
    when the part last changed machines, as far as is known (KNOWN)."""
    return SEAL % {"dir": DIR, "part": shlex.quote(part), "host": shlex.quote(host), "unit": UNIT, "quiet": QUIET, "run": shlex.quote(run),
                   "units": " ".join(u for u in units if NAME.match(u)), "gone": "1" if gone else "''", "data": "1" if data else "''", "after": int(after),
                   "locked": "kiwi-no another copy still runs"}


def unseal_script(part, run):
    return UNSEAL % {"dir": DIR, "part": shlex.quote(part), "unit": UNIT, "run": shlex.quote(run), "locked": "kiwi-left"}


# An app goes to another machine than its warm standby: that one says "it may run there" no more, to a machine that comes back
LEAVE = "if [ -x %s ]; then %s --leave %%s %%s; else echo kiwi-gone; fi" % (PULL_PATH, PULL_PATH)


def leave_script(part, host):
    return LEAVE % (shlex.quote(part), shlex.quote(host))


class NotTaken(KiwiError):
    """The standby refused to take it, and nothing was changed there. Its why, "" when it said none."""


def taken_at(said):
    """When the standby took it over, by its clock, from what SEAL prints; None: it did not."""
    return next((int(w[1]) for w in (x.split() for x in said) if len(w) == 2 and w[0] == "kiwi-taken" and w[1].isdigit()), None)


def close_script(part, standby, at):
    """On the machine it left: it stops there, or has, and that machine knows since when it runs on `standby` (GATE close). One whose
    last apply did not set that up (kiwi-ungated) was stopped before."""
    return "! grep -q '^%s ' %s/gate.conf 2>/dev/null || %s close %s %s %d" % (part, DIR, GATE_PATH, shlex.quote(part), shlex.quote("switched over to %s" % standby), at)


# What the network remembers of a part that changed to its standby, until the machine it left has its role without it:
# state["standby_taken"]["MACHINE/PART"] = {to, at, gone, copied, seen, units, done, settled, tries, tried, when (the standby took it,
# by its clock), ran_on, stopped (the machine it left still ran it, and says that it stopped)}. Written to the
# disk before the part starts on the standby: while it is there the control node never says that the part may run on that
# machine, whatever its fleet file says (it is written at the end of the job, and a restart in the middle loses it).
TAKEN = "standby_taken"
LEFT = "standby_left"       # {standby: its run}: a start was undone and the standby could not be told: it holds the app until its next apply
KNOWN = "standby_known"      # {part: when it last changed machines, as this copy of the network knows}: `outdated`
STALE = "standby_stale"     # {standby: {part: the hostname it was on}}: they went elsewhere, and it could not be told: it waits for its apply (LEAVE, REMOVE_PULL)
GATED = "standby_gate"      # {machine: [its parts that wait after a boot]}: as its last apply set it up
TRIES = 3                   # how often the control node goes on by itself with a start that was cut off


def taken(state, machine, part):
    got = (state.get(TAKEN) or {}).get("%s/%s" % (machine, part))
    return got if isinstance(got, dict) else None


def takes(state):
    """[(machine it left, part, record)], in order."""
    out = []
    for key, rec in sorted((state.get(TAKEN) or {}).items()):
        machine, _s, part = key.partition("/")
        if part and isinstance(rec, dict):
            out.append((machine, part, rec))
    return out


def there(rec):
    """The app is its standby's now: that one said so. Before, a start may have been cut off, and only the standby knows."""
    return bool(rec and (rec.get("sealed") or rec.get("done")))


def begin(state, machine, part, fresh=False, **rec):
    """The part goes to its standby from now on. What an earlier try noted stays (when the copy was made, how often). `fresh`: a
    start of its own, not one that goes on: refused while another one is under way."""
    had = taken(state, machine, part) or {}
    if fresh and had and not had.get("done"):
        raise KiwiError("%s is being started on %s already, since %s: nothing more was done" % (part, had.get("to"), clock_words(had.get("at") or 0)))
    book = state.setdefault(TAKEN, {})
    key = "%s/%s" % (machine, part)
    book[key] = dict(had, **{k: v for k, v in rec.items() if v is not None or k not in had})


def forget(state, machine, part, run=None):
    """Nothing is left to remember. `run`: nothing was started, and only the note that this run made goes."""
    book = state.get(TAKEN) or {}
    if run is not None and (taken(state, machine, part) or {}).get("run") != run:
        return
    book.pop("%s/%s" % (machine, part), None)
    if not book:
        state.pop(TAKEN, None)


def mark(state, machine, part, what, value=True):
    """`sealed`: the standby said that it has taken it. `done`: the part runs on its standby and the fleet file says so on the disk.
    `settled`: the machine it left has its role without it. The last two: nothing is left to remember."""
    rec = taken(state, machine, part)
    if rec is None:
        return
    rec[what] = value
    if rec.get("done") and rec.get("settled"):
        forget(state, machine, part)


def know(state, part, at=None):
    """The part changed machines, `at` by the clock of the standby that took it; None: now, and after whatever is known (a machine's
    clock may be ahead of this one's)."""
    had = int((state.get(KNOWN) or {}).get(part) or 0)
    state.setdefault(KNOWN, {})[part] = max(had, int(at)) if at else max(had + 1, int(time.time()))


def outdated(host, state, said):
    """What a machine's own records (RECORDS prints them) and this copy of the network say of its apps: (what this copy does not
    know: [(part, the machine it runs on, when it went there)], the records that are over: their files). The machine's record wins,
    unless this copy knows of it: then the app went elsewhere since, or is gone. Or it was this copy's own start alone, which was
    undone, and the machine could not be told (LEFT)."""
    older_than, over = [], []
    left = (state.get(LEFT) or {}).get(host.name)
    for w in (x.split() for x in (said or "").splitlines()):
        if len(w) not in (5, 6) or w[0] != "kiwi-record" or w[1] not in ("taken", "went") or not w[4].isdigit():
            continue
        what, part, other, at = w[1], w[2], w[3], int(w[4])
        if (part in _listed(host)) == (what == "taken"):
            continue
        if int((state.get(KNOWN) or {}).get(part) or 0) >= at or (left and w[5:] == [left]):
            over.append("%s.%s" % (part, what))
        else:
            older_than.append((part, host.name if what == "taken" else other, at))
    return older_than, over


def told(state, name):
    """A machine has its part in the standby links as the fleet says (after_apply): it says nothing for an app that went elsewhere."""
    (state.get(STALE) or {}).pop(name, None)
    if not state.get(STALE):
        state.pop(STALE, None)


def forget_machine(state, name):
    """A machine is out of the network, and what was remembered of its parts with it."""
    told(state, name)
    for machine, part, rec in takes(state):
        if name in (machine, rec.get("to")):
            forget(state, machine, part)
    (state.get(GATED) or {}).pop(name, None)


def older(fleet, state):
    """[(machine, part, standby)]: the fleet file has the part on the machine it left, and not on its standby: this copy of
    the network is from before the change (a control node that restarted in the middle of it; an old copy). Applied, it would
    stop the part where it runs."""
    out = []
    for machine, part, rec in takes(state):
        a, b = fleet.hosts.get(machine), fleet.hosts.get(rec.get("to"))
        if a is not None and b is not None and part in _listed(a) and part not in _listed(b):
            out.append((machine, part, rec["to"]))
    return out


def for_list(host, state):
    """What a machine's row of `list --porcelain` says of its apps with a warm standby beside `keep_ready`, for its page while it
    does not answer: {asks: [those that ask before they start after a boot], docker, backup: when its newest backup was made,
    started: [{part, to, at, copied, gone, done, tries, folders}]: the ones that went to their standby, until it has its role
    without them}. None: it has none."""
    started = [dict({k: rec.get(k) for k in ("to", "at", "copied", "gone", "done", "tries", "folders")}, part=part)
               for machine, part, rec in takes(state) if machine == host.name]
    if not started and not kept(host):
        return None
    return {"asks": list((state.get(GATED) or {}).get(host.name) or []), "backup": (state.get("backup_last") or {}).get(host.name),
            "docker": str((getattr(host, "role_settings_raw", None) or {}).get("runtime") or "") == "docker", "started": started}


def files_words(at, newer, now=None):
    """The files of a replica whose last copy was cut off while they came."""
    return "Its files were copied in part at %s%s" % (clock_words(at, now), " and are newer than the database" if newer else "")


def clock_words(at, now=None):
    """A time as a person reads it: 14:32, or 21 Dec 14:32 when it is not today."""
    today = util.local(at).date() == util.local(time.time() if now is None else now).date()
    return util.at(at, "%H:%M" if today else "%d %b %H:%M")


def offers(m, others, now=None):
    """For a machine that does not answer: its apps another machine keeps ready, and whether a person may start each there now:
    [{part, on, to, copied, heard, backup, can, why, pair}] (`pair`: the machine becomes its warm standby afterwards). `m`: the
    machine as every place reads it (ui.machine); `others`: {name: {ok, facts}}, the last look at each. Only what is known here: `kiwi-server switchover --gone` asks the machines themselves
    before anything is done. A takeover without a person would go by the same rows."""
    now = time.time() if now is None else now
    known = m.get("standby") or {}
    away = m.get("answered") and not m.get("ok") and not m.get("locked") and m.get("state") not in ("new", "restarting")
    if not away or m.get("phase") in ("enroll", "build", "install", "bare", "invalid"):
        return []
    out, begun = [], {x["part"] for x in known.get("started") or []}
    for part, to in sorted((m.get("keep_ready") or {}).items()):
        if part in begun:
            continue
        there = others.get(to) or {}
        k = next((x for x in (there.get("facts") or {}).get("standby") or [] if x.get("part") == part), {})
        copied, heard, backup = k.get("copied"), m.get("last_seen") or None, known.get("backup")
        why = ("Heard a moment ago" if heard and now - heard < QUIET else
               "%s is unreachable too" % to if not there.get("ok") else
               "Docker starts it at every boot" if known.get("docker") else
               "Not applied since it has one" if part not in (known.get("asks") or []) else
               "No whole replica on %s" % to if not copied else
               "Its replica was cut off halfway" if k.get("half") else
               "Replica from %s, older than the backup" % clock_words(copied, now) if backup and backup > copied else "")
        out.append({"part": part, "on": m["name"], "to": to, "copied": copied, "heard": heard, "backup": backup, "can": not why, "why": why,
                    "files": k.get("files"), "newer": bool(k.get("newer")),
                    # (its own report says so: Kiwi Server has no list of its apps here)
                    "pair": bool((there.get("facts") or {}).get("backup"))})
    return out


GATE_LINE = re.compile(r"^gate=([a-z0-9-]+) (open|closed)\b ?([A-Za-z0-9.-]*)", re.M)


def gates(text):
    """{part: ("open" or "closed", its standby)} as a machine's report says it (facts.SCRIPT)."""
    return {part: (how, standby) for part, how, standby in GATE_LINE.findall(text or "")}


def runs_on(raw, state, machine, part, standby):
    """Where the part that `machine` had runs now, as the network has it ("": nothing says it). Not simply the next machine that lists
    it: two machines can each have an app of that name. `standby`: the one its gate names."""
    lists = lambda n: may_run(raw, {}, n, part)                                   # noqa: E731
    if (taken(state, machine, part) or {}).get("to"):
        return taken(state, machine, part)["to"]
    if lists(machine) or lists(standby):    # (still this machine's in the fleet file: only its standby can have said that it took it)
        return standby
    moves = [m.get("to") for _at, m in sorted(((state.get("moved") or {}).get(part) or {}).items(), key=lambda x: int(x[0])) if m.get("from") == machine]
    return next((n for n in moves[:-2:-1] + sorted((raw or {}).get("hosts") or {}) if n != machine and lists(n)), "")


def may_run(raw, state, machine, part):
    """Whether the network has the part on this machine: True, or False when it went to its standby, or is not this machine's.
    `raw`: the fleet file's data."""
    if taken(state, machine, part) is not None:
        return False
    h = ((raw or {}).get("hosts") or {}).get(machine)
    block = h.get(str(h.get("role") or "")) if isinstance(h, dict) else None
    return isinstance(block, dict) and part in [str(m) for m in block.get("modules") or []]


def kept(host):
    """{part: the machine that keeps it ready} for the parts of this machine that have a standby."""
    k = host.cfg.get("keep_ready") or {}
    return {str(p): str(m) for p, m in k.items()} if isinstance(k, dict) else {}


def links(fleet):
    """[(machine that runs it, part, standby machine)] of the whole fleet."""
    return [(h.name, p, m) for h in fleet.hosts.values() for p, m in sorted(kept(h).items())]


def _listed(host):
    return [str(x) for x in (host.role_settings_raw or {}).get("modules") or []]


def errors(fleet, roles):
    """What is wrong with the fleet's keep_ready blocks."""
    errs = []
    for h in fleet.hosts.values():
        k = h.cfg.get("keep_ready")
        if k in (None, {}):
            continue
        if not isinstance(k, dict):
            errs.append("%s: keep_ready: a mapping of app to machine, like { vault: medlar }" % h.name)
            continue
        for part, m in kept(h).items():
            where = "%s: keep_ready.%s" % (h.name, part)
            other = fleet.hosts.get(m)
            if part not in _listed(h):
                errs.append("%s: %s is not among %s's apps" % (where, part, h.name))
            if other is None:
                errs.append("%s: there is no machine %s" % (where, m))
                continue
            if other is h:
                errs.append("%s: a machine cannot be its own warm standby" % where)
            if part in _listed(other):
                errs.append("%s: %s runs %s itself" % (where, m, part))
            if h.role in roles and other.role in roles and roles[h.role].node_type != roles[other.role].node_type:
                errs.append("%s: %s is a %s and %s a %s: their apps keep their data under different names"
                            % (where, h.name, roles[h.role].node_type, m, roles[other.role].node_type))
            if str((h.role_settings_raw or {}).get("docker_dir") or "") != str((other.role_settings_raw or {}).get("docker_dir") or ""):
                errs.append("%s: the two machines keep their Compose projects in different folders (docker_dir)" % where)
    return errs


def folders(bundle, part):
    """What the part keeps where, read from the machine's rendered backup script (the backup part
    knows every part's data): {"runtime", "frozen": [folders], "bulk": [folders], "containers": [names],
    "volumes": [names]}. None when the machine has no backup part or the part keeps nothing."""
    files = getattr(bundle, "files", None) or {}
    entry = files.get("kiwi/backup.sh")
    if not entry:
        return None
    text = entry[0] if isinstance(entry, (tuple, list)) else entry
    text = text.decode(errors="replace") if isinstance(text, bytes) else text

    def value(name):
        m = re.search(r'^%s\[%s\]="([^"]*)"$' % (name, re.escape(part)), text, re.M)
        return m.group(1).split() if m else None
    frozen, bulk = value("FROZEN"), value("BULK")
    if frozen is None and bulk is None:
        return None
    out = {"frozen": [], "bulk": [], "volumes": [], "frozen_volumes": [], "bulk_volumes": [], "containers": value("FREEZE") or []}
    for kind, mounts in (("frozen", frozen or []), ("bulk", bulk or [])):
        for m in mounts:
            src = m.split(":", 1)[0]
            if "/kiwi/backup/dumps/" in src:
                continue                    # a database's dump: the backup's, made at its run, not the part's
            if src.startswith("/"):
                out[kind].append(src.rstrip("/"))
            else:                           # a named volume: where it lies is the machine's own business
                out["volumes"].append(src)
                out[kind + "_volumes"].append(src)
    rt = re.search(r"\b(podman|docker) run --rm --network host", text)
    out["runtime"] = rt.group(1) if rt else ""
    return out


def key_path(fleet, standby):
    """The standby machine's key for fetching: one per standby machine, made on first use."""
    return util.ssh_key(fleet.resolve_path("secrets/standby/%s_ed25519" % standby), "kiwi-standby-%s" % standby)


def _hostkey_path(fleet, name):
    return fleet.resolve_path("secrets/standby/%s.hostkey" % name)


def _volumes_path(fleet, name):
    return fleet.resolve_path("secrets/standby/%s.volumes" % name)


def _runtime_of(bundle):
    """podman or docker, as the machine's rendered backup script runs its containers; "" unknown."""
    entry = (getattr(bundle, "files", None) or {}).get("kiwi/backup.sh")
    if not entry:
        return ""
    text = entry[0] if isinstance(entry, (tuple, list)) else entry
    text = text.decode(errors="replace") if isinstance(text, bytes) else text
    rt = re.search(r"\b(podman|docker) run --rm --network host", text)
    return rt.group(1) if rt else ""


def authorized_line(public, standby):
    """The standby's key on the machine that runs the part: the sender and nothing else, for this standby's parts."""
    kind, blob = public.split()[:2]
    return 'command="%s %s",restrict %s %s %s' % (SEND_PATH, standby, kind, blob, MARK)


def gate_conf(parts, runtime):
    """gate.conf: `runtime R`, then PART STANDBY UNIT... `parts`: {part: (its standby, [its containers])}."""
    return "".join(x + "\n" for x in ["runtime %s" % (runtime or "podman")] + [
        "%s %s %s" % (p, m, " ".join(units)) for p, (m, units) in sorted(parts.items()) if units])


def units_of(bundle, part):
    """The part's containers as the rendered stack names them."""
    return sorted(c for c, mod in (getattr(bundle, "service_modules", None) or {}).items() if mod == part and NAME.match(c))


def _gate(text, conf, free):
    return text % {"dir": DIR, "may": MAY, "path": GATE_PATH, "dropin": DROPIN, "script": GATE, "gate": conf, "free": " ".join(free)}


def send_conf(found_by_part):
    """send.conf: `runtime R`, then FOLDER KIND CONTAINERS... per folder."""
    lines, runtime = [], ""
    for part in sorted(found_by_part):
        f = found_by_part[part]
        runtime = runtime or f["runtime"]
        lines += ["%s frozen %s" % (d, " ".join(f["containers"])) for d in f["frozen"]]
        lines += ["%s bulk" % d for d in f["bulk"]]
        lines += ["vol:%s frozen %s" % (v, " ".join(f["containers"])) for v in f.get("frozen_volumes") or []]
        lines += ["vol:%s bulk" % v for v in f.get("bulk_volumes") or []]
    return "".join(x + "\n" for x in (["runtime %s" % runtime] if runtime else []) + lines)


def after_apply(fleet, host, tgt, roles, ms, render, runner=None):
    """A machine's part in the standby links as the fleet says: it gives the folders of its parts
    that another machine keeps ready, it fetches those of the parts it keeps ready, or neither.
    `render(host)` gives (script, bundle) as an apply renders that machine. Returns the parts that wait on
    this machine after a boot (kiwi-standby), None when it could not be set up."""
    run = runner or remote.run
    gated = []
    try:
        # the parts of this machine another one keeps ready
        mine = kept(host)
        if mine:
            found, publics, bundle = {}, [], render(host)[1]
            for part, m in mine.items():
                f = folders(bundle, part)
                if f is None:
                    util.warn("%s: %s has no warm standby on %s: its data comes over through what the backup app knows of it, "
                              "and %s has no backup app or the app keeps no data" % (host.name, part, m, host.name))
                    continue
                found[part] = f
                pub = util.read_text(key_path(fleet, m) + ".pub").strip()
                if authorized_line(pub, m) not in publics:
                    publics.append(authorized_line(pub, m))
            if found:
                conf = gate_conf({p: (mine[p], units_of(bundle, p)) for p in found}, next((f["runtime"] for f in found.values()), ""))
                script = INSTALL_SEND % {"dir": DIR, "conf": send_conf(found), "send": SEND_PATH, "script": SEND, "mark": MARK, "sshd": SSHD,
                                         "sshd_conf": SSHD_CONF, "gate_set": _gate(SET_GATE, conf, [p for p in _listed(host) if p not in found])}
                said = run(tgt, script, ("".join(p + "\n" for p in publics)).encode()).decode(errors="replace").strip().splitlines()
                hostkey = said[-1]
                os.makedirs(os.path.dirname(_hostkey_path(fleet, host.name)), mode=0o700, exist_ok=True)
                util.write_text(_hostkey_path(fleet, host.name), hostkey + "\n", 0o644)
                # where this machine keeps its volumes: the standby asks for those folders
                where = {x.split()[1]: x.split()[2] for x in said if x.startswith("kiwi-volume ") and len(x.split()) == 3}
                util.write_text(_volumes_path(fleet, host.name), json.dumps(where, sort_keys=True) + "\n", 0o644)
                gated = sorted(x.split()[1] for x in said if x.startswith("kiwi-gate ") and len(x.split()) == 2)
                for x in (x.split()[1:] for x in said if x.startswith("kiwi-ungated ")):
                    util.warn("%s: %s would start there after a reboot without asking (%s does not wait): while %s is away it is not "
                              "started on %s" % (host.name, x[0], ", ".join(x[1:]), host.name, mine[x[0]]))
                util.say("%s: %s with a warm standby on %s" % (host.name, ", ".join(sorted(found)),
                                                     ", ".join(sorted({mine[p] for p in found}))))
            else:
                run(tgt, REMOVE_SEND)
                run(tgt, _gate(CLEAR_GATE, "", _listed(host)))
        else:
            run(tgt, REMOVE_SEND)
            run(tgt, _gate(CLEAR_GATE, "", _listed(host)))      # (its apps start as any other again)
        # the parts of other machines this one keeps ready
        theirs = [(a, p) for a, p, m in links(fleet) if m == host.name]
        # and the machines it took a part over from, until they have heard it (PULL: STATE/PART.tell)
        told = sorted({a for a, p, rec in takes(fleetstate.read(fleet.dir)) if rec.get("to") == host.name and rec.get("gone")
                       and not rec.get("settled") and a in fleet.hosts}) if getattr(fleet, "dir", None) else []
        if not theirs and not told:
            run(tgt, REMOVE_PULL)
            return gated
        conf, known, waits = [], [], []
        for a in told:
            try:
                hk = util.read_text(_hostkey_path(fleet, a)).split()
                known.append("%s %s %s" % (fleet.hosts[a].hostname, hk[0], hk[1]))
            except (OSError, IndexError):
                continue
        for a, part in theirs:
            primary = fleet.hosts[a]
            f = folders(render(primary)[1], part)
            if f is None:
                continue
            try:
                hk = util.read_text(_hostkey_path(fleet, a)).split()
                there = json.loads(util.read_text(_volumes_path(fleet, a))) if f["volumes"] else {}
            except (OSError, ValueError):
                waits.append(a)
                continue
            if any(v not in there for v in f["volumes"]):       # that machine has not said where they lie yet
                waits.append(a)
                continue
            line = "%s %s %s" % (primary.hostname, hk[0], hk[1])
            if line not in known:
                known.append(line)
            for kind in ("frozen", "bulk"):
                conf += ["%s %s %s %s %s" % (part, primary.hostname, d, d, kind) for d in f[kind]]
                conf += ["%s %s %s vol:%s %s" % (part, primary.hostname, there[v], v, kind) for v in f[kind + "_volumes"]]
        if waits:
            util.warn("%s: it fetches from %s after that machine's next apply (its host key is not on record yet)"
                      % (host.name, ", ".join(sorted(set(waits)))))
        if not conf and not told:
            run(tgt, REMOVE_PULL)
            return gated
        mine_rt = _runtime_of(render(host)[1]) or "podman"
        script = INSTALL_PULL % {"dir": DIR, "known": "".join(x + "\n" for x in known), "conf": "".join(x + "\n" for x in conf),
                                 "pull": PULL_PATH, "script": PULL, "unit": UNIT, "service": SERVICE, "timer": TIMER,
                                 "runtime": mine_rt}
        run(tgt, script, util.read_text(key_path(fleet, host.name)).encode())
        if theirs:
            util.say("%s: warm standby of: %s" % (host.name, ", ".join("%s of %s" % (p, a) for a, p in sorted(theirs))))
        return gated
    except (KiwiError, OSError, subprocess.CalledProcessError) as e:
        util.warn("%s: its warm standby was not set up: %s" % (host.name, e))
        return None


AGE = "for f in %s/state/*.ok; do [ -e \"$f\" ] || continue; b=${f##*/}; echo \"${b%%.ok} $(( $(date +%%s) - $(cat \"$f\") ))\"; done" % DIR


def ages(text):
    """{part: seconds since its data was last fetched whole} from what AGE prints on a standby machine."""
    out = {}
    for line in text.splitlines():
        p = line.split()
        if len(p) == 2 and p[1].lstrip("-").isdigit():
            out[p[0]] = int(p[1])
    return out
