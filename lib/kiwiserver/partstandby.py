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
- `kiwi-server switch FLEET PART` gives the part to its standby: the fleet file moves it (as a
  move does: its secrets pinned, its name kept), the standby is applied and starts it with the
  data it has, the machines that answer for names learn the new place. The machine it left
  gets the change the moment it answers again (an apply that waits), and then no longer runs it.

Folders and named volumes are both followed. A folder lies at the same place on both machines;
a volume lies where each machine's container runtime keeps it, so each machine looks its own up
(the standby makes the volume if it is not there yet).
"""
import json
import os
import re
import subprocess

from . import remote, unitsh, util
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

SEND = r'''#!/bin/bash
# kiwi-server: gives a part's data to the machine that keeps it ready (partstandby.py). This is the
# forced command of that machine's key: with it the key can read the folders in send.conf with
# rsync, one at a time, and do nothing else here. A folder marked "frozen" (a database lives in
# it) is read with its containers paused, unless it is asked for as FOLDER/./ : the first of two reads,
# while everything runs.
set -f
conf=/etc/kiwi-server/standby/send.conf
cmd=${SSH_ORIGINAL_COMMAND:-}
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
paused='' reads='' still=120 note=/run/kiwi-standby-read.$$      # (the note: what is paused for this read; NOTE.pid: the rsync that reads)
state() { "$rt" inspect -f '{{.State.Status}}' "$1" 2>/dev/null; }
# on every way out: the read ends first (what it would still bring is of no one moment), then the app goes on. The note stays
# when one is not let go: the guard tries on
thaw() {
    local x left=''
    trap '' HUP INT TERM PIPE
    [[ -z $reads ]] || kill -KILL "$reads" 2>/dev/null
    for x in $paused; do "$rt" unpause "$x" >/dev/null 2>&1 || [[ $(state "$x") != paused ]] || left=1; done
    [[ -n $left ]] || rm -f "$note" "$note.pid"
}
trap thaw EXIT
trap 'exit 1' HUP INT TERM PIPE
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
if [[ $kind == frozen && -n $rt && -z $live && -n $containers ]]; then
    # (at least 2 MB a second, for all of it: the second read brings only what changed since the first one)
    size=$(timeout 60 du -sk "$path" 2>/dev/null | cut -f1); [[ $size =~ ^[0-9]+$ ]] || size=7340032
    : > "$note" || exit 1
    setsid bash -c "$(declare -f guard); guard \"\$@\"" kiwi-guard $$ "$note" "$rt" "$still" $(( 120 + size / 2048 )) </dev/null >/dev/null 2>&1 &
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
fi
$cmd <&0 &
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
for x in $paused; do            # (let go by someone else meanwhile: what was read is of no one moment)
    [[ $(state "$x") == paused ]] || { echo "kiwi-standby: $x did not stay paused" >&2; exit 1; }
done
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
d=/etc/kiwi-server/standby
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
declare -A bad=() seen=() stood=() swaps=() full=()
while read -r part from dir here kind; do
    [[ -n $dir ]] || continue
    [[ -z $only || $part == "$only" ]] || continue
    # taken over here by its permission (lease.py): the folder is the part now, nothing is fetched over it
    if [[ -e $d/state/$part.taken ]]; then [[ $kind != frozen || -z $here ]] || rm -rf "$here.kiwi-next"; continue; fi
    # (a pause that was long puts the next one off, for the whole part: its database and its files are of one time)
    if [[ -z $only && $(cat "$d/state/$part.next" 2>/dev/null || echo 0) -gt $(date +%s) ]]; then continue; fi
    here=${here:-$dir}                  # a volume lies elsewhere on each machine; a folder at the same place
    seen[$part]=1
    # its disk is not mounted here: the copy would go onto the system disk, and be gone once the disk is back
    why=$(PATH=$PATH:/usr/local/bin kiwi-stack mounted "$here" 2>&1); why=${why#kiwi-stack: }
    if [[ $why == *" is not mounted" ]]; then
        bad[$part]=1
        echo "$why" > "$d/state/$part.err"
        [[ $why == "$(cat "$d/state/$part.said" 2>/dev/null)" ]] || { logger -t kiwi-standby "$part: $why"; echo "$why" > "$d/state/$part.said"; }
        continue
    fi
    # (the power went between the two steps of an exchange)
    if [[ ! -e $here && -d $here.kiwi-old ]]; then mv -T "$here.kiwi-old" "$here"; fi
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
    to=$here more=()
    if [[ $kind == frozen ]]; then
        # beside it, unless that cannot be: a folder that is a disk of its own, or a disk without room for a second copy
        # (all of it may have changed, and the disk's other apps need some, too)
        free=$(df --output=avail -k "$here" 2>/dev/null | tail -1 | tr -dc 0-9); size=$(du -sk "$here" 2>/dev/null | cut -f1)
        if ! mountpoint -q "$here" && (( ${free:-0} > ${size:-0} + 1048576 )); then
            to=$here.kiwi-next more=(--link-dest="$here")
            if [[ ! -d $to ]]; then mkdir "$to"; chcon --reference="$here" "$to" 2>/dev/null || true; fi
            swaps[$part]+=$here$'\n'
            # brought up to date while it runs first, so that the pause is short; again when that took long, for what
            # changed meanwhile. How it went does not matter
            for _ in 1 2 3; do
                [[ -z $only ]] || break
                began=$(ms); fetch "$dir/./" "$to" /dev/null "${more[@]}"
                # what was written about then is looked at again with the app paused, whatever its time says: a file
                # written twice within one tick of the clock has one time for both (no file here keeps its own then)
                find "$to" -type f -newermt "@$(( began / 1000 - 60 ))" -exec touch -d @1 {} + 2>/dev/null
                (( $(ms) - began > 15000 )) || break
            done
        else
            rm -rf "$here.kiwi-next"        # (written in place, so never from a running database)
        fi
    fi
    began=$(ms)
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
    fi
    # (a machine that was not reached paused nothing)
    [[ $kind != frozen || $rc == 255 ]] || stood[$part]=$(( ${stood[$part]:-0} + $(ms) - began ))
done < "$d/pull.conf"
for part in "${!seen[@]}"; do
    # (taken over here while this ran: it runs on what is here)
    if [[ -e $d/state/$part.taken ]]; then continue; fi
    if [[ -z ${bad[$part]:-} && -n ${swaps[$part]:-} ]]; then
        while IFS= read -r here; do
            [[ -z $here ]] || swap "$here" || { bad[$part]=1; echo "$here could not be exchanged for the new copy" | tee "$d/state/$part.err" > "$d/state/$part.said"; }
        done <<<"${swaps[$part]}"
    fi
    # the next one when fifty times the pause has passed, in an hour at the latest
    if [[ -n ${stood[$part]:-} && -z $only ]]; then
        wait=$(( ${stood[$part]} * 50 / 1000 )); (( wait < 3600 )) || wait=3600
        echo "${stood[$part]}" > "$d/state/$part.pause"
        if (( wait > 60 )); then echo $(( $(date +%s) + wait - 30 )) > "$d/state/$part.next"; else rm -f "$d/state/$part.next"; fi
    fi
    if [[ -n ${full[$part]:-} ]]; then echo $(( $(date +%s) + 3600 )) > "$d/state/$part.next"; fi
    [[ -n ${bad[$part]:-} ]] || { date +%s > "$d/state/$part.ok"; rm -f "$d/state/$part.said" "$d/state/$part.keeping"; }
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
cat /etc/ssh/ssh_host_ed25519_key.pub
'''
REMOVE_SEND = ("[ -e %s ] || exit 0; rm -f %s %s/send.conf %s; "
               "[ -f /root/.ssh/authorized_keys ] && { grep -v ' %s$' /root/.ssh/authorized_keys > /root/.ssh/authorized_keys.new || true; "
               "chmod 600 /root/.ssh/authorized_keys.new; mv /root/.ssh/authorized_keys.new /root/.ssh/authorized_keys; }; "
               "systemctl reload sshd 2>/dev/null || systemctl reload ssh 2>/dev/null || true"
               % (SEND_PATH, SEND_PATH, DIR, SSHD, MARK))

# the standby machine: its key (stdin), whose host keys to trust, what to fetch, the timer
# (written, read by systemd, its timer started anew and a fetch started only for what differs: unitsh)
INSTALL_PULL = "set -eu\n" + unitsh.PRELUDE + NEED_RSYNC + r'''install -d -m 0700 %(dir)s %(dir)s/state
# a mark of an older release's take by itself (lease.py): the copy is fetched again
rm -f %(dir)s/state/*.taken %(dir)s/state/*.next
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
# a half made copy of a part that is not kept ready here any more (partstandby.PULL: FOLDER.kiwi-next)
if [ -e %(dir)s/pull.conf ]; then
    while read -r _ _ _ here kind; do
        [ "$kind" != frozen ] || grep -qF " $here frozen" %(dir)s/pull.conf.made || rm -rf "$here.kiwi-next"
    done < %(dir)s/pull.conf
fi
new=
kiwi_put %(dir)s/pull.conf < %(dir)s/pull.conf.made; new=$new$kiwi_wrote
rm -f %(dir)s/pull.conf.in %(dir)s/pull.conf.made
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
               "while read -r _ _ _ h k; do [ \"$k\" != frozen ] || rm -rf \"$h.kiwi-next\"; done < %s/pull.conf 2>/dev/null || true; "
               "rm -rf %s %s/pull.conf %s/key %s/known_hosts /etc/systemd/system/%s.service /etc/systemd/system/%s.timer; "
               "systemctl daemon-reload; systemctl reset-failed %s.service 2>/dev/null || true"
               % (PULL_PATH, UNIT, UNIT, DIR, PULL_PATH, DIR, DIR, DIR, UNIT, UNIT, UNIT))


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


def authorized_line(public):
    """The standby's key on the machine that runs the part: the sender and nothing else."""
    kind, blob = public.split()[:2]
    return 'command="%s",restrict %s %s %s' % (SEND_PATH, kind, blob, MARK)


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
    `render(host)` gives (script, bundle) as an apply renders that machine."""
    run = runner or remote.run
    try:
        # the parts of this machine another one keeps ready
        mine = kept(host)
        if mine:
            found, publics = {}, []
            for part, m in mine.items():
                f = folders(render(host)[1], part)
                if f is None:
                    util.warn("%s: %s has no warm standby on %s: its data comes over through what the backup app knows of it, "
                              "and %s has no backup app or the app keeps no data" % (host.name, part, m, host.name))
                    continue
                found[part] = f
                pub = util.read_text(key_path(fleet, m) + ".pub").strip()
                if authorized_line(pub) not in publics:
                    publics.append(authorized_line(pub))
            if found:
                script = INSTALL_SEND % {"dir": DIR, "conf": send_conf(found), "send": SEND_PATH, "script": SEND, "mark": MARK, "sshd": SSHD, "sshd_conf": SSHD_CONF}
                said = run(tgt, script, ("".join(p + "\n" for p in publics)).encode()).decode(errors="replace").strip().splitlines()
                hostkey = said[-1]
                os.makedirs(os.path.dirname(_hostkey_path(fleet, host.name)), mode=0o700, exist_ok=True)
                util.write_text(_hostkey_path(fleet, host.name), hostkey + "\n", 0o644)
                # where this machine keeps its volumes: the standby asks for those folders
                where = {x.split()[1]: x.split()[2] for x in said if x.startswith("kiwi-volume ") and len(x.split()) == 3}
                util.write_text(_volumes_path(fleet, host.name), json.dumps(where, sort_keys=True) + "\n", 0o644)
                util.say("%s: %s with a warm standby on %s" % (host.name, ", ".join(sorted(found)),
                                                     ", ".join(sorted({mine[p] for p in found}))))
            else:
                run(tgt, REMOVE_SEND)
        else:
            run(tgt, REMOVE_SEND)
        # the parts of other machines this one keeps ready
        theirs = [(a, p) for a, p, m in links(fleet) if m == host.name]
        if not theirs:
            run(tgt, REMOVE_PULL)
            return
        conf, known, waits = [], [], []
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
        if not conf:
            run(tgt, REMOVE_PULL)
            return
        mine_rt = _runtime_of(render(host)[1]) or "podman"
        script = INSTALL_PULL % {"dir": DIR, "known": "".join(x + "\n" for x in known), "conf": "".join(x + "\n" for x in conf),
                                 "pull": PULL_PATH, "script": PULL, "unit": UNIT, "service": SERVICE, "timer": TIMER,
                                 "runtime": mine_rt}
        run(tgt, script, util.read_text(key_path(fleet, host.name)).encode())
        util.say("%s: warm standby of: %s" % (host.name, ", ".join("%s of %s" % (p, a) for a, p in sorted(theirs))))
    except (KiwiError, OSError, subprocess.CalledProcessError) as e:
        util.warn("%s: its warm standby was not set up: %s" % (host.name, e))


AGE = "for f in %s/state/*.ok; do [ -e \"$f\" ] || continue; b=${f##*/}; echo \"${b%%.ok} $(( $(date +%%s) - $(cat \"$f\") ))\"; done" % DIR


def ages(text):
    """{part: seconds since its data was last fetched whole} from what AGE prints on a standby machine."""
    out = {}
    for line in text.splitlines():
        p = line.split()
        if len(p) == 2 and p[1].lstrip("-").isdigit():
            out[p[0]] = int(p[1])
    return out
