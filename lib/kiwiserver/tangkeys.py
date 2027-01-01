"""A key for each machine on each Tang server (docs/design/unlock.md): every machine and every PC is bound to an exchange key
of its own there, never to the Tang server's general one. tangd answers only for the keys in its folder and reads that at every
request, so whether it answers for one machine is whether that machine's key is there.

    /db/machines/NAME.jwk, .thp, .adv   the key, its thumbprint, its advertisement signed by the Tang server
    /db/machines/NAME.now.*             the emergency key: a second binding where more than one Tang server is required
    /db/machines/NAME.old.*             the key before, while a rotation is under way
    /db/machines/may                    whom it may always answer for, as the control node said last; its time: when it confirmed it.
                                        NAME@UNTIL: a PC whose VPN group is Automatic until then (@0: until switched off)
    /db/.THUMBPRINT.jwk                 -> /dev/shm/kiwi/NAME.jwk, in the container's memory: there, it answers
    /dev/shm/kiwi/NAME.now.last         when its emergency key was seen closed after it answered last, "open" until then; `began`: since
                                        when the memory knows that

A publicly available Tang server (away.py) has a second container with a folder of its own, for laptops away from home. The same script
keeps its keys. It goes by the control node's word only: never by its own list or another Tang host's.

Nothing answers from the disk: after a start the memory is empty, and `fill` puts the keys of `may` there once the control node
has said what holds now, or when it does not answer (HOST_SCRIPT's timer). A group's time is counted there by the machine's uptime, from
the control node's word, and is in the memory only (docs/design/unlock.md, "A VPN group for some hours"). Everything here takes a set of machines: Pause, At
boot, a Tang server's own switch and Unlock disk are different sets."""
import base64
import hashlib
import json
import os
import re
import shlex
import threading
import time

from . import config, remote, unitsh, util
from .util import KiwiError

NOW, OLD = ".now", ".old"
MODES = ("automatic", "planned", "on-demand")
ADVS = "secrets/tang_adv.json"          # {"SERVER/TANG SERVER": {NAME: advertisement}}: public, the last ones heard
ALONE = 90                              # seconds without a word of the control node after a start: then it goes by its list
FRESH = 24 * 60                         # minutes: ...if the control node confirmed that so lately
TICK = 65                               # seconds: a group's time ends with the look of every minute (and its delay) before its end, never after
AWAY_MINUTES = 5                        # the longest that Unlock disk opens a key in a public part (it goes 20 s after its first answer: public.sh)
DAY = 24 * 3600 + 120                   # seconds: the longest time a group is given, on the full minute
PATH = "/usr/local/sbin/kiwi-tang-keys"
CONF = "/etc/kiwi-server/tang-keys.conf"   # its runtime and its Tang servers' containers (INSTALL)
PEER_PORT = 7591                        # a Tang host serves the lists it holds for the other Tang hosts of its site here (read only)
PEER_FILE = "/var/lib/kiwi-tang-lists/lists"   # ...those lists, as the control node's last answer had them
SANE = 10 ** 15                                # a list's number is milliseconds since 1970 at most: a Tang server saying more is not believed
LISTS = "secrets/tang_lists.json"              # {"MACHINE/TANG SERVER": [number, [names]]}: the lists as the control node numbered them
GONE = "secrets/tang_gone.json"                # {"MACHINE/TANG SERVER": [names]}: keys of removed machines it still has (it was away)
RENEWED = "secrets/tang_renewed.json"          # {PC: [home, away]}: the checksums of its new bindings. {PC: true}: not every Tang server has its new key yet
APPLIED = "secrets/tang_bound.json"            # {MACHINE or PC: {"rings": [...], "threshold": N, "on": {TANG SERVER: its machine}}}: what its disk
#                                                was bound to last, and where. "" for the machine: it gave that Tang server up since, or
#                                                has lost its keys ("lost": when that was seen)

# in the Tang server's container (sh -s -- COMMAND ARG...). Never set -x: it handles private keys. The folder in memory is
# written out everywhere: nothing here deletes by a name that could be empty
SCRIPT = r'''set -eu
umask 077; cd /db; own=$(stat -c %u:%g .)
mkdir -p machines /dev/shm/kiwi; chown "$own" machines /dev/shm/kiwi 2>/dev/null || true
cmd=$1; shift
# one at a time: the timer, the machine agent's `take` and the control node over SSH come at any moment, and a run in between
# saw a list half changed (the outside review, 1.2)
# (the image's flock is BusyBox's, without -w: the lock is the open file's, so it stays when the flock that took it ends)
exec 9> /dev/shm/kiwi/.lock; timeout 60 flock 9 || { echo "another run holds it" >&2; exit 4; }
up() { cut -d. -f1 /proc/uptime; }
thp() { cat "machines/$1.thp" 2>/dev/null || true; }
mine() { for x in "$1" "$1.old"; do [ ! -s "machines/$x.adv" ] || echo "$x"; done; }    # NAME or NAME.now, and the key before it
every() { for x in "$1" "$1.old" "$1.now" "$1.now.old"; do [ ! -s "machines/$x.adv" ] || echo "$x"; done; }
always() { grep -qsxF "${1%.old}" /dev/shm/kiwi/may; }
answers() { [ -e "/dev/shm/kiwi/$1.jwk" ]; }
into() {        # it answers for this key
    cp "machines/$1.jwk" "/dev/shm/kiwi/$1.new"; chown "$own" "/dev/shm/kiwi/$1.new"; mv -f "/dev/shm/kiwi/$1.new" "/dev/shm/kiwi/$1.jwk"
}
out() {
    # (an emergency key's end counts from when neither of its two was seen to answer any more: a start that it opened proves nothing
    # for the others, `quiet`)
    now_=; case $1 in *.now|*.now.old) now_=${1%.old}; if answers "$now_" || answers "$now_.old"; then :; else now_=; fi ;; esac
    rm -f "/dev/shm/kiwi/$1.jwk" "/dev/shm/kiwi/$1.min" "/dev/shm/kiwi/$1.lent" "/dev/shm/kiwi/$1.had"
    if [ -n "$now_" ]; then closed "$now_"; fi
}
closed() {      # NAME.now: closed now, unless its other key answers still. Without the note nothing is known before the next minute
    if answers "$1" || answers "$1.old"; then return 0; fi
    up 2>/dev/null > "/dev/shm/kiwi/$1.last" || rm -f /dev/shm/kiwi/began
}
min_of() { local m; m=$(cat "/dev/shm/kiwi/$1.min" 2>/dev/null || true); case $m in ""|*[!0-9]*) m=0 ;; esac; echo "$m"; }     # the end of its minutes, 0: none
make() {        # a key that has no advertisement yet was never given to anyone: made again
    [ ! -s "machines/$1.adv" ] || return 0
    sig=; for k in ./*.jwk; do case $(cat "$k") in *'"sign"'*) sig=$k; break ;; esac; done
    [ -n "$sig" ] || { echo "it has no signing key" >&2; exit 1; }
    m=machines/$1
    jose jwk gen -i '{"alg":"ECMR"}' -o "$m.jwk.new"; jose jwk thp -i "$m.jwk.new" -o "$m.thp"; mv -f "$m.jwk.new" "$m.jwk"
    jose jwk pub -i "$sig" -o /dev/shm/kiwi/make.s; jose jwk pub -i "$m.jwk" -o /dev/shm/kiwi/make.e
    printf '{"keys":[%s,%s]}' "$(cat /dev/shm/kiwi/make.s)" "$(cat /dev/shm/kiwi/make.e)" > /dev/shm/kiwi/make.p
    jose jws sig -I /dev/shm/kiwi/make.p -s '{"protected":{"alg":"ES512","cty":"jwk-set+json"}}' -k "$sig" -o "$m.adv.new"
    rm -f /dev/shm/kiwi/make.s /dev/shm/kiwi/make.e /dev/shm/kiwi/make.p
    ln -sfn "/dev/shm/kiwi/$1.jwk" ".$(thp "$1").jwk"
    chown "$own" "$m.jwk" "$m.thp" "$m.adv.new"; sync; mv -f "$m.adv.new" "$m.adv"; sync
}
forget() { out "$1"; rm -f "/dev/shm/kiwi/$1.owner"; t=$(thp "$1"); [ -z "$t" ] || rm -f "./.$t.jwk"; rm -f "machines/$1.adv" "machines/$1.jwk" "machines/$1.thp"; }
over() {        # minutes whose end has come (NAME.min holds it, in seconds since the machine started): ended here as well, where
    # its timer on the machine was never made or did not run
    now=$(up)
    for m in /dev/shm/kiwi/*.min; do
        [ -e "$m" ] || continue
        end=$(cat "$m" 2>/dev/null); case $end in ""|*[!0-9]*) end=0 ;; esac
        [ "$now" -lt "$end" ] || rm -f "$m"
    done
}
running() {     # the PCs whose VPN group's time runs: "NAME UNTIL END" each, END in seconds since the machine started (0: until switched off).
    # Only while its list says so too: a control node from before writes one without times, and forgets the notes here
    now=$(up); [ -e /dev/shm/kiwi/until ] || return 0
    while read -r x till end; do
        case $end in ""|*[!0-9]*) continue ;; esac
        grep -qsxF "$x@$till" machines/may || continue
        if [ "$end" = 0 ] || [ "$end" -gt $((now + TICK_S)) ]; then echo "$x"; fi
    done < /dev/shm/kiwi/until
}
noted() {       # NAME UNTIL: the END that is noted for them, or nothing
    [ -e /dev/shm/kiwi/until ] || return 0
    while read -r x till end; do [ "$x $till" != "$1 $2" ] || { echo "$end"; return 0; }; done < /dev/shm/kiwi/until
}
listed() {      # the list in the memory: the names without an end, and those whose time runs
    { grep -v @ machines/may 2>/dev/null || true; running; } > /dev/shm/kiwi/may.new; mv -f /dev/shm/kiwi/may.new /dev/shm/kiwi/may
}
timed() {       # COMMAND AT NAME[@UNTIL]...: the ends of the VPN groups' times, noted. AT is the control node's time now, so UNTIL - AT is left:
    # counted by the uptime here, so that this machine's clock is never asked. The same end told again never makes it longer.
    # From another Tang host (`heard`) one ends, and none begins: it may not know yet that somebody stopped it
    word=$1 at=$2 now=$(up); shift 2
    for x in "$@"; do
        n=${x%@*} till=${x##*@}
        case $x in *@*) ;; *) continue ;; esac
        case $till in ""|*[!0-9]*) continue ;; esac
        had=$(noted "$n" "$till")
        if [ "$word" = heard ]; then [ -n "$had" ] || continue; end=$had
        elif [ "$till" = 0 ]; then end=0
        else
            left=$((till - at)); [ "$left" -gt 0 ] || left=0
            [ "$left" -le DAY_S ] || continue
            end=$((now + left + 1)); [ -z "$had" ] || [ "$had" -ge "$end" ] || end=$had
        fi
        echo "$n $till $end"
    done > /dev/shm/kiwi/until.new; mv -f /dev/shm/kiwi/until.new /dev/shm/kiwi/until
}
sweep() {       # every key in the memory that neither the list keeps nor minutes hold: out. What is there counts, not what changed
    for f in /dev/shm/kiwi/*.jwk; do
        [ -e "$f" ] || continue
        x=${f##*/}; x=${x%.jwk}
        case $x in *.now|*.now.old) always=no ;; *) always "$x" && always=yes || always=no ;; esac
        [ "$always" = yes ] || [ -e "/dev/shm/kiwi/$x.min" ] || out "$x"
    done
}
fill() {        # the keys of the list in the memory, and out every one that is there without the list or minutes
    listed
    for f in machines/*.adv; do
        [ -e "$f" ] || continue
        n=${f#machines/}; n=${n%.adv}
        case $n in *.now|*.now.old) continue ;; esac
        if always "$n"; then into "$n"; fi
    done
    over; sweep
}
# An emergency key can also open a slot with a higher threshold. Report it on either side of the proof: that it answers, or for how many
# seconds it surely has not (since this memory began, where nothing is noted: what was before a start of the container is not known)
number() { local n; n=$(cat "$1" 2>/dev/null || true); case $n in ""|*[!0-9]*) n=0 ;; esac; echo "$n"; }
# (an older timer that took it out of the memory noted nothing: the first look that finds it closed is when it ended)
seen() { if [ "$(cat "/dev/shm/kiwi/$1.last" 2>/dev/null)" = open ]; then closed "$1"; fi; }
emergency() {
    for name in "$@"; do
        if answers "$name.now" || answers "$name.now.old"; then echo "emergency $name"; continue; fi
        seen "$name.now"
        s=$(number /dev/shm/kiwi/began) l=$(number "/dev/shm/kiwi/$name.now.last"); [ "$l" -le "$s" ] || s=$l
        echo "quiet $name $(( $(up) - s ))"
    done
}
[ -s /dev/shm/kiwi/began ] || up > /dev/shm/kiwi/began
case $cmd in
keys)
    for n in "$@"; do
        [ -s "machines/$n.adv" ] || echo "made $n"
        [ ! -s "machines/$n.old.adv" ] || echo "old $n"
        make "$n"; if always "$n"; then into "$n"; fi
        printf 'key %s %s %s\n' "$n" "$(thp "$n")" "$(tr -d '\n' < "machines/$n.adv")"
    done ;;
may|heard)  # NUMBER AT NAME[@UNTIL]...: the control node's list of whom it may always answer for. Never one with a lower number than it
    # has. `may` is the control node's own word (its answer, or over SSH): its time is when it was confirmed. `heard` came
    # from another Tang host: used, but the time of the last confirmation stays, so that a list sent again from there never
    # stretches its day (the outside review, 2.1)
    n=${1:-}; case $n in ""|*[!0-9]*) echo "a list without its number" >&2; exit 2 ;; esac; shift
    at=${1:-}; case $at in ""|*[!0-9]*) echo "a list without its time" >&2; exit 2 ;; esac; shift
    had=$(cat machines/may.n 2>/dev/null || true); [ -n "$had" ] || had=0
    if [ "$n" -lt "$had" ]; then echo "an older list ($n): it keeps $had" >&2; exit 3; fi
    for x in "$@"; do printf '%s\n' "$x"; done > machines/may.new
    if [ "$n" = "$had" ] && [ -e machines/may ] && cmp -s machines/may.new machines/may; then
        rm -f machines/may.new; [ "$cmd" = heard ] || touch machines/may
    else
        if [ "$cmd" = heard ]; then
            if [ -e machines/may ]; then touch -r machines/may machines/may.new; else touch -d "1970-01-02 00:00:00" machines/may.new; fi
        fi
        echo "$n" > machines/may.n.new; chown "$own" machines/may.new machines/may.n.new; sync
        mv -f machines/may.new machines/may; mv -f machines/may.n.new machines/may.n; sync
    fi
    timed "$cmd" "$at" "$@"; fill ;;
fill)   # every minute: after a start the memory is empty. By its own list only when nobody gave it the newest one (HOST_SCRIPT
        # takes the control node's answer and asks the other Tang hosts) for ALONE_S seconds, and only if that list was
        # confirmed within a day (a VPN group's times are not in it then: only the control node's word begins one). `fill hold`,
        # a public part: never by its own list
    [ ! -e /dev/shm/kiwi/may ] || listed
    over; sweep
    for f in /dev/shm/kiwi/*.now.last; do [ ! -e "$f" ] || { f=${f##*/}; seen "${f%.last}"; }; done
    if [ -e /dev/shm/kiwi/may ] || [ ! -e machines/may ] || [ "${1:-}" = hold ]; then exit 0; fi
    up=$(cut -d. -f1 /proc/uptime); [ -e /dev/shm/kiwi/since ] || echo "$up" > /dev/shm/kiwi/since
    [ $((up - $(cat /dev/shm/kiwi/since))) -ge ALONE_S ] || { echo "silent: it waits for the newest list"; exit 0; }
    # (its age by the clock: a clock that went back, a board without a battery, makes it younger than it is: never then)
    age=$(( $(date +%s) - $(stat -c %Y machines/may) ))
    [ "$age" -ge 0 ] || { echo "silent: its clock is before the time of its list"; exit 0; }
    [ "$age" -lt $((FRESH_M * 60)) ] || { echo "silent: nobody confirmed its list for a day"; exit 0; }
    fill; echo "by its own list: $(tr '\n' ' ' < /dev/shm/kiwi/may)" ;;
open|open:*)   # MINUTES NAME... (NAME.now: its emergency key): it answers for them until `close`, whatever the list says meanwhile,
        # and never longer than those minutes: their end is noted with them, so that a timer that was not made ends nothing late
    # Minutes given before that end later stay: a shorter `open` never cuts them (Unlock disk for an hour, then a planned
    # restart's 15 minutes). From then on they are a person's or a planned restart's, never a proof's (`lend`)
    m=${1:-}; case $m in ""|*[!0-9]*) echo "open: its minutes first" >&2; exit 2 ;; esac; shift
    end=$(( $(up) + m * 60 ))
    for n in "$@"; do
        # An update's minutes never shorten those a person gave, and end alone (close:): longer ones stay a person's, the end of
        # shorter ones is kept beside (NAME.had). Unlock disk pressed meanwhile takes the update's name off.
        o=/dev/shm/kiwi/$n most=0 theirs=
        if [ ! -e "$o.owner" ] && [ ! -e "$o.lent" ] && [ ! -e "$o.old.lent" ]; then
            for x in "$n" "$n.old"; do had=$(min_of "$x"); [ "$had" -le "$most" ] || most=$had; done
            [ "$most" = 0 ] || theirs=1
        fi
        for x in $(mine "$n"); do
            e=$end; had=$(min_of "$x"); [ "$had" -le "$e" ] || e=$had
            if [ "$cmd" = open ]; then rm -f "$o.owner" "/dev/shm/kiwi/$x.had"
            elif [ "$most" -lt "$end" ]; then
                [ -z "$theirs" ] || echo "$had" > "/dev/shm/kiwi/$x.had"
                echo "${cmd#open}" > "$o.owner"
            fi
            case $x in *.now|*.now.old) echo open > "/dev/shm/kiwi/${x%.old}.last" ;; esac
            echo "$e" > "/dev/shm/kiwi/$x.min"; rm -f "/dev/shm/kiwi/$x.lent"; into "$x"; echo "open $x"
        done
    done ;;
lend)   # MINUTES NAME...: it answers for them while a new binding is proven (unlock._rebind), and `unlend` ends that. One it
        # answers for already (its list, Unlock disk, a planned restart) is left as it is: the proof's end is never theirs
        # (the review of 26 Dec 2026: an apply's proof closed the minutes of an Unlock disk pressed before a restart)
    m=${1:-}; case $m in ""|*[!0-9]*) echo "lend: its minutes first" >&2; exit 2 ;; esac; shift
    end=$(( $(up) + m * 60 ))
    emergency "$@"
    for n in "$@"; do for x in $(mine "$n"); do
        if answers "$x"; then echo "answers $x"; continue; fi
        rm -f "/dev/shm/kiwi/${x%.old}.owner"
        echo "$end" > "/dev/shm/kiwi/$x.min"; : > "/dev/shm/kiwi/$x.lent"; into "$x"; echo "lent $x"
    done; done ;;
unlend) # NAME...: what `lend` opened, and nothing that was opened otherwise meanwhile
    emergency "$@"
    for n in "$@"; do for x in $(every "$n"); do
        [ -e "/dev/shm/kiwi/$x.lent" ] || continue
        rm -f "/dev/shm/kiwi/$x.min" "/dev/shm/kiwi/$x.lent"; if ! always "$x"; then out "$x"; fi
    done; done ;;
ends)   # NAME...: its timer on the machine: those of their minutes whose noted end has come (a longer `open` since keeps them;
        # `fill` ends those at their end)
    now=$(up)
    for n in "$@"; do for x in $(every "$n"); do
        [ -e "/dev/shm/kiwi/$x.min" ] || continue
        end=$(cat "/dev/shm/kiwi/$x.min" 2>/dev/null); case $end in ""|*[!0-9]*) end=0 ;; esac
        [ $((now + 5)) -ge "$end" ] || continue
        rm -f "/dev/shm/kiwi/$x.min" "/dev/shm/kiwi/$x.lent"; if ! always "$x"; then out "$x"; fi
    done; done ;;
close|close:*)  # NAME...: every key of theirs that the list does not keep
    ended=; now=$(up)
    for n in "$@"; do for x in $(every "$n"); do
        o=/dev/shm/kiwi/${x%.old}
        [ "$cmd" = close ] || [ "$(cat "$o.owner" 2>/dev/null)" = "${cmd#close}" ] || continue
        ended="$ended $o.owner"; had=0
        [ "$cmd" = close ] || had=$(cat "/dev/shm/kiwi/$x.had" 2>/dev/null || true)
        case $had in ""|*[!0-9]*) had=0 ;; esac
        rm -f "/dev/shm/kiwi/$x.had"
        if [ "$had" -gt "$now" ]; then echo "$had" > "/dev/shm/kiwi/$x.min"; continue; fi      # (a person's: until their end)
        rm -f "/dev/shm/kiwi/$x.min" "/dev/shm/kiwi/$x.lent"; if ! always "$x"; then out "$x"; fi
    done; done
    for o in $ended; do rm -f "$o"; done ;;
new)    # a new key; the one before answers as it did until `done`. One cut off on the way is finished by the next run: done
    # only when its new key is whole and another than the one before
    for n in "$@"; do
        if [ -s "machines/$n.old.adv" ] && [ -s "machines/$n.adv" ] && [ "$(thp "$n")" != "$(thp "$n.old")" ]; then continue; fi
        if [ -s "machines/$n.adv" ] || [ -s "machines/$n.old.adv" ]; then
            was=; min=; if answers "$n" || answers "$n.old"; then was=1; fi
            for x in "$n" "$n.old"; do if [ -z "$min" ] && [ -e "/dev/shm/kiwi/$x.min" ]; then min=$(cat "/dev/shm/kiwi/$x.min"); fi; done
            # (the key before, copied whole while its name still holds it; once its advertisement went, .old has it)
            if [ -s "machines/$n.adv" ]; then for e in jwk thp adv; do cp -p "machines/$n.$e" "machines/$n.old.$e"; done; sync; fi
            if [ -n "$was" ]; then into "$n.old"; fi; if [ -n "$min" ]; then echo "$min" > "/dev/shm/kiwi/$n.old.min"; fi
            t=$(thp "$n.old"); ln -sfn "/dev/shm/kiwi/$n.old.jwk" ".$t.to"; mv -f ".$t.to" ".$t.jwk"; out "$n"
            rm -f "machines/$n.adv"; make "$n"; if [ -n "$was" ]; then into "$n"; fi; if [ -n "$min" ]; then echo "$min" > "/dev/shm/kiwi/$n.min"; fi
        else make "$n"; if always "$n"; then into "$n"; fi; fi
    done; sync ;;
done)   # the key before goes, never one its name still holds (a rotation cut off before its new key: `new` again first)
    for n in "$@"; do if [ "$(thp "$n")" != "$(thp "$n.old")" ]; then forget "$n.old"; fi; done; sync ;;
gone) for n in "$@"; do for x in "$n" "$n.old" "$n.now" "$n.now.old"; do forget "$x"; done; done; sync ;;
said)   # for its machine's report: whom it answers for always, whom now, and its list's number. `said keys`: which keys it has, too, those that
    # it is silent for as well: the beginning of each one's thumbprint, and "." at the end, so that a list cut off is none
    now=; for f in /dev/shm/kiwi/*.jwk; do if [ -e "$f" ]; then f=${f##*/}; now="$now${f%.jwk},"; fi; done
    n=$(cat machines/may.n 2>/dev/null || true)
    if [ -e /dev/shm/kiwi/may ]; then said="always:$(tr '\n' ',' < /dev/shm/kiwi/may)"; else said=silent; fi
    said="$said now:$now n:${n:-0}"
    if [ "${1:-}" = keys ]; then
        said="$said keys:"
        for f in machines/*.adv; do
            [ -s "$f" ] || continue
            f=${f#machines/}; f=${f%.adv}; t=; read -r t < "machines/$f.thp" || [ -n "$t" ] || continue
            said="$said$f:$(printf %.16s "$t"),"
        done
        said="$said."
    fi
    echo "$said" ;;
whose) # THUMBPRINT...: the machines whose own keys these are (a boot system that asked and got no answer: it waits). Its emergency
    # key and an old one are left out: a boot system asks for every key it is bound to, and those are out after every Automatic start
    out=; for f in machines/*.thp; do
        case $f in *.now.thp|*.old.thp) continue ;; esac
        [ -e "$f" ] || continue
        t=$(cat "$f"); for x in "$@"; do [ "$x" != "$t" ] || { n=${f#machines/}; n=${n%.thp}; out="$out$n,"; }; done
    done
    echo "$out" ;;
*) echo "keys, may, heard, fill, open, lend, unlend, ends, close, new, done, gone, said or whose" >&2; exit 2 ;;
esac
'''.replace("ALONE_S", str(ALONE)).replace("FRESH_M", str(FRESH)).replace("TICK_S", str(TICK)).replace("DAY_S", str(DAY))

# on the Tang server's machine, as root
HOST_SCRIPT = r'''#!/bin/sh
# kiwi-server: which machines this machine's Tang servers answer for (docs/design/unlock.md; tangkeys.py). Never set -x.
#   kiwi-tang-keys RUNTIME CONTAINER MINUTES COMMAND ARG...   the control node, over SSH
#   kiwi-tang-keys timer                                      every minute: after a start the memory is empty
#   kiwi-tang-keys take FILE                                  the lists in the control node's answer (the machine agent)
# The lists of the other Tang hosts of its site in that answer it keeps (PEER_FILE) and serves them read-only (kiwi-tang-lists.socket):
# a Tang host that starts while the control node is away asks them for its own (`timer`). No trust is needed on that way: each
# list is signed with the machine's own key, and a lower number than it has is refused.
set -eu
agent=${KIWI_AGENT_DIR:-/etc/kiwi-server/agent}
keys() {    # RUNTIME CONTAINER COMMAND ARG...
    rt=$1 c=$2; shift 2
    "$rt" exec -i "$c" sh -s -- "$@" <<'KIWI_TANG_KEYS'
KIWI_SCRIPT_HERE
KIWI_TANG_KEYS
}
KIWI_HMAC_HERE
mac() { kiwi_hmac "$agent/key" 2>/dev/null; }
# FILE: the lines "tang MACHINE CONTAINER NUMBER NAMES SIGNATURE" for this machine's Tang servers (NAMES: a,b or -), signed by the
# control node with this machine's key as it signs its pieces. SCRIPT's `may` refuses a lower number than it has. FILE peer:
# from the other Tang hosts, which confirms nothing (SCRIPT's `heard`). While a VPN group's time runs there is a second line for the
# same list, "tang-until MACHINE CONTAINER NUMBER NAMES AT SIGNATURE", with a,b@UNTIL: it counts instead of the first one. A script
# from before knows only the first kind, and a control node from before sends only that (docs/design/unlock.md)
take() {
    word=may; [ "${2:-}" != peer ] || word=heard; full=
    take_kind tang-until "$1" && take_kind tang "$1"
}
take_kind() {   # KIND FILE
    me=$(sed -n 's/^NAME=//p' "$agent/conf" 2>/dev/null | tr -d "\"'" | head -n 1)
    [ -n "$me" ] && [ -s "$agent/key" ] || { echo "no machine agent here" >&2; return 1; }
    while read -r kind host c n names s more rest; do
        [ "$kind" = "$1" ] && [ "$host" = "$me" ] && [ -n "$s" ] && [ -z "$rest" ] || continue
        at=
        if [ "$kind" = tang-until ]; then
            at=$s s=$more; case $at in ""|*[!0-9]*) continue ;; esac; [ -n "$s" ] || continue
        elif [ -n "$more" ]; then continue; fi
        case " $containers " in *" $c "*) ;; *) continue ;; esac
        [ "$word" = may ] || case " ${public:-} " in *" $c "*) continue ;; esac     # (a public part: the control node's own word only)
        case $n in ""|*[!0-9]*) continue ;; esac
        case $names in ""|*[!a-z0-9.,@-]*) continue ;; esac
        case "$at,$names" in ,*@*) continue ;; esac
        case ",$names," in *,-[!,]*|*,.*|*,,*|*,@*) continue ;; esac
        if [ "$(printf '%s\n%s\n%s\n%s\n%s' "$kind" "$host" "$c" "$n" "$names${at:+
$at}" | mac)" != "$s" ]; then
            echo "$c: a list that the control node did not sign: left" >&2; continue
        fi
        if [ -n "$at" ]; then full="$full $c/$n"        # (this list, or a newer one, came with its times: not the same again without)
        else for x in $full; do if [ "${x%/*}" = "$c" ] && [ "${x##*/}" -ge "$n" ]; then continue 2; fi; done; fi
        [ "$names" != - ] || names=
        # shellcheck disable=SC2046
        keys "$run" "$c" "$word" "$n" "${at:-0}" $(printf '%s' "$names" | tr , ' ') >/dev/null || true
    done < "$2"
}
keep() {        # FILE: the other Tang hosts' lines of the control node's answer, to serve them
    me=$(sed -n 's/^NAME=//p' "$agent/conf" 2>/dev/null | tr -d "\"'" | head -n 1)
    f=PEER_FILE; mkdir -p "${f%/*}"; chmod 0755 "${f%/*}"
    grep -E '^tang(-until)? ' "$1" 2>/dev/null | awk -v me="$me" '$2 != me' | head -n 200 > "PEER_FILE.new" || true
    chmod 0644 "PEER_FILE.new"; mv -f "PEER_FILE.new" "PEER_FILE"
}
ask_peers() {   # what the other Tang hosts of this site hold for this one
    [ -n "${peers:-}" ] || return 0
    f=$(mktemp); for p in $peers; do
        timeout 5 bash -c 'exec 3<>"/dev/tcp/$0/$1" && head -c 65536 <&3' "$p" PEER_PORT >> "$f" 2>/dev/null || true
    done
    take "$f" peer 2>&1 | sed 's/^/from the other Tang hosts: /' || true; rm -f "$f"
}
case ${1:-} in
timer)
    . CONF_FILE; asked=
    for c in $containers; do
        case " ${public:-} " in *" $c "*) keys "$run" "$c" fill hold >/dev/null 2>&1 || true; continue ;; esac
        said=$(keys "$run" "$c" fill 2>&1) || true
        case $said in
            "silent: it waits for the newest list"*)
                if [ -z "$asked" ]; then asked=1; ask_peers; said=$(keys "$run" "$c" fill 2>&1) || true; fi ;;
        esac
        [ -z "$said" ] || printf '%s\n' "$said" | sed "s/^/$c: /"
    done
    exit 0 ;;
take)
    . CONF_FILE; take "$2"; keep "$2"; exit 0 ;;
esac
run=$1 name=$2 min=$3 cmd=$4; shift 4
case $cmd in open|open:*|lend) ;; *) keys "$run" "$name" "$cmd" "$@"; exit $? ;; esac
[ "$min" != 0 ] || { echo "$cmd: for how many minutes?" >&2; exit 2; }
# each with a timer of its own here before it is opened, so that its minutes end also when nobody is left to end them (and
# SCRIPT's `fill` ends them at their noted end when even that timer did not run). Without one: not opened. The timer ends
# what has come to its noted end, not what a longer `open` gave since; a proof's (`lend`) has a timer of its own (lent-: no
# Tang server's container begins so, they are kn- and km-)
for n in $(for x in "$@"; do echo "${x%.now}"; done | sort -u); do
    if [ "$cmd" = lend ]; then u="kiwi-tang-lent-$name-$n" end=unlend; else u="kiwi-tang-$name-$n" end=ends; fi
    systemctl stop "$u.timer" "$u.service" 2>/dev/null || true; systemctl reset-failed "$u.timer" "$u.service" 2>/dev/null || true
    if ! systemd-run --quiet --collect --on-active="${min}m" --unit="$u" SELF_PATH "$run" "$name" 0 "$end" "$n"; then
        echo "$n: no timer to end its minutes here, so it is not opened" >&2; exit 1
    fi
done
keys "$run" "$name" "$cmd" "$min" "$@"
'''.replace("KIWI_HMAC_HERE", unitsh.HMAC.strip("\n")).replace("KIWI_SCRIPT_HERE", SCRIPT.rstrip("\n")).replace("SELF_PATH", PATH).replace("CONF_FILE", CONF) \
    .replace("PEER_FILE", PEER_FILE).replace("PEER_PORT", str(PEER_PORT))

# stdin: HOST_SCRIPT. $1: the other Tang hosts of its site (their addresses), $2: the runtime, $3: the containers of its public parts,
# then its Tang servers' containers, those too
INSTALL = "set -eu\n" + unitsh.PRELUDE + r'''
install -d /usr/local/sbin /etc/kiwi-server; kiwi_put SELF_PATH 0755; wrote=$kiwi_wrote
peers=$1 run=$2 public=$3; shift 3
printf 'run=%s\ncontainers="%s"\npeers="%s"\npublic="%s"\n' "$run" "$*" "$peers" "$public" | kiwi_put CONF_FILE 0644
# the lists it holds for the other Tang hosts of its site, for them alone and read only
if [ -n "$peers" ]; then
    allow=$(for p in $peers; do printf 'IPAddressAllow=%s\n' "$p"; done)
    printf '[Unit]\nDescription=kiwi-server: the lists of the Tang servers of this site, for its other Tang hosts (read only)\n\n[Socket]\nListenStream=PEER_PORT\nAccept=yes\nMaxConnections=8\nIPAddressDeny=any\n%s\n\n[Install]\nWantedBy=sockets.target\n' "$allow" \
        | kiwi_unit kiwi-tang-lists.socket; lists=$kiwi_wrote
    printf '[Unit]\nDescription=kiwi-server: the lists of the Tang servers of this site, for its other Tang hosts (read only)\n\n[Service]\nExecStart=/usr/bin/head -c 65536 PEER_FILE\nStandardInput=socket\nStandardOutput=socket\nStandardError=null\nDynamicUser=yes\nRuntimeMaxSec=10\n' \
        | kiwi_unit kiwi-tang-lists@.service
    kiwi_reload; kiwi_enable --now kiwi-tang-lists.socket; [ -z "$lists" ] || systemctl restart kiwi-tang-lists.socket
elif [ -e /etc/systemd/system/kiwi-tang-lists.socket ]; then
    systemctl disable --now -q kiwi-tang-lists.socket 2>/dev/null || true
    rm -f /etc/systemd/system/kiwi-tang-lists.socket /etc/systemd/system/kiwi-tang-lists@.service; kiwi_changed=1
fi
printf '[Unit]\nDescription=kiwi-server: whom the Tang servers here answer for, after a start\n\n[Service]\nType=oneshot\nExecStart=SELF_PATH timer\n' | kiwi_unit kiwi-tang-keys.service
printf '[Unit]\nDescription=kiwi-server: whom the Tang servers here answer for, looked at every minute\n\n[Timer]\nOnBootSec=20s\nOnUnitActiveSec=60s\nAccuracySec=5s\n\n[Install]\nWantedBy=timers.target\n' | kiwi_unit kiwi-tang-keys.timer
wrote=$wrote$kiwi_wrote; kiwi_reload; kiwi_enable --now kiwi-tang-keys.timer; kiwi_timer kiwi-tang-keys.timer "$wrote"
'''.replace("SELF_PATH", PATH).replace("CONF_FILE", CONF).replace("PEER_FILE", PEER_FILE).replace("PEER_PORT", str(PEER_PORT))

_LOCK, _HEARD, _TTL = threading.RLock(), {}, 120
_NAME = re.compile(r"[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.now)?\Z")
_LISTED = re.compile(r"[a-z0-9]([a-z0-9-]*[a-z0-9])?(@\d{1,12})?\Z")      # (in a list: with the end of its VPN group's time)


def _runtime(server):
    return server.role_settings.get("runtime") or "podman"


def install(server, tgt, run=remote.run, servers=None):
    """The script and its timer on a machine that runs Tang servers (with its apply); with the other Tang hosts of its site
    (`servers`: unlock.ring_servers()), the way they ask it for their lists."""
    from . import away, rings
    names = [rings.container(server, r) for r in ((server.module_settings.get("tang") or {}).get("rings") or {})]
    if names:
        public = [rings.container(server, away.part(r)) for r in away.of(server)]
        args = [" ".join(a for a, _n in peers(server, servers)), _runtime(server), " ".join(public)] + names + public
        run(tgt, "set -- %s\n%s" % (" ".join(shlex.quote(a) for a in args), INSTALL), HOST_SCRIPT.encode())


def peers(server, servers):
    """[(LAN address, machine)] of the other machines with Tang servers at its site, in its LAN: they hold its lists, it holds
    theirs (docs/design/unlock.md)."""
    from . import unlock
    mine = unlock._lan(server) if hasattr(server, "cfg") else None
    if not mine:
        return []
    out = {}
    for s, _p in (servers or {}).values():
        if not hasattr(s, "cfg") or s.name == server.name:
            continue
        theirs = unlock._lan(s)
        if theirs and theirs.ip in mine.network and unlock._site(s) == unlock._site(server):
            out[str(theirs.ip)] = s.name
    return sorted(out.items())


def ask(server, ring, command, names, minutes=0, number=None):
    """SCRIPT's answer on one Tang server; KiwiError when it cannot be asked. `number`: the list's, for `may`, which takes the time now too."""
    from . import rings
    names = sorted(names)
    bad = [n for n in names if not (_NAME if number is None else _LISTED).match(n)]
    if bad:
        raise KiwiError("%r is not a machine's name" % bad[0])
    argv = [_runtime(server), rings.container(server, ring), str(int(minutes)), command] + \
        ([str(int(number)), str(int(time.time()))] if number is not None else []) + names
    # (the script of now, not the one that lies there from its last apply; that one ends the minutes, so they need it there)
    script = "exec sh -s -- %s" % " ".join(shlex.quote(a) for a in argv)
    if any("@" in n for n in names):
        # ...and a VPN group's time ends by that one's look of every minute: one from before (its machine was not applied since) would
        # never end it, so those names stay out until it is there
        script = "set -- %s; grep -qs '^timed()' %s || for x do shift; case $x in *@*) ;; *) set -- \"$@\" \"$x\" ;; esac; done; exec sh -s -- \"$@\"" % (
            " ".join(shlex.quote(a) for a in argv), PATH)
    if minutes:
        script = "[ -x %s ] || { echo 'its Tang servers are not set up yet: Apply' >&2; exit 1; }; %s" % (PATH, script)
    return remote.run(remote.reach(server), script, HOST_SCRIPT.encode()).decode(errors="replace")


# ---- the advertisements -----------------------------------------------------------------------
def _known(fleet):
    return unlock_json(fleet, ADVS)


def _thumbs(adv):
    """The thumbprints (RFC 7638, as `jose jwk thp`) of the exchange keys in an advertisement, as far as SCRIPT's `said keys` gives them."""
    from . import unlock
    out = set()
    for crv, x, y in (k.split(":") for k in unlock._exchange(adv)):
        jwk = json.dumps({"crv": crv, "kty": "EC", "x": x, "y": y}, sort_keys=True, separators=(",", ":"))
        out.add(base64.urlsafe_b64encode(hashlib.sha256(jwk.encode()).digest()).decode()[:16])
    return out


def heard(fleet):
    """(what each Tang server advertised last, from when on a machine's report says something about it: one that came less than two minutes
    after the last word may be from before a new key), for `missing`."""
    try:
        return _known(fleet), os.path.getmtime(fleet.resolve_path(ADVS)) + 120
    except OSError:
        return {}, 0


def missing(last, server, ring, names, said):
    """Has this Tang server lost one of these keys (a machine's, and its emergency key where its disk is bound with one)? `said`: its word in its
    machine's report (facts.py): "keys", {name: a thumbprint's beginning} of all it has. Without them it did not say. `last`: heard(). A
    rotation keeps the key before beside the new one, and one that was never heard is not known to be lost."""
    known, since, keys = last[0].get("%s/%s" % (server, ring)) or {}, last[1], said.get("keys")
    return keys is not None and said.get("at", 0) >= since and any(
        had and had.isdisjoint((keys.get(n), keys.get(n + OLD))) for n in names for had in [_thumbs(known.get(n) or "")])


def advs(fleet, server, ring, names, fresh=False):
    """{name: its advertisement} from that Tang server, which makes the keys that are not there yet. Heard before and the Tang
    server away now: as heard. A rotation needs a fresh answer for every key."""
    where, now, out = "%s/%s" % (server.name, ring), time.monotonic(), {}
    with _LOCK:
        for n in names:
            at, adv = _HEARD.get((where, n)) or (None, "")
            if not fresh and at is not None and now - at < _TTL:
                out[n] = adv
    left = [n for n in names if n not in out]
    if not left:
        return out
    # a machine of this name was removed while this Tang server was away: its keys go first, never to a new one of the name
    still = sorted({n.split(".")[0] for n in left} & set(_gone(fleet).get(where) or []))
    if still:
        ask(server, ring, "gone", still)
        _gone_done(fleet, where, still)
    try:
        said = ask(server, ring, "keys", left)
    except KiwiError:
        if fresh:
            raise
        kept = _known(fleet).get(where) or {}
        if all(kept.get(n) for n in left):
            return dict(out, **{n: kept[n] for n in left})
        raise
    got, made, turning = {}, set(), set()
    for line in said.splitlines():
        p = line.split(None, 3)
        if len(p) == 2 and p[0] in ("made", "old") and "." not in p[1]:
            (made if p[0] == "made" else turning).add(p[1])
        if len(p) == 4 and p[0] == "key" and p[1] in left:
            try:
                json.loads(p[3])
            except ValueError:
                continue
            got[p[1]] = p[3]
    if set(left) - set(got):
        raise KiwiError("%s: its Tang server gave no key for %s" % (server.name, ", ".join(sorted(set(left) - set(got)))))
    with _LOCK:
        for n, adv in got.items():
            _HEARD[(where, n)] = (now, adv)
        known = _known(fleet)
        if any((known.get(where) or {}).get(n) != adv for n, adv in got.items()):
            # (it had one for them, and made another just now, or has another one and none of a rotation beside it: installed anew without
            # its keys, or with those of an older backup. What is bound to it opens no more)
            had = {n: _thumbs(adv) for n, adv in (known.get(where) or {}).items() if n in got and "." not in n}
            _lost(fleet, server.name, ring, [n for n, k in had.items() if n in made and known[where][n] != got[n]
                                             or n not in turning and k and k.isdisjoint(_thumbs(got[n]))])
            known[where] = dict(known.get(where) or {}, **got)
            util.write_text(fleet.resolve_path(ADVS), json.dumps(known, indent=1, sort_keys=True) + "\n", 0o600)
    return dict(out, **got)


def _lost(fleet, server, ring, names):
    """That Tang server no longer has the keys these machines' disks are bound to: noted until they are bound anew (applied_now). Not one
    that is bound to it on another machine, where it ran meanwhile."""
    known, new = unlock_json(fleet, APPLIED), {}
    for n in names:
        b = known.get(n)
        if isinstance(b, dict) and ring in binding(b)["rings"] and (b.get("on") or {}).get(ring, server) == server:
            new[n] = dict(b, on=dict(b.get("on") or {}, **{ring: ""}), lost=int(time.time()))
    if new:
        util.write_text(fleet.resolve_path(APPLIED), json.dumps(dict(known, **new), indent=1, sort_keys=True) + "\n", 0o600)
        util.warn("%s: its Tang server %s had lost the keys of %s and made new ones. %s to be bound anew"
                  % (server, ring, ", ".join(sorted(new)), "Its disk has" if len(new) == 1 else "Their disks have"))


def lost(fleet, name):
    """Since when a Tang server that its disk is bound to has no longer the key for it (seconds), or 0."""
    return bound_to(fleet).get(name, {}).get("lost") or 0


def forget_heard(server=None):
    with _LOCK:
        for k in [k for k in _HEARD if server is None or k[0].startswith(server.name + "/")]:
            del _HEARD[k]


def renewed(fleet):
    """The PCs with a new key whose disk is still bound to the one before (rotate.pc_tang), by name."""
    return sorted(unlock_json(fleet, RENEWED))


def note_renewed(fleet, name, expected=True, bound=None):
    with _LOCK:
        known = unlock_json(fleet, RENEWED)
        if expected:
            known[name] = expected
        elif name in known:
            del known[name]
        elif not bound:
            return
        # Save the confirmed binding before lifting the rotation marker.
        if bound:
            applied_now(fleet, name, bound, rotated=True)
        else:
            applied_now(fleet, name, None)
        util.write_text(fleet.resolve_path(RENEWED), json.dumps(known, indent=1, sort_keys=True) + "\n", 0o600)


def _gone(fleet):
    return unlock_json(fleet, GONE)


def _gone_done(fleet, where, names):
    with _LOCK:
        known = _gone(fleet)
        left = sorted(set(known.get(where) or []) - set(names))
        if left:
            known[where] = left
        else:
            known.pop(where, None)
        util.write_text(fleet.resolve_path(GONE), json.dumps(known, indent=1, sort_keys=True) + "\n", 0o600)


def forget_machine(fleet, servers, name):
    """A machine or PC that leaves the network: every key of its own on every Tang server goes (SCRIPT's `gone`), so that a
    machine stolen and removed never opens again, and a new one of its name gets keys of its own. A Tang server that is away
    is noted (GONE) and loses them before it makes a key for that name again (advs), or with the next `settle`.
    {(Tang server, its machine): why it was not reached}."""
    from . import away
    applied_now(fleet, name, None)
    note_renewed(fleet, name, False)
    every = servers_of(servers) + [(r, s) for r, (s, _p) in away.parts(servers).items()]
    with _LOCK:
        known = _gone(fleet)
        for r, s in every + sorted(away.resting(fleet, servers).items(), key=lambda x: x[0]):       # (a public part that is off is told when it is on again)
            if s.name != name:
                where = "%s/%s" % (s.name, r)
                known[where] = sorted(set(known.get(where) or []) | {name})
        util.write_text(fleet.resolve_path(GONE), json.dumps(known, indent=1, sort_keys=True) + "\n", 0o600)
    forget_advs(fleet, [name])
    return _each([(r, s) for r, s in every if s.name != name], lambda r, s: _gone_on(fleet, s, r))


def forget_advs(fleet, names, at=""):
    """Their advertisements as heard: never handed to a new one of the name. `at`: from the Tang servers whose names end so only."""
    with _LOCK:
        for k in [k for k in _HEARD if k[1].split(".")[0] in names and k[0].endswith(at)]:
            del _HEARD[k]
        heard = _known(fleet)
        left = {w: {n: a for n, a in v.items() if n.split(".")[0] not in names or not w.endswith(at)} for w, v in heard.items()}
        if left != heard:
            util.write_text(fleet.resolve_path(ADVS), json.dumps(left, indent=1, sort_keys=True) + "\n", 0o600)


def _gone_on(fleet, server, ring):
    where = "%s/%s" % (server.name, ring)
    names = list(_gone(fleet).get(where) or [])
    if names:
        ask(server, ring, "gone", names)
        _gone_done(fleet, where, names)


# ---- who may be answered -----------------------------------------------------------------------
def mode(unlock, defaults=None, group=None):
    """At boot as it is set: a machine's (or PC's) own `unlock` block, then its VPN groups' (`group`: group_mode), then the network's."""
    for block in (unlock, {"at_boot": group}, (defaults or {}).get("unlock")):
        got = (block or {}).get("at_boot") if isinstance(block, dict) else None
        if got in MODES:
            return got
    return MODES[0]


def paused(fleet):
    return bool(((getattr(fleet, "defaults", None) or {}).get("unlock") or {}).get("paused"))


def acts(fleet, unlock, groups=()):
    """At boot as it holds now: Pause automatic unlock makes Automatic act as Planned restarts. `groups`: a PC's VPN groups."""
    got = mode(unlock, getattr(fleet, "defaults", None), group_mode(fleet, groups))
    return "planned" if got == "automatic" and paused(fleet) else got


# ---- a VPN group's computers (backlog 460): its At boot, and its hours of Automatic ------------------------------------------
# The setting is the network's data, `defaults.unlock.groups: {NAME: automatic|planned|on-demand}`. The time a person gave is what the
# network remembers (fleetstate.py, `unlock_groups`), beside the minutes of Unlock disk: written at once also while a job has the
# fleet file. PCs and laptops only (`clients:`), never a machine
TIMES = "unlock_groups"             # {GROUP: {"until": seconds since 1970 (0: until switched off), "hours": N, "by": who}}
HOURS = (1, 4, 8, 24)               # what the page and Kiwi Server offer; 1 to 24 are taken


def group_modes(fleet):
    """{VPN group: its At boot}, for those that have one."""
    got = ((getattr(fleet, "defaults", None) or {}).get("unlock") or {}).get("groups")
    return {str(g): v for g, v in got.items() if v in MODES} if isinstance(got, dict) else {}


def group_mode(fleet, groups):
    """At boot that a PC has from its VPN groups; several with one: the strictest. None: from none of them. `groups` None (computers()
    does not know them): the strictest that it could have, of every group's and the network's."""
    known = group_modes(fleet) if groups is None or groups else {}
    if groups is None:
        return max(list(known.values()) + [mode({}, getattr(fleet, "defaults", None))], key=MODES.index) if known else None
    return max((known[g] for g in groups if g in known), key=MODES.index, default=None)


def group_times(fleet, now=None):
    """{VPN group: {until, hours, by}} of those that are Automatic for a time now."""
    return times_of(fleet, TIMES, now)


def times_of(fleet, kind, now=None):
    """{NAME: {until, hours, by}} of those whose time runs now, by their note in the network's state (`kind`: TIMES, or away.TIMES). One with
    more left than it was given is none: the clock went back."""
    from . import fleetstate
    now, out = time.time() if now is None else now, {}
    folder = getattr(fleet, "dir", None)
    got = fleetstate.read(folder).get(kind) if folder else None
    for g, e in (got.items() if isinstance(got, dict) else ()):
        if not isinstance(e, dict) or any(isinstance(e.get(k), bool) or not isinstance(e.get(k), int) for k in ("until", "hours")):
            continue
        if e["until"] == e["hours"] == 0 or 1 <= e["hours"] <= 24 and now < e["until"] <= now + e["hours"] * 3600 + 120:
            out[str(g)] = {"until": e["until"], "hours": e["hours"], "by": str(e.get("by") or "")}
    return out


def ends_last(times, groups):
    """The time that counts for a PC: of its groups' the one that ends last (0, until switched off, after all). None: none runs."""
    ends = [times[g]["until"] for g in groups if g in times]
    return (0 if 0 in ends else max(ends)) if ends else None


def set_group_time(fleet, group, hours, by, now=None):
    """This VPN group Automatic for so many hours from now (0: until switched off), on the full minute. Its entry."""
    return set_time(fleet, TIMES, group, hours, by, now)


def set_time(fleet, kind, name, hours, by, now=None):
    from . import fleetstate
    now = time.time() if now is None else now
    if isinstance(hours, bool) or not isinstance(hours, int) or not 0 <= hours <= 24:
        raise KiwiError("How long: 1 to 24 hours, or until it is switched off")
    entry = {"until": -(-(int(now) + hours * 3600) // 60) * 60 if hours else 0, "hours": hours, "by": str(by or "")}

    def do(state):
        old = state.get(kind)
        state[kind] = {g: e for g, e in (old.items() if isinstance(old, dict) else ()) if isinstance(e, dict) and
                       (e.get("until") == 0 or isinstance(e.get("until"), int) and e["until"] > now)}       # (those that are over go)
        state[kind][name] = entry
    fleetstate.change(fleet.dir, do)
    return entry


def stop_group_time(fleet, group):
    """...and no longer. False: it had none."""
    return stop_time(fleet, TIMES, group)


def stop_time(fleet, kind, name):
    from . import fleetstate
    was = []

    def do(state):
        if isinstance(state.get(kind), dict) and name in state[kind]:
            was.append(state[kind].pop(name))
            if not state[kind]:
                state.pop(kind)
    fleetstate.change(fleet.dir, do)
    return bool(was)


def vpn_groups(fleet):
    """The VPN's groups, whoever loaded the fleet: a file that names none has the vpn-server app's own, also where its apps' settings were
    not filled in (every list is made from a fleet loaded anew: the reviews of 29 Dec 2026). KiwiError when they cannot be read."""
    from kiwimodules import modules
    masters = fleet.masters() if hasattr(fleet, "masters") else []
    if not masters:
        return {}
    raw = (masters[0].role_settings_raw or {}).get("vpn-server") or {}
    got = ((getattr(masters[0], "module_settings", None) or {}).get("vpn-server") or {}).get("groups")
    if got is None and isinstance(raw, dict):
        got = raw.get("groups")
        if got is None:
            got = next(s.default for s in modules.discover().get("vpn-server").settings if s.key == "groups")
    if not isinstance(got, dict):
        raise KiwiError("the VPN groups cannot be read: vpn-server.groups of %s" % masters[0].name)
    return got


def clients(fleet):
    """{PC: its block} of `clients:`, by the name as text (YAML reads 123 as a number)."""
    got = (getattr(fleet, "raw", None) or {}).get("clients")
    return {str(n): b if isinstance(b, dict) else {} for n, b in (got.items() if isinstance(got, dict) else ()) if str(n) not in fleet.hosts}


def computers(fleet):
    """{PC: its VPN groups}, the first one first, of every PC and laptop with Kiwi Agent (`clients:`). None instead of them: not known,
    its VPN address cannot be read and no setting names a group for it (`allowed` does not take it for one in no group)."""
    from . import access
    names = list(clients(fleet))
    groups = vpn_groups(fleet) if names else {}
    if not groups:
        return {n: [] for n in names}
    named, out = {str(n): g for n, g in fleet.member_of().items()}, {}
    for n in names:
        try:
            its = named[n] if isinstance(named.get(n), list) else access.its_groups(groups, {}, n, fleet.device_ips([n])[n])[0]
        except KiwiError:
            out[n] = None
            continue
        out[n] = [str(g) for g in its if str(g) in groups and g != access.JOIN_GROUP]
    return out


def blocks(fleet, every=False):
    """{name: its `unlock` settings} of every machine and every PC whose settings name Tang servers. `every`: the others too."""
    out = {h.name: h.cfg.get("unlock") or {} for h in fleet.hosts.values()}
    for n, b in clients(fleet).items():
        u = b.get("unlock", {})
        if isinstance(u, dict):
            out[n] = config.disk_unlock(u)
    return {n: u for n, u in out.items() if every or u.get("rings")}


def binding(unlock):
    """{rings, threshold} of an `unlock` block: the binding it names."""
    unlock = config.disk_unlock(unlock or {})
    rings = [str(r) for r in unlock.get("rings") or []]
    return {"rings": rings, "threshold": int(unlock.get("threshold") or 1) if rings else 0}


def _bound_to(got):
    """binding(), and the machine that ran each of its Tang servers then, as far as it is known."""
    on = got.get("on") if isinstance(got.get("on"), dict) else {}
    made = binding(got)
    on = {r: str(on[r]) for r in made["rings"] if r in on}
    if "" in on.values() and isinstance(got.get("lost"), int):
        made["lost"] = got["lost"]
    return dict(made, on=on) if on else made


def bound_to(fleet):
    """{machine: applied's binding, with "on": {Tang server: the machine that ran it then}}, for who asks which machine still opens it."""
    return {n: dict({"on": {}}, **_bound_to(b)) for n, b in unlock_json(fleet, APPLIED).items() if isinstance(b, dict)}


def applied(fleet):
    """{machine: the binding its disk got last}, for those that have one on record (`keep_applied`, `applied_now`)."""
    return {n: binding(b) for n, b in unlock_json(fleet, APPLIED).items() if isinstance(b, dict)}


def named_on(fleet, unlock):
    """The binding that these settings name, with the machine that runs each of its Tang servers now."""
    from . import rings
    now, got = rings.holders(fleet), binding(unlock)
    return _bound_to(dict(got, on={r: now[r] for r in got["rings"] if r in now}))


def keep_applied(fleet):
    """Before its settings change: each machine with no binding on record is bound to what its settings name now, on the machines that run
    those Tang servers now. Its disk stays bound so until it is bound anew, and its Tang servers answer for it meanwhile (the next restart
    opens it). A PC's binding is recorded only on confirmation by its agent (Control.pc_bind_tick)."""
    with _LOCK:
        known = unlock_json(fleet, APPLIED)
        more = {}
        for h in fleet.hosts.values():
            got, was = named_on(fleet, h.cfg.get("unlock")), known.get(h.name)
            if not got["rings"] or was is not None and not (isinstance(was, dict) and binding(was) == binding(got)):
                continue
            new = got if was is None else _bound_to(dict(was, on=dict(got.get("on") or {}, **(was.get("on") or {}))))
            if new != was:
                more[h.name] = new
        if more:
            known.update(more)
            util.write_text(fleet.resolve_path(APPLIED), json.dumps(known, indent=1, sort_keys=True) + "\n", 0o600)


def gave_up(fleet, name):
    """This machine was applied: no disk opens any more with a Tang server that it does not run now, whatever is on record."""
    from . import rings
    now = rings.holders(fleet)
    with _LOCK:
        known, new = unlock_json(fleet, APPLIED), {}
        for n, b in known.items():
            on = b.get("on") if isinstance(b, dict) else None
            if isinstance(on, dict) and any(m == name and now.get(r) != name for r, m in on.items()):
                new[n] = dict(b, on={r: "" if m == name and now.get(r) != name else m for r, m in on.items()})
        if new:
            util.write_text(fleet.resolve_path(APPLIED), json.dumps(dict(known, **new), indent=1, sort_keys=True) + "\n", 0o600)


def applied_now(fleet, name, got, *, rotated=False):
    """Its disk is bound to `got` ({rings, threshold}, and "on" where it is known: named_on) now: a bind that worked. None: to no Tang
    server, or it left."""
    with _LOCK:
        known = unlock_json(fleet, APPLIED)
        if got and got.get("rings"):
            if not rotated and name in renewed(fleet):       # A PC rotation may have begun since the policy check.
                return
            new = _bound_to(got)
            if known.get(name) == new:
                return
            known[name] = new
        elif known.pop(name, None) is None:
            return
        util.write_text(fleet.resolve_path(APPLIED), json.dumps(known, indent=1, sort_keys=True) + "\n", 0o600)


def _named(fleet):
    """{name: (its `unlock` settings, [the Tang servers they name, and those its disk is still bound to])}."""
    out, kept = {}, applied(fleet)
    for name in renewed(fleet):       # A copied disk never keeps an earlier Tang server answering for it.
        kept.pop(name, None)
    for n, u in blocks(fleet, every=True).items():
        rings = [str(r) for r in u.get("rings") or []]
        rings += [r for r in (kept.get(n) or {}).get("rings") or [] if r not in rings]
        if rings:
            out[n] = (u, rings)
    return out


def bound(fleet, ring):
    """The machines and PCs bound to this Tang server: by their settings, or by their disk until it is bound anew."""
    return sorted(n for n, (_u, rings) in _named(fleet).items() if ring in rings)


def allowed(fleet, ring, stopped=False, now=None):
    """Those it may always answer for, as its list has them: NAME, or NAME@UNTIL for a PC whose VPN group a person made Automatic until
    then (0: until switched off), whatever its own At boot and the pause say. `stopped`: a person switched this Tang server off: nobody.
    One whose settings no longer name it stays while its disk is bound to it: a restart between Save and the next bind opens it as
    before. KiwiError when the VPN groups count and cannot be read: a list made without them would open whom it must not."""
    if stopped:
        return []
    times, out = group_times(fleet, now), []
    its = computers(fleet) if times or group_modes(fleet) else {}       # (None in it: a PC whose groups are not known)
    for n, (u, rings) in sorted(_named(fleet).items()):
        if ring not in rings:
            continue
        groups = its.get(n, [])
        until = ends_last(times, groups or [])
        if acts(fleet, u, groups) == "automatic":
            out.append(n)
        elif until is not None:
            out.append("%s@%d" % (n, until))
    return out


def servers_of(servers, only=None):
    """[(ring, its machine)] of the network's Tang servers, without the controller's own. `only`: these rings."""
    from . import unlock
    return [(r, s) for r, (s, _p) in sorted(servers.items()) if not isinstance(s, unlock.OperatorRing) and (only is None or r in only)]


def _each(work, call):
    """call(ring, its machine) for each, together: one that is away holds no other one up. {(ring, machine): why it failed}."""
    from concurrent.futures import ThreadPoolExecutor
    failed = {}

    def one(x):
        try:
            call(*x)
        except (KiwiError, OSError) as e:
            failed[(x[0], x[1].name)] = str(e).splitlines()[-1][:200]
    if work:
        with ThreadPoolExecutor(max_workers=min(8, len(work))) as pool:
            list(pool.map(one, work))
    return failed


# ---- the lists, numbered and signed -------------------------------------------------------------
def numbered(fleet, server, ring, names, had=0):
    """The number of this list for that Tang server: the same while the list stays, a higher one when it changes, and always
    above `had`, the number that Tang server says it has (a control node restored from a backup counts on from there)."""
    where, names = "%s/%s" % (server.name, ring), sorted(names)
    had = int(had) if 0 <= int(had) < SANE else 0       # (a Tang server that says more keeps its list: it refuses every one)
    with _LOCK:
        known = unlock_json(fleet, LISTS)
        n, was = (known.get(where) or [0, None])[:2]
        n = int(n or 0)
        if was == names and n >= had:
            return n
        n = max(n + 1, int(had) + 1, int(time.time() * 1000))
        known[where] = [n, names]
        util.write_text(fleet.resolve_path(LISTS), json.dumps(known, indent=1, sort_keys=True) + "\n", 0o600)
        return n


def unlock_json(fleet, rel):
    from . import unlock
    return unlock._json_at(fleet, rel)


def _signed(key_text, *words):
    """The words and their signature with the machine's own key, as HOST_SCRIPT's `take` checks it (machineagent.py signs its pieces so)."""
    import hashlib
    import hmac
    words = [str(w) for w in words]
    return " ".join(words + [hmac.new(key_text.encode(), "\n".join(words).encode(), hashlib.sha256).hexdigest()])


def line(key_text, host, container, number, names):
    """`tang MACHINE CONTAINER NUMBER NAMES SIGNATURE`, for the answer to that machine's report: those without an end only. Every
    release reads it, so a Tang server's machine that was not applied since an update goes on hearing its lists."""
    return _signed(key_text, "tang", host, container, int(number), ",".join(sorted(n for n in names if "@" not in n)) or "-")


def lines(key_text, host, container, number, names, at):
    """The list for that answer: `line`, and while a VPN group's time runs the whole of it beside that, with the control node's time AT
    now: `tang-until MACHINE CONTAINER NUMBER NAMES AT SIGNATURE`, which a script from before leaves alone."""
    out = [line(key_text, host, container, number, names)]
    if any("@" in n for n in names):
        out.append(_signed(key_text, "tang-until", host, container, int(number), ",".join(sorted(names)), int(at)))
    return out


def settle(fleet, servers, only=None, had=None):
    """Every Tang server answers always for whom it may now, and for nobody else, by a numbered list. `had`: {(Tang server, its
    machine): the number it said}. {(Tang server, its machine): why it was not reached}: such a one keeps the old list, and
    takes the new one from the answer to its next report. A Tang server's public part is told with it."""
    from . import away, rings
    parts = away.parts(servers)
    away.tidy(fleet, servers)

    def call(r, s):
        _gone_on(fleet, s, r)           # (keys of machines removed while it was away)
        names = away.allowed(fleet, servers, r) if r in parts else allowed(fleet, r, r in rings.stopped(s))
        try:
            ask(s, r, "may", names, number=numbered(fleet, s, r, names, (had or {}).get((r, s.name), 0)))
        except KiwiError as e:
            # it has a higher number than this control node knows (one restored from an older backup): counted on from there
            keeps = re.search(r"it keeps (\d+)", str(e))
            if not keeps:
                raise
            ask(s, r, "may", names, number=numbered(fleet, s, r, names, int(keeps.group(1))))
    if group_times(fleet) or group_modes(fleet):
        try:
            for n in sorted(n for n, groups in computers(fleet).items() if groups is None and n in _named(fleet)):
                util.warn("%s: its VPN address cannot be read, so its VPN groups are not known" % n)
        except KiwiError:
            pass                        # (said for every Tang server, which keeps its list)
    return _each(servers_of(servers, only) + [(r, s) for r, (s, _p) in sorted(parts.items()) if only is None or r[:-len(away.PART)] in only], call)


def _theirs(fleet, servers, names):
    return [(r, s, sorted(set(names) & set(bound(fleet, r)))) for r, s in servers_of(servers) if set(names) & set(bound(fleet, r))]


def let(fleet, servers, names, minutes, person=True, until=None):
    """These machines are answered for some minutes, by every Tang server of theirs that can be reached now:
    {name: [the machines whose Tang servers answer for it]}. For a planned restart (`until`), count the Tang servers themselves:
    two can run on one machine. `person`: Unlock disk or "Unlock it too", which opens the emergency key as well, and for a laptop that may
    unlock away from home its key in the public part: only a person opens that."""
    from . import away
    done = {n: set() for n in names}

    def call(r, s, who):
        ask(s, r, "open" if until is None else "open:%s" % until, who + (["%s.now" % n for n in who] if person else []), max(1, min(int(minutes), 1440)))
        for n in who:
            if until is None:
                done[n].add(s.name)
            elif str(r) in [str(x) for x in fleet.hosts[n].cfg["unlock"]["rings"]]:     # a server from an older binding may still answer too
                done[n].add(r)

    def outside(r, s, who):
        ask(s, r, "open", who, max(1, min(int(minutes), AWAY_MINUTES)))
        for n in who:
            done[n].add(s.name)
    _each(_theirs(fleet, servers, names), call)
    if person and until is None:
        _each([(r, s, who) for r, (s, _p) in sorted(away.parts(servers).items())
               for who in [sorted(set(names) & set(away.chosen(fleet, servers, r)))] if who], outside)
    return {n: sorted(v) for n, v in done.items()}


def shut(fleet, servers, names, until=None):
    """...and no longer, before the minutes are over. {(Tang server, its machine): why it was not reached}."""
    from . import away
    parts = [(r, s, who) for r, (s, _p) in sorted(away.parts(servers).items()) if until is None
             for who in [sorted(set(names) & set(away.chosen(fleet, servers, r)))] if who]
    return _each(_theirs(fleet, servers, names) + parts, lambda r, s, who: ask(s, r, "close" if until is None else "close:%s" % until, who))


def lend(fleet, servers, names, minutes, start=None):
    """These machines are answered for while a new binding of theirs is proven (unlock._rebind), without the emergency key,
    by every Tang server of theirs that can be reached; one that is answered for already keeps its minutes as they are. `start`: when
    the machine started (time.monotonic() here). Then a Tang server that cannot say that no emergency key answered since is one that
    could not be asked, and so is one that nobody runs."""
    asked = _theirs(fleet, servers, names)
    out = _each(asked, lambda r, s, who: _loan(s, r, "lend", who, max(1, min(int(minutes), 60)), start=start))
    if start is not None:
        runs = {(str(r), n) for r, _s, who in asked for n in who}
        out.update({(r, ""): "Nobody runs this Tang server." for n in names for r in fleet.hosts[n].cfg["unlock"]["rings"] if (str(r), n) not in runs})
    return out


def unlend(fleet, servers, names):
    """...and the proof's minutes end; what Unlock disk or a planned restart gave meanwhile stays."""
    return _each(_theirs(fleet, servers, names), lambda r, s, who: _loan(s, r, "unlend", who))


EMERGENCY_OPEN = "An emergency key could answer during the check."
EMERGENCY_THEN = "An emergency key may have answered at its last start."


def _loan(server, ring, command, names, *minutes, start=None):
    said = [line.split() for line in (ask(server, ring, command, names, *minutes) or "").splitlines()]
    if any(w[:1] == ["emergency"] for w in said):
        raise KiwiError(EMERGENCY_OPEN)
    if start is not None:
        quiet = {w[1]: int(w[2]) for w in said if w[:1] == ["quiet"] and len(w) == 3 and w[2].isdigit()}
        # (whole seconds on both sides)
        if any(n not in quiet or time.monotonic() - quiet[n] + 2 > start for n in names):
            raise KiwiError(EMERGENCY_THEN)
