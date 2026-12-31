"""Two masters in use, one after the other in their own maintenance windows (backlog 211, docs/design/two-masters.md).

An update of the network takes two masters in turn (careful.py). Their own windows did not: both reboot into an OS update on
Sunday at 03:30 unless somebody chose another time, and nothing on them asked the other one, so both could be down at
once, without anybody there to notice. Now each asks the other one itself, over the link between the two (kiwi-modules'
masters.sh). The control node is not needed for it, and may be off.

Each master announces its turn in the list of peers it hears. Pi-hole also answers _kiwi-turn.DOMAIN for older modules.
Before the final check each master waits until its turn is visible. If both ask at once, the second master backs off.

The other one is away, or not well: this one carries everyone and waits, until its window ends. Then it does without its
update until the next window, unless the other one has been like that for two days (AWAY): then it goes, or it would never
get an update. Two days, not less: a master that did not come back from this very update must not be followed by the other.
Without a word from each other both would go at the end of the same window, so these times are apart (last).

A standby master is not asked and does not ask: it carries nobody, and the link is between the two in use.
"""
import shlex

from .targets import ROLE_DIR

PATH = ROLE_DIR + "/master-turn.sh"
SINCE = ROLE_DIR + "/other-master-since"
IMAGES_UNIT = "/etc/systemd/system/kiwi-stack-update.service"
IMAGES_DROPIN = IMAGES_UNIT + ".d/10-kiwi-master-turn.conf"
BOOT_UNIT = "/etc/systemd/system/kiwi-stack.service"
BOOT_DROPIN = BOOT_UNIT + ".d/10-kiwi-master-turn.conf"
NAME = "_kiwi-turn"             # beside kiwi-stack's _kiwi-leaving, which it says 35 seconds before it stops
AWAY = 2 * 86400
LOOKS = 120                     # two seconds each, from a master's start: careful.LATE (a test keeps them the same)
APART = 20                      # minutes between the two masters' last moments: a reboot, and its services up again
LAST = (2, 2 + APART, 2 + 2 * APART)

# Both the controller and the window read the list that masters.sh serves.
# Only a complete list can announce a turn. Older modules omit the turn row.
HEARD = r"""awk '
    NR == 1 && /^at [0-9]+$/ {header = 1; print; next}
    $1 == "at" || end {bad = 1}
    /^end$/ {end = 1; next}
    $1 == "turn" {
        if (turn || NF != 2) bad = 1
        if ($2 != "-") {
            if (split($2, a, /[.]/) != 4 || a[1] != "127") bad = 1
            for (i = 2; i <= 4; i++) if (a[i] !~ /^[0-9]+$/ || length(a[i]) > 3 || a[i] > 255) bad = 1
        }
        turn = $2
        next
    }
    $1 ~ /^[0-9.]+$/ {print $1}
    END {if (NR && (!header || !end || bad)) print "cut"; else if (turn) print "turn", turn}
'"""

SCRIPT = r'''#!/bin/bash
# kiwi-master-turn 3
# kiwi-server: two masters in use, one after the other in their own maintenance windows (turns.py). It asks %(other)s itself,
# over the link between the two; the control node is not needed.
#   master-turn.sh restart END OWNER    before the reboot of its window, which ends at END (seconds since 1970): waits for its turn.
#                                 0: it has it, and %(other)s waits meanwhile. 1: not in this window; the last line says why
#   master-turn.sh images         the same before the weekly image update, for %(images)d minutes at most
#   master-turn.sh claim MINUTES OWNER  a job of the control node works on this master, for so long at most
#   master-turn.sh done OWNER|boot    its turn is over (boot: one from before this start of the machine)
other=%(other)s first=%(first)d domain=%(domain)s last=%(last)d
name=%(name)s.$domain since=%(since)s list=51825
KIWI_STACK_ENV=${KIWI_STACK_ENV:-/etc/kiwi-server/stack.env}
# shellcheck disable=SC1090
[ -r "$KIWI_STACK_ENV" ] && . "$KIWI_STACK_ENV"
rt=${STACK_RUNTIME:-podman} vpn=${STACK_PREFIX:-km}-vpn-server dns=${STACK_PREFIX:-km}-pihole
names=${STACK_DIR:-/nonexistent}/$dns/names file=$names/turn.hosts conf=${STACK_DIR:-/nonexistent}/$vpn/masters.conf
notice=${conf%%.conf}.turn
boot=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)

put() { # [LINE]: the file as a whole (dnsmasq reads a changed one within a second; one with a dot it does not read)
    local new
    [ -d "$names" ] && new=$(mktemp "$names/.turn.hosts.XXXXXX") || return 1
    {
        echo "# kiwi-server: whether this master has its turn to reboot or update (master-turn.sh)${1:+ $boot}"
        if [ -n "${1:-}" ]; then echo "$1"; echo "$stamp"; fi
    } > "$new" || { rm -f "$new"; return 1; }
    chmod 0644 "$new" && mv -f "$new" "$file" || { rm -f "$new"; return 1; }
}
ask() { "$rt" exec "$dns" dig +short +norecurse +time=2 +tries=2 "$1" "@$2" 2>/dev/null </dev/null | grep -E '^[0-9.]+$'; }     # NAME ADDRESS
%(skip)sheard() { %(heard)s; }
local_list() { "$rt" exec "$vpn" cat /dev/shm/kiwi-masters/heard 2>/dev/null </dev/null | heard; }
listed() { local_list | sed -n '/^cut$/p; s/^turn //p'; }
generated() {
    [[ -f $notice && ! -L $notice && $(cat "$notice") =~ ^kiwi-master-turn\ 127(\.[0-9]{1,3}){3}$ ]]
}
unclaim() {
    if grep -q '^[0-9]' "$file" 2>/dev/null && ! put; then
        [ "$1" = idle ] && rm -f "$file" || return 1
    fi
    if generated; then rm -f "$notice"; fi
}
gone() {
    local n
    for n in {1..10}; do
        if [[ $(listed) != 127.* ]] && { [ ! -f "$file" ] || [ -z "$(ask "$name" 127.0.0.1)" ]; }; then return 0; fi
        sleep 1
    done
}
publish() {
    # The VPN server reads the same directory after a container restart.
    # Return 1 when the module does not report turns and 2 when publication fails.
    local new n shown
    [ -s "$conf" ] || return 1
    if [ -e "$notice" ] || [ -L "$notice" ]; then generated || return 2; fi
    if ! grep -Fxq "kiwi-master-turn $address" "$notice" 2>/dev/null; then
        new=$(mktemp "$notice.XXXXXX") || return 2
        echo "kiwi-master-turn $address" > "$new" && mv -f "$new" "$notice" || { rm -f "$new"; return 2; }
    fi
    # Wait for the list that the other master can actually read.
    for n in {1..10}; do
        shown=$(listed)
        if [ "$n" = 1 ] && [ -z "$shown" ]; then return 1; fi
        [ "$shown" != "$address" ] || return 0
        sleep 1
    done
    return 2
}
claim() {
    local n containers via=0
    publish || via=$?
    if ! "$rt" inspect -f x "$dns" >/dev/null 2>&1; then
        containers=$("$rt" ps -a --format '{{.Names}}' 2>/dev/null) || fail "The container list could not be read."
        grep -Fxq "$dns" <<<"$containers" && fail "Its own Pi-hole could not be checked."
        [ "$via" != 0 ] || return 0
        [ "$via" = 1 ] || fail "The VPN server did not confirm the turn."
        [ "$1" = job ] || return 1
        echo "This master has no Pi-hole. It takes its turn without its word."
        return 0
    fi
    grep -Fxq "$stamp" "$file" 2>/dev/null || put "192.0.2.1 $name" || return 1
    for n in 1 2 3 4 5 6 7 8 9 10; do [ -z "$(ask "$name" 127.0.0.1)" ] || return 0; sleep 1; done
    return 1
}
look() { # why it is not this master's turn, a word; nothing when the other one carries the network now
    local at theirs mine n id
    at=$(sed -n 's/^address //p' "$conf" 2>/dev/null)
    [[ $at =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] && [ "$(sed -n 's/^name //p' "$conf")" = "$other" ] || { echo away; return; }
    # shellcheck disable=SC2016
    theirs=$("$rt" exec "$vpn" timeout 5 bash -c 'exec 3<>"/dev/tcp/$1/$2" && head -c 262144 <&3' _ "$at" "$list" 2>/dev/null </dev/null | heard)
    case $theirs in *cut|'') echo away; return ;; esac
    id=$(sed -n 's/^turn \(127\..*\)/\1/p' <<<"$theirs")
    if [ -n "$id" ]; then echo "turn $id"; return; fi
    if "$rt" inspect -f x "$dns" >/dev/null 2>&1; then
        [ -n "$(ask pi.hole "$at")" ] || { echo dns; return; }
        [ -z "$(ask "_kiwi-leaving.$domain" "$at")" ] || { echo leaving; return; }
        if ask "$name" "$at" | grep -Fxq 192.0.2.1; then
            id=$(ask "_kiwi-turn-id.$domain" "$at" | head -1)
            echo "turn ${id:-legacy}"
            return
        fi
    fi
    # every machine and device this one hears is heard there. Four minutes after its start (%(looks)d looks) WireGuard has
    # renewed every session that is in use (careful.LATE): the ones that are missing then have left it, and one is enough
    n=$(sed -n '1s/^at \([0-9]*\).*/\1/p' <<<"$theirs")
    mine=$(local_list | grep -v ' \|cut')
    [ -n "$mine" ] || return 0
    [ "${n:-0}" -ge %(looks)d ] && grep -qv ' ' <<<"$theirs" && return 0
    [ -z "$(grep -vxF -f <(printf '%%s\n' "$theirs") <<<"$mine")" ] || echo nobody
}
words() {
    case $1 in
        away) echo "$other does not answer" ;;
        dns) echo "the Pi-hole of $other does not answer" ;;
        leaving|turn) echo "$other reboots or updates" ;;
        nobody) echo "not every machine has reached $other again" ;;
        own) echo "its own Pi-hole does not answer" ;;
    esac
}
long() { # WORD: has the other master been like that for two days, all of the time? (masters.sh notes when the link last changed)
    local how at seen now
    now=$(date +%%s)
    read -r how at _ < <("$rt" exec "$vpn" cat /etc/wireguard/masters.state 2>/dev/null </dev/null)
    case ${at:-x} in *[!0-9]*) at='' how='' ;; esac
    seen=$(cut -d' ' -f1 "$since" 2>/dev/null); case ${seen:-x} in *[!0-9]*) seen=$now ;; esac
    # one that does not answer: the link says since when. Anything else was so at every look of an earlier window too, and the
    # link was not down in between: it did not reboot, so this is not what its own update left
    if [ "$1" = away ] && [ "$how" = down ]; then [ $((now - at)) -ge %(away)d ]
    else [ $((now - seen)) -ge %(away)d ] && [ $((now - ${at:-$seen})) -ge %(away)d ]; fi
}
take() { # UNTIL: waits for its turn until then
    local why id now seen said=''
    while :; do
        read -r why id <<<"$(look)"
        if [ "$why" = turn ] && [ "$first" = 1 ]; then claim || true       # (the second one takes its word back)
        elif [ -n "$why" ]; then unclaim
        elif ! claim; then why=own; unclaim
        else
            read -r why id <<<"$(look)"             # (again, now that the other one can see it)
            if [ -z "$why" ]; then rm -f "$since"; return 0; fi
            [ "$why" = turn ] && [ "$first" = 1 ] || unclaim
        fi
        now=$(date +%%s)
        # Renewing a turn starts a new wait, even when both windows always coincide.
        seen="$why${id:+ $id}"
        [ "$(cut -d' ' -f2- "$since" 2>/dev/null)" = "$seen" ] || echo "$now $seen" > "$since"
        if [ "$now" -ge "$1" ]; then
            # its Pi-hole cannot say it, and the other one is well: their last moments are apart
            if [ "$why" = own ]; then echo "$(words own): it goes without its word"; return 0; fi
            if long "$why"; then
                if [ "$why" = turn ]; then
                    claim && [ "$(look)" = "$seen" ] || { unclaim; words turn; return 1; }
                    echo "The same turn on $other has lasted at least two days. This master can now take its turn."
                else
                    echo "$(words "$why"), for two days or longer: it goes without it"
                fi
                return 0
            fi
            unclaim
            words "$why"; return 1
        fi
        [ "$why" = "$said" ] || { said=$why; echo "waiting: $(words "$why")" >&2; }      # (the journal's, at once: the caller keeps the last line)
        sleep 15
    done
}
# Every invocation owns its turn. A renewal has a fresh timer even for the same owner.
# Serialize publication and removal, including a timer that was already firing at renewal.
fail() { echo "$1" >&2; exit 1; }
busy() { systemctl is-active -q kiwi-self-apply.service 'kiwi-apply-*.service' kiwi-stack-update.service 'kiwi-order-*.service' 2>/dev/null; }
exec 9>>"$since.lock" || exit 1
if [ "$1" = done ]; then
    if [ "$2" = idle ]; then
        while grep -qsF " $3 " "$since.owner" && busy; do sleep 15; done
        flock 9 || exit 1
    else
        flock -w 15 9 || exit 1
    fi
else
    flock -n 9 || fail "Another job or maintenance window is taking this turn."
fi
read -r holder timer started written 2>/dev/null < "$since.owner" || holder=''
release() {
    # If the last attempt cannot allocate a temporary file, remove only our generated word.
    unclaim "$1" || return 1
    rm -f "$since.owner"
    [ -z "$timer" ] || systemctl stop "kiwi-master-turn-over-$timer.timer" >/dev/null 2>&1
    gone
}
# If systemd lost the timer, the next local window or controller check can
# retire the abandoned owner. Re-read under the same lock as renewal.
if [ "$1" != done ] && [ -n "$timer" ]; then
    [ -n "$written" ] || written=$(stat -c %%Y "$since.owner" 2>/dev/null)
    if [[ $written =~ ^[0-9]+$ ]] && (( $(date +%%s) - written >= %(away)d )) &&
            ! systemctl is-active -q "kiwi-master-turn-over-$timer.timer" && ! busy; then
        release idle
        holder='' timer=''
    fi
fi
case ${1:-} in
expire) exit 0 ;;
done)
    case ${2:-} in
        boot) grep -qs "$boot" "$file" && exit 0
              [ "$started" != "$boot" ] || grep -qs '^[0-9]' "$file" || exit 0 ;;
        idle) [ -n "$timer" ] && [ "$timer" = "$3" ] || exit 0 ;;
        images) [ "$holder" = "images-${INVOCATION_ID:-legacy}" ] || exit 0 ;;
        job-*) [ "$holder" = "$2" ] || exit 0
               # The controller can disappear while a detached role is still working.
               systemctl list-jobs --no-legend 2>/dev/null | grep -qw reboot.target && exit 0
               if busy; then
                   # Release when the unit finishes, with the original expiry as a fallback.
                   systemd-run --quiet --collect --unit="kiwi-master-turn-idle-$timer" /bin/bash "$0" done idle "$timer" >/dev/null 2>&1
                   exit 0
               fi ;;
        *) [ "${holder:-legacy}" = "${2:-legacy}" ] || exit 0 ;;
    esac
    release "$2"
    exit 0 ;;
claim) owner=${3:-legacy}; minutes=${2:-60} ;;
images) owner=images-${INVOCATION_ID:-legacy}; minutes=90 ;;
restart)
    [[ ${2:-} =~ ^[0-9]{1,18}$ ]] || fail "The end of the restart window must be a number."
    owner=${3:-legacy}
    end=$((10#$2))
    minutes=$(( (end - $(date +%%s)) / 60 + 15 ))
    [ "$minutes" -ge 1 ] || minutes=1 ;;
*) exit 2 ;;
esac
[ -z "$holder" ] || [ "$holder" = "$owner" ] || fail "Another job or maintenance window holds this turn."
if [ -z "$holder" ] && grep -qs '^[0-9]' "$file"; then
    fail "An earlier turn is still in use. Try again when it ends."
fi
token=$(cat /proc/sys/kernel/random/uuid) || exit 1
systemd-run --quiet --collect --on-active="${minutes}m" --unit="kiwi-master-turn-over-$token" /bin/bash "$0" done idle "$token" >/dev/null 2>&1 ||
    fail "The timer to release the turn could not start."
echo "$owner $token $boot $(date +%%s)" > "$since.owner.new" && mv -f "$since.owner.new" "$since.owner" || fail "The turn could not be recorded."
[ -z "$timer" ] || systemctl stop "kiwi-master-turn-over-$timer.timer" >/dev/null 2>&1
timer=$token
# A separate address identifies this timer. Older masters still see the same turn word.
address="127.$((16#${token:0:2})).$((16#${token:2:2})).$((16#${token:4:2}))"
stamp="$address _kiwi-turn-id.$domain"
[ "$1" = claim ] && [ -n "$holder" ] || trap release EXIT
trap 'exit 1' TERM INT HUP
case $1 in
restart|images)
    now=$(date +%%s)
    if [ "$1" = images ]; then until=$((now + %(images)d * 60)); else until=$((end - last * 60)); fi
    if take "$until"; then
        if [ "$1" = images ] && kiwi_skipped >/dev/null; then echo "this maintenance window is left out"; exit 1; fi
        trap - EXIT; exit 0
    fi
    if [ "$1" = images ]; then systemd-run --quiet --collect --on-active=6h --unit=kiwi-master-turn-again systemctl start --no-block kiwi-stack-update.service >/dev/null 2>&1; fi
    exit 1 ;;
claim)
    if ! claim job; then
        [ "$("$rt" inspect -f '{{.State.Running}}' "$dns" 2>/dev/null)" = false ] &&
            grep -Fxq "$stamp" "$file" 2>/dev/null || fail "Its own Pi-hole did not confirm the turn."
        echo "Its own Pi-hole is stopped. It takes its turn without its word. Its Pi-hole will announce the turn when it starts."
    fi
    trap - EXIT; exit 0 ;;
*) sed -n '4,8s/^# *//p' "$0"; exit 2 ;;
esac
'''
IMAGES = 30                     # minutes: the two masters' image updates start 30 minutes apart at least (windows.images)
NONE = "#!/bin/bash\n# kiwi-server: this is not one of two masters in use: nothing to wait for (turns.py)\nexit 0\n"


def other(host):
    """The other master of two in use, for one of them; None for any other machine, a standby master too."""
    if getattr(host, "role", "") != "master" or getattr(host, "standby_of", None):
        return None
    try:
        masters = host.fleet.masters()
    except (AttributeError, KeyError, TypeError):
        return None
    if len(masters) != 2 or host.name not in [m.name for m in masters]:
        return None
    return next(m for m in masters if m.name != host.name)


def _ends(host, minutes):
    """The minutes of the week, `minutes` before each end of its maintenance window."""
    from . import windows
    try:
        w = windows.parse(host.updates())
    except (AttributeError, KeyError, TypeError, ValueError):
        w = None
    return [] if not w else [(d * windows.DAY + w[1] + w[2] - minutes) % windows.WEEK for d in w[0]]


def last(host):
    """How many minutes before the end of its window this master goes without the other one, when that is to be: the first master
    at the end, the second one APART minutes before, or where that would be the first one's moment (their windows differ),
    at another of LAST."""
    from . import windows
    masters = host.fleet.masters()
    if host.name == masters[0].name:
        return LAST[0]
    first = _ends(masters[0], LAST[0])
    try:
        length = windows.parse(host.updates())[2]
    except (TypeError, AttributeError, KeyError, ValueError):
        length = 0
    for m in (LAST[1], LAST[0], LAST[2]):
        if m < length and all(min((a - b) % windows.WEEK, (b - a) % windows.WEEK) >= APART for a in first for b in _ends(host, m)):
            return m
    return LAST[1] if length > LAST[1] else max(length // 2, LAST[0])


def script(host):
    """master-turn.sh for one of two masters in use; for any other machine one that waits for nothing."""
    from . import updateskip
    o = other(host)
    if o is None:
        return NONE
    masters = host.fleet.masters()
    return SCRIPT % {"other": shlex.quote(o.name), "first": 1 if host.name == masters[0].name else 0, "last": last(host),
                     "domain": shlex.quote(str(host.domain or "home")), "name": NAME, "since": SINCE, "away": AWAY, "images": IMAGES, "looks": LOOKS,
                     "skip": updateskip.CHECK.lstrip("\n"), "heard": HEARD}


def files(host):
    """[(path, text, mode, unit, beside)] for the role's window step (targets.window_files): the script, and two drop-ins of
    kiwi-stack's units: the weekly image update waits for its turn, and a start of the machine ends a turn from before it. On a
    machine that is not one of two masters they are written only where they are already, and do nothing."""
    two = other(host) is not None
    images, start = "", ""
    if two:
        images = ("ExecCondition=/bin/bash %s images\nExecStopPost=-/bin/bash %s done images\n" % (PATH, PATH))
        start = "ExecStartPre=-/bin/bash %s done boot\n" % PATH
    say = "# kiwi-server: two masters in use, one after the other (turns.py)\n[Service]\n"
    return [(PATH, script(host), 0o755, "", BOOT_UNIT if two else ""),
            (IMAGES_DROPIN, say + images, 0o644, "", IMAGES_UNIT if two else ""),
            (BOOT_DROPIN, say + start, 0o644, "", BOOT_UNIT if two else "")]
