#!/bin/bash
# Two masters in use, taken down one after the other as an update does: how long is a machine of the network cut off from
# the others, by name? (backlog 211.) Test networks only.
#
#   rolling-masters.sh client SECONDS URL...   on a machine in the network: each URL twice a second, its name looked up
#                                              each time; prints every gap (from the last answer before to the first after)
#   rolling-masters.sh master SECONDS          on a master, as root: its services stop and, SECONDS later, start again by
#                                              themselves (a unit of its own: a lost connection cannot leave it down)
#   rolling-masters.sh both SECONDS DNS-A DNS-B   on a machine in the network, while Update network runs
#                                              (control-job.py update): each master's DNS port once a second (a connection,
#                                              no question: nothing in Pi-hole's log); how long each was away, and every
#                                              span in which neither answered. Ends with 1 when both were away at once
#
# Run "both" throughout each test below. Use two lab masters only, both healthy to begin with.
#   rolling-masters.sh backup SECONDS          as root on the first master, with a pending OS restart and kn-backup
#       Start this during its role in Update network. It runs the configured backup and waits for a new hold.
#       If the backup ends too soon, repeat closer to the restart. Check the job and page name the backup,
#       then retry the update after it finishes and check that the machine comes back.
#   rolling-masters.sh pihole SECONDS OTHER-DNS   as root on the first master, before another Update network
#       Give the job time to reach this master. Check that the job says it takes its turn without its word
#       and brings Pi-hole back before touching the second master. The timer starts it even if the job is lost.
set -uo pipefail
case "${1:-}" in
both)
    [[ ${2:-} =~ ^[0-9]+$ && -n ${4:-} ]] || { echo "both SECONDS DNS-A DNS-B"; exit 2; }
    there() { timeout 2 bash -c 'exec 6<>"/dev/tcp/$1/53"' _ "$1" 2>/dev/null; }
    end=$(( $(date +%s) + $2 )); a=0; b=0; both=0; spans=0; since=
    while (( $(date +%s) < end )); do
        there "$3"; ra=$?; there "$4"; rb=$?
        (( ra )) && a=$((a + 1)); (( rb )) && b=$((b + 1))
        if (( ra && rb )); then
            both=$((both + 1)); [[ -n $since ]] || { since=$(date +%T); spans=$((spans + 1)); }
        elif [[ -n $since ]]; then echo "  both away from $since to $(date +%T)"; since=; fi
        sleep 1
    done
    [[ -z $since ]] || echo "  both away from $since, STILL at the end"
    echo "$3 away in $a looks, $4 away in $b looks, both away in $both looks ($spans spans), one look a second"
    (( both == 0 )) ;;
client)
    secs=$2; shift 2; d=$(mktemp -d); trap 'rm -rf "$d"' EXIT
    one() { # NUMBER URL
        local end now last bad=0 tries=0 lost=0
        last=$(date +%s.%N); end=$(( $(date +%s) + secs ))
        while (( $(date +%s) < end )); do
            tries=$((tries + 1))
            if curl -sk -o /dev/null -m 2 "$2"; then
                now=$(date +%s.%N)
                (( bad )) && awk -v a="$last" -v b="$now" -v n="$bad" -v t="$(date +%T)" 'BEGIN {printf "  gap %.1f s, %d tries failed, back at %s\n", b - a, n, t}'
                last=$now bad=0
            else bad=$((bad + 1)) lost=$((lost + 1)); fi
            sleep 0.5
        done > "$d/$1.gaps"
        { echo "$2: $tries tries, $lost failed"; cat "$d/$1.gaps"; (( bad == 0 )) || echo "  STILL AWAY at the end ($bad tries)"; } > "$d/$1.out"
    }
    i=0; for u; do i=$((i + 1)); one $i "$u" & done; wait
    cat "$d"/*.out ;;
backup)
    [[ ${2:-} =~ ^[1-9][0-9]*$ ]] || { echo "backup SECONDS"; exit 2; }
    hold=/run/kiwi-server/restart-held
    before=$(cat "$hold" 2>/dev/null)
    systemctl start --no-block kn-backup.service || exit 1
    for ((i=0; i<$2; i++)); do
        sleep 1
        now=$(cat "$hold" 2>/dev/null)
        if [[ $now != "$before" && $now == *"now: its backup runs (kn-backup.service)" ]]; then
            echo "The restart waited for kn-backup.service."
            exit 0
        fi
        systemctl is-active --quiet kn-backup.service || break
    done
    echo "No new backup hold was recorded. Check the backup and repeat closer to the restart."
    exit 1 ;;
pihole)
    [[ ${2:-} =~ ^[1-9][0-9]*$ && -n ${3:-} ]] || { echo "pihole SECONDS OTHER-DNS"; exit 2; }
    # shellcheck disable=SC1091
    . /etc/kiwi-server/stack.env || exit 1
    rt=${STACK_RUNTIME:-podman} dns=${STACK_PREFIX:-km}-pihole
    "$rt" exec "$dns" dig +short +time=2 +tries=1 pi.hole "@$3" | grep -Eq '^[0-9.]+$' ||
        { echo "The other master did not answer. Pi-hole stays up."; exit 1; }
    systemd-run --quiet --collect --unit=kiwi-drill-pihole --on-active="${2}s" "$rt" start "$dns" || exit 1
    "$rt" stop "$dns" || exit 1
    echo "Pi-hole is stopped. Its recovery timer runs in $2 seconds." ;;
master)
    [[ ${2:-} =~ ^[0-9]+$ ]] || { echo "SECONDS?"; exit 2; }
    systemd-run -q --collect --unit kiwi-drill-rolling bash -c "echo stops; /usr/local/bin/kiwi-stack stop; sleep $2; /usr/local/bin/kiwi-stack start; echo started" \
        && echo "down for $2 s from $(date +%T)" ;;
*) sed -n '2,/^set -/ { /^#/p; }' "$0"; exit 2 ;;
esac
