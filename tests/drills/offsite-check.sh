#!/usr/bin/env bash
# The backup store's offsite copy, for real, on the store's machine as root (backlog 216, 18 Dec 2026):
# the 3-2-1 rule's third copy and the way back from it. Needs backup-server.offsite_* set and applied
# (a stand-in: tests/drills/offsite-standin.sh on another machine).
#
#   offsite-check.sh copy        the copy brought up to date now; the place holds no name it could read
#   offsite-check.sh disaster    the store lost: its repositories moved aside, brought back from the copy,
#                                and compared with what was moved aside, file by file (sha256); the
#                                moved-aside store is put back in place if anything differs
#   offsite-check.sh halfway     the same loss, and the first try to bring it back is cut off after one repository: the next
#                                one goes on with the rest, also after a night's copy in between
#   offsite-check.sh emptied R   repository R's folder here is empty when the nightly copy runs: the place keeps R
#   offsite-check.sh cleanup     the moved-aside store of a passed run removed
#
# Prints PASS/FAIL lines; exit 1 on a FAIL.
set -u
[ "$(id -u)" = 0 ] || { echo "as root" >&2; exit 2; }
rt=$(command -v podman || command -v docker)
off=$(ls /home/*/docker/kiwi/backup-offsite.sh /var/home/*/docker/kiwi/backup-offsite.sh 2>/dev/null | head -1)
[ -n "$off" ] || { echo "no backup-offsite.sh: backup-server.offsite_url not set or not applied" >&2; exit 2; }
docker_dir=${off%/kiwi/backup-offsite.sh}
store="$docker_dir/kn-backup-server/data"
aside="$docker_dir/kn-backup-server/data.drill-aside"
bad=0
pass() { echo "PASS $*"; }
fail() { echo "FAIL $*"; bad=1; }
sums() { (cd "$1" && find . -type f ! -name '*.lock' ! -path './*/locks/*' -print0 | sort -z | xargs -0 -r sha256sum); }

case "${1:-}" in
copy)
    t0=$(date +%s)
    if systemctl start kn-backup-offsite.service; then pass "the copy is up to date ($(( $(date +%s) - t0 )) s)"
    else fail "the copy failed: $(journalctl -u kn-backup-offsite -n 5 --no-pager | tail -3)"; fi
    names=$("$off" list 2>/dev/null)
    [ -n "$names" ] && pass "the copy holds: $(echo "$names" | tr '\n' ' ')" || fail "the copy lists nothing"
    # what the place itself sees: offsite-standin.sh names, on the stand-in's machine
    ;;
disaster)
    [ -d "$aside" ] && { echo "an earlier run's store is still aside: $aside (cleanup first)" >&2; exit 2; }
    repos=$(ls "$store")
    systemctl stop kn-backup-server.service
    mv "$store" "$aside" && install -d -o "$(stat -c %u "$aside")" -g "$(stat -c %g "$aside")" -m 0755 "$store"
    systemctl start kn-backup-server.service
    t0=$(date +%s)
    if "$off" bring-back >/tmp/kiwi-drill-bringback.log 2>&1; then pass "brought back from the copy ($(( $(date +%s) - t0 )) s)"
    else fail "bring-back: $(tail -3 /tmp/kiwi-drill-bringback.log)"; fi
    rm -f /tmp/kiwi-drill-bringback.log
    for r in $repos; do
        if [ ! -d "$store/$r" ]; then fail "$r did not come back"; continue; fi
        if diff -q <(sums "$aside/$r") <(sums "$store/$r") >/dev/null; then pass "$r: every file as before ($(sums "$store/$r" | wc -l) files)"
        else fail "$r differs from the store before: $(diff <(sums "$aside/$r") <(sums "$store/$r") | head -3 | tr '\n' ' ')"; fi
    done
    if [ $bad = 1 ]; then
        systemctl stop kn-backup-server.service; rm -rf "$store"; mv "$aside" "$store"; systemctl start kn-backup-server.service
        echo "the store from before is back in place"
    else
        echo "the store from before waits in $aside: offsite-check.sh cleanup removes it"
    fi
    ;;
halfway)    # a store installed anew whose first try gets only some of its repositories
    [ -d "$aside" ] && { echo "an earlier run's store is still aside: $aside (cleanup first)" >&2; exit 2; }
    d="$docker_dir/kn-backup-server"
    n=$(find "$store" -mindepth 2 -maxdepth 2 -name config | wc -l)
    [ "$n" -ge 2 ] || { echo "two repositories at least, here are $n" >&2; exit 2; }
    systemctl stop kn-backup-server.service
    mv "$store" "$aside" && install -d -o "$(stat -c %u "$aside")" -g "$(stat -c %g "$aside")" -m 0755 "$store"
    rm -f "$d"/offsite-first "$d"/offsite-last "$d"/offsite-pending
    "$off" first > /run/kiwi-drill-first.log 2>&1 & p=$!
    for _ in $(seq 1 1200); do      # one is whole and the next one comes: its transfer is killed
        kill -0 "$p" 2>/dev/null || break
        if [ "$(find "$store" -mindepth 2 -maxdepth 2 -name config -not -path '*/.*' | wc -l)" -ge 1 ] && ls -d "$store"/.*.incoming >/dev/null 2>&1; then
            c=$("$rt" ps --format '{{.ID}} {{.Image}}' | awk '/rclone/ {print $1; exit}')
            [ -n "$c" ] && "$rt" kill "$c" >/dev/null 2>&1 && break
        fi
        sleep 0.5
    done
    if wait "$p"; then fail "a try cut off half way called itself done"; else pass "a try cut off half way is no success: $(tail -1 /run/kiwi-drill-first.log)"; fi
    [ ! -e "$d/offsite-first" ] && [ -s "$d/offsite-pending" ] && pass "what is still to come is written down" || fail "nothing says what is still to come"
    systemctl start kn-backup-offsite.service && pass "a night's copy in between" || fail "the night's copy in between failed"
    if "$off" first > /run/kiwi-drill-first.log 2>&1; then pass "the next try brought the rest"; else fail "the next try: $(tail -2 /run/kiwi-drill-first.log)"; fi
    [ -e "$d/offsite-first" ] && [ ! -e "$d/offsite-pending" ] && pass "and then it is done" || fail "it is not marked as done"
    systemctl start kn-backup-server.service; rm -f /run/kiwi-drill-first.log
    for r in "$aside"/*/; do        # (its own backup starts right after: more files are fine, missing or other ones are not)
        r=$(basename "$r")
        left=$(comm -23 <(sums "$aside/$r" | sort) <(sums "$store/$r" 2>/dev/null | sort) | wc -l)
        [ "$left" = 0 ] && pass "$r: every file as before" || fail "$r: $left files missing or different"
    done
    [ $bad = 0 ] && echo "the store from before waits in $aside: offsite-check.sh cleanup removes it" || echo "the store from before is in $aside"
    ;;
emptied)    # REPOSITORY: its folder here is empty, and the nightly copy runs: the place keeps it
    r=${2:?a repository of the store}; keep="$docker_dir/kn-backup-server/data.drill-emptied"; back="$docker_dir/kn-backup-server/data.drill-back"
    [ -f "$store/$r/config" ] && [ ! -e "$keep" ] || { echo "no repository $r here, or an earlier run is in the way" >&2; exit 2; }
    systemctl stop kn-backup-server.service
    systemctl start kn-backup-offsite.service || fail "the copy before"
    mkdir "$keep" && mv "$store/$r" "$keep/" && install -d -o "$(stat -c %u "$keep/$r")" -g "$(stat -c %g "$keep/$r")" -m 0700 "$store/$r"
    systemctl start kn-backup-offsite.service && pass "the nightly copy ran with $r empty here" || fail "the nightly copy"
    journalctl -u kn-backup-offsite -n 40 --no-pager -o cat | grep -q "$r: the folder here holds no repository" && pass "and said so" || fail "and did not say so"
    rm -rf "$back"; "$off" restore "$r" "$back" >/dev/null 2>&1
    left=$(comm -23 <(sums "$keep/$r" | sort) <(sums "$back" 2>/dev/null | sort) | wc -l)
    [ "$left" = 0 ] && pass "the other place still holds every file of $r" || fail "the other place lost $left files of $r"
    rmdir "$store/$r" && mv "$keep/$r" "$store/" && rmdir "$keep"; rm -rf "$back"
    systemctl start kn-backup-server.service
    ;;
cleanup)
    [ -d "$aside" ] && rm -rf "$aside" && echo "removed $aside" || echo "nothing aside"
    ;;
*)
    sed -n '2,15p' "$0"; exit 2 ;;
esac
exit $bad
