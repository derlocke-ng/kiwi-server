#!/usr/bin/env bash
# The backup store's offsite copy, for real, on the store's machine as root (backlog 216, 18 Dec 2026):
# the 3-2-1 rule's third copy and the way back from it. Needs backup-server.offsite_* set and applied
# (a stand-in: tests/drills/offsite-standin.sh on another machine).
#
#   offsite-check.sh copy        the copy brought up to date now; the place holds no name it could read
#   offsite-check.sh disaster    the store lost: its repositories moved aside, brought back from the copy,
#                                and compared with what was moved aside, file by file (sha256); the
#                                moved-aside store is put back in place if anything differs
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
cleanup)
    [ -d "$aside" ] && rm -rf "$aside" && echo "removed $aside" || echo "nothing aside"
    ;;
*)
    sed -n '2,12p' "$0"; exit 2 ;;
esac
exit $bad
