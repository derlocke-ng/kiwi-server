#!/bin/bash
# Files that are REPLACED while the backup runs (backlog 229; a lab of 18 Dec 2026 without a files scan after the restore
# got 10 of 242 back damaged: the database knew the old size, the files had the new content). ON the machine with the
# cloud and backup apps, as root, on a test network only: it restores Nextcloud in place.
#
# 1. A user `drillreplace` uploads FILES files, then replaces them over and over with other content of other sizes.
# 2. Meanwhile one backup (`kiwi-stack backup`); then `kiwi-stack restore cloud` puts that run back.
# 3. Every file is read back through WebDAV. It must be whole: one of the versions Nextcloud accepted for that name.
# DAMAGED: something else, or cut. MISSING: there before the backup began, gone now. Exit 0 with neither.
set -uo pipefail
FILES=${FILES:-80}
RT=$(command -v podman >/dev/null && echo podman || echo docker); NC=nextcloud-aio-nextcloud; W=/run/kiwi-drill/replace; U=drillreplace
"$RT" inspect "$NC" >/dev/null 2>&1 || { echo "no Nextcloud (AIO) here"; exit 2; }
umask 077; rm -rf "$W"; mkdir -p "$W"
occ() { "$RT" exec -u www-data "$@"; }
H=$(occ "$NC" php occ config:system:get overwrite.cli.url 2>/dev/null | tr -d '\r'); H=${H#https://}; H=${H%%/*}
[ -n "$H" ] || { echo "Nextcloud's name not found"; exit 2; }
head -c 24 /dev/urandom | base64 | tr -d '/+=\n' > "$W/pw"; printf 'OC_PASS=%s\n' "$(cat "$W/pw")" > "$W/env"
occ --env-file "$W/env" "$NC" php occ user:add --password-from-env "$U" >/dev/null 2>&1 || { echo "no user"; exit 2; }
printf 'machine %s login %s password %s\n' "$H" "$U" "$(cat "$W/pw")" > "$W/netrc"; rm -f "$W/env" "$W/pw"
D="https://$H/remote.php/dav/files/$U/drill"
dav() { curl -sk --netrc-file "$W/netrc" --resolve "$H:443:127.0.0.1" -m 60 "$@"; }
dav -o /dev/null -X MKCOL "$D"
put() { # NAME: new content of another size; noted once it is accepted
    local n=$1 code sum
    head -c $(( (RANDOM % 900 + 20) * 1024 + RANDOM % 1024 )) /dev/urandom > "$W/f.$n"
    sum=$(sha256sum "$W/f.$n" | cut -c1-64)
    code=$(dav -o /dev/null -w '%{http_code}' -T "$W/f.$n" "$D/$n"); rm -f "$W/f.$n"
    case $code in 201|204) echo "$n $sum $(date +%s.%N)" >> "$W/accepted" ;; *) echo "$n $sum $code" >> "$W/refused" ;; esac
}
for i in $(seq 1 "$FILES"); do put "r$i"; done
echo "first versions: $(wc -l < "$W/accepted")"
writer() { while [ ! -e "$W/stop" ]; do put "r$(( RANDOM % FILES + 1 ))"; done; }
writer & a=$!; writer & b=$!
sleep 10; t0=$(date +%s.%N)
kiwi-stack backup > "$W/backup.log" 2>&1; rc=$?; t1=$(date +%s.%N)
sleep 10; touch "$W/stop"; wait "$a" "$b"
awk -v a="$t0" -v b="$t1" -v rc=$rc '$3 > a && $3 < b {n++} END {printf "backup rc=%s, %.0f s; files replaced while it ran: %d\n", rc, b - a, n}' "$W/accepted"
kiwi-stack restore cloud > "$W/restore.log" 2>&1; rr=$?; grep -E "of one run|no run" "$W/restore.log" | cut -c1-160; echo "restore rc=$rr"
for _ in $(seq 1 60); do [ "$(dav -o /dev/null -w '%{http_code}' "https://$H/status.php")" = 200 ] && break; sleep 3; done
whole=0 bad=0 missing=0 newer=0
for i in $(seq 1 "$FILES"); do
    n="r$i"; code=$(dav -o "$W/got" -w '%{http_code}' "$D/$n"); got=$(sha256sum "$W/got" | cut -c1-64)
    if [ "$code" = 404 ]; then missing=$((missing + 1)); echo "  $n is missing"; continue; fi
    at=$(awk -v n="$n" -v s="$got" '$1 == n && $2 == s {print $3; exit}' "$W/accepted")
    if [ "$code" = 200 ] && [ -n "$at" ]; then
        whole=$((whole + 1)); awk -v a="$at" -v b="$t0" 'BEGIN {exit !(a > b)}' && newer=$((newer + 1))
    else bad=$((bad + 1)); echo "  $n: answer $code, $(stat -c %s "$W/got") bytes, no version that was accepted"; fi
done
echo "read back: $whole whole ($newer of them replaced while the backup ran), DAMAGED $bad, MISSING $missing"
occ "$NC" php occ user:delete "$U" >/dev/null 2>&1; rm -rf "$W"
[ $rc = 0 ] && [ $rr = 0 ] && [ $bad = 0 ] && [ $missing = 0 ] && echo PASS && exit 0
echo FAILED; exit 1
