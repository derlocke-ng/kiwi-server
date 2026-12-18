#!/bin/bash
# Backup under load (backlog 210; the owner, 18 Dec 2026: "have you tested how data loss is if we run backups during
# normal work of the Nextcloud instance?"). Runs ON a machine with the cloud app (Nextcloud AIO) and the backup app,
# as root, on a test network only (it makes a Nextcloud user and runs a backup):
#
#   python3 ~/kiwi-dev/tools/k2run.py kumquat "sudo bash -s" core@ADDR < tests/drills/backup-under-load.sh
#   (with KIWI_SSH_JUMP=sh3 for kiwi2's kumquat)
#
# 1. A user `drillload` (a fresh random password, never shown; WebDAV through the machine's own proxy, its credentials
#    in a netrc file of mode 0600) uploads small files of known content one after another.
# 2. While it uploads, one backup run (`kiwi-stack backup`); the uploads go on 30 s after it ended.
# 3. From the newest copies of the cloud app: the files Nextcloud's database knows (the pg_dumpall dump the backup
#    made first) and the files its data folder holds (the bulk copy, read with everything running), compared with
#    what was uploaded and when.
# What counts: LOST = in the database but not in the data (a restore would point at missing files); BEFORE-LOST = an
# upload finished before the backup began that is missing from either; ORPHANS = in the data but not in the database
# (uploaded while the backup ran; `occ files:scan` takes them in after a restore) are said, not failed.
# Exit 0 when nothing is lost. Everything it made goes at the end (the user, its files, /run/kiwi-drill/load).
set -uo pipefail
N=${N:-400}
RT=$(command -v podman >/dev/null && echo podman || echo docker)
NC=nextcloud-aio-nextcloud
BK=$(ls /home/*/docker/kiwi/backup.sh /var/home/*/docker/kiwi/backup.sh 2>/dev/null | head -1)
W=/run/kiwi-drill/load
[ -n "$BK" ] || { echo "no backup app here"; exit 2; }
$RT inspect "$NC" >/dev/null 2>&1 || { echo "no Nextcloud (AIO) here"; exit 2; }
rm -rf "$W"; mkdir -p "$W"; chmod 700 "$W"
occ() { $RT exec -u www-data "$@"; }
URL=$(occ "$NC" php occ config:system:get overwrite.cli.url 2>/dev/null | tr -d '\r')
H=${URL#https://}; H=${H%%/*}
[ -n "$H" ] || { echo "Nextcloud's name not found"; exit 2; }
umask 077
head -c 24 /dev/urandom | base64 | tr -d '/+=' > "$W/pw"
printf 'OC_PASS=%s\n' "$(cat "$W/pw")" > "$W/env"       # (an env file: the password stays out of every command line)
if occ "$NC" php occ user:info drillload >/dev/null 2>&1; then
    occ --env-file "$W/env" "$NC" php occ user:resetpassword --password-from-env drillload >/dev/null
else
    occ --env-file "$W/env" "$NC" php occ user:add --password-from-env --display-name "Drill load" drillload >/dev/null
fi
printf 'machine %s login drillload password %s\n' "$H" "$(cat "$W/pw")" > "$W/netrc"
dav() { curl -sk --netrc-file "$W/netrc" --resolve "$H:443:127.0.0.1" "$@"; }
dav -o /dev/null -X MKCOL "https://$H/remote.php/dav/files/drillload/drill"

writer() {
    local i code sum
    for i in $(seq -w 1 "$N"); do
        [ -e "$W/stop" ] && break
        head -c 32768 /dev/urandom > "$W/f"
        sum=$(sha256sum "$W/f" | cut -c1-16)
        code=$(dav -o /dev/null -w '%{http_code}' -T "$W/f" "https://$H/remote.php/dav/files/drillload/drill/f$i")
        echo "f$i $sum $(date +%s.%N) $code" >> "$W/uploads"
        sleep 0.2
    done
}
writer & wp=$!
sleep 20
echo "backup_start $(date +%s.%N)" > "$W/times"
kiwi-stack backup > "$W/backup.log" 2>&1; rc=$?
echo "backup_end $(date +%s.%N) rc=$rc" >> "$W/times"
sleep 30
touch "$W/stop"; wait "$wp"
start=$(awk '/backup_start/ {print $2}' "$W/times")
echo "uploads: $(wc -l < "$W/uploads") ($(awk '$4 != "201" && $4 != "204"' "$W/uploads" | wc -l) not accepted), backup rc=$rc"

# the backup's own functions (restic against its first server), without running it
sed '/^case "\${1:-}" in/,$d' "$BK" > "$W/bk.sh"
# shellcheck disable=SC1091
. "$W/bk.sh"
newest() { # KIND: the newest snapshot id of the cloud app of that kind
    restic -- --no-lock --json snapshots --host "$HOST" --tag "cloud,$1" 2>/dev/null |
        python3 -c 'import json,sys; s=json.load(sys.stdin) or []; s.sort(key=lambda x: x["time"]); print(s[-1]["short_id"] if s else "")'
}
fz=$(newest frozen); bk=$(newest bulk)
echo "snapshots: frozen $fz, bulk $bk"
[ -n "$fz" ] && [ -n "$bk" ] || { echo "FAILED: no copies of the cloud app found"; exit 1; }
dumpfile=$(restic -- --no-lock ls "$fz" 2>/dev/null | grep -m1 '/dumps/cloud/.*pg_dumpall.sql$')
restic -- --no-lock dump "$fz" "$dumpfile" 2>/dev/null | grep -o 'files/drill/f[0-9]*' | sed 's#files/drill/##' | sort -u > "$W/in-db"
restic -- --no-lock ls "$bk" 2>/dev/null | grep -o '/drillload/files/drill/f[0-9]*$' | sed 's#.*/##' | sort -u > "$W/in-data"
awk -v s="$start" '($4 == "201" || $4 == "204") && $3 < s {print $1}' "$W/uploads" | sort -u > "$W/before"
lost=$(comm -23 "$W/in-db" "$W/in-data" | wc -l)
orphans=$(comm -13 "$W/in-db" "$W/in-data" | wc -l)
before_lost=$(comm -23 "$W/before" <(sort "$W/in-db" "$W/in-data" | uniq -d) | wc -l)
echo "in the database: $(wc -l < "$W/in-db"), in the data: $(wc -l < "$W/in-data"), finished before the backup: $(wc -l < "$W/before")"
echo "LOST (in the database, not in the data): $lost"
echo "BEFORE-LOST (finished before the backup, not in both): $before_lost"
echo "ORPHANS (in the data, not in the database; files:scan takes them in): $orphans"

# away with what it made
dav -o /dev/null -X DELETE "https://$H/remote.php/dav/files/drillload/drill"
occ "$NC" php occ user:delete drillload >/dev/null 2>&1
rm -rf "$W"
[ "$lost" = 0 ] && [ "$before_lost" = 0 ] && echo "PASS" && exit 0
echo "FAILED"; exit 1
