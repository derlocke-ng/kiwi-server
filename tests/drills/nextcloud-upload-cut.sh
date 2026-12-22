#!/bin/bash
# An upload that replaces a large file while Nextcloud is stopped (backlog 225; nextcloud/server issue 62853: the new content goes
# onto the live file, and a cut-off one leaves it damaged). ON the machine with the cloud app, as root, on a test network only:
# it stops Nextcloud and starts it again.
#
#   nextcloud-upload-cut.sh [web|php] [RATE]     web: the web server's container stops first, as in a switchover; php: only the
#                                                one with PHP, as in an update. RATE (60M a second): 5M is too slow for the
#                                                two minutes Nextcloud gives, and is cut
# 1. A user `drillcut` uploads OLD MB (300), then replaces the file with NEW MB (1200), past the proxy, at RATE.
# 2. After 8 s the container stops; the drill waits for the upload and starts Nextcloud again.
# 3. The file is read back: the old or the new version, whole. Exit 0 then, 1 when it is damaged.
set -uo pipefail
how=${1:-web} rate=${2:-60M} OLD=${OLD:-300} NEW=${NEW:-1200}; NC=nextcloud-aio-nextcloud; WEB=nextcloud-aio-apache
W=${W:-/var/tmp/kiwi-drill-cut}; U=drillcut
RT=$(command -v podman >/dev/null && podman container exists "$NC" && echo podman || echo docker)
"$RT" inspect "$NC" >/dev/null 2>&1 || { echo "no Nextcloud (AIO) here"; exit 2; }
umask 077; rm -rf "$W"; mkdir -p "$W"; trap 'rm -rf "$W"' EXIT
occ() { "$RT" exec -u www-data "$@"; }
unit() { if [ "$RT" = podman ]; then systemctl "$1" "$2.service"; else docker "$1" "$2" >/dev/null; fi; }
H=$(occ "$NC" php occ config:system:get overwrite.cli.url 2>/dev/null | tr -d '\r'); H=${H#*://}; H=${H%%/*}
[ -n "$H" ] || { echo "Nextcloud's name not found"; exit 2; }
head -c 24 /dev/urandom | base64 | tr -d '/+=\n' > "$W/pw"; printf 'OC_PASS=%s\n' "$(cat "$W/pw")" > "$W/env"
occ --env-file "$W/env" "$NC" php occ user:add --password-from-env "$U" >/dev/null 2>&1 || { echo "no user"; exit 2; }
printf 'user = "%s:%s"\n' "$U" "$(cat "$W/pw")" > "$W/k"; rm -f "$W/env" "$W/pw"
at() { # the web server's own address: the proxy keeps an upload until it is whole and hands it on in seconds
    echo "http://$("$RT" inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$WEB"):11000"
}
dav() { curl -s -K "$W/k" -H "Host: $H" "$@"; }
up() { for _ in $(seq 90); do [ "$(curl -s -m 5 -o /dev/null -w '%{http_code}' -H "Host: $H" "$(at)/status.php")" = 200 ] && return; sleep 2; done; echo "Nextcloud does not answer"; exit 1; }
F=remote.php/dav/files/$U/big.bin
head -c "${OLD}M" /dev/urandom > "$W/old"; head -c "${NEW}M" /dev/urandom > "$W/new"
up; echo "first version: $(dav -o /dev/null -w '%{http_code}' -T "$W/old" "$(at)/$F")"
dav -o /dev/null -w '%{http_code} after %{time_total} s, %{size_upload} bytes sent' --limit-rate "$rate" -T "$W/new" "$(at)/$F" > "$W/said" & c=$!
sleep 8; t=$(date +%s)
if [ "$how" = web ]; then unit stop "$WEB"; fi
unit stop "$NC"; echo "the stop took $(( $(date +%s) - t )) s"
wait "$c"; echo "the upload: $(cat "$W/said")"
unit start "$NC"; unit start "$WEB"; up
code=$(dav -o "$W/got" -w '%{http_code}' "$(at)/$F"); s=$(sha256sum < "$W/got") rc=0
if [ "$s" = "$(sha256sum < "$W/new")" ]; then echo "read back ($code): the new version, whole"
elif [ "$s" = "$(sha256sum < "$W/old")" ]; then echo "read back ($code): the old version, whole"
elif [ "$code" = 423 ]; then echo "the file is locked: cut off, look again in an hour"; rc=1
else echo "read back ($code): DAMAGED, $(stat -c %s "$W/got") bytes"; rc=1; fi
occ "$NC" php occ user:delete "$U" >/dev/null 2>&1
exit "$rc"
