#!/bin/bash
# An upload that replaces a large file while Nextcloud is stopped (backlog 225; nextcloud/server issue 62853: the new content goes
# onto the live file, and a cut-off one leaves it damaged). ON the machine with the cloud app, as root, on a test network only:
# it stops Nextcloud and starts it again.
#
#   nextcloud-upload-cut.sh [web|php|stack|chunks] [RATE]
#       web      the web server's container stops first, then the one with PHP, as in a switchover; past the proxy
#       php      only the one with PHP, as in an update; past the proxy
#       stack    the whole stack stops, as in a restart of the machine; through the proxy, which has the whole upload by then
#       chunks   as stack, and the file comes in chunks, as the sync apps send it: the stop meets Nextcloud putting them together
#       RATE     how fast the client sends (60M a second); past the proxy 5M is too slow for the two minutes Nextcloud gives, and is cut
# 1. A user `drillcut` uploads OLD MB (300), then replaces the file with NEW MB (1200).
# 2. Once Nextcloud writes onto the file, the stop comes; the drill waits for the upload and starts Nextcloud again.
# 3. The file is read back: the old or the new version, whole. Exit 0 then, 1 when it is damaged.
# A fast disk hides a stop that is too short: make the file larger, or the disk slower.
set -uo pipefail
how=${1:-web} rate=${2:-60M} OLD=${OLD:-300} NEW=${NEW:-1200}; NC=nextcloud-aio-nextcloud; WEB=nextcloud-aio-apache
case $how in web|php|stack|chunks) ;; *) sed -n '2,17p' "$0"; exit 2 ;; esac
W=${W:-/var/tmp/kiwi-drill-cut}; U=drillcut
RT=$(command -v podman >/dev/null && podman container exists "$NC" && echo podman || echo docker)
"$RT" inspect "$NC" >/dev/null 2>&1 || { echo "no Nextcloud (AIO) here"; exit 2; }
umask 077; rm -rf "$W"; mkdir -p "$W"; trap 'rm -rf "$W"' EXIT
occ() { "$RT" exec -u www-data "$@"; }
unit() { if [ "$RT" = podman ]; then systemctl "$1" "$2.service"; else docker "$1" "$2" >/dev/null; fi; }
H=$(occ "$NC" php occ config:system:get overwrite.cli.url 2>/dev/null | tr -d '\r'); H=${H#*://}; H=${H%%/*}
[ -n "$H" ] || { echo "Nextcloud's name not found"; exit 2; }
head -c 24 /dev/urandom | base64 | tr -d '/+=\n' > "$W/pw"; printf 'OC_PASS=%s\n' "$(cat "$W/pw")" > "$W/env"
gone() { occ "$NC" php occ user:delete "$U" >/dev/null 2>&1; occ "$NC" rm -rf "/mnt/ncdata/$U"; }     # (a file still locked keeps the folder)
gone                                                        # (of a drill that was cut off)
occ --env-file "$W/env" "$NC" php occ user:add --password-from-env "$U" >/dev/null 2>&1 || { echo "no user"; exit 2; }
printf 'user = "%s:%s"\n' "$U" "$(cat "$W/pw")" > "$W/k"; rm -f "$W/env" "$W/pw"
at() { # the web server's own address, or the proxy: that one keeps an upload until it is whole and hands it on
    case $how in stack|chunks) echo "https://$H" ;;
        *) echo "http://$("$RT" inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$WEB"):11000" ;; esac
}
dav() { curl -sk -K "$W/k" --resolve "$H:443:127.0.0.1" -H "Host: $H" "$@"; }
up() { for _ in $(seq 90); do [ "$(dav -m 5 -o /dev/null -w '%{http_code}' "$(at)/status.php")" = 200 ] && return; sleep 2; done; echo "Nextcloud does not answer"; exit 1; }
F=remote.php/dav/files/$U/big.bin
head -c "${OLD}M" /dev/urandom > "$W/old"; head -c "${NEW}M" /dev/urandom > "$W/new"
up; echo "first version: $(dav -o /dev/null -w '%{http_code}' -T "$W/old" "$(at)/$F")"
DATA=$("$RT" inspect -f '{{range .Mounts}}{{if eq .Destination "/mnt/ncdata"}}{{.Source}}{{end}}{{end}}' "$NC")/$U/files/big.bin
said='%{http_code} after %{time_total} s, %{size_upload} bytes sent'
if [ "$how" = chunks ]; then
    to="$(at)/$F" c=$(at)/remote.php/dav/uploads/$U/drill
    dav -o /dev/null -X MKCOL -H "Destination: $to" "$c"
    split -b 50M -d -a 5 "$W/new" "$W/chunk."
    for x in "$W"/chunk.*; do
        code=$(dav -o /dev/null -w '%{http_code}' -H "Destination: $to" -H "OC-Total-Length: $(stat -c %s "$W/new")" -T "$x" "$c/$(( 10#${x##*.} + 1 ))")
        [ "$code" = 201 ] || { echo "a chunk was refused: $code"; exit 1; }
        rm "$x"
    done
    dav -o /dev/null -w "$said" -X MOVE -H "Destination: $to" -H "OC-Total-Length: $(stat -c %s "$W/new")" "$c/.file" > "$W/said" & c=$!
else
    dav -o /dev/null -w "$said" --limit-rate "$rate" -T "$W/new" "$(at)/$F" > "$W/said" & c=$!
fi
was=$(stat -c '%s %Y' "$DATA")
while [ "$(stat -c '%s %Y' "$DATA" 2>/dev/null)" = "$was" ] && kill -0 "$c" 2>/dev/null; do sleep 0.2; done
kill -0 "$c" 2>/dev/null || { echo "the upload had ended before the stop: a larger file, or a slower disk"; exit 2; }
sleep 1; t=$(date +%s); echo "stopped with $(stat -c %s "$DATA") bytes in the file"
case $how in
    web) unit stop "$WEB"; unit stop "$NC" ;;
    php) unit stop "$NC" ;;
    *)   kiwi-stack stop >/dev/null 2>&1 ;;
esac
echo "the stop took $(( $(date +%s) - t )) s"
wait "$c"; echo "the upload: $(cat "$W/said")"
case $how in web|php) unit start "$NC"; unit start "$WEB" ;; *) kiwi-stack start >/dev/null 2>&1 ;; esac
up
code=$(dav -o "$W/got" -w '%{http_code}' "$(at)/$F"); s=$(sha256sum < "$W/got") rc=0
if [ "$s" = "$(sha256sum < "$W/new")" ]; then echo "read back ($code): the new version, whole"
elif [ "$s" = "$(sha256sum < "$W/old")" ]; then echo "read back ($code): the old version, whole"
elif [ "$code" = 423 ]; then echo "the file is locked: cut off, look again in an hour ($(stat -c %s "$DATA") bytes in it)"; rc=1
else echo "read back ($code): DAMAGED, $(stat -c %s "$W/got") bytes"; rc=1; fi
echo "older versions kept: $(occ "$NC" sh -c "ls /mnt/ncdata/$U/files_versions 2>/dev/null | wc -l")"
gone
exit "$rc"
