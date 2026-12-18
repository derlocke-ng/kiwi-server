#!/bin/bash
# Nextcloud in use while it changes machines (backlog 66; the owner, 18 Dec 2026: "when one instance updates ... that I
# still can sync my data"). A client uploads without pause through Nextcloud's name, retrying a refused file as the sync
# apps do, while somebody switches the app over to its warm standby. On a test network only, as root:
#
#   nextcloud-switchover.sh user          on the machine that runs Nextcloud: the user `drillswitch`, its new password in
#                                         /run/kiwi-drill/switch/pw (root only, never printed)
#   nextcloud-switchover.sh start NAME    on another machine of the network, with that password in the same place: uploads
#                                         to https://NAME begin (unit kiwi-drill-switch; ends by itself after LIMIT s, 1800)
#   nextcloud-switchover.sh look          how many uploads were accepted, and the gaps so far
#   nextcloud-switchover.sh check NAME    the uploads end; every accepted file is read back and compared (sha256)
#   nextcloud-switchover.sh gone          the client's files and unit; on Nextcloud's machine the user too
#
# What counts: LOST = accepted (201/204) and not there afterwards, or with other content. Exit 1 when one is.
set -uo pipefail
W=/run/kiwi-drill/switch
U=drillswitch
NC=nextcloud-aio-nextcloud
RT=$(command -v podman >/dev/null && echo podman || echo docker)
[ "$(id -u)" = 0 ] || { echo "as root" >&2; exit 2; }
umask 077
mkdir -p "$W"
dav() { curl -sk --netrc-file "$W/netrc" --connect-timeout 3 "$@"; }
gaps() {    # the accepted uploads, and every pause of more than 5 s between two of them
    awk '$5 == "201" || $5 == "204" {n++; if (p && $4 - p > 5) printf "  gap of %.0f s: %s to %s\n", $4 - p, strftime("%H:%M:%S", p), strftime("%H:%M:%S", $4); p = $4}
         $5 != "201" && $5 != "204" {bad[$5]++}
         END {printf "accepted %d, last at %s; refused:", n, strftime("%H:%M:%S", p); for (c in bad) printf " %s×%d", c, bad[c]; print ""}' "$W/uploads"
}

case "${1:-}" in
user)
    head -c 24 /dev/urandom | base64 | tr -d '/+=\n' > "$W/pw"
    printf 'OC_PASS=%s\n' "$(cat "$W/pw")" > "$W/env"
    how=(user:add --password-from-env --display-name "Drill switch" "$U")
    "$RT" exec -u www-data "$NC" php occ user:info "$U" >/dev/null 2>&1 && how=(user:resetpassword --password-from-env "$U")
    "$RT" exec -u www-data --env-file "$W/env" "$NC" php occ "${how[@]}" >/dev/null 2>&1; rc=$?
    rm -f "$W/env"
    [ $rc = 0 ] && echo "user $U made" || { echo "FAIL no user"; exit 1; }
    ;;
start)
    name=${2:?the name of Nextcloud}
    [ -s "$W/pw" ] || { echo "no password in $W/pw" >&2; exit 2; }
    printf 'machine %s login %s password %s\n' "$name" "$U" "$(cat "$W/pw")" > "$W/netrc"
    rm -f "$W/uploads" "$W/stop"
    code=$(dav -m 20 -o /dev/null -w '%{http_code}' -X MKCOL "https://$name/remote.php/dav/files/$U/drill")
    case $code in 201|405) ;; *) echo "FAIL Nextcloud does not take the folder: $code"; exit 1 ;; esac
    cp "$0" "$W/run.sh"
    systemctl reset-failed kiwi-drill-switch 2>/dev/null
    systemd-run --quiet --unit=kiwi-drill-switch bash "$W/run.sh" writer "$name" && echo "uploads to $name run"
    ;;
writer)
    name=$2; i=0; end=$(( $(date +%s) + ${LIMIT:-1800} ))
    while [ ! -e "$W/stop" ] && [ "$(date +%s)" -lt "$end" ]; do
        i=$((i + 1)); f=$(printf 'f%05d' "$i")
        head -c 32768 /dev/urandom > "$W/f"; sum=$(sha256sum "$W/f" | cut -c1-64)
        while [ ! -e "$W/stop" ]; do
            t=$(date +%s.%N)
            code=$(dav -m 15 -o /dev/null -w '%{http_code}' -T "$W/f" "https://$name/remote.php/dav/files/$U/drill/$f")
            echo "$f $sum $t $(date +%s.%N) $code" >> "$W/uploads"
            case $code in 201|204) break ;; esac
            sleep 1
        done
        sleep 0.3
    done
    ;;
look)
    gaps ;;
check)
    name=${2:?the name of Nextcloud}
    touch "$W/stop"
    for _ in $(seq 1 20); do systemctl is-active -q kiwi-drill-switch || break; sleep 1; done
    gaps
    export W U name
    rm -f "$W/late"
    awk '$5 == "201" || $5 == "204" {print $1, $2}' "$W/uploads" | sort -u > "$W/want"
    # a read that fails says nothing about the file: asked again, up to six times over half a minute
    # shellcheck disable=SC2016
    xargs -P 6 -L 1 bash -c 'for n in 1 2 3 4 5 6; do
            got=$(curl -skf --netrc-file "$W/netrc" -m 20 "https://$name/remote.php/dav/files/$U/drill/$0" | sha256sum | cut -c1-64)
            [ "$got" = "$1" ] && { [ "$n" = 1 ] || echo "$0" >> "$W/late"; exit 0; }
            sleep 6
        done; echo "$0"' < "$W/want" > "$W/lost"
    [ ! -s "$W/late" ] || echo "read only at a second try: $(wc -l < "$W/late")"
    n=$(wc -l < "$W/want"); l=$(wc -l < "$W/lost")
    echo "accepted files $n, LOST $l $(head -5 "$W/lost" | tr '\n' ' ')"
    [ "$n" -gt 0 ] && [ "$l" = 0 ] && echo PASS && exit 0
    echo FAILED; exit 1
    ;;
gone)
    touch "$W/stop"; systemctl stop kiwi-drill-switch 2>/dev/null
    if "$RT" inspect "$NC" >/dev/null 2>&1; then "$RT" exec -u www-data "$NC" php occ user:delete "$U" 2>&1 | tail -1; fi
    rm -rf "$W"; echo "gone"
    ;;
*)
    sed -n '2,16p' "$0"; exit 2 ;;
esac
