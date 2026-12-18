#!/usr/bin/env bash
# A stand-in WebDAV server for the backup store's offsite copy (backup-server.offsite_url), on one
# machine of a network, as root (backlog 216, 18 Dec 2026). The other half: tests/drills/offsite-check.sh
# on the backup store's machine. Works where the network's settings are kept on its control node: give
# the store's machine the settings through the control page or POST /api/settings.
#
#   offsite-standin.sh up      a WebDAV server at https://<this machine's name>:18443/kiwi, with the
#                              machine's own certificate (the network's CA signed it), user `drill`, a new
#                              password in /run/kiwi-drill-dav/pw (root only; never printed); its port is
#                              opened in the machine's firewall for this run only
#   offsite-standin.sh names   what the place holds: no name it could read (no machine's name, no restic
#                              file or folder name), only encrypted ones
#   offsite-standin.sh down    the server, its data, the password and the firewall rule gone again
#
# Then: backup-server.offsite_url https://<machine>.<domain>:18443/kiwi, offsite_user drill,
# offsite_password the content of /run/kiwi-drill-dav/pw, offsite_ca the network's CA (GET /api/ca).
set -u
image=docker.io/rclone/rclone:1.76.1
port=18443
data=/var/kiwi-drill-dav
run=/run/kiwi-drill-dav
rt=$(command -v podman || command -v docker)
[ "$(id -u)" = 0 ] || { echo "as root" >&2; exit 2; }

rule_off() {
    # the rule this run put into the machine's own input chain (nftables), found by its comment
    nft -a list ruleset 2>/dev/null | awk '/^table /{t=$2" "$3} /^\tchain /{c=$2} /comment "kiwi-drill-dav"/{print t, c, $NF}' |
        while read -r fam tab ch h; do nft delete rule "$fam" "$tab" "$ch" handle "$h"; done
    ! systemctl is-active -q firewalld || firewall-cmd -q --remove-port=$port/tcp
}

case "${1:-}" in
up)
    "$rt" rm -f kiwi-drill-dav >/dev/null 2>&1; rule_off
    rm -rf "$data" "$run"; mkdir -p "$data/kiwi"; install -d -m 0700 "$run"
    (umask 077; head -c 24 /dev/urandom | base64 | tr -d '/+=\n' > "$run/pw")
    d=$(ls -d /home/*/docker/kn-nginx /var/home/*/docker/kn-nginx 2>/dev/null | head -1)
    [ -s "$d/fullchain.pem" ] || { echo "no certificate of this machine (kn-nginx)" >&2; exit 1; }
    # the password from a file, not the command line (rclone's --htpasswd would want a hash; --pass
    # is read from the environment here, so it is never in the process list)
    RCLONE_PASS=$(cat "$run/pw") "$rt" run -d --name kiwi-drill-dav --network host -e RCLONE_PASS \
        -v "$d/fullchain.pem:/c.pem:ro,z" -v "$d/privkey.pem:/k.pem:ro,z" -v "$data:/data:z" \
        "$image" serve webdav /data --addr ":$port" --cert /c.pem --key /k.pem --user drill >/dev/null || exit 1
    # its port, in the machine's own input chain where that drops by default (Debian: nftables), or firewalld
    nft -a list ruleset 2>/dev/null | awk '/^table /{t=$2" "$3} /^\tchain /{c=$2} /hook input/ && /policy drop/{print t, c}' |
        while read -r fam tab ch; do nft insert rule "$fam" "$tab" "$ch" tcp dport $port accept comment '"kiwi-drill-dav"'; done
    ! systemctl is-active -q firewalld || firewall-cmd -q --add-port=$port/tcp
    sleep 3
    "$rt" ps --format '{{.Names}}' | grep -qx kiwi-drill-dav || { "$rt" logs kiwi-drill-dav 2>&1 | tail -5; exit 1; }
    echo "stand-in up: https://$(hostname -f 2>/dev/null || hostname):$port/kiwi, user drill, password in $run/pw"
    ;;
names)
    n=$(find "$data/kiwi" -mindepth 1 | wc -l)
    [ "$n" -gt 0 ] || { echo "FAIL the place holds nothing"; exit 1; }
    seen=$(find "$data/kiwi" -mindepth 1 -printf '%f\n' | grep -E -i '\.(internal|home|lan)$|^(config|data|index|keys|locks|snapshots)$|^[0-9a-f]{64}$' | head -3)
    if [ -n "$seen" ]; then echo "FAIL the place sees readable names: $(echo "$seen" | tr '\n' ' ')"; exit 1; fi
    echo "PASS the place holds $n entries, none with a readable name"
    ;;
down)
    "$rt" rm -f kiwi-drill-dav >/dev/null 2>&1; rule_off
    rm -rf "$data" "$run"
    echo "stand-in gone"
    ;;
*)
    sed -n '2,16p' "$0"; exit 2 ;;
esac
