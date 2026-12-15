#!/usr/bin/bash
# The apps sh3.home's Nextcloud should have had from its first start (cloud.startup_apps, and the ones its own start
# fetches: Client Push, Office ...). Its image asks the app store once; a store that does not answer in that minute left
# a Nextcloud without calendar and contacts for good, and its push service down (the first-use walk, 15 December 2026).
# kn-cloud-apps.service runs this after every start of the stack.
set -euo pipefail

WWW_DATA=33
NC=nextcloud-aio-nextcloud
DONE=/home/user/docker/nextcloud-aio-nextcloud/apps-done        # the first start's apps were there once: what is missing later, someone removed
STORE=https://apps.nextcloud.com/api/v1/apps.json
occ() { podman exec --user "$WWW_DATA" "$NC" php /var/www/html/occ "$@"; }
there() { podman exec "$NC" sh -c 'test -d "/var/www/html/custom_apps/$1" || test -d "/var/www/html/apps/$1"' sh "$1"; }
up() {      # installed, and its start script through
    local _ status
    for _ in {1..360}; do
        status=$(occ status --output=json 2>/dev/null || true)
        if [[ $status == *'"installed":true'*'"maintenance":false'*'"needsDbUpgrade":false'* ]] \
            && podman exec "$NC" /healthcheck.sh >/dev/null 2>&1; then return 0; fi
        sleep "${KIWI_WAIT:-5}"
    done
    return 1
}
store() { podman exec "$NC" curl -fsSL -m 30 -r 0-0 -o /dev/null "$STORE" 2>/dev/null; }

up || { echo "kiwi: Nextcloud is not up: its apps are looked at again later"; exit 1; }
apps=()
if [[ ! -e $DONE ]]; then
    have=0; made=$(occ config:app:get core installedat 2>/dev/null || echo 0); made=${made%%.*}
    for app in deck twofactor_totp tasks calendar contacts notes end_to_end_encryption; do
        [[ $app == -* || $app == twofactor_totp ]] && continue       # (one to disable; one that comes with Nextcloud)
        if there "$app"; then have=1; else apps+=("$app"); fi
    done
    # an older Nextcloud that has some of them: the others were removed there, and stay so
    if (( have && $(date +%s) - ${made:-0} > 86400 )); then apps=(); fi
fi
push=0; there notify_push || push=1
if (( ! push )) && [[ -z ${apps[*]:-} ]]; then touch "$DONE"; exit 0; fi
store || { echo "kiwi: the app store does not answer: its missing apps are fetched later"; exit 1; }
missing=0
for app in "${apps[@]}"; do
    if occ app:install "$app" >/dev/null; then echo "kiwi: installed $app"; else missing=1; fi
done
(( missing )) || touch "$DONE"
if (( push )); then
    # Nextcloud's own start installs and sets up the ones it needs itself (Client Push, Office, Talk ...)
    echo "kiwi: Nextcloud starts anew, to fetch the apps its first start could not"
    systemctl restart "$NC.service"
    up && there notify_push
fi
(( ! missing ))
