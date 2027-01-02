#!/bin/sh
# The services of Nextcloud's web server container as the image has them, with two minutes to end what runs when it stops: dinit
# kills after 10 s, and an upload cut off there damages the file it replaces (nextcloud/server issue 62853; no release has the
# fix, 22 Dec 2026). Run by the image's /start.sh, in place of its own dinit line.
d=/tmp/kiwi-dinit
mkdir -p "$d" && cd /etc/dinit.d || exit 1
# its Caddyfile takes X-Real-IP away, the address nginx saw (kiwi.config.php): Nextcloud took everybody for 127.0.0.1, and one
# device's refused logins shut all the others out (2 Jan 2027). nginx sets the header on every request, nobody else gets here.
[ ! -f /tmp/Caddyfile ] || sed -i '/^[[:space:]]*request_header -X-Real-IP$/d' /tmp/Caddyfile
for s in *; do { cat "$s"; printf '\nstop-timeout = 120\n'; } > "$d/$s"; done
exec dinit --system --container --services-dir "$d" *
