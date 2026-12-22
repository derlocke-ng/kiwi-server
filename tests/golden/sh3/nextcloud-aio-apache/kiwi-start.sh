#!/bin/sh
# The services of Nextcloud's web server container as the image has them, with two minutes to end what runs when it stops: dinit
# kills after 10 s, and an upload cut off there damages the file it replaces (nextcloud/server issue 62853; no release has the
# fix, 22 Dec 2026). Run by the image's /start.sh, in place of its own dinit line.
d=/tmp/kiwi-dinit
mkdir -p "$d" && cd /etc/dinit.d || exit 1
for s in *; do { cat "$s"; printf '\nstop-timeout = 120\n'; } > "$d/$s"; done
exec dinit --system --container --services-dir "$d" *
