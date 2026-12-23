"""How old the OS image of a machine that runs from RAM is (backlog 332, docs/design/ram-master.md).

A master in RAM (`target: coreos-ram`) starts from its live image every time. Zincati leaves live systems alone and no
deployment is ever staged, so nothing on the machine said that a newer image is out: one stood three weeks on a kernel
with a known hole while every surface called it up to date (23 Dec 2026).

So the machine asks itself, as it asks fwupd (firmware.py): once a day, in a unit of its own, Fedora's stream file, for the
stream's newest release and when it came out. The stream is told by the running release's own number (X.Y.Z.N: Z is 3 for
stable, 2 for testing, 1 for next). What it found is kept in /run: "VERSION WHEN", or nothing while its image is the newest.
Only that file is fetched; the image itself comes in its maintenance window or with Update network (renew.py)."""
import datetime
import json
import re
import urllib.request

from . import util

NEWER = "/run/kiwi-server/os-image"         # "VERSION WHEN" of the newer release, empty: none
SINCE = "/run/kiwi-server/os-image-since"   # when this image was first behind, as far as this start of the machine knows
ASKED = "/run/kiwi-server/os-image-asked"
DAILY = 24 * 60 - 10        # minutes between two looks
STREAMS = "https://builds.coreos.fedoraproject.org/streams/%s.json"
VERSION = re.compile(r"^\d{1,3}\.(\d{8})\.\d{1,3}\.\d{1,4}$")

# a look that got no answer is tried again an hour later; the last answer stays meanwhile
LOOK = r'''#!/bin/sh
# kiwi-server: is a newer Fedora CoreOS out than the image this machine runs from (osimage.py)
have=$(. /etc/os-release; echo "${OSTREE_VERSION:-}")
case $have in *.*.3.*) stream=stable ;; *.*.2.*) stream=testing ;; *.*.1.*) stream=next ;; *) exit 0 ;; esac
said=$(curl -fsS --proto '=https' --max-time 120 "%(url)s" 2>/dev/null | tr -d ' \n\t')
new=$(printf '%%s' "$said" | grep -o '"release":"[0-9.]*"' | cut -d'"' -f4 | sort -Vu | tail -n 1)
at=$(date -d "$(printf '%%s' "$said" | grep -o '"last-modified":"[^"]*"' | head -n 1 | cut -d'"' -f4)" +%%s 2>/dev/null)
case $new in '') touch -d '-%(again)d minutes' %(asked)s; exit 0 ;; esac
case $at in ''|*[!0-9]*) at=$(date +%%s) ;; esac
if [ "$new" != "$have" ] && [ "$(printf '%%s\n' "$have" "$new" | sort -V | tail -n 1)" = "$new" ]; then
    # (since the first newer release it saw: the next one, two weeks on, does not make the wait young again)
    [ -s %(since)s ] || echo "$at" > %(since)s
    echo "$new" > %(newer)s.new
else
    rm -f %(since)s; : > %(newer)s.new
fi
mv -f %(newer)s.new %(newer)s
''' % {"url": STREAMS % "$stream", "newer": NEWER, "since": SINCE, "asked": ASKED, "again": DAILY - 60}

PROBE = r'''# a system that runs from RAM: its OS image, and whether a newer one is out (osimage.py): asked once a day, in a unit of its own
if [ -e /run/ostree-live ]; then
    kv image "$(. /etc/os-release 2>/dev/null; echo "${OSTREE_VERSION:-}")"
    if mkdir -p /run/kiwi-server 2>/dev/null && [ -w /run/kiwi-server ] && [ -z "$(find %(asked)s -mmin -%(daily)d 2>/dev/null)" ]; then
        touch %(asked)s
        cat > %(asked)s.sh <<'KIWI_IMAGE_EOF'
%(look)sKIWI_IMAGE_EOF
        systemd-run --quiet --collect --unit=kiwi-image-look /bin/sh %(asked)s.sh >/dev/null 2>&1 || true
    fi
    if [ -s %(newer)s ]; then
        kv image_newer "$(head -n 1 %(newer)s)"
        since=$(cat %(since)s 2>/dev/null)
        case $since in '' | *[!0-9]*) ;; *) kv image_waits "$(( $(date +%%s) - since ))" ;; esac
    fi
fi
''' % {"asked": ASKED, "daily": DAILY, "look": LOOK, "newer": NEWER, "since": SINCE}


def made(version):
    """The day a release says it was made (its second number), or None."""
    m = VERSION.match(str(version or ""))
    try:
        return datetime.datetime.strptime(m.group(1), "%Y%m%d").replace(tzinfo=datetime.timezone.utc) if m else None
    except ValueError:
        return None


def of(raw, now):
    """The probe's lines as data: {version, days (its age), newer (a release that is out, or ""), waits (seconds since that
    came out)}; None for a machine that starts its installed system."""
    version = str(raw.get("image") or "")
    day = made(version)
    if not day:
        return None
    newer = str(raw.get("image_newer") or "")
    waits = str(raw.get("image_waits") or "")
    return {"version": version, "days": max(0, int((now - day.timestamp()) // 86400)),
            "newer": newer if made(newer) else "", "waits": int(waits) if made(newer) and waits.isdigit() else 0}


def line(image):
    """The image and its age, as a machine's page, the app and `status` say it."""
    return "%s, %s old" % (image["version"], util.count(image["days"], "day"))


def number(version):
    """A release as numbers, to compare: 45.20261201.3.0 -> (45, 20261201, 3, 0); () for anything else."""
    return tuple(int(x) for x in str(version).split(".")) if made(version) else ()


def newer(version, than):
    """Is `version` a newer release than the other one? False when one of them is no release."""
    return bool(number(version) and number(than)) and number(version) > number(than)


def latest(stream, timeout=20):
    """The stream's newest release for a PC or a rented server, asked now: Update network by hand takes a release of this
    morning, which the machine's own daily look has not seen yet. "" when nobody answers."""
    try:
        with urllib.request.urlopen(STREAMS % stream, timeout=timeout) as r:
            said = json.loads(r.read(4 << 20))
        version = said["architectures"]["x86_64"]["artifacts"]["metal"]["release"]
    except (OSError, ValueError, KeyError, TypeError):
        return ""
    return version if made(version) else ""
