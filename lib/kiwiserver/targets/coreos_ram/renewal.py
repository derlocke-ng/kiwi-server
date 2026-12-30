"""The live release, its stock ISO and the response after boot."""
import contextlib
import os
import re
import time

STOCK_ROOM = 1300 << 20         # Fedora's live ISO (1.0 GB in December 2026)
SPARE = 1 << 30                 # ...and what stays free on the disk
STOCK = re.compile(r"^fedora-coreos-(\d+\.\d+\.\d+\.\d+)-live(?:-iso)?\.([a-z0-9_]+)\.iso$")
LOOK = 'echo "image $(. /etc/os-release; echo "${OSTREE_VERSION:-}")"\n'


def look(host, reach, run):
    from ...util import KiwiError
    from . import live
    try:
        out = run(reach(host), LOOK + live.STATE_PROBE).decode(errors="replace").split("\n")
    except (KiwiError, OSError):
        return "", "unreachable"
    said = [ln.strip() for ln in out if ln.strip()]
    version = next((ln[6:].strip() for ln in said if ln.startswith("image ")), "")
    return version, said[-1] if said and said[-1] in ("ready", "busy", "blank") else "unknown"


# The machine's own daily look: the newer release it found. It found none within two days: the one it runs
DAILY_LOOK = """if [ -s %(newer)s ]; then head -n 1 %(newer)s
elif [ -n "$(find %(newer)s -mmin -2880 2>/dev/null)" ]; then . /etc/os-release; echo "${OSTREE_VERSION:-}"; fi 2>/dev/null || true"""


def latest(host, sleep=time.sleep, clock=time.monotonic):
    """The stream's newest release. Asked again for a minute: right after its master's apply the control node's own way to the Internet
    can still be on its way back (kiwi2, 30 Dec 2026, twice). Then what the machine's last daily check says."""
    from ... import osimage, remote
    stream = str(host.cfg["coreos"]["stream"])
    end = clock() + 60
    newest = osimage.latest(stream)
    while not newest and end - clock() > 1:
        sleep(min(10, end - clock()))
        newest = osimage.latest(stream, timeout=max(5, min(20, end - clock())))
    if not newest:
        newest = remote.run(remote.reach(host), DAILY_LOOK % {"newer": osimage.NEWER}).decode(errors="replace").strip()
    return stream, newest


def base_iso(tc, stream, cache):
    from ... import iso
    return iso.fcos_base_iso(tc, stream, cache)


def stock_version(path):
    """The release a stock live ISO is of, by its name. KiwiError when it is none for a rented server (x86_64)."""
    from ...util import KiwiError
    m = STOCK.match(os.path.basename(path))
    if not m:
        raise KiwiError("%s is no Fedora CoreOS live image" % os.path.basename(path))
    if m.group(2) != "x86_64":
        raise KiwiError("%s is for another processor (%s)" % (os.path.basename(path), m.group(2)))
    return m.group(1)


def tidy(cache_dir, media_dir):
    """The stock CoreOS images on a control node's disk that no install media there are made from: a gigabyte each, and
    fetched again when one is needed. A controller keeps its own."""
    from ... import thin
    if not thin.wanted() or not os.path.isdir(cache_dir):
        return []
    needed = set()
    for d, _dirs, files in os.walk(media_dir) if os.path.isdir(media_dir) else ():
        needed |= {os.path.basename((thin._read(os.path.join(d, f)) or {}).get("base") or "") for f in files if f.endswith(thin.END)}
    gone = [f for f in sorted(os.listdir(cache_dir)) if STOCK.match(f) and f not in needed]
    for f in gone:
        for p in (f, f + ".sig"):
            with contextlib.suppress(OSError):
                os.remove(os.path.join(cache_dir, p))
    return gone


def room(cache_dir, media_dir, version, free=None):
    """KiwiError when the disk has no room for the download, and for the image where it is kept whole."""
    from ... import thin
    from ...util import KiwiError
    os.makedirs(cache_dir, exist_ok=True)
    free = free or (lambda d: os.statvfs(d).f_bavail * os.statvfs(d).f_frsize)
    there = any((STOCK.match(f) or [None, None])[1] == version for f in os.listdir(cache_dir))
    need = (0 if there else STOCK_ROOM) + (0 if thin.wanted() else STOCK_ROOM)
    have = free(cache_dir)
    if need and have < need + SPARE:
        raise KiwiError("no room for its new OS image: %.1f GB are free on this disk, %.1f GB are needed. Nothing was changed"
                        % (have / 1e9, (need + SPARE) / 1e9))
