"""A board's disk image onto its SD card (backlog 542), beside its Download: on this computer through UDisks2 (stick.py:
the computer's password dialog asks where it wants to), or in a machine of the network that has the card in a reader,
over its SSH as root. The owner, 26 Dec 2026: "Just make sure that we don't overwrite stuff we shouldn't." So the same
rules on both ways, from the machine's own lsblk:

- offered: a whole drive that is plainly removable (on USB, removable, or an SD card on the board's own slot); never one
  that holds the system, has anything mounted (but a desktop's automount of the card itself), is in use (an open LUKS
  volume, LVM, swap, a RAID member), is write-protected, has no name that stays (by-id), is a disk of the network's record
  or too small for the image. Internal disks are not listed at all;
- what is on it is shown before (model, size, serial, partitions, file systems, labels);
- what is not plainly an SD card (a USB stick or disk, a drive over CARD_MOST) is written only with its name typed;
- the drive is named by its by-id name and checked again right before the first byte: what was shown (`seen`), its size
  and serial; another one under that name is refused;
- the card's first MiB is zeroed first and written last, and the whole image is read back and compared: a write that is
  cut off or does not read back leaves no partition table, nothing that reads as a written card."""
import hashlib
import json
import lzma
import os
import re
import shlex
import struct
import subprocess
import threading

from . import util
from .util import KiwiError

HEAD = 1 << 20                  # the image's first MiB (its partition table, a boot loader): written last
CHUNK = 4 * 1024 * 1024
CARD_MOST = 256 * 10 ** 9       # bytes: a bigger drive is no plain SD card; it is written only with its name typed
# mount points of a running system: a drive that holds one is the machine's own (facts.SYSTEM_MOUNTS, and below /boot and
# /sysroot); anything else mounted is somebody's in use
SYSTEM = re.compile(r"/|/(boot|efi|usr|var|etc|home|root|nix)|/var/home|/(boot|sysroot)(/.*)?")
# where a desktop mounts removable media by itself (UDisks2: /run/media/PERSON/LABEL, /media/PERSON/LABEL): unmounted before
# the write, after the question showed it. A mount of fstab's at /media/NAME is somebody's and refused
AUTOMOUNT = re.compile(r"/(run/)?media/[^/]+/[^/]+")
NOT_DRIVES = re.compile(r"(loop|zram|ram|sr|nbd|md|dm-|fd)\d*|mmcblk\d+(boot\d+|rpmb)")
# what an SD card reader calls itself (its model, its by-id name): "SD/MMC", "Card Reader", "USB3.0 CRW -SD", "microSD"
CARD_WORDS = re.compile(r"(?i)\b(sd|mmc|sdhc|sdxc|micro ?sd|card|cardreader|reader|crw|rdf\d*)\b")
BY_ID = re.compile(r"/dev/disk/by-id/[A-Za-z0-9._:+@,=-]{1,200}")
SEEN = re.compile(r"[0-9a-f]{16}")

# lsblk with all it knows, as JSON with sizes in bytes; then each by-id name and its device (an lsblk older than 2.39 has
# no ID-LINK). Read-only.
PROBE = r"""lsblk -J -b -O 2>/dev/null || lsblk -J -b -o NAME,PATH,TYPE,TRAN,RM,HOTPLUG,RO,SIZE,MODEL,VENDOR,SERIAL,FSTYPE,LABEL,UUID,MOUNTPOINT
echo '--- by-id'
for l in /dev/disk/by-id/*; do [ -e "$l" ] && echo "$(readlink -f "$l") ${l##*/}"; done 2>/dev/null
true
"""


def _walk(d):
    yield d
    for c in d.get("children") or []:
        yield from _walk(c)


def _mounts(x):
    return [m for m in (x.get("mountpoints") or ([x["mountpoint"]] if x.get("mountpoint") else [])) if m]


def _yes(v):
    return v in (True, 1, "1", "true")


def size_said(n):
    """Bytes as a person says a drive's size: 32 GB, 512 MB."""
    n = int(n or 0)
    if n >= 10 ** 10:
        return "%d GB" % round(n / 10 ** 9)
    return ("%.1f GB" % (n / 10 ** 9)).replace(".0 ", " ") if n >= 10 ** 9 else "%d MB" % max(1, round(n / 10 ** 6))


def parse_probe(text):
    """(lsblk's JSON, {/dev/sdX: [by-id names]}) of PROBE's output."""
    body, _sep, links = str(text or "").partition("--- by-id")
    ids = {}
    for line in links.splitlines():
        dev, _s, name = line.strip().partition(" ")
        if dev and name:
            ids.setdefault(dev, []).append(name)
    return body, ids


def drives(text, links=None, known=None, need=0):
    """The drives an image may go to, from lsblk's JSON (`lsblk -J -b -O`; `links`: {/dev/sdX: [by-id names]} where lsblk
    has no ID-LINK): [{name, dev, id, size, size_said, model, serial, tran, kind (card or drive), parts, refused, ask, unmount,
    seen}]. `refused`: why it is never written; `ask`: why it is written only with its name typed (it is not plainly an SD
    card); both "" for a plain SD card. `known`: known_names()'s, the network's own disks; `need`: the image's bytes. Only
    drives that are removable at all are listed: an internal disk is never offered."""
    try:
        devs = json.loads(text).get("blockdevices") or []
    except (ValueError, AttributeError, TypeError):
        return []
    known = known or {}
    names = {str(d.get("name") or "") for d in devs}
    out = []
    for d in devs:
        name = str(d.get("name") or "")
        if d.get("type") != "disk" or NOT_DRIVES.fullmatch(name):
            continue
        tran = str(d.get("tran") or "")
        mmc = tran == "mmc" or name.startswith("mmcblk")
        if mmc and name + "boot0" in names:
            continue                    # an eMMC soldered to the board (it has boot partitions), never an SD card
        if not (tran == "usb" or mmc or _yes(d.get("rm"))):
            continue                    # an internal disk, a hot-swap bay's too: never offered
        dev = str(d.get("path") or "/dev/" + name)
        ids = sorted(set(([d["id-link"]] if d.get("id-link") else []) + list((links or {}).get(dev) or [])))
        ids = [i for i in ids if not re.match(r"(wwn|nvme-eui|dm-|lvm-|md-)", i)]
        own = ([i for i in ids if i.startswith(("usb-", "mmc-"))] or ids)
        ident = "/dev/disk/by-id/" + own[0] if own else ""
        model = " ".join(x.strip() for x in (d.get("vendor"), d.get("model")) if x and x.strip() and not x.strip().startswith("0x"))
        everything = list(_walk(d))
        parts = [{"name": str(x.get("name") or ""), "size": int(x.get("size") or 0), "fstype": str(x.get("fstype") or ""),
                  "label": str(x.get("label") or x.get("partlabel") or ""), "uuid": str(x.get("uuid") or ""),
                  "mounts": _mounts(x), "type": str(x.get("type") or "")} for x in everything[1:] if x.get("type") == "part"]
        if not parts and (d.get("fstype") or _mounts(d)):     # a file system on the whole drive (a "superfloppy" stick)
            parts = [{"name": name, "size": int(d.get("size") or 0), "fstype": str(d.get("fstype") or ""),
                      "label": str(d.get("label") or ""), "uuid": str(d.get("uuid") or ""), "mounts": _mounts(d), "type": "disk"}]
        size = int(d.get("size") or 0)
        card = mmc or bool(CARD_WORDS.search(re.sub(r"[_/-]", " ", model + " " + " ".join(ids))))
        mounts = [m for x in everything for m in _mounts(x)]
        held = [x for x in everything[1:] if x.get("type") not in ("part", "disk")]
        refused = ""
        if any(SYSTEM.fullmatch(m) for m in mounts):
            refused = "The system runs from it"
        elif "[SWAP]" in mounts or any(x.get("fstype") == "swap" and x.get("type") != "part" for x in held):
            refused = "Swap in use on it"
        elif any(x.get("type") == "crypt" for x in held):
            refused = "A LUKS volume on it is open"
        elif any(x.get("type") == "lvm" for x in held) or any(x.get("fstype") == "LVM2_member" for x in everything):
            refused = "Holds LVM volumes"
        elif any(str(x.get("type") or "").startswith("raid") for x in held) or any(
                x.get("fstype") in ("linux_raid_member", "isw_raid_member", "ddf_raid_member", "zfs_member") for x in everything):
            refused = "A RAID member"
        elif held:
            refused = "In use: %s" % held[0].get("name")
        elif any(not AUTOMOUNT.fullmatch(m) for m in mounts):
            refused = "Mounted at %s" % next(m for m in mounts if not AUTOMOUNT.fullmatch(m))
        elif _yes(d.get("ro")):
            refused = "Write-protected: its lock switch"
        elif not BY_ID.fullmatch(ident or ""):
            refused = "Has no name that stays (by-id)"
        if not refused and not size:
            refused = "No card in the reader"
        ask = ""
        if not refused:
            if not card:
                ask = ("Not removable: a USB disk" if not _yes(d.get("rm")) else "Not an SD card: a USB drive" if tran == "usb"
                       else "Not an SD card")
            elif size > CARD_MOST:
                ask = "Bigger than %d GB" % (CARD_MOST // 10 ** 9)
        x = {"name": name, "dev": dev, "id": ident, "size": size, "size_said": size_said(size), "model": model or "No model name",
             "serial": str(d.get("serial") or "").strip(), "tran": "mmc" if mmc else tran, "kind": "card" if card else "drive",
             "parts": parts, "refused": refused, "ask": ask, "unmount": [m for m in mounts if AUTOMOUNT.fullmatch(m)]}
        x["seen"] = seen(x)
        out.append(judged(x, known, need))
    return out


def judged(d, known=None, need=0):
    """A drive of drives() with what it is refused for beyond its machine's own look: a disk the network knows (known_names),
    or too small for the image (`need` bytes). (A machine's report has its drives without these: they are added where the
    drives are shown, and looked at again before a write.)"""
    if d["refused"]:
        return d
    why = known_why(known or {}, d["id"], d["serial"], d["parts"])
    if not why and need and d["size"] < need:
        why = "Holds %s, the image needs %s" % (size_said(d["size"]), size_said(need))
    return dict(d, refused=why, ask="" if why else d["ask"]) if why else d


def seen(drive):
    """A mark of what the person was shown of a drive: its name that stays, size, serial, model, and what is on it. It goes
    along with the write; a drive that is not as shown by then is not written."""
    text = json.dumps([drive.get("id"), drive.get("size"), drive.get("serial"), drive.get("model"),
                       [[p["name"], p["size"], p["fstype"], p["label"], p["uuid"]] for p in drive.get("parts") or []]])
    return hashlib.sha256(text.encode()).hexdigest()[:16]


def known_names(data, said=None):
    """{name: why}: the disks the network's record knows, never offered for a card: every disk its fleet file names (a
    data disk's LABEL=, UUID=, /dev/disk/by-id/…, wherever it stands), and the system and data disks its machines
    reported (`said`: {machine: its facts}, their drives)."""
    out = {}

    def note(token, why):
        out.setdefault(token, why)

    def walk(v, where):
        if isinstance(v, dict):
            for x in v.values():
                walk(x, where)
        elif isinstance(v, list):
            for x in v:
                walk(x, where)
        elif isinstance(v, str):
            for kind, val in re.findall(r"\b(LABEL|UUID|PARTUUID|PARTLABEL)=([^\s,]+)", v):
                note("%s=%s" % (kind.lower().replace("part", ""), val), where)
            for val in re.findall(r"/dev/disk/by-(?:id|uuid|label|partuuid)/[^\s,]+", v):
                note(val, where)
    hosts = (data or {}).get("hosts")
    for name, h in (hosts.items() if isinstance(hosts, dict) else ()):
        walk(h, str(name))
    walk({k: v for k, v in (data or {}).items() if k != "hosts"}, "")
    for host, f in (said or {}).items():
        for d in (f or {}).get("drives") or []:
            if d.get("is") in ("system", "data") and d.get("id"):
                note(d["id"], host)
    return out


def known_why(known, ident, serial, parts):
    """Why a drive is one of the network's own disks (known_names), or ""."""
    def why(where):
        return "A disk of the network (%s)" % where if where else "A disk of the network's record"
    if ident and ident in known:
        return why(known[ident])
    for p in parts or []:
        for token in ("uuid=%s" % p["uuid"] if p["uuid"] else "", "label=%s" % p["label"] if p["label"] else "",
                      "/dev/disk/by-uuid/%s" % p["uuid"] if p["uuid"] else "", "/dev/disk/by-label/%s" % p["label"] if p["label"] else ""):
            if token and token in known:
                return why(known[token])
    serial = str(serial or "").strip()
    named = [t for t in known if t.startswith("/dev/disk/by-id/") and len(serial) >= 6 and serial in t]
    if named:
        return why(known[named[0]])
    return ""


def on_it(drive):
    """What is on a drive, a line each: [(title, line)] as the question shows them."""
    out = []
    for p in drive.get("parts") or []:
        what = " · ".join(x for x in (p["fstype"] or "No file system", p["label"]) if x)
        if p["mounts"]:
            what += " · unmounted first" if all(AUTOMOUNT.fullmatch(m) for m in p["mounts"]) else " · mounted"
        out.append(("%s · %s" % (p["name"], size_said(p["size"])), what))
    return out


def pick(found, ident):
    """The drive of `found` (drives()) that has this name that stays, or a KiwiError."""
    d = next((x for x in found if x["id"] == ident), None)
    if not d:
        raise KiwiError("%s is no SD card or USB drive there (taken out?): nothing was written" % ident)
    return d


def allowed(d, seen_as="", typed=""):
    """A KiwiError when the drive may not be written as asked: refused, not as it was shown, or its name not typed where it
    has to be."""
    if d["refused"]:
        raise KiwiError("%s (%s, %s): %s. Nothing was written" % (d["name"], d["model"], d["size_said"], d["refused"]))
    if seen_as and seen_as != d["seen"]:
        raise KiwiError("%s is not as it was shown: another card, or what is on it changed. Nothing was written: look at it again"
                        % d["name"])
    if d["ask"] and (typed or "").strip() != d["name"]:
        raise KiwiError("%s is not plainly an SD card (%s): type its name, %s, to write it. Nothing was written"
                        % (d["name"], d["ask"].lower(), d["name"]))


# ---- the image ----------------------------------------------------------------------------------------------------------

def _varint(buf, i):
    n = shift = 0
    while True:
        b = buf[i]
        n |= (b & 0x7f) << shift
        i += 1
        if not b & 0x80:
            return n, i
        shift += 7
        if shift > 63:
            raise ValueError("varint")


def unpacked_size(path):
    """The bytes the image has when written: its own size, or an .img.xz's from the xz index (every stream of it)."""
    if not path.endswith(".xz"):
        return os.path.getsize(path)
    total = 0
    with open(path, "rb") as fh:
        end = fh.seek(0, 2)
        while end > 0:
            fh.seek(end - 12)
            foot = fh.read(12)
            if foot == b"\0" * 12 or foot[-4:] == b"\0\0\0\0":     # stream padding between streams
                end -= 4
                continue
            if foot[10:] != b"YZ":
                raise KiwiError("%s is not an xz file" % path)
            back = (struct.unpack("<I", foot[4:8])[0] + 1) * 4
            fh.seek(end - 12 - back)
            index = fh.read(back)
            if not index or index[0] != 0:
                raise KiwiError("%s: its xz index is broken" % path)
            count, i = _varint(index, 1)
            blocks = 0
            for _ in range(count):
                unpadded, i = _varint(index, i)
                raw, i = _varint(index, i)
                blocks += (unpadded + 3) & ~3
                total += raw
            end -= 12 + back + blocks + 12
        if end != 0:
            raise KiwiError("%s: its xz streams do not add up" % path)
    return total


def file_sum(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(CHUNK), b""):
            h.update(chunk)
    return h.hexdigest()


def _unpacked(fh):
    """An .xz file's bytes unpacked, chunk by chunk: every stream of it, and the zero bytes of padding between them (which
    Python's own lzma.open takes for the end)."""
    dec = lzma.LZMADecompressor(lzma.FORMAT_XZ)
    while True:
        got = fh.read(CHUNK)
        if not got:
            if not dec.eof:
                raise lzma.LZMAError("the file ends inside an xz stream")
            return
        while got:
            if dec.eof:
                got = got.lstrip(b"\0")
                if not got:
                    break
                dec = lzma.LZMADecompressor(lzma.FORMAT_XZ)
            out = dec.decompress(got, CHUNK)
            got = dec.unused_data if dec.eof else b""
            while out:
                yield out
                out = b"" if dec.eof or dec.needs_input else dec.decompress(b"", CHUNK)


def image_chunks(path, total):
    """The image as written, chunk by chunk (an .img.xz unpacked on the way: written as it is, it gives a broken card),
    with what it summed: yields bytes, then returns the SHA-256 of what was written."""
    raw = hashlib.sha256()
    n = 0
    with open(path, "rb") as fh:
        src = _unpacked(fh) if path.endswith(".xz") else iter(lambda: fh.read(CHUNK), b"")
        try:
            for chunk in src:
                raw.update(chunk)
                n += len(chunk)
                yield chunk
        except lzma.LZMAError as e:
            raise KiwiError("%s is broken (%s): nothing usable was written; build it again" % (os.path.basename(path), e))
    if n != total:
        raise KiwiError("%s unpacked to %d bytes, its index says %d: build it again" % (os.path.basename(path), n, total))
    return raw.hexdigest()


def check_image(path, sha256=""):
    """(bytes it unpacks to, its SHA-256) of an image to write, or a KiwiError: not there, not a disk image, or not the file the
    build named (`sha256`)."""
    if not os.path.isfile(path):
        raise KiwiError("%s: no such file" % path)
    if not path.endswith((".img", ".img.xz")):
        raise KiwiError("%s is no disk image (.img or .img.xz)" % os.path.basename(path))
    total = unpacked_size(path)
    if total < HEAD or total % 512:
        raise KiwiError("%s is no disk image: %d bytes" % (os.path.basename(path), total))
    got = file_sum(path)
    if sha256 and got != sha256.lower():
        raise KiwiError("%s is not the file its build made (SHA-256 %s…, the build said %s…): nothing was written; build it again"
                        % (os.path.basename(path), got[:12], sha256[:12]))
    return total, got


# ---- written here: a file descriptor of the drive (UDisks2's, stick.py) --------------------------------------------------

def _pwrite(fd, data, at):
    view = memoryview(data)
    while view:
        n = os.pwrite(fd, view, at)
        view, at = view[n:], at + n


def write_fd(fd, path, total, drive_size, progress=None, reads=None):
    """The image onto the drive open as `fd` (read and write): its first and last MiB zeroed, the image from its second MiB
    on, then its first MiB, then all of it read back. Returns the SHA-256 of what was written; a KiwiError when it does not
    read back (its first MiB is zeroed again then). `reads`: another descriptor to read back with."""
    if drive_size < total:
        raise KiwiError("the drive holds %s, the image needs %s: nothing was written" % (size_said(drive_size), size_said(total)))
    zero = bytes(HEAD)
    _pwrite(fd, zero, 0)
    _pwrite(fd, zero, max(HEAD, drive_size - HEAD))
    os.fsync(fd)
    head, at, step = bytearray(), 0, max(total // 20, CHUNK)
    chunks = image_chunks(path, total)
    while True:
        try:
            chunk = next(chunks)
        except StopIteration as e:
            raw = e.value
            break
        if len(head) < HEAD:            # (the first MiB is kept back: written last)
            take = chunk[:HEAD - len(head)]
            head += take
            chunk, at = chunk[len(take):], len(head)
        if chunk:
            _pwrite(fd, chunk, at)
            before, at = at, at + len(chunk)
            if progress and at // step != before // step:
                progress(at, total)
    os.fsync(fd)
    _pwrite(fd, bytes(head), 0)
    os.fsync(fd)
    if progress:
        progress(total, total)
    back = read_back(reads if reads is not None else fd, total)
    if back != raw:
        _pwrite(fd, zero, 0)
        os.fsync(fd)
        raise KiwiError("the card does not read back as written (SHA-256 %s…, written %s…): it is not usable; its partition "
                        "table was cleared. Try another card" % (back[:12], raw[:12]))
    return raw


def read_back(fd, total):
    """The SHA-256 of the drive's first `total` bytes, from the drive, not this computer's cache."""
    try:
        os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)     # (fsynced: clean, so dropped; the reads below go to the card)
    except (AttributeError, OSError):
        pass
    h, at = hashlib.sha256(), 0
    while at < total:
        b = os.pread(fd, min(CHUNK, total - at), at)
        if not b:
            raise KiwiError("the card ended at %s while it was read back: it is not usable" % size_said(at))
        h.update(b)
        at += len(b)
    return h.hexdigest()


# ---- written in a machine of the network: over its SSH, as root ----------------------------------------------------------

# On the machine, as root, in one go: the drive by its name that stays, checked again right before the first byte (the same
# size and serial as shown, nothing of it mounted, held or swap; the desktop's automounts it showed unmounted first), its
# first and last MiB zeroed, then from stdin the image from its second MiB on and then its first MiB, then read back past
# the cache. Exit 20-23: not written, and why on stderr.
WRITE_ON = r"""set -eu
id=%(id)s; size=%(size)d; serial=%(serial)s; total=%(total)d; head=%(head)d
dev=$(readlink -f "$id" 2>/dev/null || true)
[ -n "$dev" ] && [ -b "$dev" ] || { echo "kiwi-card: $id is not there any more" >&2; exit 20; }
[ "$(blockdev --getsize64 "$dev")" = "$size" ] || { echo "kiwi-card: $dev has another size now: another card" >&2; exit 21; }
[ "$(lsblk -dno SERIAL "$dev" 2>/dev/null | tr -d ' ')" = "$serial" ] || { echo "kiwi-card: $dev has another serial now: another drive" >&2; exit 21; }
for m in %(unmount)s; do umount "$m"; done
for p in $(lsblk -lnpo NAME "$dev"); do
    if findmnt -rno TARGET -S "$p" >/dev/null 2>&1; then echo "kiwi-card: $p is mounted" >&2; exit 22; fi
    if grep -q "^$p " /proc/swaps; then echo "kiwi-card: $p is swap in use" >&2; exit 22; fi
    if [ -n "$(ls -A "/sys/class/block/${p##*/}/holders" 2>/dev/null)" ]; then echo "kiwi-card: $p is in use" >&2; exit 22; fi
done
[ "$(cat "/sys/class/block/${dev##*/}/ro" 2>/dev/null || echo 0)" = 0 ] || { echo "kiwi-card: $dev is write-protected" >&2; exit 22; }
echo "kiwi-card start"
dd if=/dev/zero of="$dev" bs="$head" count=1 conv=notrunc,fsync status=none
dd if=/dev/zero of="$dev" bs="$head" count=1 seek=$((size - head)) oflag=seek_bytes conv=notrunc,fsync status=none
dd of="$dev" bs=1M seek="$head" oflag=seek_bytes iflag=fullblock,count_bytes count=$((total - head)) conv=notrunc,fsync status=none
umask 077; first=$(mktemp /run/kiwi-card.XXXXXX); trap 'rm -f "$first"' EXIT
dd of="$first" bs="$head" iflag=fullblock,count_bytes count="$head" status=none
[ "$(stat -c %%s "$first")" = "$head" ] || { echo "kiwi-card: the image broke off before its first MiB came" >&2; exit 23; }
dd if="$first" of="$dev" bs="$head" conv=notrunc,fsync status=none
blockdev --flushbufs "$dev"
echo "kiwi-card back $(dd if="$dev" bs=1M iflag=direct,count_bytes count="$total" status=none | sha256sum | cut -d' ' -f1)"
blockdev --rereadpt "$dev" 2>/dev/null || true      # (its new partitions in the machine's next report)
"""
# the card's first MiB zeroed again, when it did not read back or the write broke off
CLEAR = r"""dev=$(readlink -f %(id)s) && [ -b "$dev" ] && [ "$(blockdev --getsize64 "$dev")" = %(size)d ] && dd if=/dev/zero of="$dev" bs=1M count=1 conv=notrunc,fsync status=none"""


def probe_on(tgt):
    """(lsblk's JSON, by-id names) of a machine, as PROBE gives them, over its SSH."""
    from . import remote
    return parse_probe(remote.run(tgt, PROBE, timeout=60).decode(errors="replace"))


def write_on(tgt, drive, path, total, progress=None, popen=subprocess.Popen):
    """The image onto `drive` (drives()) in the machine at `tgt`, unpacked here and sent over SSH (WRITE_ON). Returns the
    SHA-256 of what was written; a KiwiError when it was not, or not as it should."""
    from . import remote
    script = WRITE_ON % {"id": shlex.quote(drive["id"]), "size": drive["size"], "serial": shlex.quote(drive["serial"]),
                         "total": total, "head": HEAD, "unmount": " ".join(shlex.quote(m) for m in drive["unmount"]) or ""}
    argv = ["ssh"] + remote._strict(remote.ssh_opts()) + [tgt, "sudo sh -c " + shlex.quote(script)]
    try:
        p = popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except FileNotFoundError:
        raise KiwiError("ssh is not installed")
    said, lines = [], []
    told = threading.Thread(target=lambda: said.append(p.stderr.read()), daemon=True)
    heard = threading.Thread(target=lambda: lines.extend(p.stdout.read().decode(errors="replace").splitlines()), daemon=True)
    told.start()
    heard.start()
    head, sent, step, raw, cut = bytearray(), 0, max(total // 20, CHUNK), "", None
    try:
        chunks = image_chunks(path, total)
        while True:
            try:
                chunk = next(chunks)
            except StopIteration as e:
                raw = e.value
                break
            if len(head) < HEAD:
                take = chunk[:HEAD - len(head)]
                head += take
                chunk = chunk[len(take):]
            if chunk:
                p.stdin.write(chunk)
                before, sent = sent, sent + len(chunk)
                if progress and (sent // step != before // step):
                    progress(sent + len(head), total)
        p.stdin.write(bytes(head))
        p.stdin.close()
    except (BrokenPipeError, OSError) as e:
        cut = e
    except BaseException:
        p.kill()
        p.wait()
        raise
    rc = p.wait()
    told.join(10)
    heard.join(10)
    err = (said[0] if said else b"").decode(errors="replace").strip().splitlines()
    why = next((l.split("kiwi-card: ", 1)[1] for l in err if "kiwi-card: " in l), "")
    started = "kiwi-card start" in lines
    def cleared():
        """Its first MiB zeroed over a connection of its own: True when that was done."""
        try:
            remote.run(tgt, CLEAR % {"id": shlex.quote(drive["id"]), "size": drive["size"]}, timeout=60, strict=True)
            return True
        except KiwiError:
            return False
    if rc != 0 or cut is not None:
        if not started:                 # (refused there before its first byte: the card is as it was)
            raise KiwiError("%s: nothing was written" % (why or (err[-1] if err else "%s did not answer (exit status %d)" % (tgt, rc))))
        broke = "the write broke off (%s)%s" % (why or (err[-1] if err else "exit status %d" % rc), " after %s" % size_said(sent) if sent else "")
        # (the machine may have written all it got after the line was cut: only a cleared first MiB is "nothing usable")
        raise KiwiError(broke + (": the card holds no partition table, nothing usable; write it again" if cleared() else
                                 ": the card may be half written; write it again before it is used"))
    if progress:
        progress(total, total)
    back = next((l.split()[-1] for l in lines if l.startswith("kiwi-card back ")), "")
    if back != raw:
        raise KiwiError("the card does not read back as written (SHA-256 %s…, written %s…): it is not usable%s. Try another "
                        "card" % ((back or "none")[:12], raw[:12], "; its partition table was cleared" if cleared() else ""))
    return raw


def write_here(d, path, total, bus=None, progress=None, again=None):
    """The image onto `d` (drives()) in this computer, opened through UDisks2 (stick.Bus: the computer's password dialog
    asks where it wants to). `again()`: the look at the drives once more, after that dialog and right before the first
    byte. What the desktop mounted of the card is unmounted first; anything else mounted is refused. Returns the SHA-256 of
    what was written."""
    from . import stick
    bus = bus or stick.Bus()
    objects = bus.objects()
    block, b, drive = stick._drive_of(objects, d["id"])
    was = b.get("Drive")
    if b.get("HintSystem") or stick._runs_the_system(objects, b.get("Drive")):
        raise KiwiError("%s holds this computer's system: nothing was written" % d["name"])
    changed = KiwiError("%s is another drive now than the one shown: nothing was written" % d["name"])
    serial = str(drive.get("Serial") or "").strip()
    if int(b.get("Size") or 0) != d["size"] or (serial and d["serial"] and serial != d["serial"]):
        raise changed
    for fs in stick.mounted_on(objects, block):
        points = [stick._text(m) for m in (objects[fs].get(stick.FS) or {}).get("MountPoints") or []]
        if not all(m in d["unmount"] for m in points):
            raise KiwiError("%s is mounted at %s: nothing was written" % (d["name"], ", ".join(points)))
        bus.unmount(fs)
    fd = bus.open_for_writing(block, mode="rw")
    try:
        # (polkit's dialog was open while the drive was opened: still the drive shown, under that name, and as shown)
        if (bus.objects().get(block) or {}).get(stick.BLOCK, {}).get("Drive") != was:
            raise changed
        if again:
            again()
        return write_fd(fd, path, total, d["size"], progress)
    finally:
        os.close(fd)


def write(path, ident, tgt="", where="this computer", seen_as="", typed="", sha256="", known=None, progress=None, bus=None,
          probe=None, popen=subprocess.Popen):
    """A board's image onto the drive named `ident` (its by-id name): in this computer, or in the machine at `tgt` (over its
    SSH; `where`: its name, as the refusals say it). Looked at again first (drives(): refused, not as shown (`seen_as`), its
    name not typed (`typed`) where it has to be), the image checked against the build's SHA-256 (`sha256`). Returns
    {drive, raw: the SHA-256 written and read back, sum: the image file's, total: the bytes written}."""
    total, got_sum = check_image(path, sha256)
    look = probe or ((lambda: probe_on(tgt)) if tgt else here)
    seen_now = look()
    if seen_now is None:
        raise KiwiError("the drives of %s could not be listed (lsblk): nothing was written" % where)
    d = pick(drives(*seen_now, known=known, need=total), ident)
    allowed(d, seen_as, typed)
    if tgt:
        raw = write_on(tgt, d, path, total, progress, popen=popen)
    else:
        def again():
            now = look()
            allowed(pick(drives(*(now or ("", {})), known=known, need=total), ident), d["seen"], typed)
        raw = write_here(d, path, total, bus=bus, progress=progress, again=again)
    return {"drive": d, "raw": raw, "sum": got_sum, "total": total}


def here():
    """(lsblk's JSON, by-id names) of this computer (in the Flatpak: the computer's own lsblk); None where it cannot say."""
    try:
        r = subprocess.run(util.on_host(["sh", "-c", PROBE]), capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return parse_probe(r.stdout) if r.returncode == 0 and r.stdout.strip() else None
