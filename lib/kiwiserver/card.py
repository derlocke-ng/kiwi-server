"""A board's disk image onto its SD card (backlog 542), beside its Download: on this computer through UDisks2 (stick.py:
the computer's password dialog asks where it wants to), or in a machine of the network that has the card in a reader,
over its SSH as root. The owner, 26 Dec 2026: "Just make sure that we don't overwrite stuff we shouldn't." So the same
rules on both ways, from the machine's own lsblk:

- offered: a whole drive that is plainly removable (on USB, removable, or an SD card on the board's own slot); never one
  that holds the system, has anything mounted (but a desktop's automount of the card itself), is in use (an open LUKS
  volume, LVM, swap, a RAID member), is write-protected, has no name that stays (by-id), is a disk of the network's record
  or too small for the image. Internal disks are not listed at all;
- what is on it is shown before (model, size, serial, partitions, file systems, labels);
- what is not empty, or not plainly an SD card (a USB stick or disk, a drive over CARD_MOST), is written only with its name typed;
- the drive is named by its by-id name and checked again right before the first byte: what was shown (`seen`), its size
  and serial; another one under that name is refused;
- the card's first MiB is zeroed first and written last, and the whole image is read back and compared. On failure clear
  the partition table while the same card is still open. After removal or power loss that may no longer be possible."""
import contextlib
import fcntl
import hashlib
import json
import lzma
import mmap
import os
import re
import shlex
import signal
import stat
import struct
import subprocess
import sys
import threading
import time
import zlib

if __package__:
    from . import util
    from .util import KiwiError
else:                           # the same checks and writer sent over SSH, where Kiwi Server need not be installed
    class KiwiError(Exception):
        pass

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

# Only the SSH writer needs Python on the machine with the reader. Check the same PATH as the receiver.
HAS_PYTHON = "command -v python3 >/dev/null 2>&1"
WRITER = HAS_PYTHON + " && echo card_python=yes || echo card_python=no\n"
NO_PYTHON = "This machine cannot write SD cards without python3."

# A reader may keep its serial and device number across card changes. diskseq counts changes since this boot (Linux 5.15
# and newer; "-" before: such a drive is listed, and refused before its first byte)
GENERATIONS = r"""
kiwi_cards=$(
boot=$(cat /proc/sys/kernel/random/boot_id) || boot=
for disk in /sys/block/*; do
    seq=$(cat "$disk/diskseq" 2>/dev/null) || seq=-
    media=
    case "${disk##*/}" in mmcblk*) media=$(cat "$disk/device/type" 2>/dev/null) ;; esac
    echo "cardseq=${disk##*/} $boot $seq $media"
done
)
"""
COLUMNS = "NAME,PATH,SIZE,TYPE,TRAN,RM,HOTPLUG,RO,VENDOR,MODEL,SERIAL,WWN,FSTYPE,LABEL,MOUNTPOINTS,UUID,PTUUID,PTTYPE,PARTUUID,PARTLABEL,START,MAJ:MIN"
PROBE = GENERATIONS + r"""lsblk -J -b -O 2>/dev/null || lsblk -J -b -o """ + COLUMNS + r""" || exit 1
echo '--- by-id'
for l in /dev/disk/by-id/*; do
    [ -e "$l" ] || continue
    dev=$(readlink -f "$l") || exit 1
    printf '%s %s\n' "$dev" "${l##*/}"
done
printf '%s\n' "$kiwi_cards"
"""


def generations(text, lines, python=None):
    """Add the machine's answers to lsblk's JSON. Older reports say nothing about Python."""
    if not lines and python != "no":
        return text
    data = json.loads(text)
    if python == "no":
        data["card_python"] = False
    disks = {d["name"]: d for d in data["blockdevices"]}
    for line in lines:
        fields = line.split()
        if len(fields) in (3, 4) and fields[0] in disks:
            disks[fields[0]].update(boot_id=fields[1], diskseq="" if fields[2] == "-" else fields[2],
                                    media=fields[3] if len(fields) == 4 else "")
    return json.dumps(data)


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
    ids, seq, python = {}, [], None
    for line in links.splitlines():
        if line.startswith("card_python="):
            python = line.partition("=")[2]
            continue
        if line.startswith("cardseq="):
            seq.append(line[8:])
            continue
        dev, _s, name = line.strip().partition(" ")
        if dev and name:
            ids.setdefault(dev, []).append(name)
    return generations(body, seq, python), ids


def aliases(d, links):
    names = list((links or {}).get(d.get("path") or "/dev/" + d["name"]) or [])
    if d.get("id-link"):
        names.append(d["id-link"])
    return sorted(set("/dev/disk/by-id/" + name for name in names))


def in_use(everything, mounts, members=True):
    """(What the card list says, what to do before writing a stick). Both writers may unmount only desktop mounts. `members`: a part of
    an LVM group or a RAID that nothing has open now counts too. A stick that was one once could never be written: there is nothing to stop."""
    held = [x for x in everything[1:] if x.get("type") not in ("part", "disk")]
    if any(SYSTEM.fullmatch(m) for m in mounts):
        return "The system runs from it", "Choose another drive. The system runs from this one"
    if "[SWAP]" in mounts or any(x.get("fstype") == "swap" for x in held):
        return "Swap in use on it", "Turn off swap on this drive first"
    if any(x.get("type") == "crypt" for x in held):
        return "A LUKS volume on it is open", "Close the LUKS volume on this drive first"
    if any(x.get("type") == "lvm" for x in held) or members and any(x.get("fstype") == "LVM2_member" for x in everything):
        return "Holds LVM volumes", "Deactivate the LVM volumes or use another drive"
    if any(str(x.get("type") or "").startswith("raid") for x in held) or members and any(
            x.get("fstype") in ("linux_raid_member", "isw_raid_member", "ddf_raid_member", "zfs_member") for x in everything):
        return "A RAID member", "Stop the RAID array or use another drive"
    if held:
        return "In use: %s" % held[0].get("name"), "Close %s first" % held[0].get("name")
    for m in mounts:
        if not AUTOMOUNT.fullmatch(m):
            return "Mounted at %s" % m, "Unmount %s first" % m
    return "", ""


def drives(text, links=None, known=None, need=0):
    """The drives an image may go to, from lsblk's JSON (`lsblk -J -b -O`; `links`: {/dev/sdX: [by-id names]} where lsblk
    has no ID-LINK): [{name, dev, id, size, size_said, model, serial, tran, kind (card or drive), parts, refused, ask, unmount,
    seen}]. `refused`: why it is never written; `ask`: why it is written only with its name typed (it is not empty, or not
    plainly an SD card); both "" for an empty SD card. `known`: known_names()'s, the network's own disks; `need`: the image's bytes. Only
    drives that are removable at all are listed: an internal disk is never offered."""
    try:
        data = json.loads(text)
        devs = data.get("blockdevices") or []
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
        if mmc and (name + "boot0" in names or d.get("media") != "SD"):
            continue                    # eMMC can have no visible boot partition. Only the kernel can say it is SD.
        if not (tran == "usb" or mmc or _yes(d.get("rm"))):
            continue                    # an internal disk, a hot-swap bay's too: never offered
        dev = str(d.get("path") or "/dev/" + name)
        ids = sorted(set(([d["id-link"]] if d.get("id-link") else []) + list((links or {}).get(dev) or [])))
        ids = [i for i in ids if not re.match(r"(wwn|nvme-eui|dm-|lvm-|md-)", i)]
        own = ([i for i in ids if i.startswith(("usb-", "mmc-"))] or ids)
        ident = "/dev/disk/by-id/" + own[0] if own else ""
        model = " ".join(x.strip() for x in (d.get("vendor"), d.get("model")) if x and x.strip() and not x.strip().startswith("0x"))
        everything = list(_walk(d))
        partitions = [x for x in everything[1:] if x.get("type") == "part"]
        if not partitions and (d.get("fstype") or _mounts(d)):      # a file system on the whole drive
            partitions = [d]
        parts = [{"name": x["name"], "size": int(x.get("size") or 0), "fstype": x.get("fstype") or "",
                  "label": x.get("label") or x.get("partlabel") or "", "uuid": x.get("uuid") or "",
                  "partlabel": x.get("partlabel") or "", "partuuid": x.get("partuuid") or "", "start": x.get("start"),
                  "number": x.get("maj:min"), "aliases": aliases(x, links), "mounts": _mounts(x), "type": x["type"]} for x in partitions]
        size = int(d.get("size") or 0)
        card = mmc or bool(CARD_WORDS.search(re.sub(r"[_/-]", " ", model + " " + " ".join(ids))))
        mounts = [m for x in everything for m in _mounts(x)]
        refused, _todo = in_use(everything, mounts)
        if not refused and _yes(d.get("ro")):
            refused = "Write-protected: its lock switch"
        elif not refused and not BY_ID.fullmatch(ident or ""):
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
            elif partitions:        # (the owner, 29 Dec 2026: whatever has something on it is written only with its name typed)
                ask = "Not empty: %d partition%s" % (len(partitions), "" if len(partitions) == 1 else "s")
        x = {"name": name, "dev": dev, "id": ident, "size": size, "size_said": size_said(size), "model": model or "No model name",
             "serial": str(d.get("serial") or "").strip(), "tran": "mmc" if mmc else tran, "kind": "card" if card else "drive",
             "aliases": aliases(d, links), "number": d.get("maj:min"), "diskseq": str(d.get("diskseq") or ""),
             "boot_id": d.get("boot_id"), "media": d.get("media") or "", "rm": _yes(d.get("rm")), "ro": _yes(d.get("ro")),
             "uuid": d.get("uuid"), "label": d.get("label"), "fstype": d.get("fstype"),
             "ptuuid": d.get("ptuuid"), "pttype": d.get("pttype"), "wwn": d.get("wwn"), "mounts": _mounts(d),
             "parts": parts, "refused": refused, "ask": ask, "unmount": [m for m in mounts if AUTOMOUNT.fullmatch(m)]}
        x["seen"] = seen(x)
        if data.get("card_python") is False and not refused:
            x.update(refused=NO_PYTHON, ask="")
        out.append(judged(x, known, need))
    return out


def judged(d, known=None, need=0):
    """A drive of drives() with what it is refused for beyond its machine's own look: a disk the network knows (known_names),
    or too small for the image (`need` bytes). (A machine's report has its drives without these: they are added where the
    drives are shown, and looked at again before a write.)"""
    if d["refused"]:
        return d
    why = known_why(known or {}, d)
    if not why and need and d["size"] < need:
        why = "Holds %s, the image needs %s" % (size_said(d["size"]), size_said(need))
    return dict(d, refused=why, ask="" if why else d["ask"]) if why else d


def seen(drive):
    """A mark of what the person was shown of a drive: its name that stays, size, serial, model, and what is on it. It goes
    along with the write; a drive that is not as shown by then is not written."""
    # (without what the question says beside it: that is worked out where it is asked, and what is on the drive stands here itself)
    text = json.dumps({k: v for k, v in drive.items() if k not in ("seen", "size_said", "ask")}, sort_keys=True)
    # (a machine's report squeezes runs of spaces, its own lsblk does not: "Generic  STORAGE" is the same drive)
    text = re.sub(r" {2,}", " ", text)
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
                note("%s=%s" % (kind.lower(), val), where)
                note("%s=%s" % (kind.lower().replace("part", ""), val), where)    # keep refusing the filesystem match too
            for val in re.findall(r"/dev/disk/by-(?:id|uuid|label|partuuid|partlabel)/[^\s,]+", v):
                note(val, where)
    hosts = (data or {}).get("hosts")
    for name, h in (hosts.items() if isinstance(hosts, dict) else ()):
        walk(h, str(name))
    walk({k: v for k, v in (data or {}).items() if k != "hosts"}, "")
    for host, f in (said or {}).items():
        for d in (f or {}).get("drives") or []:
            if d.get("is") in ("system", "data"):
                for token in reported_names(d):
                    note(token, host)
    return out


def reported_names(d):
    """The names of a machine's system or data disk (facts' drives) that a card in a reader may share with it: what names
    the hardware (by-id names, serial, WWN) and, of a data disk, the UUIDs of what is on it. No labels and no UUIDs of a
    system disk: a board's image is its Armbian's, the same in every card written from it, and its own card is the one
    rewritten when it is set up anew."""
    if d.get("id"):
        yield d["id"]
    for field in ("serial", "wwn"):
        if str(d.get(field) or "").strip():
            yield field + "=" + str(d[field]).strip()
    yield from d.get("aliases") or []
    if d.get("is") == "data":
        for part in d.get("holds") or []:
            if part.get("uuid"):
                yield "uuid=%s" % part["uuid"]
                yield "/dev/disk/by-uuid/%s" % part["uuid"]


def report_aliases(kind, disk, links):
    """reported_names()'s `aliases` of a disk of lsblk's (with its partitions): the by-id names of each, and of a data
    disk the UUIDs and PARTUUIDs of each (facts' holds stop at 32)."""
    out = set()
    for x in _walk(disk):
        out.update(aliases(x, links))
        for field in (("uuid", "partuuid") if kind == "data" else ()):
            if x.get(field):
                out.update(("%s=%s" % (field, x[field]), "/dev/disk/by-%s/%s" % (field, x[field])))
    return sorted(out)


def disk_names(d):
    if d.get("id"):
        yield d["id"]
    for field in ("serial", "wwn"):
        if d.get(field):
            yield field + "=" + str(d[field]).strip()
    for part in [d] + (d.get("holds") or (d.get("parts") if isinstance(d.get("parts"), list) else [])):
        yield from part.get("aliases") or []
        for field in ("uuid", "label", "partuuid", "partlabel"):
            if part.get(field):
                yield "%s=%s" % (field, part[field])
                yield "/dev/disk/by-%s/%s" % (field, part[field])


def known_why(known, d):
    """Why a drive is one of the network's own disks (known_names), or ""."""
    def why(where):
        return "A disk of the network (%s)" % where if where else "A disk of the network's record"
    for token in disk_names(d):
        if token in known:
            return why(known[token])
    serial = str(d.get("serial") or "").strip()
    for token in known:
        if token.startswith("/dev/disk/by-id/") and len(serial) >= 6 and serial in token:
            return why(known[token])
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
    matches = [x for x in found if x["id"] == ident]
    d = matches[0] if len(matches) == 1 else None
    if not d:
        raise KiwiError("%s is no SD card or USB drive there (taken out?): nothing was written" % ident)
    return d


def allowed(d, seen_as="", typed=""):
    """A KiwiError when the drive may not be written as asked: refused, not as it was shown, or its name not typed where it
    has to be."""
    if d["refused"] == NO_PYTHON:
        raise KiwiError(NO_PYTHON + " Nothing was written.")
    if d["refused"]:
        raise KiwiError("%s (%s, %s): %s. Nothing was written" % (d["name"], d["model"], d["size_said"], d["refused"]))
    if seen_as and seen_as != d["seen"]:
        raise KiwiError("%s is not as it was shown: another card, or what is on it changed. Nothing was written: look at it again"
                        % d["name"])
    if d["ask"] and (typed or "").strip() != d["name"]:
        raise KiwiError("%s: %s. Type its name, %s, to write it. Nothing was written"
                        % (d["name"], d["ask"], d["name"]))


# ---- the image ----------------------------------------------------------------------------------------------------------

def _varint(buf, i):
    n = shift = 0
    while True:
        b = buf[i]
        n |= (b & 0x7f) << shift
        i += 1
        if not b & 0x80:
            if shift and not b:
                raise ValueError("varint")
            return n, i
        shift += 7
        if shift >= 63:
            raise ValueError("varint")


def unpacked_size(path):
    """The bytes the image has when written: its own size, or an .img.xz's from the xz index (every stream of it)."""
    with open(path, "rb") as fh:
        return _size(fh, path)


def _size(fh, path):
    end = fh.seek(0, 2)
    if not path.endswith(".xz"):
        return end
    total = 0
    try:
        while end > 0:
            if end < 12:
                raise ValueError("foot")
            fh.seek(end - 12)
            foot = fh.read(12)
            if foot == b"\0" * 12 or foot[-4:] == b"\0\0\0\0":     # stream padding between streams
                end -= 4
                continue
            if foot[10:] != b"YZ" or foot[:4] != struct.pack("<I", zlib.crc32(foot[4:10])):
                raise KiwiError("%s is not an xz file" % path)
            back = (struct.unpack("<I", foot[4:8])[0] + 1) * 4
            if back > min(CHUNK, end - 24):
                raise ValueError("index")
            fh.seek(end - 12 - back)
            index = fh.read(back)
            if len(index) != back or index[0] != 0 or index[-4:] != struct.pack("<I", zlib.crc32(index[:-4])):
                raise KiwiError("%s: its xz index is broken" % path)
            count, i = _varint(index, 1)
            blocks = 0
            for _ in range(count):
                unpadded, i = _varint(index, i)
                raw, i = _varint(index, i)
                if unpadded < 5:
                    raise ValueError("block")
                blocks += (unpadded + 3) & ~3
                total += raw
            if not 0 <= back - 4 - i < 4 or any(index[i:-4]):
                raise ValueError("padding")
            end -= 12 + back + blocks + 12
            if end < 0:
                raise ValueError("size")
            fh.seek(end)
            header = fh.read(12)
            if header[:8] != b"\xfd7zXZ\0" + foot[8:10] or header[8:] != struct.pack("<I", zlib.crc32(foot[8:10])):
                raise ValueError("header")
        if end != 0:
            raise KiwiError("%s: its xz streams do not add up" % path)
    except (ValueError, IndexError, struct.error):
        raise KiwiError("%s: its xz index is broken" % path)
    return total


def build_sum(path):
    try:
        with open(path + ".sha256") as fh:
            digest = fh.read(66).strip()
        if re.fullmatch("[0-9a-f]{64}", digest):
            return digest
    except (OSError, ValueError):
        pass
    raise KiwiError("The image has no SHA-256 from its build. Build it again")


def file_sum(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(CHUNK), b""):
            h.update(chunk)
    return h.hexdigest()


def _unpacked(source):
    """Unpack every stream, including one that ends while the decoder is draining buffered output."""
    def decoder():
        # Even xz -9 uses a 64 MiB dictionary. Leave room for the decoder without accepting an unbounded allocation.
        return lzma.LZMADecompressor(lzma.FORMAT_XZ, memlimit=128 * HEAD)
    dec, padding = decoder(), 0
    for got in source:
        while got:
            if dec.eof:
                more = got.lstrip(b"\0")
                padding += len(got) - len(more)
                if not more:
                    break
                if padding % 4:
                    raise lzma.LZMAError("bad xz stream padding")
                dec, padding, got = decoder(), 0, more
            while True:
                out = dec.decompress(got, CHUNK)
                if out:
                    yield out
                got = b""
                if dec.eof or dec.needs_input:
                    break
            got = dec.unused_data
    if not dec.eof or padding % 4:
        raise lzma.LZMAError("the file ends inside an xz stream")


def _chunks(source, path, total):
    raw, n = hashlib.sha256(), 0
    try:
        for chunk in (_unpacked(source) if path.endswith(".xz") else source):
            n += len(chunk)
            if n > total:
                raise KiwiError("%s is longer than its size says: build it again" % os.path.basename(path))
            raw.update(chunk)
            yield chunk
    except lzma.LZMAError as e:
        raise KiwiError("%s is broken (%s): nothing usable was written; build it again" % (os.path.basename(path), e))
    if n != total:
        raise KiwiError("%s unpacked to %d bytes, its index says %d: build it again" % (os.path.basename(path), n, total))
    return raw.hexdigest()


def image_chunks(path, total):
    """The image as written, then the SHA-256 of what was written."""
    with open(path, "rb") as fh:
        return (yield from _chunks(iter(lambda: fh.read(CHUNK), b""), path, total))


@contextlib.contextmanager
def _checked_image(path, sha256):
    """Keep the file open. Check each piece again before using it, in case the same file was changed in place."""
    if not os.path.isfile(path):
        raise KiwiError("%s: no such file" % path)
    if not path.endswith((".img", ".img.xz")):
        raise KiwiError("%s is no disk image (.img or .img.xz)" % os.path.basename(path))
    with open(path, "rb") as fh:
        fcntl.flock(fh, fcntl.LOCK_SH)
        total = _size(fh, path)
        if total < HEAD or total % 512:
            raise KiwiError("%s is no disk image: %d bytes" % (os.path.basename(path), total))
        digest, pieces = hashlib.sha256(), []
        def source(check):
            fh.seek(0)
            count = 0
            for i, chunk in enumerate(iter(lambda: fh.read(CHUNK), b"")):
                mark = hashlib.sha256(chunk).digest()
                if check:
                    if i >= len(pieces) or mark != pieces[i]:
                        raise KiwiError("the image changed while it was being written")
                else:
                    pieces.append(mark)
                    digest.update(chunk)
                count += 1
                yield chunk
            if count != len(pieces):
                raise KiwiError("the image changed while it was being written")
        # The index alone cannot say that the stream is whole: without the build's SHA-256 the image is unpacked once
        # before the card is touched. With it, the file is the one the build made, and summing it is enough.
        for _ in (source(False) if sha256 else _chunks(source(False), path, total)):
            pass
        got = digest.hexdigest()
        if sha256 and got != sha256.lower():
            raise KiwiError("%s is not the file its build made (SHA-256 %s…, the build said %s…): nothing was written; build it again"
                            % (os.path.basename(path), got[:12], sha256[:12]))
        yield total, got, _chunks(source(True), path, total)


def check_image(path, sha256=""):
    """(bytes it unpacks to, its SHA-256) of an image to write, or a KiwiError."""
    with _checked_image(path, sha256) as (total, got, _chunks_):
        return total, got


# ---- written here: a file descriptor of the drive (UDisks2's, stick.py) --------------------------------------------------

# Linux block device ioctls. A device number alone may be reused after a card is pulled.
BLKGETDISKSEQ = 0x80081280
BLKGETSIZE64 = 0x80001272 | (struct.calcsize("P") << 16)
BLKROGET, BLKFLSBUF, BLKRRPART = 0x125e, 0x1261, 0x125f


def _number(dev):
    return "%d:%d" % (os.major(dev), os.minor(dev))


def _check_fd(fd, d):
    """The open drive is still the one shown (its device, the kernel's count of its media, its size) and writable."""
    if not d["boot_id"] or not d["diskseq"]:
        raise KiwiError("its system cannot tell one card from the next in a reader (Linux 5.15 or newer can)")
    st = os.fstat(fd)
    if (not stat.S_ISBLK(st.st_mode) or _number(st.st_rdev) != d["number"] or
            str(struct.unpack("=Q", fcntl.ioctl(fd, BLKGETDISKSEQ, bytes(8)))[0]) != d["diskseq"] or
            struct.unpack("=Q", fcntl.ioctl(fd, BLKGETSIZE64, bytes(8)))[0] != d["size"]):
        raise KiwiError("the drive changed: another card")
    if fcntl.ioctl(fd, BLKROGET, bytes(4)) != bytes(4):
        raise KiwiError("the drive is write-protected")


def _pwrite(fd, data, at, check=None):
    view = memoryview(data)
    while view:
        if check:
            check()                     # even a short write or cleanup may follow a change of media
        n = os.pwrite(fd, view, at)
        if not n:
            raise OSError("the drive stopped taking bytes")
        view, at = view[n:], at + n


def _body(chunks):
    """The bytes after the first MiB. Return the first MiB and the sum only when the image ended as expected."""
    head = bytearray()
    while True:
        try:
            chunk = next(chunks)
        except StopIteration as e:
            return bytes(head), e.value
        if len(head) < HEAD:
            take = chunk[:HEAD - len(head)]
            head += take
            chunk = chunk[len(take):]
        if chunk:
            yield chunk


def _read(fd, total, at=0):
    """Read exactly these bytes. O_DIRECT needs an aligned buffer, and must come off again for cleanup writes."""
    direct = stat.S_ISBLK(os.fstat(fd).st_mode)
    flags = fcntl.fcntl(fd, fcntl.F_GETFL)
    if direct:
        os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
        fcntl.fcntl(fd, fcntl.F_SETFL, flags | os.O_DIRECT)
    try:
        with mmap.mmap(-1, CHUNK) as buf:
            while total:
                n = min(CHUNK, total)
                if direct:
                    with memoryview(buf)[:n] as view:
                        got = os.preadv(fd, [view], at)
                    b = buf[:got]
                else:
                    b = os.pread(fd, n, at)
                if not b:
                    raise KiwiError("the card ended at %s while it was read back: it is not usable" % size_said(at))
                yield b
                total -= len(b)
                at += len(b)
    finally:
        if direct:
            fcntl.fcntl(fd, fcntl.F_SETFL, flags)


def read_back(fd, total):
    """The SHA-256 of the drive's first total bytes, from the drive, past this computer's cache."""
    h = hashlib.sha256()
    for b in _read(fd, total):
        h.update(b)
    return h.hexdigest()


@contextlib.contextmanager
def _interruptible():
    # A hangup or Stop would otherwise kill the writer halfway through the header, skipping even a finally.
    def stop(signum, frame):
        for sig in handlers:
            signal.signal(sig, signal.SIG_IGN)       # give cleanup a chance to finish
        raise KiwiError("the write was interrupted")
    handlers = {}
    try:
        if threading.current_thread() is threading.main_thread():
            for sig in (signal.SIGHUP, signal.SIGTERM):
                handlers[sig] = signal.signal(sig, stop)
        yield
    finally:
        for sig, old in handlers.items():
            signal.signal(sig, old)


def write_fd(fd, path, total, drive_size, progress=None, reads=None, check=None, body=None):
    """One open drive through the last read and any cleanup. A failed look or lock must never start cleanup."""
    if drive_size < total or total < HEAD:
        raise KiwiError("the drive holds %s, the image needs %s: nothing was written" % (size_said(drive_size), size_said(total)))
    try:
        for wait in range(30, -1, -1):  # (udev holds a shared lock for a moment while it looks at a drive)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if not wait:
                    raise KiwiError("another write of it runs: nothing was written")
                time.sleep(0.1)
        if check:
            check()
    except OSError as e:
        raise KiwiError("the drive could not be taken for writing (%s): nothing was written" % e)
    zero = bytes(HEAD)
    ends = [0, drive_size - HEAD]
    remote = body is not None
    if body is None:
        body = _body(image_chunks(path, total) if isinstance(path, str) else path)

    lost = back_differs = False
    def guard():
        nonlocal lost
        # A failed identity check is final. A later successful check cannot give cleanup permission to write.
        lost = True
        check()
        lost = False

    def put(data, at):
        _pwrite(fd, data, at, guard if check else None)

    try:
        for at in ends:
            put(zero, at)
        os.fsync(fd)
        at, step = HEAD, max(total // 20, CHUNK)
        while True:
            try:
                chunk = next(body)
            except StopIteration as e:
                head, raw = e.value
                break
            if at + len(chunk) > total:
                raise KiwiError("the image is longer than expected")
            put(chunk, at)
            before, at = at, at + len(chunk)
            if progress and at // step != before // step:
                progress(at, total)
        if len(head) != HEAD or at != total:
            raise KiwiError("the image broke off")
        os.fsync(fd)
        put(head, 0)
        os.fsync(fd)
        if progress:
            progress(total, total)
        if remote:
            fcntl.ioctl(fd, BLKFLSBUF)
        back = read_back(reads if reads is not None else fd, total)
        if check:
            guard()
        if back != raw:
            back_differs = True
            raise KiwiError("the card does not read back as written (SHA-256 %s…, written %s…): it is not usable" % (back[:12], raw[:12]))
        return raw
    except BaseException as e:
        if lost:
            raise KiwiError("%s. The card may be half written. Look at it again before using it" % e) from e
        # A full card may still boot from its backup GPT. A smaller image can have its own backup before the end.
        try:
            for at in ends:
                put(zero, at)
            os.fsync(fd)
            if total < drive_size:
                for sector in (512, 4096):
                    if os.pread(fd, 8, total - sector) == b"EFI PART":
                        put(bytes(sector), total - sector)
                        os.fsync(fd)
                        if b"".join(_read(fd, sector, total - sector)) != bytes(sector):
                            raise KiwiError("could not clear the backup partition table")
            for at in ends:
                if b"".join(_read(fd, HEAD, at)) != zero:
                    raise KiwiError("could not clear the partition table")
            if check:
                check()
        except Exception as failed:
            raise KiwiError("%s. The card may be half written (%s). Look at it again before using it" % (e, failed)) from e
        if not isinstance(e, Exception):
            raise
        if back_differs:
            raise KiwiError("%s; its partition table was cleared. Try another card" % e) from e
        raise KiwiError("%s: its partition table was cleared, nothing usable is on it; write it again" % e) from e


# ---- written in a machine of the network: over its SSH, as root ----------------------------------------------------------

def _contents(path):
    with open(path) as fh:
        return fh.read().strip()


def _target_probe():
    return parse_probe(subprocess.check_output(["sh", "-c", PROBE], text=True, timeout=60))


def _unmounted(d):
    """Only the mounts we just took off may have changed since the question."""
    return dict(d, mounts=[], unmount=[], parts=[dict(p, mounts=[]) for p in d["parts"]])


def _inspect(d):
    """Check lsblk against the kernel. A missing partition or an unreadable holders directory is not an empty one."""
    root = "/sys/class/block/" + d["name"]
    parts = {p["name"]: p["number"] for p in d["parts"] if p["type"] == "part"}
    if set(parts) != {n for n in os.listdir(root) if re.fullmatch(re.escape(d["name"]) + r"p?\d+", n)}:
        raise KiwiError("could not check all the partitions")
    parts[d["name"]] = d["number"]
    mounted = {line.split()[2] for line in _contents("/proc/self/mountinfo").splitlines()}
    found = subprocess.check_output(["findmnt", "-rn", "-o", "MAJ:MIN,SOURCE"], text=True, timeout=20).splitlines()
    serial = subprocess.check_output(["lsblk", "-dno", "SERIAL", d["dev"]], text=True, timeout=20)
    if not mounted or not found or serial.strip() != d["serial"]:
        raise KiwiError("could not check the drive's mounts and serial")
    mounted.update(line.split()[0] for line in found)
    sources = {line.split()[1].split("[")[0] for line in found}
    swaps = _contents("/proc/swaps").splitlines()
    if not swaps or not swaps[0].startswith("Filename"):
        raise KiwiError("could not check mounts and swap")
    for name, number in parts.items():
        path = "/sys/class/block/" + name
        if not number or _contents(path + "/dev") != number or _contents(path + "/ro") != "0":
            raise KiwiError("%s changed or is write-protected" % name)
        if (number in mounted or "/dev/" + name in sources or any(line.split()[0] == "/dev/" + name for line in swaps[1:])
                or os.listdir(path + "/holders")):
            raise KiwiError("%s is mounted or in use" % name)

    # O_EXCL rules out kernel claims, but a VM can have the raw device open without claiming it.
    for pid in os.listdir("/proc"):
        if not pid.isdecimal() or int(pid) == os.getpid():
            continue
        folder = "/proc/%s/fd" % pid
        try:
            files = os.listdir(folder)
        except (FileNotFoundError, ProcessLookupError):
            continue                    # the process has ended
        for name in files:
            try:
                st = os.stat(folder + "/" + name)
            except OSError:
                continue                # already closed, or no block device (a FUSE file denies even root)
            if stat.S_ISBLK(st.st_mode) and _number(st.st_rdev) in parts.values():
                raise KiwiError("the drive is in use")


def _mounted_from(mount, part):
    """Is the file system at `mount` (the last one there) this partition's? By the kernel's mount table, which names
    the partition also where the mount point's device is another (Btrfs, FUSE)."""
    escaped = mount
    for ch, code in (("\\", "\\134"), (" ", "\\040"), ("\t", "\\011"), ("\n", "\\012")):
        escaped = escaped.replace(ch, code)
    last = None
    for line in _contents("/proc/self/mountinfo").splitlines():
        head, _sep, tail = line.partition(" - ")
        fields, rest = head.split(), tail.split()
        if len(fields) >= 5 and fields[4] == escaped:
            last = (fields[2], rest[1] if len(rest) > 1 else "")
    return bool(last) and (last[0] == part["number"] or last[1] == "/dev/" + part["name"])


def _incoming(stream, total):
    left = total - HEAD
    while left:
        chunk = stream.read(min(CHUNK, left))
        if not chunk:
            raise KiwiError("the image broke off")
        left -= len(chunk)
        yield chunk
    head = stream.read(HEAD)
    digest = stream.read(64)
    if len(head) != HEAD or not re.fullmatch(b"[a-f0-9]{64}", digest) or stream.read(1):
        raise KiwiError("the image did not end as expected")
    return head, digest.decode()


def _receive():
    """The machine decides again, with the drive open. No second connection ever gets to erase anything."""
    stream, started = sys.stdin.buffer, False
    try:
        ident, mark, typed, total, known = json.loads(stream.readline())
        def look(expected):
            text, links = _target_probe()
            d = pick(drives(text, links, known, total), ident)
            allowed(d, expected, typed)
            disk = next(x for x in json.loads(text)["blockdevices"] if x["name"] == d["name"])
            for part in _walk(disk):
                if not set(COLUMNS.lower().split(",")) <= part.keys() or part["ro"] not in (False, 0, "0", "false"):
                    raise KiwiError("could not check the drive and its partitions")
            if (d["id"].split("/")[-1] not in links.get(d["dev"], []) or os.stat(ident).st_rdev != os.stat(d["dev"]).st_rdev
                    or _number(os.stat(ident).st_rdev) != d["number"]):
                raise KiwiError("the drive's name changed")
            return d
        d = look(mark)
        for part in d["parts"]:
            for mount in part["mounts"]:
                if mount not in d["unmount"] or not _mounted_from(mount, part):
                    raise KiwiError("%s is no longer the card's own mount" % mount)
                subprocess.run(["umount", "--", mount], check=True)
        if d["unmount"]:                # (udev looks at the partitions once they are unmounted: let it finish)
            subprocess.run(["udevadm", "settle", "--timeout=10"], check=False)
        try:
            fd = os.open(ident, os.O_RDWR | os.O_EXCL | os.O_CLOEXEC)
        except OSError as e:            # (EBUSY: mounted, or opened so by another writer)
            raise KiwiError("it could not be opened for writing alone (%s)" % (e.strerror or e))
        try:
            _check_fd(fd, d)
            now = look(seen(_unmounted(d)))
            if now["unmount"]:
                raise KiwiError("the drive is mounted")
            _inspect(now)
            _check_fd(fd, now)
            print("kiwi-card start", flush=True)
            started = True
            with _interruptible():
                raw = write_fd(fd, None, total, now["size"], check=lambda: _check_fd(fd, now), body=_incoming(stream, total))
            print("kiwi-card back " + raw, flush=True)
            try:
                fcntl.ioctl(fd, BLKRRPART)
            except OSError:
                pass                    # its new partitions in the machine's next report
        finally:
            os.close(fd)
    except Exception as e:
        print("kiwi-card: %s" % e, file=sys.stderr)
        sys.exit(23 if started else 20)


def probe_on(tgt):
    """(lsblk's JSON, by-id names) of a machine, as PROBE gives them, over its SSH."""
    from . import remote
    return parse_probe(remote.run(tgt, PROBE + WRITER, timeout=60).decode(errors="replace"))


# the receiver (this file) is run by the machine's python3; a machine without one writes nothing
PYTHON = HAS_PYTHON + r''' || { echo "kiwi-card: python3 is not installed there" >&2; exit 20; }
exec python3 -c "$1"'''


def write_on(tgt, drive, path, total, progress=None, popen=subprocess.Popen, known=None, typed=""):
    """Send the same checks and writer to the machine. Only the body can reach it before the source has been checked."""
    from . import remote
    script = __spec__.loader.get_source(__name__) + "\n_receive()"
    argv = ["ssh"] + remote._strict(remote.ssh_opts()) + [tgt, "sudo sh -c %s sh %s" % (shlex.quote(PYTHON), shlex.quote(script))]
    try:
        p = popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except FileNotFoundError:
        raise KiwiError("ssh is not installed")
    said, lines = [], []
    told = threading.Thread(target=lambda: said.append(p.stderr.read()), daemon=True)
    heard = threading.Thread(target=lambda: lines.extend(p.stdout.read().decode(errors="replace").splitlines()), daemon=True)
    told.start()
    heard.start()
    sent, step, raw, cut = HEAD, max(total // 20, CHUNK), "", None
    try:
        try:
            p.stdin.write((json.dumps([drive["id"], drive["seen"], typed, total, known or {}]) + "\n").encode())
            body = _body(image_chunks(path, total) if isinstance(path, str) else path)
            while True:
                try:
                    chunk = next(body)
                except StopIteration as e:
                    head, raw = e.value
                    break
                p.stdin.write(chunk)
                before, sent = sent, sent + len(chunk)
                if progress and sent // step != before // step:
                    progress(sent, total)
            p.stdin.write(head)
            p.stdin.write(raw.encode())
        except BaseException as e:
            cut = e
        finally:
            try:
                p.stdin.close()
            except OSError as e:
                cut = cut or e
        rc = p.wait(timeout=60 if cut else None)
    except subprocess.TimeoutExpired:
        p.kill()
        with contextlib.suppress(subprocess.TimeoutExpired):
            p.wait(timeout=10)
        raise KiwiError("the write broke off. The card may be half written. Look at it again before using it")
    except BaseException:
        p.kill()
        p.wait(timeout=10)
        raise
    told.join(10)
    heard.join(10)
    p.stdout.close()
    p.stderr.close()
    err = (said[0] if said else b"").decode(errors="replace").strip().splitlines()
    why = next((l.split("kiwi-card: ", 1)[1] for l in err if "kiwi-card: " in l), "")
    if cut and not isinstance(cut, Exception):
        raise cut
    if rc or cut:
        if rc in (1, 20) and "kiwi-card start" not in lines and (why or err):
            # (20: refused there before its first byte; 1: sudo or python3 did not start it)
            why = why or err[-1]
            raise KiwiError(why if "othing was written" in why else "%s: nothing was written" % why)
        if rc == 23 and why:
            raise KiwiError("the write broke off (%s): %s" % (cut, why) if isinstance(cut, KiwiError) else why)
        broke = why or ("the connection to it broke" if isinstance(cut, OSError) else cut) or (err[-1] if err else "exit status %d" % rc)
        raise KiwiError("the write broke off (%s): the card may be half written. Look at it again before using it" % broke)
    if not raw or "kiwi-card start" not in lines or "kiwi-card back " + raw not in lines:
        raise KiwiError("the card does not read back as written. It may be half written. Try another card")
    if progress:
        progress(total, total)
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
        objects = bus.objects()
        current = objects.get(fs) or {}
        if current.get(stick.BLOCK, {}).get("Drive") != was or (objects.get(block) or {}).get(stick.BLOCK, {}).get("Drive") != was:
            raise changed
        points = [stick._text(m) for m in (objects[fs].get(stick.FS) or {}).get("MountPoints") or []]
        name = os.path.basename(stick._text(current[stick.BLOCK].get("Device")))
        shown = next((p for p in d["parts"] if p["name"] == name), None)
        if not shown or _number(current[stick.BLOCK].get("DeviceNumber", 0)) != shown["number"]:
            raise changed
        if not points or points != shown["mounts"] or not all(m in d["unmount"] for m in points):
            raise KiwiError("%s is mounted at %s: nothing was written" % (d["name"], ", ".join(points)))
        bus.unmount(fs)
    fd = bus.open_for_writing(block, mode="rw")
    try:
        # (polkit's dialog was open while the drive was opened: still the drive shown, under that name, and as shown)
        objects = bus.objects()
        current = (objects.get(block) or {}).get(stick.BLOCK) or {}
        if current.get("Drive") != was or current.get("HintSystem") or stick._runs_the_system(objects, was) or stick.mounted_on(objects, block):
            raise changed
        if again:
            again()
        with _interruptible():
            return write_fd(fd, path, total, d["size"], progress, check=lambda: _check_fd(fd, d))
    finally:
        os.close(fd)


def write(path, ident, tgt="", where="this computer", seen_as="", typed="", sha256="", known=None, progress=None, bus=None,
          probe=None, popen=subprocess.Popen):
    """A board's image onto the drive named `ident` (its by-id name): in this computer, or in the machine at `tgt` (over its
    SSH; `where`: its name, as the refusals say it). Looked at again first (drives(): refused, not as shown (`seen_as`), its
    name not typed (`typed`) where it has to be), the image checked against the build's SHA-256 (`sha256`). Returns
    {drive, raw: the SHA-256 written and read back, sum: the image file's, total: the bytes written}."""
    with _checked_image(path, sha256) as checked:
        return write_open(checked, ident, tgt, where, seen_as, typed, known, progress, bus, probe, popen)


def write_open(checked, ident, tgt="", where="this computer", seen_as="", typed="", known=None, progress=None, bus=None,
               probe=None, popen=subprocess.Popen):
    """Write from the image held open since the drive was shown."""
    total, got_sum, chunks = checked
    look = probe or ((lambda: probe_on(tgt)) if tgt else here)
    seen_now = look()
    if seen_now is None:
        raise KiwiError("the drives of %s could not be listed (lsblk): nothing was written" % where)
    d = pick(drives(*seen_now, known=known, need=total), ident)
    allowed(d, seen_as, typed)
    if tgt:
        raw = write_on(tgt, d, chunks, total, progress, popen=popen, known=known, typed=typed)
    else:
        def again():
            now = look()
            allowed(pick(drives(*(now or ("", {})), known=known, need=total), ident), seen(_unmounted(d)), typed)
        raw = write_here(d, chunks, total, bus=bus, progress=progress, again=again)
    return {"drive": d, "raw": raw, "sum": got_sum, "total": total}


def here():
    """(lsblk's JSON, by-id names) of this computer (in the Flatpak: the computer's own lsblk); None where it cannot say."""
    try:
        r = subprocess.run(util.on_host(["sh", "-c", PROBE]), capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return parse_probe(r.stdout) if r.returncode == 0 and r.stdout.strip() else None
