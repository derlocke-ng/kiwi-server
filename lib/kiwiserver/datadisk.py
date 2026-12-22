"""Use for data… (docs/design/disks.md): a disk a machine reported becomes one of its data disks, picked, not typed.

What comes out is one line of the machine's `mounts` (config.mounts_of), so everything after it is what a typed line
gets: mounted before the apps start and at every boot, an empty disk encrypted first (LUKS, as the system disk) with a
key from the network's seed.

Three ways, by what the machine said is on the disk (facts.disks_of):
- use: an empty disk. Encrypted, a filesystem made in it.
- keep: a disk that holds one filesystem kiwi-server mounts. Mounted as it is, nothing erased.
- erase: a disk that holds data. Only when the person typed the disk's name, and only what the machine reported when
  they did: the line carries a mark of what was on it (`erase=…`), and the machine erases the disk only while it still
  holds exactly that (roles.mount_lines).

The disk is named by the name of it that stays (/dev/disk/by-id/…, else by-path), never by /dev/sdX."""

import hashlib
import os
import re

from .util import KiwiError

PLACE = "/mnt/data"
MOUNTABLE = ("xfs", "ext4", "btrfs")
FORMATS = ("xfs", "ext4")
WAYS = ("use", "keep", "erase")
_STABLE = re.compile(r"^/dev/disk/by-(id|path)/[A-Za-z0-9._:-]+$")       # (what a mounts line takes as a disk)


def mark_of(ids):
    """The mark of what is on a disk: of the UUIDs of its partition table, filesystems and other signatures, as lsblk
    gives them (UUID, PTUUID); "" when it shows none. The machine works out the same (roles.DISK_MARK)."""
    ids = sorted({str(i) for i in ids if i})
    return hashlib.sha256(("\n".join(ids) + "\n").encode()).hexdigest()[:16] if ids else ""


def name_of(drive):
    """The name a person types to erase it: the last part of the name of it that stays (its model and serial number)."""
    return os.path.basename(drive.get("id") or "")


def _size(n):
    n = float(n or 0)
    return "%.1f TB" % (n / 1e12) if n >= 1e12 else "%.0f GB" % (n / 1e9) if n >= 1e9 else "%.0f MB" % (n / 1e6)


def title(drive):
    """A disk as a person knows it: its model and size."""
    return "%s, %s" % (drive.get("model") or drive.get("name") or "disk", _size(drive.get("size")))


def what_is_on(drive):
    """What a disk holds, in words: what erasing it would lose."""
    if drive.get("is") == "empty":
        return "empty"
    holds = [h for h in drive.get("holds") or [] if h.get("fstype")]
    parts = len([h for h in drive.get("holds") or [] if h.get("type") == "part"])
    said = ["%s%s, %s" % (h["fstype"], ' "%s"' % h["label"] if h.get("label") else "", _size(h.get("size"))) for h in holds]
    head = "%d partition%s" % (parts, "" if parts == 1 else "s") if parts else ""
    if not said:
        return head or "something lsblk does not name"
    return (head + ": " if head else "") + "; ".join(said)


def place(mounts):
    """Where the next data disk goes: /mnt/data, then /mnt/data2, /mnt/data3 …"""
    taken = {str(m[1]) for m in mounts}
    n = 1
    while (PLACE if n == 1 else "%s%d" % (PLACE, n)) in taken:
        n += 1
    return PLACE if n == 1 else "%s%d" % (PLACE, n)


def _kept(drive):
    """The one filesystem of a disk that can stay as it is, or None: exactly one, and one kiwi-server mounts."""
    holds = [h for h in drive.get("holds") or [] if h.get("fstype")]
    return holds[0] if len(holds) == 1 and holds[0]["fstype"] in MOUNTABLE and holds[0].get("uuid") else None


def _in_use(drive, mounts):
    named = {str(m[0]) for m in mounts}
    return bool(named & ({drive.get("id"), drive.get("path")} | {"UUID=%s" % h["uuid"] for h in drive.get("holds") or [] if h.get("uuid")}
                         | {"LABEL=%s" % h["label"] for h in drive.get("holds") or [] if h.get("label")}))


def ways(drive, mounts):
    """(the ways this disk can become a data disk, why not when there is none)."""
    is_ = drive.get("is")
    if is_ == "system":
        return [], "it is the system disk"
    if is_ == "usb":
        return [], "a USB drive is no disk for data"
    if is_ == "data" or _in_use(drive, mounts):
        return [], "it is a data disk already"
    if is_ == "empty":
        if not _STABLE.match(drive.get("id") or ""):
            return [], "it has no name that stays (no /dev/disk/by-id or by-path entry), so it cannot be told from another disk later"
        return ["use"], ""
    if is_ != "has-data":
        return [], "what it is was not reported"
    out = ["keep"] if _kept(drive) else []
    if _STABLE.match(drive.get("id") or "") and drive.get("mark"):
        out.append("erase")
    if not out:
        return [], ("its machine did not report what is on it in full: update the machine, then look again" if not drive.get("mark")
                    else "it has no name that stays, and it holds more than one filesystem")
    return out, ""


def line(drive, mounts, how, typed="", fmt="xfs"):
    """The `mounts` line that makes this disk a data disk in the way `how`; KiwiError for everything refused. `typed`:
    what the person typed as the disk's name, for erase: nothing is erased without it."""
    if how not in WAYS:
        raise KiwiError("use, keep or erase (got %r)" % how)
    if fmt not in FORMATS:
        raise KiwiError("the filesystem is xfs or ext4 (got %r)" % fmt)
    can, why = ways(drive, mounts)
    if not can:
        raise KiwiError("%s cannot become a data disk: %s" % (title(drive), why))
    if how == "use" and "use" not in can:
        raise KiwiError("%s is not empty (%s): keep what is on it, or erase it by typing its name" % (title(drive), what_is_on(drive)))
    if how not in can:
        raise KiwiError("%s cannot be used this way (%s); it can: %s" % (title(drive), how, ", ".join(can)))
    at = place(mounts)
    if how == "keep":
        return "UUID=%s %s" % (_kept(drive)["uuid"], at)
    if how == "erase":
        if not typed or typed != name_of(drive):
            raise KiwiError("%s holds data (%s). Erasing it needs its name typed: %s"
                            % (title(drive), what_is_on(drive), name_of(drive)))
        return "%s %s %s erase=%s" % (drive["id"], at, fmt, drive["mark"])
    return "%s %s %s" % (drive["id"], at, fmt)


def said(drive, mounts, how, fmt="xfs"):
    """What becomes of the disk, in one sentence, before anything is written."""
    at = place(mounts)
    if how == "keep":
        return "%s is mounted at %s as it is. Nothing on it is erased." % (title(drive), at)
    if how == "erase":
        return ("%s is erased: %s. Then it is encrypted (LUKS, as the system disk), gets a new filesystem (%s) and is "
                "mounted at %s." % (title(drive), what_is_on(drive), fmt, at))
    return "%s is empty. It is encrypted (LUKS, as the system disk), gets a filesystem (%s) and is mounted at %s." % (
        title(drive), fmt, at)
