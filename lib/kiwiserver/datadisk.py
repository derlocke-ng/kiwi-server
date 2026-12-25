"""Use for data… (docs/design/disks.md): a disk a machine reported becomes one of its data disks, picked, not typed.

What comes out is one line of the machine's `mounts` (config.mounts_of), so everything after it is what a typed line
gets: mounted before the apps start and at every boot, an empty disk encrypted first (LUKS) where the machine's
system disk is encrypted. How its key is kept is the machine's (unlock.data_way): bound to the Tang servers the
machine's own disk opens with, with the machine's LUKS password in a second key slot, or a key from the network's
seed in a file on the encrypted system disk. No key lies on a disk that is not encrypted, and none is in a role script.

Three ways, by what the machine said is on the disk (facts.disks_of):
- use: an empty disk. A filesystem is made on it at the next apply.
- keep: a disk that holds one filesystem kiwi-server mounts. Mounted as it is, nothing erased.
- erase: a disk that holds data. One act, at once and only once: the person types the disk's name for what they
  were shown (its mark), and the disk is erased on the machine then and there, if it still holds exactly that
  (erase, ERASE_SH). After it the disk is an empty one, and its line is the line of an empty disk. Nothing of the
  erase stays in the fleet file, so no later apply erases anything.

The disk is named by the name of it that stays (/dev/disk/by-id/…, else by-path), never by /dev/sdX."""

import hashlib
import os
import re
import shlex

from . import config
from .util import KiwiError

PLACE = "/mnt/data"
MOUNTABLE = ("xfs", "ext4", "btrfs")
FORMATS = ("xfs", "ext4")
WAYS = ("use", "keep", "erase")
SAID = 6        # so many of a disk's filesystems are named in a sentence, then "and more"
_STABLE = re.compile(r"^/dev/disk/by-(id|path)/[A-Za-z0-9._:-]+$")       # (what a mounts line takes as a disk)


# What is on a disk beside what lsblk knows of it, read from the disk itself: "unreadable", or "N SUM": so many lines of
# signatures (wipefs), and a sum of its first 8 MB and last 4 MB, - when they hold nothing. Nothing: zeros, or ones (a
# flash disk after a discard). An encrypted volume without a header (VeraCrypt, plain dm-crypt) and a disk whose signatures
# were wiped show no filesystem and no signature, and are full of data. Read past the cache, whole: a disk that gives read
# errors shows nothing either (the review of #1003). In a POSIX shell; also in the role, under set -e.
LOOK_SH = r"""kiwi_look() {     # DISK
    kl_size=$(blockdev --getsize64 "$1" 2>/dev/null) || kl_size=0
    kl_n=$((${kl_size:-0} / 1048576)); kl_head=8; kl_len=$((8388608 + kl_size - (kl_n - 4) * 1048576))
    if [ "$kl_n" -lt 12 ]; then kl_head=$kl_n; kl_len=$((kl_n * 1048576)); fi
    [ "$kl_n" -gt 0 ] && kiwi_ends "$1" > /dev/null && kl_s=$(wipefs -n "$1" 2>/dev/null) || { echo unreadable; return 0; }
    kl_s=$(printf '%s' "$kl_s" | awk 'END {print NR}')
    if [ "$(kiwi_ends "$1" | tr '\377' '\000' | sha256sum)" = "$(head -c "$kl_len" /dev/zero | sha256sum)" ]; then echo "$kl_s -"
    else echo "$kl_s $(kiwi_ends "$1" | sha256sum | cut -c1-16)"; fi
}
kiwi_ends() {     # DISK: its first and last megabytes, where every signature lies
    dd if="$1" bs=1M count="$kl_head" iflag=direct 2>/dev/null || return 1
    [ "$kl_n" -lt 12 ] || dd if="$1" bs=1M skip=$((kl_n - 4)) iflag=direct 2>/dev/null
}
"""


def look_of(words):
    """What LOOK_SH said of a disk: (how many signatures, the sum of what it holds or ""); None: it cannot be read."""
    m = re.fullmatch(r"(\d+) (-|[0-9a-f]{16})", str(words or "").strip())
    return (int(m.group(1)), m.group(2).replace("-", "")) if m else None


def mark_of(ids, look=None):
    """The mark of what is on a disk: of the UUIDs of its partition table, filesystems and other signatures, as lsblk
    gives them (UUID, PTUUID); when it shows none, the sum of what it holds (`look`: look_of), "" when that is nothing
    or was not asked. The machine works out the same (ERASE_SH)."""
    ids = sorted({str(i) for i in ids if i})
    return hashlib.sha256(("\n".join(ids) + "\n").encode()).hexdigest()[:16] if ids else look[1] if look else ""


def name_of(drive):
    """The name a person types to erase it: the last part of the name of it that stays."""
    return os.path.basename(drive.get("id") or "")


def _size(n):
    n = float(n or 0)
    return "%.1f TB" % (n / 1e12) if n >= 1e12 else "%.0f GB" % (n / 1e9) if n >= 1e9 else "%.0f MB" % (n / 1e6)


def title(drive):
    """A disk as a person knows it: its model, its size and its serial number."""
    return ", ".join(x for x in (drive.get("model") or drive.get("name") or "disk", _size(drive.get("size")),
                                 "serial number %s" % drive["serial"] if drive.get("serial") else "") if x)


def what_is_on(drive):
    """What a disk holds, in words: what erasing it would lose."""
    if drive.get("is") in ("empty", "unreadable"):
        return {"empty": "empty", "unreadable": "cannot be read"}[drive["is"]]
    holds = [h for h in drive.get("holds") or [] if h.get("fstype")]
    # (how many it has, not how many of them the report lists: a disk with 100 partitions was shown as one with 32)
    parts = drive.get("parts") if isinstance(drive.get("parts"), int) else len([h for h in drive.get("holds") or [] if h.get("type") == "part"])
    said = ["%s%s, %s" % (h["fstype"], ' "%s"' % h["label"] if h.get("label") else "", _size(h.get("size"))) for h in holds]
    if len(said) > SAID:
        said = said[:SAID] + ["and more"]
    head = "%d partition%s" % (parts, "" if parts == 1 else "s") if parts else ""
    if not said:
        return head or ("a partition table, no partition" if drive.get("table") else "data without a filesystem known here")
    return (head + ": " if head else "") + "; ".join(said)


def place(mounts):
    """Where the next data disk goes: /mnt/data, then /mnt/data2, /mnt/data3 …"""
    taken = {config.same_place(m[1]) for m in mounts}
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
    if is_ == "unreadable":
        return [], "it cannot be read: check the disk and its cable"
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
        return [], ("nothing on it has a UUID, and what it holds was not read" if not drive.get("mark")
                    else "it has no name that stays, and it holds more than one filesystem")
    return out, ""


def line(drive, mounts, how, fmt="xfs"):
    """The `mounts` line that makes this disk a data disk in the way `how`; KiwiError for everything refused. For
    erase it is the line of the empty disk it is after the erase (confirm and erase come first: the caller's)."""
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
    return "%s %s %s" % (drive["id"], at, fmt)


def confirm(drive, typed, mark):
    """Erasing `drive` is confirmed: the person typed its name (`typed`), for what they were shown (`mark`, the mark
    the surface showed them), and the machine still reports exactly that. KiwiError otherwise: nothing is erased."""
    if not typed or typed != name_of(drive):
        raise KiwiError("%s holds data (%s). Erasing it needs its name typed: %s" % (title(drive), what_is_on(drive), name_of(drive)))
    if not mark or not re.fullmatch(r"[0-9a-f]{16}", mark):
        raise KiwiError("%s: erasing it needs the mark of what was shown on it (%s now: %s)"
                        % (title(drive), what_is_on(drive), drive.get("mark") or "none"))
    if mark != drive.get("mark"):
        raise KiwiError("%s holds something else now than what was shown (%s). Nothing was erased: look at it again"
                        % (title(drive), what_is_on(drive)))


# On the machine, as root: erase the disk $1 if it still holds what the mark $2 is of. One line says how it ended
# (ERASED: the words). Never a disk of which something is mounted, or that carries LVM, RAID or an opened LUKS volume.
# One erase at a time on a machine: a second one, started while the first runs (a second click), ends at once.
# After the signatures its first and last megabytes are zeroed, so it is an empty disk to every look after it (LOOK_SH);
# wipefs goes first: it does not touch a disk that something else holds (a btrfs of several disks, a ZFS pool).
ERASE_SH = LOOK_SH.replace("%", "%%") + r"""dev=%s; mark=%s
lock=${KIWI_ERASE_LOCK:-/run/kiwi-erase.lock}
if ( : >> "$lock" ) 2>/dev/null; then exec 9>> "$lock"; flock -n 9 || { echo "kiwi-erase: busy"; exit 0; }; fi
[ -b "$dev" ] || { echo "kiwi-erase: gone"; exit 0; }
case $dev in /dev/disk/by-id/*|/dev/disk/by-path/*) ;; *) echo "kiwi-erase: unnamed"; exit 0 ;; esac
ids=$(lsblk -rno UUID,PTUUID "$dev" 2>/dev/null | tr ' ' '\n' | grep . | LC_ALL=C sort -u)
if [ -n "$ids" ]; then now=$(printf '%%s\n' "$ids" | sha256sum | cut -c1-16); else now=$(kiwi_look "$dev"); now=${now#* }; fi
[ "$now" = "$mark" ] || { echo "kiwi-erase: changed"; exit 0; }
held=$(lsblk -rno TYPE,MOUNTPOINTS "$dev") || { echo "kiwi-erase: unreadable"; exit 0; }
[ -z "$(printf '%%s\n' "$held" | awk '($1 != "disk" && $1 != "part") || NF > 1')" ] || { echo "kiwi-erase: in-use"; exit 0; }
for part in $(lsblk -rnpo NAME "$dev" | sed '1!G;h;$!d'); do
    wipefs -a "$part" >/dev/null || { echo "kiwi-erase: failed $part"; exit 0; }
done
udevadm settle 2>/dev/null || true
size=$(blockdev --getsize64 "$dev"); n=$((size / 1048576)); h=8; [ "$n" -ge 12 ] || h=$n
[ "$n" -lt 12 ] || dd if=/dev/zero of="$dev" bs=1M seek=$((n - 4)) count=$((size - (n - 4) * 1048576)) iflag=count_bytes conv=fsync 2>/dev/null
dd if=/dev/zero of="$dev" bs=1M count="$h" conv=fsync 2>/dev/null
blockdev --rereadpt "$dev" 2>/dev/null || true
udevadm settle 2>/dev/null || true
[ "$(kiwi_look "$dev")" = "0 -" ] || { echo "kiwi-erase: failed $dev"; exit 0; }
echo "kiwi-erase: done"
"""
ERASED = {"gone": "it is not there any more", "unnamed": "it is not named by its by-id name",
          "busy": "a disk of this machine is being erased right now: look again when that is done",
          "changed": "it holds something else now than what was shown",
          "unreadable": "it could not be looked at", "in-use": "something on it is mounted or in use (LVM, RAID, an opened LUKS volume)"}


def erase(run, tgt, drive):
    """The one act: `drive` erased on its machine (`run(tgt, script)`: remote.run), if it still holds what its mark is
    of. After confirm. KiwiError says why nothing, or not all, was erased; a disk left half erased is shown as what
    it holds now, and is erased again the same way, by its name."""
    if not _STABLE.match(drive.get("id") or "") or not drive.get("mark"):
        raise KiwiError("%s cannot be erased from here" % title(drive))
    said = run(tgt, ERASE_SH % (shlex.quote(drive["id"]), shlex.quote(drive["mark"]))).decode(errors="replace")
    word = next((ln.split(": ", 1)[1].strip() for ln in said.splitlines()[::-1] if ln.startswith("kiwi-erase: ")), "")
    if word == "done":
        return
    if word.startswith("failed"):
        raise KiwiError("%s was not erased in full (%s): look at its disks again, and erase it again by its name"
                        % (title(drive), word.split(" ", 1)[-1]))
    raise KiwiError("%s: nothing was erased: %s" % (title(drive), ERASED.get(word, "its machine gave no answer")))


KEYED = {"file": "its key on the encrypted system disk", "tang": "this machine's Tang servers open it, or its LUKS password"}


def said(drive, mounts, how, fmt="xfs", plain="", keyed="file"):
    """What becomes of the disk, in one sentence each, before anything is written. `plain`: why a new filesystem on
    this machine is not encrypted ("" when it is: config.mounts_of, unlock.plain_system); `keyed`: how its key is kept
    when it is (unlock.data_way: file, tang)."""
    at = place(mounts)
    crypt = ("It is encrypted (LUKS: %s), gets a filesystem (%s)" % (KEYED.get(keyed) or KEYED["file"], fmt) if not plain
             else "It gets a filesystem (%s)" % fmt)
    tail = "" if not plain else " Not encrypted: %s." % plain
    if how == "keep":
        return "%s is mounted at %s as it is. Nothing on it is erased. It is not encrypted." % (title(drive), at)
    if how == "erase":
        return "%s is erased now: %s. %s at the next apply and is mounted at %s.%s" % (
            title(drive), what_is_on(drive), crypt.replace("It ", "Then it ", 1), at, tail)
    return "%s is empty. %s at the next apply and is mounted at %s.%s" % (title(drive), crypt, at, tail)


def why_plain(cfg, system_plain):
    """Why a new data disk of this machine is not encrypted, or "" when it is."""
    if system_plain:
        return "this machine's system disk is not"
    return "this machine has encryption off" if cfg.get("encryption", True) is False else ""


# Install media and the data disks. An installer erases the disk it is told, and /dev/sda can be another disk at each
# start (the review of #1003). So it looks for the machine's data disks first, by the names of them that stay, and stops
# before anything is erased when the disk to install on is one of them, or when that cannot be told: one of them is not
# found and the disk to install on is named by a name that changes, or by nothing (auto). In a POSIX shell: Debian's
# installer has busybox. It sets KIWI_DATA (the whole disks, " /dev/sda /dev/sdb "); 1: stopped, why is in KIWI_WHY.
MEDIA_SH = r"""kiwi_whole() {     # DEVICE: the whole disk it is on
    kw=$(readlink -f "$1"); kw=${kw##*/}
    if [ -e "${KIWI_SYS:-/sys}/class/block/$kw/partition" ]; then kw=$(readlink -f "${KIWI_SYS:-/sys}/class/block/$kw"); kw=${kw%/*}; kw=${kw##*/}; fi
    echo "${KIWI_DEV:-/dev}/$kw"
}
kiwi_data_disks() {     # the disk to install on, or auto
    KIWI_DATA=" "; KIWI_WHY=; kd_gone=
    udevadm settle --timeout=30 2>/dev/null || true
    for kd in @DISKS@; do
        if [ -e "$kd" ]; then KIWI_DATA="$KIWI_DATA$(kiwi_whole "$kd") "; else kd_gone="$kd_gone $kd"; fi
    done
    if [ "$1" != auto ] && [ -e "$1" ]; then
        case "$KIWI_DATA" in *" $(kiwi_whole "$1") "*) KIWI_WHY="$1 is a data disk of this machine now"; return 1 ;; esac
    fi
    case $1 in */disk/by-*) return 0 ;; esac
    [ -z "$kd_gone" ] || { KIWI_WHY="its data disk$kd_gone is not found here, so the disk to install on cannot be told from it"; return 1; }
}
"""
MEDIA_TODO = ("Nothing was erased. Name the install disk by its /dev/disk/by-id/ name in the settings of %s and make the install "
              "media again, or plug its data disk in")
_LINKS = {"UUID": "by-uuid", "LABEL": "by-label", "PARTUUID": "by-partuuid", "PARTLABEL": "by-partlabel"}


def media_sh(host):
    """MEDIA_SH for this machine's data disks; "" when it has none."""
    from . import config
    links = []
    for dev, _at, _f, _e in config.mounts_of(host.cfg):
        key, _, value = dev.partition("=")
        if key in _LINKS:
            links.append("/dev/disk/%s/%s" % (_LINKS[key], value))
        elif dev.startswith("/dev/disk/by-"):
            links.append(dev)
        elif dev.startswith("/dev/"):       # (a name that changes tells nothing: as one that is not found)
            links.append("/dev/disk/by-id/unknown:" + dev.rsplit("/", 1)[-1])
    if not links:
        return ""
    if str(host.cfg.get("disk") or "") in links:
        raise KiwiError("%s: its install disk is one of its data disks (%s): the install media would erase it" % (host.name, host.cfg["disk"]))
    return MEDIA_SH.replace("@DISKS@", " ".join(shlex.quote(x) for x in links))
