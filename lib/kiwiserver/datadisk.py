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


# The opener and the report check the same boot entry when a plain disk did not mount.
PLAIN_THERE = r"""plain_there() {
    dev=$(awk -v p="$1" '$1 !~ /^#/ && $2==p {print $1; exit}' "${KIWI_FSTAB:-/etc/fstab}" 2>/dev/null)
    case "$dev" in *=*) dev=$(findfs "$dev" 2>/dev/null) ;; esac
    [ -b "$dev" ]
}
"""


# What is on a disk beside what lsblk knows of it, read from the disk itself: "unreadable", or "N SUM": so many lines of
# signatures (wipefs), and a sum of what lies in the megabytes it looks at, - when they hold nothing. Nothing: each of them
# all zeros, or all ones (a flash disk after a discard). An encrypted volume without a header (VeraCrypt, plain dm-crypt) and
# a disk whose signatures were wiped show no filesystem and no signature, and are full of data; and a disk whose beginning and
# end were wiped too has it in the middle. So the first 8 and the last 4 are read, 63 more spread evenly over the disk, and
# those where btrfs and ext4 (on the disk itself or in a first partition) keep a copy of their superblock. Read past the
# cache, whole: a disk that gives read errors shows nothing either (the review of #1003). In a POSIX shell; also in the role,
# under set -e. FROM: only from that megabyte on.
# Ubuntu 26.04 brings a dd of its own that cannot read past the cache on many disks ("Invalid input"). GNU's is there as gnudd.
LOOK_SH = r"""! command -v gnudd > /dev/null || dd() { gnudd "$@"; }
kiwi_look() {     # DISK [FROM]
    kl_size=$(blockdev --getsize64 "$1" 2>/dev/null) || kl_size=0
    kl_size=${kl_size:-0}
    [ "$kl_size" -ge 1048576 ] && kl_s=$(wipefs -n "$1" 2>/dev/null) || { echo unreadable; return 0; }
    kl_s=$(printf '%s' "$kl_s" | awk 'END {print NR}')
    kl_got=$(for kl_b in $(kiwi_blocks "$kl_size" "${2:-0}"); do
        { dd if="$1" bs=1M skip="$kl_b" count=1 iflag=direct 2>/dev/null || echo unreadable >&3; } | sha256sum
    done 3>&1)
    # (the sum of no bytes at all: each of these megabytes is on the disk, so a read that gave nothing read nothing)
    case $kl_got in *unreadable*|*e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855*) echo unreadable; return 0 ;; esac
    kl_none=$(for kl_b in 1048576 $((kl_size % 1048576)); do
        head -c "$kl_b" /dev/zero | sha256sum; head -c "$kl_b" /dev/zero | tr '\000' '\377' | sha256sum
    done)
    if [ "$(printf '%s\n==\n%s\n' "$kl_none" "$kl_got" | awk '$1 == "==" {on = 1; next} !on {none[$1] = 1; next} NF && !($1 in none) {n++} END {print n + 0}')" = 0 ]; then echo "$kl_s -"
    else echo "$kl_s $(printf '%s\n' "$kl_got" | sha256sum | cut -c1-16)"; fi
}
kiwi_blocks() {     # BYTES FROM: the megabytes of a disk of this size that are looked at (the last one may be a part of one)
    awk -v size="$1" -v from="$2" 'function out(i) { if (i >= from && i * 1048576 < size && !(i in done)) { done[i] = 1; print i } }
        BEGIN { n = int(size / 1048576); for (i = 0; i < 8; i++) out(i); for (i = 1; i < 64; i++) out(int(i * n / 64))
                out(64); out(65); out(128); out(129); for (i = n - 4; i <= n; i++) if (i >= 0) out(i) }'
}
"""


# The role on install media may have written the stack's own files. stack.env lists them.
# Any other file, even one in a stopped container's volume, rules out changing the folders.
NO_APP_DATA = r"""set -eo pipefail
env=/etc/kiwi-server/stack.env
[[ ! -s /etc/kiwi-server/disks/table ]]
files=
if [[ -f $env ]]; then
    old=$(sed -n 's/^STACK_DIR=//p' "$env" | tr -d '"')
    [[ $old == "$1" ]]
    files=$(sed -n 's/^STACK_FILES="\(.*\)"$/\1/p' "$env")
fi
for dir in "$@"; do
    [[ $dir == /* && ! -L $dir ]] || exit 1
    [[ -e $dir ]] || continue
    [[ -d $dir ]]
    find "$dir" ! -type d -printf '%P\0' | while IFS= read -r -d '' path; do
        [[ $dir == "$1" && " $files " == *" $path "* && $path != *" "* && ! -L $dir/$path ]] || exit 1
    done
done
for dir in /var/lib/docker/volumes /var/lib/containers/storage/volumes; do
    [[ -d $dir ]] || continue
    content=$(find "$dir" -mindepth 3 -print -quit)
    [[ -z $content ]]
done
"""


def downloader_settings(host):
    # The first disk check runs before the module resolver can check this block.
    block = host.role_settings_raw.get("downloader")
    if block is None:               # (`downloader:` with nothing in it yet)
        return {}
    if not isinstance(block, dict):
        raise KiwiError("%s: %s.downloader must be a mapping." % (host.name, host.role))
    return block


def app_check(host):
    raw = host.role_settings_raw
    paths = [raw.get("docker_dir") or "/home/user/docker", PLACE]
    downloads = downloader_settings(host).get("download_dir")
    if downloads:
        paths.append(downloads)
    if not all(isinstance(p, str) for p in paths):
        raise KiwiError("%s: docker_dir and download_dir must be paths." % host.name)
    return "timeout 10 bash -c %s bash %s || { echo kiwi-occupied; exit 0; }\n" % (shlex.quote(NO_APP_DATA), shlex.join(paths))


# Only for the controller's first look. LOOK_SH has already computed the hashes of the full
# and partial blocks for both fill bytes. Require the same fill throughout, even on a short read.
SAMPLE_SH = r"""set -eo pipefail
kiwi_look "$1"
[[ $kl_s == 0 && -n $kl_none && $kl_got != *unreadable* ]] || exit 0
mapfile -t empty <<< "$kl_none"
mapfile -t hashes <<< "$kl_got"
fill=0
[[ ${hashes[0]} == "${empty[0]}" ]] || fill=1
n=0
for block in $(kiwi_blocks "$kl_size" 0); do
    expected=$fill
    (( block < kl_size / 1048576 )) || expected=$((fill + 2))
    [[ ${hashes[n]} == "${empty[expected]}" ]] || exit 0
    n=$((n + 1))
done
(( n > 0 && n == ${#hashes[@]} )) || exit 0
byte='\000'
(( fill == 0 )) || byte='\377'
edge=$((64 << 20))
step=65536
samples() {
    dd if="$1" bs=1M iflag=direct,skip_bytes,count_bytes,fullblock skip="$2" count="$3" status=none || exit 1
}
# Count only matching bytes. An early EOF cannot give the requested count.
if (( kl_size <= 2 * edge )); then
    count=$(samples "$1" 0 "$kl_size" | LC_ALL=C tr -cd "$byte" | wc -c)
    (( count == kl_size )) || exit 0
else
    count=$({
        samples "$1" 0 "$edge"
        for ((i=1; i<1024; i++)); do
            samples "$1" "$((kl_size / 4096 * i / 1024 * 4096))" "$step"
        done
        samples "$1" "$((kl_size - edge))" "$edge"
    } | LC_ALL=C tr -cd "$byte" | wc -c)
    (( count == 2 * edge + 1023 * step )) || exit 0
fi
echo uniform
"""


def sample_script(drive, seconds):
    """Check that the stable name still points to this unused whole disk before reading it."""
    check = r"""set -e
real=$(readlink -f "$1")
[[ $real == "$2" && $(blockdev --getsize64 "$1") == "$3" ]]
sys=$(readlink -e "/sys/class/block/${real##*/}")
[[ $sys != */usb[0-9]*/* && ! -e $sys/partition ]]
held=$(ls -A "$sys/holders")
[[ -z $held ]]
"""
    return "timeout -s KILL %d bash -c %s bash %s %s %d" % (
        seconds, shlex.quote(check + LOOK_SH + SAMPLE_SH), shlex.quote(drive["id"]), shlex.quote(drive["path"]), drive["size"])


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


def keep_line(row):
    """The mounts line that makes a filesystem a data disk as it is ("LABEL=photos /mnt/photos"), from its row of lsblk; ""
    for one that is mounted, that is the system's own (boot, root) or that Kiwi mounts no filesystem of."""
    if row.get("FSTYPE") not in ("xfs", "ext4", "btrfs") or row.get("MOUNTPOINT") or row.get("LABEL") in ("boot", "root"):
        return ""
    dev = ("LABEL=" + row["LABEL"]) if re.fullmatch(r"[A-Za-z0-9._:-]+", row.get("LABEL") or "") else "UUID=" + row["UUID"]
    return "%s /mnt/%s" % (dev, (row.get("LABEL") or "data").lower() if dev.startswith("LABEL=") else "data")


def _checked_paths(check):
    match = re.search(r"(?:^| && )/usr/local/bin/kiwi-stack mounted (.*)", check)
    if not match:
        return []
    # Stop before a module's own shell expression, even with quoted paths.
    words = shlex.shlex(match[1], posix=True)
    words.whitespace_split, words.commenters = True, ""
    paths = []
    try:
        for path in words:
            if path == "&&":
                break
            paths.append(path)
    except ValueError:
        return []
    return paths


def waiters(mounts, bundle, stack=""):
    """{disk: "APPS SERVICES"}: the services that kiwi-stack holds back while that disk is away, and the apps that own them. They ask
    for it (modules.ask_for_disks), have a folder of the stack's own on it, or need one that does (kiwi-stack's checked_no and
    with_what_needs). A disk that `stack`, the stack's own folder, lies on holds up every container: nothing starts then."""
    slashed = lambda folder: config.same_place(os.path.normpath(folder)).rstrip("/") + "/"
    waiting, dependents = {}, {}
    owners = {name: app for app, names in bundle.module_services.items() for name in names}
    for name in owners:
        body = bundle.compose["services"][name] or {}
        if "profiles" in body:
            continue
        needs, mode = set(body.get("depends_on") or ()), body.get("network_mode") or ""
        if mode.startswith("service:"):
            needs.add(mode.split(":", 1)[1])
        for need in needs:
            dependents.setdefault(need, set()).add(name)
        paths = _checked_paths(body.get("x-kiwi-check") or "")
        if stack:
            own = stack.rstrip("/") + "/"
            paths += [v.split(":")[0] for v in body.get("volumes") or [] if isinstance(v, str) and v.startswith(own)]
        for _, at, _, _ in mounts:
            if (stack and slashed(stack).startswith(slashed(at))) or any(slashed(p).startswith(slashed(at)) or slashed(at).startswith(slashed(p)) for p in paths):
                waiting.setdefault(at, set()).add(name)
    out = {}
    for at, services in waiting.items():
        todo = list(services)
        while todo:
            more = dependents.get(todo.pop(), set()) - services
            services |= more
            todo += more
        out[at] = ",".join(sorted({owners[name] for name in services})) + " " + ",".join(sorted(services))
    return out


def place(mounts):
    """Where the next data disk goes: /mnt/data, then /mnt/data2, /mnt/data3 …"""
    taken = {config.same_place(m[1]) for m in mounts}
    n = 1
    while (PLACE if n == 1 else "%s%d" % (PLACE, n)) in taken:
        n += 1
    return PLACE if n == 1 else "%s%d" % (PLACE, n)


def _kept(drive):
    """The one filesystem of a disk that can stay as it is, or None: exactly one, and one kiwi-server mounts. (A disk with more
    partitions than the report lists: what is on the others is not known.)"""
    holds = [h for h in drive.get("holds") or [] if h.get("fstype")]
    if (drive.get("parts") or 0) > len([h for h in drive.get("holds") or [] if h.get("type") == "part"]):
        return None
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
# (ERASED: the words). Never a disk of which something is mounted or used: LVM, RAID, an opened LUKS volume, and what lsblk
# does not show, a partition that a btrfs of several disks or a ZFS pool holds (the kernel reads the partition table again
# only while nobody has a partition open: BLKRRPART). All of that is asked before anything is written.
# One disk from the first look to the last: the name is followed once, the disk held open meanwhile (no other disk gets its
# /dev name then), and at the end the name still leads to it.
# One erase at a time on a machine: a second one, started while the first runs (a second click), ends at once.
# After the signatures the megabytes that LOOK_SH looks at are zeroed, so it is an empty disk to every look after it.
ERASE_SH = LOOK_SH.replace("%", "%%") + r"""dev=%s; mark=%s
lock=${KIWI_ERASE_LOCK:-/run/kiwi-erase.lock}
( : >> "$lock" ) 2>/dev/null || { echo "kiwi-erase: no-lock"; exit 0; }
exec 9>> "$lock"; flock -n 9 || { echo "kiwi-erase: busy"; exit 0; }
[ -b "$dev" ] || { echo "kiwi-erase: gone"; exit 0; }
case $dev in /dev/disk/by-id/*|/dev/disk/by-path/*) ;; *) echo "kiwi-erase: unnamed"; exit 0 ;; esac
real=$(readlink -f "$dev"); same() { [ "$(readlink -f "$dev")" = "$real" ]; }
( : < "$real" ) 2>/dev/null || { echo "kiwi-erase: gone"; exit 0; }
exec 8< "$real"
udevadm settle 2>/dev/null || true
ids=$(lsblk -rno UUID,PTUUID "$real" 2>/dev/null | tr ' ' '\n' | grep . | LC_ALL=C sort -u)
if [ -n "$ids" ]; then now=$(printf '%%s\n' "$ids" | sha256sum | cut -c1-16); else now=$(kiwi_look "$real"); now=${now#* }; fi
[ "$now" = "$mark" ] && same || { echo "kiwi-erase: changed"; exit 0; }
held=$(lsblk -rno TYPE,MOUNTPOINTS "$real") || { echo "kiwi-erase: unreadable"; exit 0; }
[ -z "$(printf '%%s\n' "$held" | awk '($1 != "disk" && $1 != "part") || NF > 1')" ] || { echo "kiwi-erase: in-use"; exit 0; }
n=0
while LC_ALL=C blockdev --rereadpt "$real" 2>&1 | grep -qi busy; do      # (udev looks at a partition for a moment, too)
    n=$((n + 1)); [ "$n" -lt 5 ] || { echo "kiwi-erase: in-use"; exit 0; }; sleep 1
done
udevadm settle 2>/dev/null || true
parts=$(lsblk -rnpo NAME "$real") && [ -n "$parts" ] && same || { echo "kiwi-erase: unreadable"; exit 0; }
for part in $(printf '%%s\n' "$parts" | sed '1!G;h;$!d'); do
    wipefs -a "$part" >/dev/null || { echo "kiwi-erase: failed $part"; exit 0; }
done
udevadm settle 2>/dev/null || true
size=$(blockdev --getsize64 "$real")
for b in $(kiwi_blocks "$size" 0); do
    n=$((size - b * 1048576)); [ "$n" -lt 1048576 ] || n=1048576
    dd if=/dev/zero of="$real" bs=1M seek="$b" count="$n" iflag=count_bytes conv=notrunc 2>/dev/null || { echo "kiwi-erase: failed $real"; exit 0; }
done
sync "$real"
blockdev --rereadpt "$real" 2>/dev/null || true
udevadm settle 2>/dev/null || true
[ "$(kiwi_look "$real")" = "0 -" ] && same || { echo "kiwi-erase: failed $real"; exit 0; }
echo "kiwi-erase: done"
"""
ERASED = {"gone": "it is not there any more", "unnamed": "it is not named by its by-id name",
          "busy": "a disk of this machine is being erased right now: look again when that is done",
          "no-lock": "its /run cannot be written, so it cannot tell whether another erase runs",
          "changed": "it holds something else now than what was shown",
          "unreadable": "it could not be looked at", "in-use": "something on it is mounted or in use (LVM, RAID, btrfs, ZFS, an opened LUKS volume)"}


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


def line_of(how, at, plain="", keyed="file", fmt="xfs"):
    """What a way does, as the page and the app say it under the disk and what is on it (backlog 498: one fact once,
    a short line): {text, info}. How the disk opens, or why it is not encrypted, is behind the ⓘ (`info`)."""
    if how == "keep":
        return {"text": "At the next apply: mounted at %s as it is, not encrypted." % at, "info": ""}
    then = ("%s, mounted at %s, not encrypted." % (fmt, at) if plain else "encrypted %s, mounted at %s." % (fmt, at))
    return {"text": ("Erased now. " if how == "erase" else "") + "At the next apply: " + then,
            "info": "Not encrypted: %s." % plain if plain else "LUKS: %s." % (KEYED.get(keyed) or KEYED["file"])}


# under the list of a machine's partitions: what its button does
FREE_INFO = "A filesystem that is not mounted can become a data disk: mounted before the containers start, never erased."


def why_plain(cfg, system_plain):
    """Why a new data disk of this machine is not encrypted, or "" when it is."""
    if system_plain:
        return "this machine's system disk is not"
    return "this machine has encryption off" if cfg.get("encryption", True) is False else ""


# Install media and the data disks. An installer erases the disk it is told, and /dev/sda can be another disk at each
# start (the review of #1003). So it looks for the machine's data disks first, by the names of them that stay, and stops
# before anything is erased when the disk to install on is one of them, or when that cannot be told: one of them is not
# found, or is known by its port only (another disk may be in it now), and the disk to install on is not named by its by-id
# name. In a POSIX shell: Debian's installer has busybox. It sets KIWI_DATA (the whole disks, " /dev/sda /dev/sdb ": those
# under a volume of LVM or RAID too); 1: stopped, why is in KIWI_WHY.
MEDIA_SH = r"""kiwi_whole() (     # DEVICE...: the whole disks it is on, a line each
    for kw in "$@"; do
        kw=$(readlink -f "$kw"); kw=${kw##*/}; kw_at=${KIWI_SYS:-/sys}/class/block/$kw
        if [ -e "$kw_at/partition" ]; then kw=$(readlink -f "$kw_at"); kw=${kw%/*}; kw=${kw##*/}; kw_at=${kw_at%/*}/$kw; fi     # (md0p1: the disks under md0)
        if [ -n "$(ls "$kw_at/slaves" 2>/dev/null)" ]; then kiwi_whole "$kw_at/slaves"/*; else echo "${KIWI_DEV:-/dev}/$kw"; fi
    done
)
kiwi_data_disks() {     # the disk to install on, or auto
    KIWI_DATA=" "; KIWI_WHY=; kd_gone=; kd_port=
    udevadm settle --timeout=30 2>/dev/null || true
    for kd in @DISKS@; do
        case $kd in */disk/by-path/*) kd_port="$kd_port $kd" ;; esac
        if [ -e "$kd" ]; then KIWI_DATA="$KIWI_DATA$(kiwi_whole "$kd" | tr '\n' ' ')"; else kd_gone="$kd_gone $kd"; fi
    done
    if [ "$1" != auto ] && [ -e "$1" ]; then
        for kd in $(kiwi_whole "$1"); do
            case "$KIWI_DATA" in *" $kd "*) KIWI_WHY="$1 is a data disk of this machine now"; return 1 ;; esac
        done
    fi
    case $1 in */disk/by-id/*) return 0 ;; esac
    [ -z "$kd_gone" ] || { KIWI_WHY="its data disk$kd_gone is not found here, so the disk to install on cannot be told from it"; return 1; }
    [ -z "$kd_port" ] || { KIWI_WHY="its data disk is known by its port only:$kd_port. So the disk to install on cannot be told from it"; return 1; }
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
