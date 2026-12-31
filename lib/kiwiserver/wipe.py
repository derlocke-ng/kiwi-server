"""Erase a machine that leaves the network (`remove --erase`): the LUKS key slots of its disks go, so that nothing opens
them any more, and it powers off. A rented server through its hosting provider as well: its server snapshots, which hold
the disk with the key slots it had, and its disks.

What is erased is gone for good, so:
- everything is asked before the question, now: the machine for its disks (LOOK, which changes nothing), the backup servers and
  the other machines for the copies they are supposed to hold. A place that is silent or empty holds none;
- the person reads what goes and what stays, disk by disk, what is nowhere else (`only_here`) and what the others lose
  (`others`), names the first and types the machine's name;
- it goes over a connection of its own to a host key that is on record, and the script that erases asks the machine first which
  one it is, of which network (Fleet.machine_mark): a name or an address can lead to another one;
- only the disks that Kiwi knows go: what `/` stands on, down to the bottom, and the data disks of its settings, by the LUKS id
  that Kiwi wrote for each. Another LUKS disk is named and stays. A machine with a system disk in the clear is never erased here;
- the network backup on its boot partition goes before the first key slot (that partition stays readable), then its data disks, the
  system's disk last: power cut in between, the machine still starts and the same command goes on.
  A data disk that keeps its keys is said wherever the erase is, and the machine is not called erased then (`kept`);
- what was sent and what was answered is on record (the network's state, `erase`) before the next step: a run that is cut
  off leaves a machine that works, or one that says "Erased" or "Erase not confirmed", and the same command goes on.
"""
import concurrent.futures
import hashlib
import ipaddress
import json
import os
import re
import socket
import time

from . import targets as systems
from . import atrest, backup, config, facts, luks, partmove, providers, recovery, remote, roles as rolesmod, timeline, util
from .util import KiwiError

# the record's steps: told to erase and no answer yet | its disks are, its server at the provider is not | nothing is left to do
SENT, PART, ERASED = "sent", "provider", "erased"
KEPT = "erase_kept"         # the state's {machine removed: {"at", "disks": kept}}: what its erase did not take (netdelete reads it)
OFF_SECONDS = 120                       # how long a rented server gets to power off, before its provider does it
ERASE_SECONDS = 600                     # for the whole erase there: a disk whose I/O hangs does not hold it up for good

# Both scripts begin with it. Stdin's first line: this machine's mark; it answers whether that is its own, and which start it is in.
#   whose ours | whose none (no apply since Kiwi writes it) | whose other
#   booted BOOT-ID               (the record keeps it: a report from the start that is erased is no apply, Control._note_runs)
# (a LUKS device by asking cryptsetup, not lsblk's FSTYPE, which is empty where udev does not run)
_WHOSE = r'''
IFS= read -r want
have=$(head -n 1 @WHOSE@ 2>/dev/null)
[ -n "$have" ] || { echo "whose none"; exit 0; }
[ -n "$want" ] && [ "$have" = "$want" ] || { echo "whose other"; exit 0; }
echo "whose ours"
echo "booted $(cat /proc/sys/kernel/random/boot_id 2>/dev/null)"
uuid() { cryptsetup luksUUID "$1" 2>/dev/null; }
# how many key slots; "?" where its header does not say
slots() {
    head=$(cryptsetup luksDump "$1" 2>/dev/null) || { echo '?'; return; }
    printf '%s\n' "$head" | awk '/^Version:/{v=1} /^Keyslots:/{k=1;s=1;next} /^[^ \t]/{k=0} k&&/^ +[0-9]+: /{n++}
        /^Key Slot [0-9]+: /{s=1} /^Key Slot [0-9]+: ENABLED/{n++} END{ if (v && s) print n+0; else print "?" }'
}
'''.replace("@WHOSE@", rolesmod.WHOSE)

# The disks. Then stdin, one line a data disk: WHERE<tab>DEVICE as the fleet file names it, and <tab>UUID where an earlier try that was
# cut off had it (erased, it does not open, and the machine's own apply took its line out of the crypttab). Changes nothing.
#   ram | tool
#   system DEV UUID SLOTS        LUKS under /, all the way down
#   open DEV WHERE               in the clear: / itself, or where Kiwi's own files are
#   data DEV UUID SLOTS WHERE    a data disk of its settings, by the LUKS id in the role's table of them (roles.mount_lines) or in the crypttab line that Kiwi wrote
#   missing WHERE                one of those that is not attached
#   twice WHERE                  two disks have its LUKS id (a copy of it is attached) and neither is mounted there
#   sought UUID                  after each of those two: the LUKS id it was looked for by
#   copy WHERE                   a disk has its LUKS id and is not the disk of the last apply (luks.DATA_DEVICES): a copy of it. Never erased
#   is DEVICE ID                 after a data disk: which disk it is (luks.DISK_ID). ERASE takes no other one
#   also WHERE                   another volume on the system's LUKS disk (LVM): it goes with it
#   other DEV UUID SIZE WHERE    any other LUKS disk ("-": not mounted; UUID "-": its header does not say it)
#   plain DEV SIZE WHERE         anything else that is not encrypted ("-": not mounted; "swap")
#   boot DEV                     its boot partition, in the clear
LOOK = _WHOSE + atrest.HOLDS + luks.DISK_ID + r'''
command -v cryptsetup >/dev/null 2>&1 && echo tool
seen=" "
# (what a LUKS device stands on is named with it)
known() { case $seen in *" $1 "*) return 0 ;; esac; seen="$seen$1 "; on_it "${1##*/}"; return 1; }
on_it() { for b in /sys/class/block/"$1"/slaves/*; do [ -e "$b" ] || continue; seen="$seen/dev/${b##*/} "; on_it "${b##*/}"; done; }
from() { findmnt -n -o SOURCE "$@" 2>/dev/null | sed 's/\[.*//' | head -n 1; }
uid() { u=$(uuid "$1"); echo "${u:--}"; }          # ("-": a header that does not say its LUKS id)
size() { n=$(LC_ALL=C lsblk -d -n -o SIZE "$1" 2>/dev/null | tr -d ' ' | head -n 1); echo "${n:--}"; }
# what a block device stands on (LVM, RAID, dm-crypt): the LUKS devices on the way, and each end of it that has none
down() {
    if cryptsetup isLuks "/dev/$1" 2>/dev/null; then echo "luks:/dev/$1"; return; fi
    on=
    for s in /sys/class/block/"$1"/slaves/*; do [ -e "$s" ] && on="$on ${s##*/}"; done
    [ -n "$on" ] || { echo "none:/dev/$1"; return; }
    for s in $on; do ( down "$s" ); done
}
# the same for what a file system is on: a btrfs can be on several
under() {
    n=$(readlink -f "$1"); n=${n##*/}
    for f in /sys/fs/btrfs/*/devices; do
        [ -e "$f/$n" ] || continue
        for m in "$f"/*; do down "${m##*/}"; done
        return
    done
    down "$n"
}
sys=" "; src=
if [ "$kiwi_disk" = ram ]; then echo ram
else
    # (CoreOS has its system there; elsewhere it is a disk that somebody mounted)
    top=/; [ ! -e /run/ostree-booted ] || case $(from --mountpoint /sysroot) in /dev/*) top=/sysroot ;; esac
    src=$(from --mountpoint "$top")
    case $src in
        /dev/*) for x in $(under "$src"); do
                d=${x#*:}; known "$d" && continue
                case $x in luks:*) sys="$sys$d "; echo "system $d $(uuid "$d") $(slots "$d")" ;; *) echo "open $d /" ;; esac
            done ;;
        *) echo "open ${src:-unknown} /" ;;
    esac
fi
root=$src
while IFS='	' read -r at spec before; do
    [ -n "$at" ] || continue
    real=$(realpath -m "$at" 2>/dev/null || echo "$at")         # (/mnt is /var/mnt on CoreOS)
    id=$({ awk -v at="$real" '$3 == at && $2 != "-" { print $2 }' /etc/kiwi-server/disks/table; awk -v n="kiwi-data$(echo "$real" | tr / -)" '$1 == n && $2 ~ /^UUID=/ { print substr($2, 6) }' /etc/crypttab; } 2>/dev/null | head -n 1); id=${id:-$before}
    if [ -n "$id" ]; then       # by its LUKS id: the name in the settings (/dev/sdb1) can be another disk's by now
        # the one that is mounted there; a copy of it, plugged in, has the same id
        d=; m=$(from --mountpoint "$real")
        [ -z "$m" ] || for x in $(under "$m"); do
            case $x in luks:*) [ "$(uuid "${x#*:}")" != "$id" ] || d=${x#*:} ;; esac
        done
        if [ -z "$d" ]; then
            d=$(blkid -c /dev/null -t UUID="$id" -o device 2>/dev/null)
            [ "$(printf '%s\n' "$d" | wc -l)" = 1 ] || { echo "twice $at"; echo "sought $id"; continue; }
        fi
        # (its line, else the only one with its LUKS id: the mount point is another one since. "?": several, or one that does not read)
        was=$(awk -v n="kiwi-data$(echo "$real" | tr / -)" -v u="$id" '$2 == u { c++; x = $3 ~ /^[0-9a-f,]+$/ ? $3 : "?"; if ($1 == n) m = x }
            END { if (m == "") m = c == 1 ? x : c ? "?" : ""; print m }' /etc/kiwi-server/disks/devices 2>/dev/null) || [ ! -e /etc/kiwi-server/disks/devices ] || was='?'
        [ "$was" != '?' ] || echo "unread devices"
        is=; [ -z "$d" ] || is=$(disk_id "$d") || echo "unread lsblk"
        if [ -z "$d" ]; then echo "missing $at"; echo "sought $id"
        elif [ -n "$was" ] && ! same_disk "$is" "$was"; then known "$d"; echo "copy $at"        # (mounted or not: the machine opens a copy at its start as well)
        elif ! known "$d"; then echo "data $d $(uuid "$d") $(slots "$d") $at"; [ -z "$is" ] || echo "is $d $is"; fi
        continue
    fi
    src=$(from --mountpoint "$real")
    [ -n "$src" ] || { echo "missing $at"; continue; }
    for x in $(under "$src"); do
        d=${x#*:}; known "$d" && continue
        case $x in luks:*) echo "other $d $(uid "$d") $(size "$d") $at" ;; *) echo "plain $d $(size "$d") $at" ;; esac
    done
done
[ ! -r /etc/kiwi-server/stack.env ] || . /etc/kiwi-server/stack.env
if [ "$kiwi_disk" != ram ]; then
    for at in /etc /var/lib /var/lib/kiwi-server /var/lib/containers "${STACK_DIR:-/var/lib}"; do
        src=$(from --target "$at")
        case $src in /dev/*) ;; *) continue ;; esac
        for x in $(under "$src"); do
            d=${x#*:}
            case $x in luks:*) ;; *) known "$d" || echo "open $d $at" ;; esac
        done
    done
fi
# (a list that could not be read is said: else what is on the disks it would have named would go, or stay, unnamed)
mounts=$(findmnt -r -n -o SOURCE,TARGET 2>/dev/null) || echo "unread findmnt"
mounts=$(printf '%s\n' "$mounts" | sed 's/\[[^ ]*\]//')
swaps=$(awk 'NR > 1 && $2 == "partition" { print $1, "swap" }' /proc/swaps 2>/dev/null)
while read -r src at; do
    case $src in /dev/loop*|/dev/zram*|/dev/ram*|/dev/sr*) continue ;; /dev/*) ;; *) continue ;; esac
    for x in $(under "$src"); do
        d=${x#*:}; known "$d" && continue
        case $x:$at in
            luks:*) echo "other $d $(uid "$d") $(size "$d") $at" ;;
            *:swap) case $kiwi_swap in plain*) echo "plain $d $(size "$d") swap" ;; esac ;;
            *:/boot|*:/boot/*|*:/efi) echo "boot $d" ;;
            *) echo "plain $d $(size "$d") $at" ;;
        esac
    done
done <<EOF
$mounts
$swaps
EOF
# the other volumes on the system's LUKS disk: mounted anywhere that is no folder of a system or of Kiwi, or not mounted at all
on_system() { for x in $(under "$1"); do case $sys in *" ${x#*:} "*) return 0 ;; esac; done; return 1; }
if [ "$sys" != " " ]; then
    top=$(readlink -f "$root"); used=" "      # (what / is on is no other volume: podman mounts a folder of it onto itself, for one)
    while read -r src at; do
        case $src in /dev/*) ;; *) continue ;; esac
        n=$(readlink -f "$src"); used="$used$n "
        [ "$n" != "$top" ] || continue
        case $at in swap|/|/boot|/boot/*|/efi|/etc|/usr|/usr/*|/opt|/tmp|/home|/var/home|/root|/sysroot|/sysroot/*) continue ;;
            /var|/var/cache|/var/lib|/var/log|/var/log/*|/var/tmp) continue ;; esac
        case "$at/" in "${STACK_DIR:-/var/lib}"/*) continue ;; esac
        on_system "$src" && echo "also $at"
    done <<EOF
$mounts
$swaps
EOF
    for b in /sys/class/block/dm-*; do
        n=${b##*/}; [ -e "$b" ] || continue
        case $used in *" /dev/$n "*) continue ;; esac
        for on in /sys/class/block/*/slaves/"$n"; do [ ! -e "$on" ] || continue 2; done      # (something stands on it)
        on_system "/dev/$n" || continue
        name=$(cat "$b/dm/name" 2>/dev/null); echo "also /dev/${name:+mapper/}${name:-$n}"
    done
    # and the ones that are not active, which no device says: LVM lists them, each with the volumes it is on ("/dev/dm-0(0),/dev/dm-1(5)"),
    # also those of a group with another host's system ID (--foreign), which it leaves out otherwise.
    # (lvs and pvs exit 0 with no volume group, with one whose volume is missing, with a copy of one, with a foreign one and with another
    # disk's damaged metadata: Debian 13 and Fedora CoreOS 45 on lab VMs, 26 Dec 2026. So another exit is a list that could not be read)
    lvs_said=; ! command -v lvs >/dev/null 2>&1 || lvs_said=$(lvs --foreign --noheadings --separator '|' -o lv_active,vg_name,lv_name,devices 2>/dev/null) || echo "unread lvs"
    [ -z "$lvs_said" ] || while IFS='|' read -r on vg lv devs; do
            [ -z "$(echo "$on" | tr -d ' ')" ] || continue
            case $devs in */dev/*) ;; *) devs=$(pvs --foreign --noheadings -o pv_name -S vg_name="$vg" 2>/dev/null) || echo "unread pvs" ;; esac      # (a thin one: its pool's group)
            for d in $(echo "$devs" | tr ',' ' '); do
                d=${d%(*}
                case $d in /dev/*) ;; *) continue ;; esac
                on_system "$d" && { echo "also /dev/$vg/$lv"; break; }
            done
        done <<EOF
$lvs_said
EOF
fi
devs=$(blkid -c /dev/null -o device 2>/dev/null) || { [ $? = 2 ] && [ -z "$devs" ] || echo "unread blkid"; }      # (2 and nothing: no device)
for d in $devs; do
    case $d in /dev/loop*|/dev/zram*|/dev/ram*|/dev/sr*|/dev/mapper/*|/dev/dm-*) continue ;; esac
    case $seen in *" $d "*) continue ;; esac
    case $(blkid -c /dev/null -o value -s TYPE "$d" 2>/dev/null) in
        crypto_LUKS) known "$d"; echo "other $d $(uid "$d") $(size "$d") -" ;;
        vfat|'') ;;         # (the start partition of the system's own disk, not mounted)
        *) case $(under "$d") in "none:$d") known "$d"; echo "plain $d $(size "$d") -" ;; esac ;;
    esac
done
echo looked
'''

# The end: its mark, then stdin, one line a disk, the system's last: KIND<tab>UUID<tab>DEV, as the look gave them. A machine whose power
# goes in between still starts then, and the same command goes on; one that does not start has no data disk left with its keys. Every disk is
# found before the first one goes. A closed connection does not stop it (the signals are left out), and it answers before the
# machine powers off.
#   gone UUID | left UUID (it has the slots it had) | unsure UUID (fewer, or its header does not read) | absent UUID | off
#   copy WORD                    its network backup on the boot partition (BOOT_COPY)
#
# The network backup on its boot partition (backup.store_boot) goes before the first key slot: it is the network's, and that partition
# stays readable. Only where backup.py puts it (a boot partition of its own at /boot, of a kind it writes, its folder at the top) and only
# its files there, by their names: never a folder, a link or another file system mounted there, which can be anybody's. A read-only /boot
# is written in a mount namespace of its own, where only that mount's own flag is lifted (a bind remount): for everybody else it stays
# read-only. Mounted `ro` (fstab's, on Debian and Armbian), the file system is read-only in itself too: that flag is lifted for the
# deletion and put back, under the same terms and with the same mark as for the write (backup._BOOT_SCRIPT).
# backup.py's lock is held from here until the machine powers off, so that no new one is put there in between. Says:
#   copy gone | copy none (no file of it there) | copy stays (one of them could not be deleted) | copy unsure (deleted, but not known
#   for good, or not known whether one is there) | copy unseen (no such boot partition at /boot, or something else at its folder: a
#   boot partition that is not mounted, or what is beneath that, can still hold one)
_OURS = ('"$F"/[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]T[0-9][0-9][0-9][0-9][0-9][0-9]Z.age "$F"/.incoming.??????')     # (backup._BOOT_PUT's names)
_COPY_DELETE = r'''B=$2; F=$3
[ "$1" = rw ] || mount -o "$1" "$B" || exit 3
bad=0
for p in @OURS@; do
    [ -f "$p" ] && [ ! -L "$p" ] || continue
    rm -f -- "$p" || bad=1
done
rmdir -- "$F" 2>/dev/null
sync -f "$B" || bad=1
exit $bad
'''.replace("@OURS@", _OURS)
BOOT_COPY = r'''
boot_copy() {
    B=@BOOT@; F=@COPY@; lifted=@WORK@/kiwi-boot-copy-lifted
    mountpoint -q "$B" 2>/dev/null || { echo "copy unseen"; return; }
    set -f; set -- $(findmnt -n -r -o FSTYPE,VFS-OPTIONS,FS-OPTIONS,FSROOT,MAJ:MIN --mountpoint "$B" 2>/dev/null | tail -n 1); set +f
    case "${1:-}" in @FS@) ;; *) echo "copy unseen"; return ;; esac
    [ "${4:-}" = / ] || { echo "copy unseen"; return; }
    if command -v flock >/dev/null 2>&1; then           # (before the folder is looked at: a writer may be making the first one)
        command exec 8> @WORK@/kiwi-boot-copy.lock && flock -w @WAIT@ 8 || { echo "copy unsure"; return; }
    fi
    [ -e "$F" ] || [ -L "$F" ] || { echo "copy none"; return; }
    [ -d "$F" ] && [ ! -L "$F" ] || { echo "copy unseen"; return; }
    mountpoint -q "$F" 2>/dev/null; [ $? = 32 ] || { echo "copy unseen"; return; }
    ours() { for p in @OURS@; do [ -f "$p" ] && [ ! -L "$p" ] && return 0; done; return 1; }
    ours || { echo "copy none"; return; }
    case ",${2:-},/,${3:-}," in
        *,ro,*/*,ro,*)
            case "${5:-}" in *[!0-9:]*|'') echo "copy stays"; return ;; esac
            findmnt -n -r -o MAJ:MIN,VFS-OPTIONS | awk -v d="$5" '$1 == d { n = 1; if (("," $2 ",") !~ /,ro,/) x = 1 } END { exit x || !n }' \
                && printf '%s\n' "$5" > "$lifted.new" && mv -f "$lifted.new" "$lifted" || { rm -f "$lifted.new"; echo "copy stays"; return; }
            w=remount,rw ;;
        */*,ro,*) echo "copy stays"; return ;;          # (read-only beneath a writable mount, as after an error: nothing is written)
        *,ro,*/*) w=remount,bind,rw ;;
        *) w=rw ;;
    esac
    if [ "$w" = rw ]; then
        sh -c '@DELETE@' _ rw "$B" "$F" </dev/null >/dev/null 2>&1
    else
        unshare -m --propagation private sh -c '@DELETE@' _ "$w" "$B" "$F" </dev/null >/dev/null 2>&1
    fi
    rc=$?
    if [ "$w" = remount,rw ]; then          # (one that does not go back keeps the mark: the next network backup there puts it back)
        for _try in 1 2 3 4 5; do mount -o remount,ro "$B" >/dev/null 2>&1 && { rm -f "$lifted"; break; }; sleep 1; done
    fi
    if ours; then echo "copy stays"; elif [ $rc = 0 ]; then echo "copy gone"; else echo "copy unsure"; fi
}
'''.replace("@OURS@", _OURS).replace("@DELETE@", _COPY_DELETE).replace("@BOOT@", backup.BOOT) \
    .replace("@COPY@", backup.BOOT + "/" + backup.BOOT_FOLDER).replace("@FS@", "|".join(backup.BOOT_FS)) \
    .replace("@WORK@", backup.BOOT_WORK).replace("@WAIT@", "60")
COPY_WORDS = ("gone", "none", "stays", "unsure", "unseen")
ERASE = _WHOSE + BOOT_COPY + luks.DISK_ID + r'''
trap '' HUP INT TERM PIPE
list=$(cat)
# the disk that was looked at: by its LUKS id, and a data disk by what it says of itself too (a copy of it can stand at that name by now).
# One that does not answer now keeps its keys, and the system with it (`stays`): nobody knows what it is
that() {
    [ "$(uuid "$d")" = "$u" ] || return 1
    [ -n "$i" ] || return 0
    now=$(disk_id "$d") || { stays=1; return 1; }
    same_disk "$now" "$i"
}
stays=
while read -r _kind u d i; do
    [ -n "$d" ] || continue
    that && [ "$(slots "$d")" != '?' ] || { echo "absent $u"; exit 0; }
done <<EOF
$list
EOF
boot_copy
while read -r kind u d i; do
    [ -n "$d" ] || continue
    # (the ones before it took their time: a disk that was unplugged leaves its name to another one)
    [ "$kind" != system ] || [ -z "$stays" ] || { echo "left $u"; exit 0; }
    that || { echo "left $u"; [ "$kind" != system ] || exit 0; continue; }
    had=$(slots "$d"); now=$had
    if [ "$had" != 0 ]; then
        cryptsetup luksErase --batch-mode "$d" </dev/null >/dev/null 2>&1
        sync
        for _try in 1 2 3; do now=$(slots "$d"); [ "$now" = '?' ] || break; sleep 1; done
    fi
    if [ "$now" = 0 ] && cryptsetup isLuks "$d" 2>/dev/null; then echo "gone $u"; continue; fi
    if [ "$now" = "$had" ] && [ "$now" != '?' ]; then echo "left $u"; else echo "unsure $u"; fi
    [ "$kind" != system ] || exit 0
done <<EOF
$list
EOF
''' + "mkdir -p /run/kiwi-server && echo 'erased by kiwi-server remove' > /run/kiwi-server/going-down\n" + r'''
systemd-run --quiet --collect --on-active=5 --timer-property=AccuracySec=1s systemctl poweroff >/dev/null 2>&1 \
    || { ( sleep 5; systemctl poweroff ) </dev/null >/dev/null 2>&1 & }
( trap - TERM; exec sleep 300 ) </dev/null >/dev/null 2>&1 &         # (backup.py's lock, fd 8, is held until the machine is off; TERM ends it then)
echo off
'''

# What a backup server holds, asked there: "repo CLIENT SNAPSHOTS SECONDS-SINCE-THE-NEWEST" (-1: none)
STORE = r'''[ ! -r /etc/kiwi-server/stack.env ] || . /etc/kiwi-server/stack.env
store=$("${STACK_RUNTIME:-podman}" inspect "${STACK_PREFIX:-km}-backup-server" \
    --format '{{range .Mounts}}{{if eq .Destination "/data"}}{{.Source}}{{end}}{{end}}' 2>/dev/null)
if [ -n "$store" ] && [ -d "$store" ]; then
    now=$(date +%s)
    for r in "$store"/*/; do
        [ -s "$r/config" ] || continue
        new=$(find "$r/snapshots" -type f -size +0 -printf '%T@\n' 2>/dev/null | sort -n | tail -n 1); new=${new%%.*}
        echo "repo $(basename "$r") $(find "$r/snapshots" -type f -size +0 2>/dev/null | wc -l) $([ -n "$new" ] && echo $((now - new)) || echo -1)"
    done
fi
echo asked
'''
OFFSITE = r'''[ ! -r /etc/kiwi-server/stack.env ] || . /etc/kiwi-server/stack.env
f=${STACK_DIR:-}/kiwi/backup-offsite.sh; [ -f "$f" ] && bash "$f" list && echo asked
'''
KEPT = "find %s -maxdepth 1 -type f -size +0 -name 'fleet-*' -printf '%%f\\n' 2>/dev/null; echo asked" % backup.REMOTE_DIR
# A backup server that moved away leaves its store (partmove.STORE): stdin, its folder. "left" when a repository is still in it, "none"
# when the folder has none; without the folder nobody knows (it was removed, or the store was somewhere else)
LEFT = r'''IFS= read -r at; [ -d "$at" ] || { echo asked; exit 0; }
for r in "$at"/*/config; do [ -s "$r" ] && { echo left; echo asked; exit 0; }; done; echo none; echo asked
'''


# ---- asked now, before the question -----------------------------------------------------------------------------
def ask(fleet, roles, ms, name, ssh=None, say=None, state=None, options=None):
    """Everything the question stands on, asked now and at once: the machine for its disks and its apps' copies, each place
    that is supposed to hold a copy for what it has, its hosting provider for its server. Changes nothing.
    {"tgt", "found" (look, or None), "why" (it said something and no disks), "snaps" ({(server, app): seconds since its last copy, None: only
    a part of it}, None where it could not say), "theirs" ({client: the same of a machine that keeps its backups here}), "stores" ({server:
    {client: seconds, None: none}}, None for a silent one), "offsite", "copies" ({machine: "" or why its network backup does not count}, None:
    silent), "moved" (the store of a backup server that moved away is still here; None: not known), "server", "why_not"}."""
    from . import cli
    hosts = recovery._resolved(fleet, roles, ms)
    h = hosts.get(name)
    if h is None:
        raise KiwiError("what %s keeps cannot be worked out: its settings are not valid" % name)
    ssh, state, opts = ssh or {}, fleet_state(fleet) if state is None else state, options or {}       # (opts: ssh's, for a target in ssh)
    mine = [s for s in _places(fleet, h) if s != name]
    clients = [x for x in hosts.values() if x.name != name and name in _places(fleet, x) and len(_places(fleet, x)) > 1]
    others = {s for x in clients for s in _places(fleet, x)} - {name}
    stores = sorted((set(mine) | others) & set(fleet.hosts))
    kept = sorted(n for n in ((state.get("copy") or {}).get("hosts") or {}) if n != name and n in fleet.hosts)
    if say:
        say("asking %s" % "; ".join(["%s for its disks" % name] + ["%s for the backups it keeps" % s for s in stores] +
                                    ["%s for its network backup" % s for s in kept] + (["its hosting provider"] if h.provider() else [])))

    def said(n, script, seconds=60):
        tgt = ssh.get(n) or remote.answering(fleet.hosts[n])
        out = remote.run(tgt, script, timeout=seconds, options=opts.get(n, ())).decode(errors="replace").splitlines() if tgt else []
        return out[:-1] if out[-1:] == ["asked"] else None

    def store(n):
        got = said(n, STORE)
        rows = [w for w in map(str.split, got or []) if w[:1] == ["repo"] and len(w) == 4]
        return None if got is None else {w[1]: int(w[3]) if int(w[2]) and int(w[3]) >= 0 else None for w in rows}

    def kept_there(n):
        got = said(n, KEPT)
        if got is None:
            return None
        tgt = ssh.get(n) or remote.answering(fleet.hosts[n])
        return _copy_of(n, [x for x in got if _is_copy(fleet, x)], lambda x: remote.run(tgt, "cat %s/%s" % (backup.REMOTE_DIR, x), timeout=60, options=opts.get(n, ())))

    def machine():
        tgt = ssh.get(name) or remote.answering(fleet.hosts[name])
        if not tgt:
            return {}
        try:
            return {"tgt": tgt, "found": look(h, tgt, fleet.machine_mark(h), record(state, h), opts.get(name, ()))}
        except KiwiError as e:
            return {"tgt": tgt, "why": str(e)}

    def snaps(x):
        servers = [s for s in _places(fleet, x) if s != x.name]
        tgt = "backup" in x.modules and servers and (ssh.get(x.name) or remote.answering(fleet.hosts[x.name]))
        # (restic there tries a silent backup server for many minutes: where each one is a machine of this network that is silent, or a
        # name that leads nowhere from here, as one of a machine removed meanwhile, nothing is known. Else the listing ends itself before
        # it is cut off here, and nothing of it stays behind. The lab, 25 Dec 2026)
        if not tgt or all(not (ssh.get(s) or remote.answering(fleet.hosts[s])) if s in fleet.hosts else remote.leads_nowhere(s) for s in servers):
            return None
        out = {}
        for sv in cli.parse_snapshots(remote.run(tgt, "timeout 170 kiwi-stack snapshots --json", timeout=180, options=opts.get(x.name, ())).decode(errors="replace")):
            for sn in sv["snapshots"]:
                key = (recovery._server_host(fleet, "https://" + sv["server"].split("//")[-1]), sn["module"])
                kinds = out.setdefault(key, {})
                age = time.time() - backup.taken(sn).timestamp()
                kinds[sn["kind"]] = min(age, kinds.get(sn["kind"], age))
        # (each kind of its files has to be there: the oldest one counts)
        return {k: max(v.values()) if "" in v or k[1] not in x.modules or _kinds(ms.get(k[1])) <= set(v) else None for k, v in out.items()}

    def moved():
        if not _store_left(state, h):
            return False
        at = str((getattr(h, "module_settings", None) or {}).get(partmove.STORE, {}).get("data_dir") or "")
        tgt = ssh.get(name) or remote.answering(fleet.hosts[name])
        if not tgt:
            return None
        if not at:
            at = remote.run(tgt, r'''[ ! -r %s ] || . %s; echo "${STACK_DIR:-}/${STACK_PREFIX:-km}-backup-server/data"''' % (
                partmove.STACK_ENV, partmove.STACK_ENV), timeout=60).decode(errors="replace").strip()
        out = remote.run(tgt, LEFT, (at + "\n").encode(), timeout=60).decode(errors="replace").splitlines()
        return True if "left" in out else False if "none" in out else None

    def offsite():
        return {x.strip("/ ") for x in said(name, OFFSITE, 90) or []} if recovery._offsite(h) else set()

    def provider():
        return _provider(fleet, h, *client_of(fleet, h))

    def quiet(do, *a):
        try:
            return do(*a)
        except (KiwiError, OSError, ValueError) as e:
            return e
    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
        asked = {k: pool.submit(quiet, *v) for k, v in {
            ("machine", ""): (machine,), ("dark", ""): (cli.without_a_way_in, fleet, name), ("snaps", ""): (snaps, h), ("offsite", ""): (offsite,), ("provider", ""): (provider,), ("moved", ""): (moved,),
            **{("store", s): (store, s) for s in stores}, **{("copy", s): (kept_there, s) for s in kept},
            **{("theirs", x.name): (snaps, x) for x in clients}}.items()}
        got = {k: f.result() for k, f in asked.items()}
    at = got["provider", ""]
    seen = {"tgt": None, "found": None, "why": "", "snaps": _unless(got["snaps", ""], None), "offsite": _unless(got["offsite", ""], set()),
            "stores": {s: _unless(v, None) for (k, s), v in got.items() if k == "store"},
            "copies": {s: _unless(v, None) for (k, s), v in got.items() if k == "copy"}, "dark": _unless(got["dark", ""], []),
            "theirs": {s: _unless(v, None) for (k, s), v in got.items() if k == "theirs"}, "moved": _unless(got["moved", ""], None),
            "server": None if isinstance(at, Exception) else at[0], "why_not": str(at) if isinstance(at, Exception) else at[1],
            "refused": str(at) if isinstance(at, (providers.Protected, providers.Changed)) else "",
            "key": "" if isinstance(at, Exception) else at[2]}
    return dict(seen, **({"why": str(got["machine", ""])} if isinstance(got["machine", ""], Exception) else got["machine", ""]))


def _kinds(mod):
    """The kinds of snapshots an app always has: its folders (bulk), and what is copied while it stands still, its database (frozen)."""
    b = getattr(mod, "backup", None)
    b = b if isinstance(b, dict) else {}
    f = b.get("frozen") or {}

    def some(x):
        return any(isinstance(i, dict) or not str(i).lstrip().startswith("{%") for k in ("paths", "volumes") for i in x.get(k) or [])
    return ({"frozen"} if some(f) or b.get("before") else set()) | ({"bulk"} if some(b) else set())


def _store_left(state, h):
    """The machine its backup server moved to, or "": what it stored until then stayed (partmove.STORE)."""
    away = [m for m in partmove.left_behind(state, h.name) if m["part"] == partmove.STORE]
    return away[-1]["since"][0][0] if away and partmove.STORE not in (h.modules or []) else ""


def _copy_of(where, names, read):
    """"" when one of these network backups is whole and not older than the network wants them (recovery.COPY_LATE), else why not. The
    newest ones are read: a name and a size say neither."""
    why = "%s has none" % where
    for n in sorted(names, key=lambda n: re.search(r"\d{8}T\d{6}", n).group(), reverse=True)[:3]:
        if n.endswith(backup.OLD_SUFFIX):
            return "%s: whether it is whole only its backup passphrase says" % where
        try:
            made = backup.made_at(read(n))
        except (KiwiError, OSError):
            made = None
        if made is None:
            why = "%s: its newest one is damaged" % where
            continue
        old = time.time() - made
        return "" if old <= recovery.COPY_LATE else "%s: its newest one is %s old" % (where, recovery.age(old))
    return why


def _unless(got, otherwise):
    return otherwise if isinstance(got, Exception) else got


def _places(fleet, h):
    """The backup servers of a machine, by the machines' names (one outside the network: its address)."""
    return list(dict.fromkeys(recovery._server_host(fleet, u) for u in recovery._servers(h))) if "backup" in h.modules else []


def _is_copy(fleet, name):
    """Is this file name one of this network's backups?"""
    stem = os.path.splitext(os.path.basename(fleet.path))[0]
    return backup.is_name(name) and re.fullmatch(r"fleet-%s-\d{8}T\d{6}Z\.tar(\.enc)?" % re.escape(stem), name) is not None


# ---- what a person reads before -------------------------------------------------------------------------------
def only_here(fleet, roles, ms, name, seen, state=None):
    """[{"what", "why"}]: what this machine keeps that no other place says, now, that it has (ask). Its apps' data, its data disks,
    the backups of others, the network's backup. A place that is silent, or has none, or an old one, holds none."""
    hosts = recovery._resolved(fleet, roles, ms)
    h, state = hosts[name], fleet_state(fleet) if state is None else state
    out, late = [], recovery.DATA_LATE

    def holds(server, client):
        """"" when that backup server has a fresh copy of this machine's data; else why it does not count."""
        if server not in fleet.hosts:
            return "%s is outside the network: not asked" % server
        there = seen["stores"].get(server)
        if there is None:
            return "%s does not answer" % server
        if there.get(client) is None:
            return "%s has no copy" % server
        return "" if there[client] <= late else "%s: its last copy is %s old" % (server, recovery.age(there[client]))

    def app(m):
        servers = _places(fleet, h)
        if "backup" not in h.modules or not servers:
            return "Not backed up"
        why = []
        for s in servers:
            if s == name:
                continue
            said = (holds(s, h.hostname) if s in fleet.hosts or not seen["tgt"] else "") or listed(seen["snaps"], s, m)
            if not said:
                return ""
            why.append(said)
        return "; ".join(why) or "Its backups are only on %s itself" % name
    unseen = seen["server"] is not None and seen["found"] is None and record(state, h, seen["server"]).get("step") != PART
    if unseen:              # (its provider formats it: the right server for sure, and nobody has looked at what is installed on it now)
        out.append({"what": "server", "why": _last_seen(h, seen)})
    if not h.standby_of:            # (a standby holds copies)
        out += [{"what": m, "why": why} for m, why in ((m, app(m)) for m in h.modules if recovery.keeps_data(ms.get(m))) if why]
    for _dev, at, _fmt, _enc in config.mounts_of(h.cfg):        # (a person's own files there: no app backs them up)
        out.append({"what": disk_name(at), "why": "%s: files no app keeps are in no backup" % at})
    if "backup-server" in h.modules:
        for x in sorted(hosts.values(), key=lambda x: x.name):
            to = _places(fleet, x)
            if x.name == name or name not in to:
                continue
            data = [m for m in x.modules if recovery.keeps_data(ms.get(m))]
            why = []
            for s in [s for s in to if s != name]:
                each = {m: listed(seen["theirs"].get(x.name), s, m) for m in data}
                bad = {m: w for m, w in each.items() if w}
                w = holds(s, x.hostname) or next(iter(bad.values()), "")
                why.append(w if not bad or len(bad) == len(each) else "%s: %s" % (", ".join(bad), w))
            if "" not in why:
                why = ["Its offsite copy has them too"] if x.hostname in seen["offsite"] else why
                out.append({"what": "backups-of-" + x.name, "why": "; ".join(why) or "Kept only here"})
    if _store_left(state, h) and seen["moved"] is not False:
        out.append({"what": "backups-before-move", "why": ("From before backup-server moved to %s" if seen["moved"] else
                                                            "Moved to %s; whether still here is not known") % _store_left(state, h)})
    for at in (seen["found"] or {}).get("also") or []:
        out.append({"what": disk_name(at), "why": "%s goes with the system's LUKS disk" % at})
    kept = state.get("copy") or {}
    if name in (kept.get("hosts") or {}) and "" not in seen["copies"].values():
        folder = _in_folder(fleet, (kept.get("local") or {}).get("dir"))
        if folder:
            why = [w for w in list(seen["copies"].values()) + [folder] if w and not w.endswith(" has none")]
            out.append({"what": "network-backup", "why": "; ".join(why) or "No other place has one now"})
    return out


def listed(snaps, s, m):
    """"" when that backup server has a fresh copy of this app, else why not: which ones are in it only its machine lists, now (the age
    of the repository is that of its newest one)."""
    if snaps is None:
        return "Which apps %s has is not known" % s
    if (s, m) not in snaps:
        return "%s has no copy" % s
    age = snaps[s, m]
    return "%s has only a part of it" % s if age is None else "" if age <= recovery.DATA_LATE else "%s: its last copy is %s old" % (s, recovery.age(age))


def outside(fleet, h, apps, snaps):
    """Which of these apps a backup server that is no machine of this network has a fresh copy of."""
    return [m for m in apps if any(s not in fleet.hosts and not listed(snaps, s, m) for s in _places(fleet, h))]


def disk_name(at):
    """What a disk of a person's own is called where it is given up."""
    return "disk" + re.sub(r"[^a-z0-9]+", "-", at.lower())


def _last_seen(host, seen):
    """Why nobody knows what is on a rented server now, and when it was last this machine for sure: its agent's last report."""
    if seen["tgt"]:
        return "What answers has no mark of this network"
    try:
        ago = time.time() - os.stat(os.path.join(os.environ.get("KIWI_AGENT_REPORTS") or "", host.name + ".txt")).st_mtime
    except OSError:
        return "Does not answer, content not known"
    return "Last report %s ago, content not known" % recovery.age(ago)


def _in_folder(fleet, folder):
    """The same as _copy_of, of a folder on this controller."""
    def read(n):
        with open(os.path.join(folder, n), "rb") as fh:
            return fh.read(backup.COPY_MOST + 1)
    try:
        return _copy_of("the folder", [n for n in os.listdir(folder or "") if _is_copy(fleet, n)], read)
    except OSError:
        return "the folder has none"


DARK = "Off now: it waits at its screen until an Apply"


def others(fleet, roles, ms, name, dark=()):
    """[{"who", "what"}]: what the rest of the network loses with this machine: disks that its Tang servers open (the machines' and
    the desktops'; `dark`: cli.without_a_way_in), the only gateway or DNS server of a site, the last master in use."""
    from . import cli, clientagent, unlock
    hosts = recovery._resolved(fleet, roles, ms)
    h, out = hosts[name], []
    try:
        servers = unlock.ring_servers(fleet, lambda x: rolesmod.resolve_settings(roles[x.role], x, ms))
    except KiwiError as e:
        servers = {}
        out.append({"who": "Disk unlock", "what": "Not known whose disks it opens: %s" % str(e).splitlines()[0][:60]})
    gone = {r for r, (s, _p) in servers.items() if getattr(s, "name", "") == name}
    blocks = {n: (x.cfg.get("unlock") or {}) for n, x in fleet.hosts.items() if n != name}
    blocks.update({n: (b.get("unlock") or {}) for n, b in clientagent.names(fleet).items()})
    for n, u in sorted(blocks.items()):
        rings = [str(r) for r in u.get("rings") or []]
        left, need = [r for r in rings if r not in gone], int(u.get("threshold") or (len(rings) if n not in fleet.hosts else 1))
        own = [str(r) for k in ("switch",) for r in (u.get(k) if isinstance(u.get(k), list) else [u[k]] if u.get(k) else [])]
        if left != rings or set(own) & gone:
            out.append({"who": n, "what": DARK if n in dark else "Its disk needs its LUKS password at boot" if len(left) < need or set(own) & gone else
                        "One Tang server less for its disk"})
        control = u.get("control")
        if gone & {str(r) for r in (control if isinstance(control, list) else [control] if control else [])}:
            out.append({"who": n, "what": "Its secret store needs its password at start"})
    apps, site = {n: set(a) for n, a, _lan, _vip in clientagent.gateway_hosts(fleet)}, {n: cli.site_of(x) for n, x in fleet.hosts.items()}
    for x in hosts.values():
        apps[x.name] = set(x.modules or [])
    if h.role != "master":
        rest = [n for n in fleet.hosts if n != name and site[n] == site[name]]
        for app, what in (("gateway", "No gateway any more: its LAN has no way to the VPN"), ("dns", "No DNS server any more: names and the adblocker stop")):
            if app in apps.get(name, ()) and not any(app in apps.get(n, ()) for n in rest):
                out.append({"who": "Site %s" % site[name], "what": what})
    elif not [m for m in fleet.masters() if m.name != name] and name in [m.name for m in fleet.masters()]:
        out.append({"who": "Every machine and device", "what": "The last master in use: no VPN without it"})
    return out


def fleet_state(fleet):
    from . import cli
    return cli.fleet_state(fleet)


def boot_copy(fleet, host):
    """The network backup on its boot partition, by the network's record (cli.boot_copy_of): its name, or ""."""
    from . import cli
    return cli.boot_copy_of(fleet_state(fleet), host.name)


def refuse_unnamed(name, lost, named):
    """The person named what is lost for good, or nothing is erased."""
    left = "; ".join("%s (%s)" % (x["what"], x["why"]) for x in lost if x["what"] not in named)
    every = ",".join(x["what"] for x in lost)
    if left:
        raise util.Worded("%s keeps what is nowhere else: %s. Nothing was erased. Back it up first, or name it: --lose %s" % (name, left, every),
                          "%s keeps what is nowhere else: %s. Nothing was erased. Back it up first, or tick it" % (name, left))


def never(host):
    """Why this machine is never erased this way, or ""."""
    if "control" in (host.modules or []) or "control" in ((host.role_settings_raw or {}).get("modules") or []) \
            or os.environ.get("KIWI_CONTROL_HOST") == host.name:
        return "%s is the control node: it is not erased this way" % host.name
    return ""


def opens(host):
    """How its disk opens at boot (unlock._way). "Not encrypted" only where the network writes it so: a disk in LUKS whose
    password is not on record is no plain one, and the machine itself is asked before anything (look)."""
    from . import unlock
    way = unlock._way(host)
    return "by a person" if way == "not encrypted" and atrest.written(host) else way


GOES, STAYS, READABLE = "goes", "stays", "readable"        # a disk's fate: nothing opens it any more | as it is | in the clear, as it is


def fates(found, provider=False, had=()):
    """[{"dev", "at", "size", "fate", "what"}]: every disk the machine named, and what an erase does to it. `had`: the LUKS UUIDs that
    its LUKS password opened (luks.data_ids), as kept says them: one that is not attached ("missing", by its LUKS UUID), one that is
    attached and in no settings any more ("other", "former"). A machine that does not answer (`found` None): those, as the record names
    them ("unknown": not known what is attached)."""
    if found is None:
        return [{"dev": "LUKS UUID " + x, "at": "", "size": "", "fate": STAYS, "what": "unknown"} for x in had]
    kiwis = {d["uuid"] for d in found["system"] + found["data"]} | set(found.get("sought") or [])   # (one with such an id beside them: a copy, or a path)
    there = kiwis | {d["uuid"] for d in found["other"] if d["uuid"]}
    out = [{"dev": d["dev"], "at": "/", "size": "", "fate": GOES, "what": "system"} for d in found["system"]]
    out += [{"dev": d["dev"], "at": d["at"], "size": "", "fate": READABLE, "what": "system"} for d in found["open"]]
    out += [{"dev": d["dev"], "at": d["at"], "size": "", "fate": GOES, "what": "data"} for d in found["data"]]
    out += [{"dev": "", "at": at, "size": "", "fate": STAYS, "what": w} for w in ("missing", "twice", "copy") for at in found.get(w) or []]
    out += [{"dev": "LUKS UUID " + x, "at": "", "size": "", "fate": STAYS, "what": "missing"} for x in had if x not in there]
    out += [dict({"dev": d["dev"], "at": d["at"], "size": d["size"], "fate": STAYS, "what": "other"},
                 **({"former": True} if d["uuid"] and d["uuid"] in had and d["uuid"] not in kiwis else {})) for d in found["other"]]
    out += [{"dev": d["dev"], "at": d["at"], "size": d["size"], "fate": READABLE, "what": "plain"} for d in found["plain"]]
    out += [{"dev": d, "at": "", "size": "", "fate": READABLE, "what": "boot"} for d in found["boot"]]
    return [dict(d, fate=GOES) if provider and d["what"] != "missing" else d for d in out]


def shown_as(fleet, host, seen):
    """A mark of what the person is shown: which machine (a name is given again to another one), its disks by their LUKS ids, the other
    volumes on them, its server at the provider with that one's disks and snapshots, whether it answers. It goes along with the typed name: another one by then is not erased."""
    f, rented = seen["found"], seen["server"] is not None
    # (on a rented server its provider formats every disk: what else is on them goes too, so it is in the mark. A review, 25 Dec 2026)
    others = [sorted([d["dev"], d.get("uuid") or ""] for d in f["other"]), sorted([d["dev"], d["at"]] for d in f["plain"] + f["open"])] if rented and f is not None else []
    text = json.dumps([fleet.machine_mark(host), bool(seen["tgt"]), None if f is None else [f["ram"], sorted(d["uuid"] for d in f["system"]),
                       sorted(d["uuid"] + d.get("id", "") for d in f["data"]), sorted(f["also"])] + others, _inventory(seen["server"]) if rented else seen.get("key", "")])
    return hashlib.sha256(text.encode()).hexdigest()[:16]


def provider_rows(server):
    """[{"what": "disk" or "snapshot", "name", "size" or "at"}]: what the provider formats and deletes."""
    if server is None:
        return []
    return ([{"what": "disk", "name": d["name"], "size": "%d GB" % round(d["size"] / 1024) if d["size"] else ""} for d in server["disks"]] +
            [{"what": "snapshot", "name": s["name"], "at": timeline.said_at(s["at"], "%Y-%m-%d")} for s in server["snapshots"]])


def same_as_shown(name, was, now):
    if was and was != now:
        raise KiwiError("%s is not as it was shown when its name was typed: another machine or other disks, or it answers by now, or not "
                        "any more. Nothing was erased: look at it again" % name)


def question(fleet, roles, ms, name, seen, last=False):
    """What a person is asked before, on every surface: stands_against's, and {"host", "disks": fates, "others", "lost": only_here,
    "rented": its provider formats its disks ("server": what it is called there, "provider": provider_rows), "answers", "apps" and "opens": what stays on its disk if it
    is not erased, and how that disk opens, "erased": it was, and is still in the network ("kept": its data disks that were not: kept), "part": all but its provider's part, "seen":
    shown_as, "outside": its apps with a copy that is on no machine of this network, "offsite": whose backups are in its offsite copy,
    "boot_copy": the network backup on its boot partition (boot_copy), which Remove alone leaves there}."""
    lost = only_here(fleet, roles, ms, name, seen)              # (it resolves the machine's settings)
    h = fleet.hosts[name]
    apps = [m for m in h.modules if recovery.keeps_data(ms.get(m))]
    rec = {} if seen["tgt"] else record(fleet_state(fleet), h, seen["server"])
    # (one erased already that does not answer: its record says which of them its erase left, "kept")
    had = [] if seen["found"] is None and rec.get("step") in (ERASED, PART) else luks.data_ids(h)
    return dict(stands_against(fleet, ms, h, seen, last), **{
        "host": name, "disks": fates(seen["found"], seen["server"] is not None, had), "boot_copy": boot_copy(fleet, h),
        "others": others(fleet, roles, ms, name, seen.get("dark") or ()), "dark": list(seen.get("dark") or ()), "lost": lost, "rented": seen["server"] is not None, "answers": bool(seen["tgt"]),
        "provider": provider_rows(seen["server"]), "apps": apps, "opens": opens(h), "erased": rec.get("step") == ERASED,
        "outside": outside(fleet, h, apps, seen["snaps"]), "offsite": sorted(seen["offsite"]),
        "part": rec.get("step") == PART, "seen": shown_as(fleet, h, seen), "kept": list(rec.get("kept") or []) if rec.get("step") in (ERASED, PART) else [],
        "server": seen.get("key") or str((seen["server"] or {}).get("name") or (seen["server"] or {}).get("id") or "")})


def stands_against(fleet, ms, host, seen, last=False):
    """{"can": why this machine cannot be erased now, or "", "instead": [what is possible then], "stays": [what is on its disk],
    "unsure": True where it may be erased all the same}. `last`: the whole network goes (netdelete.py), its control node too."""
    def no(why, more=(), unsure=False, on_disk=()):
        return {"can": why, "instead": list(more), "stays": list(on_disk), "unsure": unsure}
    name, rec = host.name, {} if seen["tgt"] else record(fleet_state(fleet), host, seen["server"])
    if seen.get("refused"):
        return no(seen["refused"])
    if never(host) and not last:
        return no(never(host))
    if seen["tgt"]:
        if seen["found"] is None and not (seen["server"] is not None and seen["why"].endswith(UNMARKED)):
            before = record(fleet_state(fleet), host, seen["server"]).get("step") == SENT
            return no(seen["why"], ["An earlier erase of it was not confirmed: whether it starts again is not known."] if before else [], before)
        why = cannot(host, seen["found"]) if seen["found"] is not None and seen["server"] is None else ""
        return no(why, instead(host, seen["why_not"])) if why else no("")
    if seen["server"] is not None or rec.get("step") == ERASED:
        return no("")
    asked = ["Its provider was not asked: %s." % seen["why_not"]] if seen["why_not"] else []
    if rec.get("step") == PART:
        return no(part_said(name, rec.get("kept"), ""), asked + [PART_STAYS], True)
    if rec.get("step") == SENT:
        ago = recovery.age(time.time() - int(rec.get("at") or 0))
        return no("%s was told to erase its disks %s ago and has not answered since: not confirmed" % (name, ago), [
            "If it is erased, its disk refuses its LUKS password at the next start. Remove takes it out of the network."] + ([
            "Its data disks go before it: that each one did is not confirmed."] if config.mounts_of(host.cfg) else []) + asked, True)
    return no("%s does not answer" % name, asked + when_silent(host), on_disk=stays(host, ms))


def refusal(q):
    """The same as one line: what stands, and what a person can do."""
    return " ".join([q["can"] + "."] + ([] if q["unsure"] else ["Nothing was erased, it is still in the network."]) + q["stays"] + q["instead"]).rstrip(".")


PART_STAYS = "Server snapshots there can hold its disk as it was: its LUKS password opens them. Delete them there."


# ---- the machine ----------------------------------------------------------------------------------------------
UNMARKED = "has no mark of this network yet. Apply it once, then erase it"


def _whose(host, said):
    """The machine is this one, of this network: it said so itself. Else Nothing is raised: it did nothing."""
    if "whose ours" in said:
        return
    if "whose none" in said:
        raise Nothing("%s %s" % (host.name, UNMARKED))
    raise Nothing("The machine that answers for %s %s" % (host.name, "says that it is another one, or one of another network"
                                                          if "whose other" in said else "did not say which one it is"))


def look(host, tgt, mark, was=None, options=()):
    """Its disks, as the machine says them; nothing is changed: {"tool", "ram", "system", "open", "data", "plain", "missing", "twice",
    "copy", "also", "other", "boot"}. `was`: the record of an erase that was cut off, with the data disks it had. `options`: more for ssh,
    for an address that has no host key on record under its own name (netdelete.near)."""
    before = {at: u for at, u in ((was or {}).get("data") or {}).items() if re.fullmatch(r"[0-9a-fA-F-]{8,64}", str(u))}
    lines = mark + "\n" + "".join("%s\t%s\t%s\n" % (at, dev, before.get(at, "")) for dev, at, _f, _e in config.mounts_of(host.cfg))
    said = remote.run(tgt, LOOK, lines.encode(), timeout=120, options=options, strict=True).decode(errors="replace").splitlines()
    _whose(host, said)
    if "looked" not in said:
        raise KiwiError("%s did not say which disks it has" % host.name)
    unread = [w[7:] for w in said if w.startswith("unread ")]
    if unread:
        raise KiwiError("%s: its disks could not all be listed (%s failed)" % (host.name, ", ".join(unread)))
    out = {"booted": next((w[7:].strip() for w in said if w.startswith("booted ") and re.fullmatch(r"[0-9a-f-]{8,64}", w[7:].strip())), ""),
           "tool": "tool" in said, "ram": "ram" in said, "system": [], "open": [], "data": [], "plain": [], "missing": [], "twice": [], "copy": [], "also": [], "other": [], "boot": []}
    for line in said:
        w = line.split()
        kind = w[0] if w else ""
        # (the last field is a folder, which may have a space: a STACK_DIR, a data disk's mount point. A review, 25 Dec 2026)
        w = line.split(None, {"system": 3, "data": 4, "open": 2, "plain": 3, "other": 4, "missing": 1, "twice": 1, "copy": 1, "also": 1}.get(kind, -1))
        n = len(w)
        if kind in ("system", "data"):
            if n != {"system": 4, "data": 5}[kind] or not re.fullmatch(r"[0-9a-fA-F-]{8,64}", w[2]) or not w[3].isdigit():
                raise KiwiError("%s: %s does not say its LUKS id or its key slots" % (host.name, w[1] if n > 1 else "a disk"))
            out[kind].append({"dev": w[1], "uuid": w[2], "slots": int(w[3]), "at": w[4] if kind == "data" else ""})
        elif kind == "open" and n == 3:
            out["open"].append({"dev": w[1], "at": w[2]})
        elif kind == "plain" and n == 4:
            out["plain"].append({"dev": w[1], "size": w[2], "at": "" if w[3] == "-" else w[3]})
        elif kind == "other" and n == 5:            # (a header that does not say its LUKS id: no id)
            out["other"].append({"dev": w[1], "uuid": "" if w[2] == "-" else w[2], "size": w[3], "at": "" if w[4] == "-" else w[4]})
        elif kind in ("missing", "twice", "copy", "also") and n == 2:
            out[kind] += [] if kind == "also" and w[1] in out["also"] else [w[1]]       # (a volume group on several of its volumes)
        elif kind == "boot" and n == 2:
            out["boot"] += [] if w[1] in out["boot"] else [w[1]]
        elif kind == "is" and n == 3:
            for d in out["data"]:
                d.update({"id": w[2]} if d["dev"] == w[1] else {})
        elif kind == "sought" and n == 2:
            out["sought"] = out.get("sought", []) + [w[1]]
        elif kind in ("open", "plain", "other", "missing", "twice", "copy", "also", "boot", "sought", "is"):
            # (one left out in silence could be a disk in the clear that nobody is told of)
            raise KiwiError("%s: what it said of a disk does not read (%s)" % (host.name, line.strip()[:120]))
    return out


def cannot(host, found):
    """Why the machine cannot erase its own system, or ""."""
    if found["ram"]:
        return ""
    if found["open"]:
        d = found["open"][0]
        return ("The system disk of %s is not encrypted (%s)" % (host.name, d["dev"]) if d["at"] == "/" else
                "%s of %s is on a disk that is not encrypted (%s)" % (d["at"], host.name, d["dev"]))
    if not found["system"]:
        return "%s did not say what its system is on" % host.name
    return "" if found["tool"] else "%s has no cryptsetup" % host.name


def instead(host, why_not=""):
    """What a person can do with a machine that Kiwi cannot erase: [sentences]."""
    if host.provider():
        return ["Its hosting provider can format its disks%s. Or remove it, then delete or reinstall the server there." % (
            " (now: %s)" % why_not if why_not else "")]
    return ["Remove it without erasing, then %s." % BY_HAND]


def erase(host, tgt, found, mark, options=()):
    """The LUKS key slots of its disks, the system's last, then it powers off: {"gone", "left", "unsure": [uuid], "copy": what became of the
    network backup on its boot partition, a word of BOOT_COPY (copy_left), "" where it said none}. Nothing is raised when nothing was erased
    for sure. What is raised has that word too (`copy`)."""
    disks = [("data", d) for d in found["data"]] + [("system", d) for d in found["system"]]
    system = {d["uuid"] for d in found["system"]}
    lines = mark + "\n" + "".join("%s\t%s\t%s%s\n" % (k, d["uuid"], d["dev"], "\t" + d["id"] if d.get("id") else "") for k, d in disks)
    said = remote.run(tgt, ERASE, lines.encode(), options=options, timeout=ERASE_SECONDS, strict=True).decode(errors="replace").splitlines()
    if said:            # (none at all: the connection ended, and nobody knows)
        _whose(host, said)
    # (a word without its LUKS id is no answer for any disk: cut off in the middle of its line)
    rows = [w for w in (line.split() for line in said) if w and (len(w) == 2 or w[0] not in ("gone", "left", "absent", "unsure"))]
    gone, left = [w[1] for w in rows if w[0] == "gone"], [w[1] for w in rows if w[0] == "left"]
    absent, unsure = [w[1] for w in rows if w[0] == "absent"], [w[1] for w in rows if w[0] == "unsure"]
    off, copy = ["off"] in rows, next((w[1] for w in rows if w[0] == "copy" and len(w) == 2 and w[1] in COPY_WORDS), "")

    def stop(e):                # (what became of the network backup on its boot partition goes with it: run notes it)
        e.copy = copy
        return e
    # (the data disks go first: one that kept its keys, then silence, says nothing of the system disk)
    if not off and (absent or (system & set(left) and not gone and not unsure)):
        raise stop(Nothing("%s: %s. Nothing was erased, it works as before%s" % (
            host.name, "a disk it named is not there any more" if absent else "cryptsetup did not drop the LUKS keys of its system disk",
            ". " + COPY_GONE if copy == "gone" else "")))
    if not off and system & set(unsure):        # (its header does not read, or has fewer keys: no word that it starts again)
        raise stop(KiwiError("%s: whether its system disk still opens is not known, its LUKS header does not say" % host.name))
    if not off and system & set(left):          # (more than one disk can hold the system: the first is gone, this one is not)
        raise stop(KiwiError("%s: %s" % (host.name, "one of its system disks still has its LUKS keys" if system & set(gone) else
                                         "its system disk still has its LUKS keys, its data disks were erased before it")))
    if not off:
        raise stop(KiwiError("%s: the connection ended before it said that it is done" % host.name))
    silent = [d["dev"] for _k, d in disks if d["uuid"] not in gone + left + unsure]
    if silent:
        raise stop(KiwiError("%s did not say whether the LUKS keys of %s are gone" % (host.name, ", ".join(silent))))
    return {"gone": gone, "left": left, "unsure": unsure, "copy": copy}


def copy_left(word, recorded):
    """What an erase that said `word` (BOOT_COPY) leaves of the network backup on its boot partition: "stays", "unknown" or "" (none
    is there). `recorded`: the network's record names one there (boot_copy). A boot partition that is not mounted is not looked at: one
    on record may be on it."""
    if word == "stays":
        return "stays"
    return "unknown" if word == "unsure" or (recorded and word not in ("gone", "none")) else ""


def _copy_gone(fleet, name):
    """The network's record of the network backup on its boot partition goes: the machine said that none is there now."""
    from . import cli
    try:
        cli.change_state(fleet, lambda state: ((state.get("copy") or {}).get("boot") or {}).pop(name, None))
    except OSError as e:
        util.warn("that %s has no network backup on its boot partition any more could not be noted (%s)" % (name, e))


class Nothing(KiwiError):
    """The machine said it itself: nothing was erased."""


class NotReached(KiwiError):
    """No connection to it opened: nothing was sent, its record is as it was before."""


def reached(host, tgt, options=()):
    """A login there, right before anything is noted as sent: where none opens, nothing is sent and nothing follows (not its
    provider's part either)."""
    try:
        remote.run(tgt, "true", options=options, timeout=60, strict=True)
    except KiwiError as e:
        raise NotReached("%s was not reached (%s). Nothing was sent to it: it is as it was" % (host.name, str(e).splitlines()[-1][:160]))


def _as_it_is(fleet, name):
    """Its record and its off mark as the state has them now, for _put_back."""
    state = fleet_state(fleet)
    return (state.get("erase") or {}).get(name), (state.get("off") or {}).get(name)


def _put_back(fleet, name, before):
    """Nothing reached it after all: its record and its off mark as they were."""
    from . import cli
    rec, off = before

    def do(state):
        for key, value in (("erase", rec), ("off", off)):
            marks = state.setdefault(key, {})
            if value is None:
                marks.pop(name, None)
            else:
                marks[name] = value
            if not marks:
                state.pop(key)
    cli.change_state(fleet, do)


BY_HAND = "overwrite its disk from a Linux live system, or install over it"
BOOT_STAYS = ("Its boot partition stays readable (%s): the kernel, and its boot system's SSH host key and tunnel key, which the masters "
              "refuse once it is removed. No data and no LUKS key.")
BOOT_NO_DATA = " No data and no LUKS key."
COPY_GONE = "Its network backup on the boot partition was deleted: the next network backup puts one there again"
COPY_STAYS = ("Not deleted: the network backup on its boot partition (%s/%s), encrypted for the secret store's keys. Delete it yourself."
              % (backup.BOOT, backup.BOOT_FOLDER))
COPY_UNKNOWN = ("Not known whether deleted: the network backup on its boot partition (%s/%s), encrypted for the secret store's keys. "
                "Delete it yourself where it is there." % (backup.BOOT, backup.BOOT_FOLDER))
ISO_STAYS = "Not deleted: its ISO %s at its hosting provider. Delete it there."


def stays(host, ms):
    """What is on the disk of a machine that was not erased: [sentences]."""
    apps, way = [m for m in host.modules or [] if recovery.keeps_data(ms.get(m))], opens(host)
    if way == "in RAM":
        return ["On its disk is nothing: it runs in RAM and is empty once it is off."]
    return ["On its disk stay: %s, its secrets (its apps' passwords, its WireGuard key) and its logs."
            % ("the data of " + recovery.names(apps) if apps else "its system"),
            "The disk is not encrypted: whoever has it reads all of that." if way == "not encrypted"
            else "The disk is encrypted: it opens with its LUKS password%s." % (
                ", and by itself where it reaches its Tang servers" if way == "by itself" else "")]


def luks_stays(rest):
    """Whether a LUKS disk stays as it was, by the sentences about what an erase left (remains, run): a data disk that is not attached or
    whose keys are not gone, or one that is in no settings (a data disk taken out of them, for one). A data disk opens with the machine's LUKS
    passwords, so those are set aside then and not deleted."""
    return any(words in line for line in rest for words in ("the data disk at ", "the disk at ", "the LUKS disk ", "the data disk with LUKS UUID "))


def when_silent(host):
    """What a person can do with a machine that does not answer: [sentences]."""
    if opens(host) == "in RAM":
        return []
    return ["Power it on and erase it then.", "Or remove it without erasing, then %s." % (
        "delete or reinstall the server at its hosting provider" if host.provider() else BY_HAND)]


# ---- the record -----------------------------------------------------------------------------------------------
def record(state, host, server=None):
    """What an erase that was cut off left of this machine. One from before its last apply is none: it was installed anew
    since, and has data again. Nor is one of another machine that had the name (its mark), or that was another server at the provider: by
    the id in its settings, and by the server that is there now (`server`), where that is known. A report of the start that was erased
    is no apply (Control._note_runs: it applied pieces in the seconds before it powered off, the lab, 25 Dec 2026)."""
    r = (state.get("erase") or {}).get(host.name)
    if not isinstance(r, dict) or float((state.get("applied") or {}).get(host.name) or 0) > float(r.get("at") or 0):
        return {}
    if r.get("provider_id", providers.DEFAULT) != ((host.cfg.get("vps") or {}).get("provider") or providers.DEFAULT):
        return {}
    if r.get("mark") != host.fleet.machine_mark(host) or providers.plain(host.provider(), r.get("vps")) != _ref(host):
        return {}
    if server is not None and r.get("server") and providers.plain(host.provider(), server["id"]) != providers.plain(host.provider(), r["server"]):
        return {}
    return r


def _ref(host):
    return providers.plain(host.provider(), (host.cfg.get("vps") or {}).get("server") or "")


def note(fleet, host, step, server=None, **more):
    """What was sent, or what the machine said, before the next step; of which machine, and of which server at its provider."""
    from . import cli

    if host.provider() and host.provider() != providers.DEFAULT:
        more["provider_id"] = host.provider()

    def do(state):
        state.setdefault("erase", {})[host.name] = dict({"step": step, "at": int(time.time()), "mark": fleet.machine_mark(host), "vps": _ref(host),
                                                         "server": str(server["id"]) if server is not None else ""}, **more)
    cli.change_state(fleet, do)


def forget(fleet, name):
    """It said that nothing was erased: it is a machine as any other."""
    from . import cli

    def do(state):
        (state.get("erase") or {}).pop(name, None)
        if not state.get("erase"):
            state.pop("erase", None)
    cli.change_state(fleet, do)


def shown(row, rec):
    """A machine's row of `status`, with what an erase that was cut off left: it stands first, and says why it is silent."""
    if rec.get("step") not in (SENT, PART, ERASED):
        return row
    ago = recovery.age(time.time() - int(rec.get("at") or 0))
    kept = rec.get("kept") if rec["step"] in (ERASED, PART) else None
    p = facts.problem("bad", *{ERASED: ("it was erased %s ago, and it is still in the network. %s" % (ago, not_erased(kept)), "erase-kept") if kept else
                               ("its disks were erased %s ago, and it is still in the network" % ago, "erased"),
                               PART: ("it was erased %s ago, its server at the provider was not. %s" % (ago, not_erased(kept)), "erase-part") if kept else
                               ("its disks were erased %s ago, its server at the provider was not" % ago, "erase-part"),
                               SENT: ("it was told to erase its disks %s ago and did not confirm it" % ago, "erase-sent")}[rec["step"]])
    return dict(row, state=row["state"] if not row["ok"] else "bad",
                problems=[p] + [x for x in row.get("problems") or [] if x.get("key") != "unreachable"])


def client_of(fleet, host):
    """(its provider's client, "") where Kiwi is logged in there; else (None, why not, "" for a machine that is not rented)."""
    name = host.provider()
    if not name:
        return None, ""
    if not providers.supports(name, "servers", "power", "disks", "snapshots"):
        return None, "Kiwi cannot erase a server at %s" % name
    token = fleet.resolve_path(providers.get(name).token_file())
    if not os.path.isfile(token):
        return None, "Kiwi is not logged in to %s" % name
    return providers.session(providers.get(name), token), ""


def remains(found, rented=False, why_not="", had=(), copy=""):
    """What an erase leaves readable or in one piece somewhere, in sentences. The provider formats every disk it has. `had`: the LUKS
    UUIDs of the data disks that its LUKS password opened (luks.data_ids): one that is not there now is in a drawer somewhere, whether
    its settings still name it or not. `copy`: what stays of the network backup on its boot partition (copy_left), named whether its boot
    partition was seen or not."""
    out = ["Its server snapshots at the provider, if it has any, stay: %s. Delete them there." % why_not] if why_not else []
    if found is None:
        return out + ["Not known whether it is erased: the data disk with LUKS UUID %s, which was this machine's." % x for x in had]
    there = {d["uuid"] for d in (found.get("system") or []) + (found.get("data") or [])} | set(found.get("sought") or [])
    there |= {d["uuid"] for d in found.get("other") or [] if d["uuid"]} if rented else set()       # (attached: its provider formats it)
    out += ["Not erased: the data disk with LUKS UUID %s, which was this machine's." % x for x in had if x not in there]
    out += ["Not attached, so not erased: the data disk at %s." % x for x in found["missing"]]
    if not rented:
        out += ["Not erased: the data disk at %s. %s." % (x, TWICE) for x in found["twice"]]
        out += ["Not erased: the disk at %s. %s." % (x, COPY) for x in found.get("copy") or []]
    if not rented:
        out += ["Not set up by Kiwi, so not touched: the LUKS disk %s%s." % (d["dev"], " at " + d["at"] if d["at"] else "") for d in found["other"]]
        out += ["Not encrypted, so still readable: %s%s. Erase it yourself." % (d["dev"], " (%s)" % d["at"] if d["at"] else "") for d in found["plain"]]
        stays = BOOT_STAYS % ", ".join(found["boot"])
        out += [stays.replace(BOOT_NO_DATA, "") if copy else stays] if found["boot"] else []
        out += [COPY_STAYS] if copy == "stays" else [COPY_UNKNOWN] if copy == "unknown" else []
    return out


# (a copy of the disk, or the same disk on two paths, multipath: the look does not tell them apart)
TWICE = "Two devices have its LUKS id: a copy of it, or one disk on two paths"
COPY = "It has the LUKS id of the data disk, and is another disk than at the last apply: a copy of it"


AWAY, UNKNOWN = "not attached, so not erased", "not known whether it is erased"       # (kept: what no provider's format reaches)


def kept(found, got=None, rented=False, had=()):
    """[{"disk", "why"}]: the data disks of this machine that the erase did not take, as remains and run say them: one that is not
    attached or is there twice, one whose LUKS keys stayed or may have (`got`, erase's answer), one that only the record of its LUKS
    password names (`had`), attached or not. A machine with one of them is not called erased (the owner's rule: what Kiwi says of an
    erase is true). `rented`: after its provider formatted every disk the server has (formatted)."""
    if found is None:
        return [{"disk": "LUKS UUID " + x, "why": UNKNOWN} for x in had]
    there = {d["uuid"] for d in found["system"] + found["data"]} | set(found.get("sought") or [])
    other = {d["uuid"]: d for d in found["other"] if d["uuid"]}
    out = [{"disk": x, "why": AWAY} for x in found["missing"]]
    out += [{"disk": "LUKS UUID " + x, "why": AWAY} for x in had if x not in there and x not in other]
    out += [{"disk": other[x]["dev"], "why": "not in its settings any more, so not erased"} for x in had if x not in there and x in other]
    out += [{"disk": x, "why": "two devices have its LUKS id, so not erased"} for x in found["twice"]]
    out += [{"disk": x, "why": "a copy of the data disk, so not erased"} for x in found.get("copy") or []]
    out += [{"disk": d["at"] or d["dev"], "why": "still opens with its LUKS key" if d["uuid"] in got["left"] else
             "not known whether its LUKS keys are gone"} for d in found["data"] if got and d["uuid"] in got["left"] + got["unsure"]]
    return formatted(out) if rented else out


def formatted(kept):
    """What of kept stays once its hosting provider formatted every disk the server has: the ones not attached, or not known."""
    return [d for d in kept if d["why"] in (AWAY, UNKNOWN)]


def part_said(name, kept, itself=" itself"):
    """A machine erased but for its provider's part: "quince itself is erased, its server at the provider is not", or what stayed."""
    return "%s: %s. Its server at the provider is not erased either" % (name, not_erased(kept)) if kept else \
        "%s%s is erased, its server at the provider is not" % (name, itself)


def not_erased(kept):
    """kept, in one line: "Not erased: data disk /mnt/data (still opens with its LUKS key)", or ""."""
    return "Not erased: %s" % "; ".join("data disk %s (%s)" % (d["disk"], d["why"]) for d in kept) if kept else ""


def besides(got):
    """What an erase left beside the disks, in sentences, from its note (KEPT): the network backup on its boot partition, and ISOs at
    its hosting provider."""
    copy = str(got.get("copy") or "")
    return [COPY_STAYS] * (copy == "stays") + [COPY_UNKNOWN] * (copy == "unknown") + [ISO_STAYS % k for k in got.get("isos") or []]


def run(fleet, ms, host, ssh=None, say=util.say, asked="", options=(), last=False):
    """Erase it: [what is left somewhere, in sentences] when it is erased. A KiwiError says what stands instead: nothing was
    erased and it works on, or it was told to and did not confirm it, or its provider's part is still to do. The same
    command goes on from there. `asked`: what the person was shown (shown_as)."""
    from . import cli
    name, mark = host.name, fleet.machine_mark(host)
    client, why_not = client_of(fleet, host)
    seen = {"tgt": ssh or remote.answering(host), "found": None, "why": "", "server": None, "why_not": why_not}
    seen["server"], seen["why_not"], seen["key"] = _provider(fleet, host, client, why_not)
    tgt, was = seen["tgt"], record(fleet_state(fleet), host, seen["server"])
    rec = was
    if tgt:                     # it runs: whatever the record says, its disks are looked at (it may be installed anew)
        rec = {}
        try:
            seen["found"] = look(host, tgt, mark, was, options)
        except KiwiError as e:
            seen["why"] = str(e)
    against = stands_against(fleet, ms, host, seen, last)
    if against["can"]:
        raise KiwiError(refusal(against))
    same_as_shown(name, asked, shown_as(fleet, host, seen))
    found, server = seen["found"], seen["server"]
    rest = remains(found, server is not None, seen["why_not"], luks.data_ids(host))
    left = kept(found, None, False, luks.data_ids(host))           # (a rented server's: until its provider formatted its disks)
    done = rec.get("step") in (PART, ERASED)
    boot = (found or {}).get("booted") or was.get("boot") or ""         # (the start it is in, kept with the record)
    stay = []                                                           # (its ISOs that are still at its provider)
    if found is not None and (found["ram"] or not cannot(host, found)):
        # how many key slots each disk had before the first try: with all of them it lost nothing
        slots = {d["uuid"]: d["slots"] for d in found["system"] + found["data"]}
        had = was["had"] if was.get("step") == SENT and isinstance(was.get("had"), dict) else slots
        reached(host, tgt, options)             # (only what was really sent counts as told: the lab, 25 Dec 2026)
        before = _as_it_is(fleet, name)
        if server:
            providers.before(host, client, server["id"])
        else:
            now = config.Fleet.load(fleet.path)
            h = now.select([name])[0]
            if _ssh_key(h) != seen["key"]:
                raise KiwiError("The server of %s changed. Check it again." % name)
        note(fleet, host, SENT, server, had=had, data=dict(was.get("data") or {}, **{d["at"]: d["uuid"] for d in found["data"]}), boot=boot)
        cli.mark_off(fleet, name, True)         # (its silence is asked for: the watchdog restarts nothing and moves nothing)
        try:
            got = erase(host, tgt, found, mark, options)
        except Nothing as e:
            if getattr(e, "copy", "") in ("gone", "none"):
                _copy_gone(fleet, name)
            if was.get("step") == SENT and had != slots:        # (nothing now: an earlier one took some, and that stands)
                raise KiwiError("%s. An earlier erase of it was not confirmed: whether it starts again is not known" % (
                    str(e).replace("Nothing was erased, it works as before", "Nothing more was erased").rstrip(".")))
            forget(fleet, name)
            cli.mark_off(fleet, name, False)
            raise
        except KiwiError as e:
            if getattr(e, "copy", "") in ("gone", "none"):
                _copy_gone(fleet, name)
            if remote.never_opened(e):          # (no connection opened: nothing follows, a rented server's provider is not asked)
                _put_back(fleet, name, before)
                raise NotReached("%s was not reached (%s). Nothing was sent to it: it is as it was" % (name, str(e).splitlines()[-1][:160]))
            if server is None:
                raise KiwiError("%s was told to erase its disks and did not confirm it (%s). It is still in the network: "
                                "Remove and erase it again%s" % (name, str(e).splitlines()[-1][:120],
                                                                 ". " + COPY_GONE if getattr(e, "copy", "") == "gone" else ""))
            say("%s did not confirm that its disks are erased: its provider formats them" % name)
        else:
            copy = copy_left(got.get("copy") or "", boot_copy(fleet, host))
            if got.get("copy") in ("gone", "none"):
                _copy_gone(fleet, name)
            if server is None:          # (else its provider formats them next)
                rest = remains(found, False, seen["why_not"], luks.data_ids(host), copy)
                rest += ["Still opens with its LUKS key: the data disk at %s. Erase it yourself." % (d["at"] or d["dev"])
                         for d in found["data"] if d["uuid"] in got["left"]]
                rest += ["Not known whether its LUKS keys are gone: the data disk at %s. Erase it yourself." % (d["at"] or d["dev"])
                         for d in found["data"] if d["uuid"] in got["unsure"]]
                stay = isos(fleet_state(fleet), host)       # (nobody could ask its provider)
                rest += [ISO_STAYS % k for k in stay]
            left = kept(found, got, False, luks.data_ids(host))
            note(fleet, host, ERASED if server is None else PART, server, rest=rest, kept=left, boot=boot, copy=copy, isos=stay)
            done = True
            say("%s: the LUKS keys of %s are gone, it was told to power off" % (name, util.count(len(got["gone"]), "disk"))
                if got["gone"] else "%s runs in RAM: it was told to power off" % name)
    elif done:
        rest, left = list(rec.get("rest") or rest), list(rec.get("kept") or [])
    if server is not None and rec.get("step") != ERASED:
        if not done:
            note(fleet, host, SENT, server, boot=boot)
            cli.mark_off(fleet, name, True)
        try:
            at_provider(host, client, server, say, wait=done)
        except KiwiError as e:
            raise KiwiError("%s. %s, and it is still in the network: Remove and erase it again" % (
                e, part_said(name, left) if done else "%s is not confirmed as erased" % name))
        left = formatted(left)
        stay = isos_gone(host, client, server["id"], isos(fleet_state(fleet), host, server), say)
        rest = rest + [ISO_STAYS % k for k in stay]
        note(fleet, host, ERASED, server, provider=True, rest=rest, kept=left, boot=boot, isos=stay)
    return rest


# ---- a rented server, at its hosting provider --------------------------------------------------------------------
def _ips(text):
    """The IPv4 addresses of one written address or name, asked now; [] for none."""
    text = str(text or "").split("/")[0].strip()
    if not text:
        return []
    try:
        return [str(ipaddress.ip_address(text))]
    except ValueError:
        pass
    return _resolved(text)


def _resolved(name):
    try:
        return sorted({x[4][0] for x in socket.getaddrinfo(name, None, socket.AF_INET, socket.SOCK_STREAM)})
    except (OSError, UnicodeError):
        return []


def _public(ip):
    try:
        ip = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return ip.version == 4 and ip.is_global or any(ip in n for n in _TEST_NETS)


_TEST_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]      # the documentation's


def _written(h):
    """Where its settings say it is reached from outside. A standby master carries its master's name: only what is its own."""
    out = [(h.cfg.get("network") or {}).get("address"), (h.admin or {}).get("address")]
    return out + ([getattr(h, "standby_endpoint", "")] if h.standby_of else [((h.role_settings_raw or {}).get("vpn-server") or {}).get("wg_host")])


def _ssh_key(host):
    """Even where only SSH can erase it, the question still names its server. A listing may be all its provider offers."""
    if not host.provider():
        return ""
    if host.provider() not in providers.PROVIDERS:      # (a hoster Kiwi does not know, written in the settings: SSH alone erases it)
        if os.environ.get(providers.NEVER, "").strip():
            raise providers.Protected("Cannot check every address of %s against KIWI_NEVER at %s." % (host.name, host.provider()))
        return ""
    p = providers.for_host(host)
    ref = providers.reference(host)
    if os.path.isfile(p.token_path) and "servers" in p.can:
        try:
            server = providers.lookup(host, p, ref)
            providers.protect(server)
            return providers.server_key(p.id, server["id"])
        except (providers.Protected, providers.Changed):
            raise
        except KiwiError:
            pass
    if os.environ.get(providers.NEVER, "").strip():
        raise providers.Protected("Cannot check every address of %s against KIWI_NEVER at %s." % (host.name, p.name))
    return providers.server_key(p.id, ref)


def _provider(fleet, host, client, why):
    """What its provider can erase, why not, and the same server for the SSH part."""
    if client is not None:
        try:
            server = at_provider_now(client, rented(fleet, host, client))
            return server, "", providers.server_key(client.id, server["id"])
        except (providers.Protected, providers.Changed):
            raise
        except KiwiError as e:
            why = str(e)
    return None, why, _ssh_key(host)


def rented(fleet, host, client):
    """The machine's server at its provider, when all of it agrees now: its settings name the server by its id (vps.server), every
    public address of its settings, a name resolved, is that server's, and no other machine of the network is on it. Else a
    KiwiError: the wrong server would lose its disks."""
    ref = _ref(host)
    if not ref:
        raise KiwiError("which server %s is at the provider is not in its settings (vps.server)" % host.name)
    written = [a for a in _written(host) if a]
    unknown = [a for a in written if not _ips(a)]
    if unknown:
        raise KiwiError("%s does not resolve: whether the server at the provider is %s is not known" % (unknown[0], host.name))
    ours = {ip for a in written for ip in _ips(a) if _public(ip)}
    if not ours:
        raise KiwiError("%s has no public address in its settings to compare with the provider's" % host.name)
    server = providers.lookup(host, client, ref)
    providers.protect(server)
    label = server.get("nickname") or server.get("name") or server["id"]
    if not client.is_id(ref) and ref != server.get("name"):       # (a nickname can be given to another one)
        raise KiwiError("its settings name its server at the provider by a nickname (%s): put the id %s there (vps.server)" % (ref, server["id"]))
    theirs = set(server["addresses"])
    if not ours <= theirs:
        raise KiwiError("the server %s at the provider does not have the address %s of %s" % (label, sorted(ours - theirs)[0], host.name))
    for o in fleet.hosts.values():
        if o.name == host.name:
            continue
        if {ip for a in _written(o) for ip in _ips(a)} & theirs or _ref(o) in (
                str(server["id"]), str(server.get("name") or server["id"]), str(server.get("nickname") or server["id"])):
            raise KiwiError("the server %s at the provider is %s's too" % (label, o.name))
    return server


def at_provider_now(client, server):
    """The server with what the provider has of it now: "disks" and "snapshots", each {"name", "id", ...}. A KiwiError where it names no disk:
    nothing of it is deleted then, its snapshots neither."""
    client = providers.using(client)
    disks = []
    for d in client.disks(str(server["id"])):
        if not d.get("name"):
            raise KiwiError("the provider names no disk of the server %s" % (server.get("nickname") or server.get("name") or server["id"]))
        # Keep the ids in the erase question as the provider gave them. Other providers may have a single disk key.
        disks.append({"name": str(d["name"]), "size": d.get("mib", (d.get("size_gb") or 0) * 1024), **d.get("identity", {"key": d["key"]})})
    snaps = [{"name": str(s["name"]), "id": str(s.get("uuid") or ""), "at": str(s.get("creationTime") or "")} for s in client.snapshots(str(server["id"]))]
    if not disks:
        raise KiwiError("the provider names no disk of the server %s" % (server.get("nickname") or server.get("name") or server["id"]))
    return dict(server, provider=client.id, disks=sorted(disks, key=lambda d: d["name"]), snapshots=sorted(snaps, key=lambda s: s["name"]))


def _inventory(server):
    """The ids of what is at the provider: its server, that one's disks and snapshots."""
    sid = str(server["id"])
    if server.get("provider", providers.DEFAULT) != providers.DEFAULT:
        sid = providers.server_key(server["provider"], sid)
    return [sid, server["disks"], [[s["name"], s["id"], s["at"]] for s in server["snapshots"]]]


def at_provider(host, client, server, say=util.say, wait=True):
    """Off, its server snapshots away, its disks formatted: [what was formatted]: the ones in `server` (at_provider_now), which the person
    was shown; when it has others by then, none. The provider formats a disk only without snapshots and while the server is off. Said step
    by step: each one stands when the next is cut off. `wait`: it powers off itself, it said so."""
    client = providers.using(client)
    if server["provider"] != client.id or (host.provider() or providers.DEFAULT) != client.id:
        raise KiwiError("The hosting provider of %s changed. Check the server again." % host.name)
    sid, until = str(server["id"]), time.time() + OFF_SECONDS
    while wait and client.state(sid) != "off" and time.time() < until:
        time.sleep(2)
    if client.state(sid) != "off":
        providers.before(host, client, sid)
        client.power(sid, False)
    if _inventory(at_provider_now(client, server)) != _inventory(server):
        raise KiwiError("%s has other disks or server snapshots at the provider than were shown: none of them was touched there" % host.name)
    for s in server["snapshots"]:
        providers.before(host, client, sid)
        client.delete_snapshot(sid, s["name"])
        say("%s: server snapshot %s deleted" % (host.name, s["name"]))
    done, names = [], [d["name"] for d in server["disks"]]

    def another():
        """Deleting the snapshots or formatting a disk takes minutes: the disks it has now, and an error when one came meanwhile."""
        now = at_provider_now(client, server)["disks"]
        came = sorted({d["name"] for d in now} - set(names))
        if came:
            raise KiwiError("%s: it has a disk at the provider now that was not shown (%s): it was not formatted (formatted before: %s)" % (
                host.name, ", ".join(came), ", ".join(done) or "none"))
        return now
    for d in server["disks"]:
        if d not in another():
            raise KiwiError("%s: the disk %s at the provider is another one now than was shown: it was not formatted (formatted before: %s)" % (
                host.name, d["name"], ", ".join(done) or "none"))
        providers.before(host, client, sid)
        client.format_disk(sid, d["name"])
        done.append(d["name"])
        say("%s: disk %s formatted at the provider" % (host.name, d["name"]))
    another()
    return done


def isos(state, host, server=None):
    """The names of the ISOs that Kiwi put at the provider for this server and that can still be there, by the network's own record of
    its install: a RAM master starts from its ISO every time, and an install that broke off leaves its own. Another one there is nobody's
    here. `server` None (its provider was not asked): the server its settings or the record name."""
    from . import install, renew
    sid = server["id"] if server is not None else install.number(state, host.name, _ref(host), host.provider())
    rec, out = (state.get("server_installs") or {}).get(providers.server_key(host.provider(), sid)) or {}, []
    if rec.get("name", host.name) == host.name and (rec.get("pending") or systems.get(rec.get("target")).IN_RAM or rec.get("updated")):
        out = [rec.get("key"), rec.get("replaces")] + [(rec.get(k) or {}).get("key") for k in ("updated", "fallback", "finished")]
    new = renew.record(state, host.name)            # (an update of its OS image that broke off)
    if sid is not None and str(new.get("server")) == str(sid) and new.get("provider", providers.DEFAULT) == (host.provider() or providers.DEFAULT):
        out += [new.get("uploaded")] + [k for k in new.get("drop") or []        # (Renewal.clean: ours by the name alone)
                                        if re.fullmatch(r"kiwi-%s-[0-9]+(?:-[0-9a-f]{16})?\.iso" % re.escape(host.name), str(k))]
    return list(dict.fromkeys(k for k in out if k))


def isos_gone(host, client, sid, ours, say=util.say):
    """Its ISOs (`ours`) out of its drive and out of the provider's storage: [the ones that stay]. Its disks are erased by now, so what the
    provider refuses here is said and stops nothing."""
    if not ours:
        return []
    if "media" not in client.can:
        return list(ours)
    try:
        attached, stored = client.attached(str(sid)), client.stored()
    except KiwiError as e:
        say("%s: %s" % (host.name, e))
        return list(ours)
    stay = []
    for key in ours:
        try:
            if key == attached:
                client.detach(str(sid))
            if key in stored:
                client.delete_media(key)
        except KiwiError as e:
            say("%s: %s" % (host.name, e))
            stay.append(key)
            continue
        if key == attached or key in stored:
            say("%s: its ISO %s deleted at the provider" % (host.name, key))
    return stay
