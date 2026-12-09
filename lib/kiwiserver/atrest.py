"""No secret goes to a machine whose disk is not encrypted (docs/security.md, Encrypted disks).

A machine's secrets rest in files on its disk. On a disk in LUKS they are encrypted while the machine
is off; on a plain disk whoever takes it reads them (the owner, 7 December 2026: "encrypted disk,
enforced"). So before a role script, or install media that carry the role, go to a machine, its disk
is looked at: on the machine where it can be asked, else as the network writes it. A plain disk is
refused, unless a person accepted it for that machine: its setting `quiet` leaves out the warning
`disk-plain` ("The disk is not encrypted"), which the page and the app offer where they show it.
"""
from . import remote
from .util import KiwiError

ACCEPT = "disk-plain"       # facts.QUIETABLE: leaving this warning out accepts the disk as it is

# What holds /var/lib, where the role script and the stack's files land: `luks` (in LUKS, itself or
# under LVM), `ram` (a live system: nothing rests on a disk), `none`, or `unknown`. POSIX sh, no root.
PROBE = r'''src=$(findmnt -n -o SOURCE --target /var/lib 2>/dev/null | sed 's/\[.*//')
if grep -q 'coreos.liveiso=' /proc/cmdline 2>/dev/null || [ "$(findmnt -n -o FSTYPE / 2>/dev/null)" = tmpfs ]; then echo "kiwi-disk ram"
elif [ -n "$src" ] && lsblk -n -s -o TYPE "$src" 2>/dev/null | grep -qx crypt; then echo "kiwi-disk luks"
elif [ -n "$src" ] && [ -b "$src" ]; then echo "kiwi-disk none"
else echo "kiwi-disk unknown"; fi
'''

# Shell that sets $kiwi_disk to what holds /var/lib (the place at rest: the role's files, the stack's, the apps'
# data): ram (a live system), none, or the LUKS device under it (itself, or under LVM or RAID); and $kiwi_swap to
# ok (no swap, zram, swap on dm-crypt, a swap file on an encrypted file system) or "plain WHERE": memory can land
# on a disk in the clear there. The machine's facts (the report) and the netboot node's check (netboot.py) read
# the same. POSIX sh.
HOLDS = r'''kiwi_src=$(findmnt -n -o SOURCE --target /var/lib 2>/dev/null | sed 's/\[.*//')
if grep -q 'coreos.liveiso=' /proc/cmdline 2>/dev/null || [ "$(findmnt -n -o FSTYPE / 2>/dev/null)" = tmpfs ]; then kiwi_disk=ram
else
    kiwi_disk=$([ -n "$kiwi_src" ] && lsblk -n -s -p -r -o NAME,TYPE "$kiwi_src" 2>/dev/null | awk 'f { print $1; exit } $2 == "crypt" { f = 1 }')
    [ -n "$kiwi_disk" ] || kiwi_disk=none
fi
kiwi_swap=ok
if [ -r /proc/swaps ]; then
    while read -r kiwi_sw kiwi_st _kiwi_rest; do
        case $kiwi_sw in Filename|/dev/zram*) continue ;; esac
        if [ "$kiwi_st" = file ]; then kiwi_sd=$(findmnt -n -o SOURCE --target "$kiwi_sw" 2>/dev/null | sed 's/\[.*//'); else kiwi_sd=$kiwi_sw; fi
        if [ -z "$kiwi_sd" ] || ! lsblk -n -s -o TYPE "$kiwi_sd" 2>/dev/null | grep -qx crypt; then kiwi_swap="plain $kiwi_sw"; break; fi
    done < /proc/swaps
fi
'''


def written(host):
    """True when the network writes this machine with an encrypted system disk."""
    t = host.target
    if t == "coreos-ram":           # in RAM only: nothing rests on a disk
        return True
    if t in ("coreos", "ucore"):
        return host.cfg.get("encryption", True) is not False
    if t == "debian":
        d = host.cfg.get("debian") or {}
        return bool(d.get("encrypt") or d.get("partitioning") == "crypto")
    if t == "armbian":
        return bool((host.cfg.get("armbian") or {}).get("encrypt"))
    return False


def carries_secrets(host):
    """True when what this machine gets holds a secret: the stack of a role, or the key of a data disk.
    A bare machine (its system, its admin's keys, nothing else) gets none, so its disk is not asked about."""
    from . import config
    return host.role != "bare" or any(enc for _d, _at, _f, enc in config.mounts_of(host.cfg))


def accepted(host):
    """A person accepted this machine's disk as it is (its settings, Muted warnings)."""
    return ACCEPT in (host.cfg.get("quiet") or [])


def said(text):
    """What PROBE's output says: luks, ram, none, or "" when it does not say."""
    for line in (text.decode(errors="replace") if isinstance(text, bytes) else str(text or "")).splitlines():
        if line.startswith("kiwi-disk "):
            state = line.split()[1] if len(line.split()) > 1 else ""
            return state if state in ("luks", "ram", "none") else ""
    return ""


def measured(tgt):
    """The machine's own answer: luks, ram, none, or "" when it could not be asked."""
    try:
        return said(remote.run(tgt, PROBE))
    except KiwiError:
        return ""


def refusal(host, state=""):
    """Why no secret goes to this machine, or None. `state`: what the machine said (measured, said);
    empty: as the network writes it."""
    plain = state == "none" or (not state and not written(host))
    if not plain or accepted(host) or not carries_secrets(host):
        return None
    return ("%s: its disk is not encrypted, so no secret goes to it: whoever takes the disk could read them. "
            "Install it again with an encrypted disk, or accept it as it is: in its settings, mute the warning "
            "\"The disk is not encrypted\" (quiet: [%s])" % (host.name, ACCEPT))


def check(host, tgt=None):
    """KiwiError when no secret may go to this machine. `tgt`: its login, to ask the machine itself."""
    if not carries_secrets(host):
        return
    why = refusal(host, measured(tgt) if tgt else "")
    if why:
        raise KiwiError(why)
