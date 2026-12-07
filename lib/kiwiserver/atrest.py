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
    """A person accepted this machine's disk as it is (its settings, Warnings left out)."""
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
            "Install it again with an encrypted disk, or accept it as it is: in its settings, leave out the warning "
            "\"The disk is not encrypted\" (quiet: [%s])" % (host.name, ACCEPT))


def check(host, tgt=None):
    """KiwiError when no secret may go to this machine. `tgt`: its login, to ask the machine itself."""
    if not carries_secrets(host):
        return
    why = refusal(host, measured(tgt) if tgt else "")
    if why:
        raise KiwiError(why)
