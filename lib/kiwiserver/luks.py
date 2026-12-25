"""The disk's one-time key.

A Debian install with `encrypt: true` formats the disk with a key that has to
be on the ISO, so the key must not outlive the install: kiwi-server makes a
short one per install (secrets/luks/<host>.once), and the first `apply`
replaces it with a generated one (secrets/luks/<host>.key) before anything
secret reaches the machine. A master also gets a new volume key: replacing a
passphrase keeps the old one, and whoever held the ISO and the disk during the
install, as a provider does, could otherwise still decrypt later snapshots.

Keys reach the machine on stdin, into a directory on tmpfs, never on a command
line. Design: docs/design/control-plane.md, Secrets.
"""
import hashlib
import os
import re
import secrets
import sys
import time

from . import remote, util
from .util import KiwiError

# Typed at a console whose keymap nobody can vouch for: no y or z (swapped on a
# German keyboard read as US), no l/1 or o/0, no punctuation.
ALPHABET = "abcdefghijkmnpqrstuvwx23456789"
ONCE_LENGTH = 14
KEY_LENGTH = 16

_PRELUDE = r'''
set -u
umask 077
d=$(mktemp -d /run/kiwi-luks.XXXXXX) || exit 1
trap 'rm -rf "$d"' EXIT
'''

# Whether a key opens a disk is asked of its key derivation, which takes seconds by design (two
# such questions were 4 of an apply's 16 seconds on a uCore machine, one 3.7 of 24 on a Rock Pi).
# Once it did, the device and a sum of its LUKS header are kept here (secrets/luks/<host>.opens):
# while the key and the header are the same, so is the answer. A change of a key, a binding or
# anything else in the header writes it anew, and the key itself is asked again.
HEADSUM = r'''
headsum() { cryptsetup luksDump "$1" 2>/dev/null | sha256sum | cut -c1-32; }
kdev=${known%% *}; ksum=${known#* }
still() { [ -n "$known" ] && [ -b "$kdev" ] && [ "$(headsum "$kdev")" = "$ksum" ]; }
'''


# The machine's encrypted disks without its data disks. A data disk in LUKS opens with the machine's LUKS password too
# (unlock.data_disks), and what the scripts here and in unlock.py look for is the disk the system is on: the first disk a
# password opened was the one they changed or bound. The role keeps the data disks in a table (roles.mount_lines:
# NAME LUKS-UUID PLACE WAY a line).
DATA_TABLE = "/etc/kiwi-server/disks/table"
DATA_OPENER = "/usr/local/sbin/kiwi-data-disks"         # opens and mounts them at boot (roles.DATA_OPENER_SH)
SYSTEM_DISKS = r'''
luks_devs() {
    for x in $(blkid -c /dev/null -t TYPE=crypto_LUKS -o device); do
        u=$(blkid -c /dev/null -o value -s UUID "$x" 2>/dev/null)
        [ -n "$u" ] && grep -qs "^[^ ]* $u " %s && continue
        echo "$x"
    done
}
''' % DATA_TABLE


def opens_path(host):
    return _path(host.fleet, host.name, "opens")


def _mark(key):
    return hashlib.sha256(key.encode()).hexdigest()[:16]


def known_opens(host, key):
    """'DEVICE HEADERSUM' of the disk this key opened the last time it was asked, or ''."""
    if getattr(host, "fleet", None) is None:
        return ""
    parts = _read(opens_path(host)).split()
    return " ".join(parts[1:3]) if len(parts) == 3 and parts[0] == _mark(key) else ""


def keep_opens(host, key, said):
    """From a script's answer ('device DEV' or 'already DEV', then 'header SUM'): kept for the next time."""
    m = re.search(r"^(?:device|already|added) (\S+)\s*\nheader ([0-9a-f]{32})\s*$", said, re.M)
    if not m or getattr(host, "fleet", None) is None:
        return
    line = "%s %s %s" % (_mark(key), m.group(1), m.group(2))
    if _read(opens_path(host)) != line:
        util.guard_store_dir(os.path.dirname(opens_path(host)))
        util.write_bytes(opens_path(host), line.encode(), 0o600)


# stdin: the one-time key, the key to replace it with, the key last given (may be empty).
# stdout: swapped|already|current <device>, or none.
SWAP_SCRIPT = _PRELUDE + SYSTEM_DISKS + r'''
IFS= read -r once; IFS= read -r next; IFS= read -r current
printf %s "$once" > "$d/once"; printf %s "$next" > "$d/next"; printf %s "$current" > "$d/current"
opens() { cryptsetup open --test-passphrase --key-file="$2" "$1" >/dev/null 2>&1; }
# The one-time and the next key on every disk first. The password on record comes after them, and only on the disk the
# system runs from when that can be told: after a new installation there is no table of the data disks yet, and one of
# them opens with the password on record. Listed first, it was taken for the system disk, which then kept the one-time
# password of its install media while another one was shown (the review of #1003)
for dev in $(luks_devs); do
    if opens "$dev" "$d/once"; then
        if ! cryptsetup luksChangeKey --batch-mode --key-file="$d/once" "$dev" "$d/next"; then
            echo "$dev: the key could not be replaced" >&2; exit 3
        fi
        if ! opens "$dev" "$d/next" || opens "$dev" "$d/once"; then
            echo "$dev: the replaced key did not check out" >&2; exit 3
        fi
        echo "swapped $dev"; exit 0
    fi
    if opens "$dev" "$d/next"; then echo "already $dev"; exit 0; fi
done
[ -s "$d/current" ] || { echo none; exit 0; }
root=$(findmnt -nro SOURCE / 2>/dev/null | sed 's/\[.*//')
under=" $(lsblk -nrspo NAME "$root" 2>/dev/null | tr '\n' ' ') "
for dev in $(luks_devs); do
    case $under in *" /dev/"*) case $under in *" $dev "*) ;; *) continue ;; esac ;; esac
    if opens "$dev" "$d/current"; then echo "current $dev"; exit 0; fi
done
echo none
'''

# stdin: the disk's key, the device. Resumes by itself if an earlier run was cut off.
REENCRYPT_SCRIPT = _PRELUDE + r'''
IFS= read -r key; IFS= read -r dev
printf %s "$key" > "$d/key"
cryptsetup reencrypt --batch-mode --progress-frequency 30 --key-file="$d/key" "$dev"
'''                          # not `exec`: the shell has to live on to run the trap that removes the key


def _path(fleet, name, kind):
    return fleet.resolve_path("secrets/luks/%s.%s" % (name, kind))


def set_aside(fleet, name, day):
    """A machine leaves the fleet (`kiwi-server remove`): what is kept of its disk's keys goes to
    secrets/luks/removed/DAY/, not away. The disk is not wiped and still opens with that key; a
    machine added later under the same name makes its own. The names of the files moved."""
    d = fleet.resolve_path("secrets/luks")
    mine = sorted(f for f in (os.listdir(d) if os.path.isdir(d) else [])
                  if re.fullmatch(re.escape(name) + r"\.[a-z]+", f) and os.path.isfile(os.path.join(d, f)))
    if mine:
        aside = os.path.join(d, "removed", day)
        os.makedirs(aside, mode=0o700, exist_ok=True)
        for f in mine:
            _aside(os.path.join(d, f), os.path.join(aside, f))
    return mine


def _aside(path, to):
    """A file of LUKS passwords set aside: beside those that went there earlier the same day, never over them."""
    have, mine = _read(to).splitlines(), _read(path).splitlines()
    if have and to.rsplit(".", 1)[-1] in _KEYS:
        util.write_bytes(to, ("\n".join(have + [ln for ln in mine if ln not in have]) + "\n").encode(), 0o600)
        os.remove(path)
    else:
        os.replace(path, to)


_KEYS = ("before", "key", "renew", "next", "once")


def aside_keys(host, most=12):
    """LUKS passwords set aside under this machine's name, the newest first: a data disk that was not among its data disks
    when they went, or was the data disk of a machine of its name that was removed, still opens with one
    (unlock.open_data)."""
    if getattr(host, "fleet", None) is None:
        return []
    d, out = host.fleet.resolve_path("secrets/luks/removed"), []
    for day in sorted(os.listdir(d) if os.path.isdir(d) else [], reverse=True):
        for kind in _KEYS:
            out += [ln for ln in _read(os.path.join(d, day, "%s.%s" % (host.name, kind))).splitlines() if ln and ln not in out]
    return out[:most]


def _read(path):
    try:
        return util.read_bytes(path).decode().strip()
    except (FileNotFoundError, NotADirectoryError):
        return ""
    except OSError as e:
        raise KiwiError("%s cannot be read (%s)" % (path, e.strerror or e))


def _make(path, length):
    util.there(path)                    # a file that is there and empty: the disk may have the password it held
    util.guard_store_dir(os.path.dirname(path))
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    key = "".join(secrets.choice(ALPHABET) for _ in range(length))
    util.write_bytes(path, key.encode(), 0o600)
    return key


def uses_one_time_key(host):
    """Installed with a one-time key that the first apply replaces: an encrypted Debian install,
    or an encrypted board whose image kiwi-server built (armbian.encrypt with a builder)."""
    if host.target == "armbian":
        a = host.cfg.get("armbian") or {}
        return bool(a.get("encrypt") and a.get("builder")) and not a.get("passphrase")
    d = host.cfg["debian"]
    return host.target == "debian" and bool(d.get("encrypt") or d.get("partitioning") == "crypto") \
        and not d.get("passphrase")


def once_file(host):
    return _path(host.fleet, host.name, "once")


def install_key(host):
    """The key the installer formats the disk with: made on first use, the
    same until the machine's first apply replaces it."""
    path = once_file(host)
    key = _read(path)
    if not key:
        key = _make(path, ONCE_LENGTH)
        # stderr: `script` and --porcelain keep stdout for their payload
        print(":: made %s — %s's disk asks for this LUKS password at its first boot; the first apply replaces it"
              % (path, host.name), file=sys.stderr)
    return key


def current_key(host):
    """The key that opens the disk now, if there is one on record."""
    block = host.cfg.get("armbian" if host.target == "armbian" else "debian") or {}
    return _read(_path(host.fleet, host.name, "key")) or str(block.get("passphrase") or "")


def one_time_key(host):
    return _read(once_file(host))


def at_first_boot(host):
    """Installed with a one-time key and not yet applied: there is no key on record but that."""
    return uses_one_time_key(host) and bool(one_time_key(host)) and not _read(key_file(host))


def shown_key(host):
    """What a person types at the machine now: its LUKS password, and before its first apply the one-time one of its install."""
    return one_time_key(host) if at_first_boot(host) else current_key(host)


def key_file(host):
    return _path(host.fleet, host.name, "key")


def earlier_keys(host):
    """LUKS passwords this machine had before, which a data disk of it may still have: one that was not there when
    the password was replaced (renew). A line each; gone once every data disk took the present one."""
    if getattr(host, "fleet", None) is None:
        return []
    return [ln for ln in _read(_path(host.fleet, host.name, "before")).splitlines() if ln]


def keep_earlier(host, key):
    path = _path(host.fleet, host.name, "before")
    have = earlier_keys(host)
    if key and key not in have:
        util.guard_store_dir(os.path.dirname(path))
        util.write_bytes(path, ("\n".join(have + [key]) + "\n").encode(), 0o600)


def forget_earlier(host):
    """No data disk of it opens with an earlier LUKS password any more: they are tried no longer, and are set aside. (A disk
    that was taken out of its data disks while it was away was not looked at, and may have one: aside_keys.)"""
    path = _path(host.fleet, host.name, "before")
    if os.path.isfile(path):
        aside = host.fleet.resolve_path("secrets/luks/removed/" + time.strftime("%Y-%m-%d"))
        os.makedirs(aside, mode=0o700, exist_ok=True)
        _aside(path, os.path.join(aside, os.path.basename(path)))


def make_key(host):
    return _make(key_file(host), KEY_LENGTH)


def wants_reencrypt(host):
    setting = (host.cfg.get("armbian" if host.target == "armbian" else "debian") or {}).get("reencrypt")
    return host.role == "master" if setting is None else bool(setting)


# the encrypted disks of a machine by their ids: a new install has new ones
DISKS_SCRIPT = "blkid -c /dev/null -t TYPE=crypto_LUKS -o value -s UUID | sort | tr '\\n' ' '"


def _disks(tgt):
    try:
        return remote.run(tgt, DISKS_SCRIPT).decode(errors="replace").split()
    except (KiwiError, OSError):
        return []


def swap(host, tgt, keep=lambda: None):
    """At first contact, before the role's secrets reach the machine: the
    one-time key out, a generated one in. The new key is in the secret store's
    file here before the machine changes (`keep` writes it: the open store itself
    lies in RAM, and a power cut here took the only key of a disk that had it
    already, until 18 Dec 2026), and the one-time key stays until it has, so a
    run that is cut off can be repeated.

    A one-time key made for a later install waits while the machine runs on its old disk. That
    disk is asked once whether the key opens it (three tries of a key, seconds each by design);
    the answer is kept with the disks' ids (secrets/luks/<host>.seen), and an apply asks again
    only when the machine has other disks (it was installed anew) or another one-time key."""
    if not uses_one_time_key(host):
        return
    once = _read(once_file(host))
    if not once:
        return
    next_path, key_path = _path(host.fleet, host.name, "next"), _path(host.fleet, host.name, "key")
    seen_path, mark = _path(host.fleet, host.name, "seen"), hashlib.sha256(once.encode()).hexdigest()[:16]
    disks = None
    if _read(seen_path).startswith(mark + " "):
        disks = _disks(tgt)
        if disks and _read(seen_path) == "%s %s" % (mark, " ".join(disks)):
            return                  # asked before: these disks are not the ones this key is for
    new = _read(next_path) or _make(next_path, KEY_LENGTH)
    keep()
    out = remote.run(tgt, SWAP_SCRIPT, ("%s\n%s\n%s\n" % (once, new, _read(key_path))).encode())
    words = out.decode(errors="replace").split()
    state = words[0] if words else "none"
    if state == "current":          # a render made a key for a later install: this disk is not it
        os.remove(next_path)
        disks = _disks(tgt) if disks is None else disks
        if disks:
            util.write_bytes(seen_path, ("%s %s" % (mark, " ".join(disks))).encode(), 0o600)
        return
    if os.path.isfile(seen_path):
        os.remove(seen_path)
    if state not in ("swapped", "already"):
        raise KiwiError("no disk on the machine opens with %s or the LUKS password on record — installed from older install media? "
                        "Build new install media, or remove that file if the LUKS password was changed by hand" % once_file(host))
    from . import unlock
    if unlock.data_rows(host):          # a data disk of the installation before still has that one's password: it opens it,
        keep_earlier(host, _read(key_path))     # and unlock.data_disks puts the new one in its place
    if wants_reencrypt(host):
        util.say("%s: giving the disk a new volume key, this takes some minutes" % host.name)
        remote.run(tgt, REENCRYPT_SCRIPT, ("%s\n%s\n" % (new, words[1])).encode())
    util.settle(next_path, key_path)
    os.remove(once_file(host))
    keep()
    util.say("%s: the one-time LUKS password is replaced; the machine asks for the LUKS password in %s at every boot until it has a Clevis binding"
             % (host.name, key_path))


def renew(host, tgt, keep=lambda: None, anew=False):
    """A new LUKS password for a machine that has one on record: somebody was told the old one, typed it on site, or left.
    The new one goes into the secret store first (`keep` writes it to the disk here), then into the disk in place of the old
    one, and is tried there; only then it is the one on record. A run that is cut off goes on where it was, with the same
    new one. The Tang servers' bindings are key slots of their own and stay. Its data disks in LUKS have the same password
    and take the new one with it (unlock.data_disks); one that is not there keeps the old one, which stays on record for
    it (earlier_keys), and this says so.

    `anew` (an offboarding, for a machine that had a new one waiting when it began): whoever read the network's data until
    then knows the one that waits, or put it there. The disk may have it already, so that run is finished first, and then
    another new one follows."""
    from . import unlock
    key = current_key(host)
    if not key:
        raise KiwiError("%s has no LUKS password on record: nothing to replace" % host.name)
    if at_first_boot(host):
        raise KiwiError("%s still has the one-time LUKS password of its install: its first apply replaces it" % host.name)
    renew_path = _path(host.fleet, host.name, "renew")
    data = bool(unlock.data_rows(host))

    def put(key, new):
        keep()
        words = remote.run(tgt, SWAP_SCRIPT, ("%s\n%s\n\n" % (key, new)).encode()).decode(errors="replace").split()
        if not words or words[0] not in ("swapped", "already"):
            os.remove(renew_path)
            raise KiwiError("%s: no disk there opens with the LUKS password on record, so it stays as it is. Was it changed by hand?" % host.name)
        # the one it had stays on record beside the new one until each of its data disks took the new one too (one that is
        # not plugged in takes it at the apply after it is back): kept before the new one counts, so no run that is cut
        # off forgets it
        if data:
            keep_earlier(host, key)
        util.settle(renew_path, key_file(host))
        if os.path.isfile(opens_path(host)):
            os.remove(opens_path(host))
        keep()
    new = _read(renew_path)
    if new and anew:
        put(key, new)
        key, new = new, ""
    put(key, new or _make(renew_path, KEY_LENGTH))
    left = []
    if data:
        got = unlock.data_disks(host, tgt, password_only=True)
        keep()
        left = sorted(at for at, words in got.items() if words not in unlock.DATA_FINE)
    util.say("%s has a new LUKS password; the old one opens its disk no longer" % host.name)
    if left:
        raise util.NamedError("data-disk-old-password", "%s: its data disk at %s still opens with the old LUKS password: it takes "
                              "the new one at the next apply that finds it there" % (host.name, ", ".join(left)))
