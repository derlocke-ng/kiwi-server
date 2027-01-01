"""The disk's one-time key.

An encrypted Debian install without a supplied password and an encrypted
board image from the builder use a one-time password (secrets/luks/<host>.once).
When apply replaces it (secrets/luks/<host>.key), it can also ask for a new
volume key, by default on a master. A password change alone leaves the old
volume key usable with a copy of the original header and password.

Keys reach the machine on stdin, into a directory on tmpfs, never on a command
line. Design: docs/design/control-plane.md, Secrets.
"""
import hashlib
import os
import re
import sys
import time

from . import targets as systems
from .targets.coreos import disk as _coreos_disk
from . import atrest, remote, util
from .util import KiwiError

# Keep the payload at 16 MiB after the two metadata copies and the keyslots.
# Only for luksFormat. Reencryption rotates the volume key on an existing, live filesystem.
FORMAT_OPTIONS = "--luks2-metadata-size 64k --luks2-keyslots-size 16646144"

# One metadata area includes the 4 KiB binary header. Only this machine's own
# system disk can say how much space it has, including on the first apply.
METADATA_SIZE = r'''metadata_size() {
    awk '$1 == "Metadata" && $2 == "area:" && $3 ~ /^[0-9]+$/ && $4 == "[bytes]" {print $3; exit}'
}
'''
SYSTEM_METADATA = atrest.OWN_DISKS + METADATA_SIZE + r'''
own_disk
LC_ALL=C cryptsetup luksDump "$dev" 2>/dev/null </dev/null | metadata_size
'''


# LUKS2 has 32 keyslot and 32 token numbers, irrespective of the area size.
# Each binding takes a keyslot. Self-unlock needs a second token for its marker.
SLOTS = r'''enough_slots() {
    awk -v need="$1" '/^Keyslots:/ {k=1} /^Tokens:/ {k=0;t=1} /^Digests:/ {t=0}
        /^  [0-9]+:/ {keys+=k; tokens+=t} END {exit (keys>=32 || tokens+need>32)}'
}
'''

# A Clevis sss token stores the encrypted key, including every nested Tang
# advertisement. Measure a dummy key with the same encoding (40 random bytes
# become 54 base64url characters). No disk key goes to the sizing command.
# The compact JWE grows by 64 bytes as JSON. Reserve another 384 for the
# token wrapper, pbkdf2 keyslot, digest reference, separators and trailing NUL.
# Read the active metadata through cryptsetup, including unrelated tokens.
TANG_ROOM = METADATA_SIZE + SLOTS + r'''
tang_fits() (
    export LC_ALL=C
    head=$(cryptsetup luksDump "$1" </dev/null 2>/dev/null) || exit 1
    # LUKS1 has no JSON token area. Clevis uses LUKSMeta there.
    printf '%s\n' "$head" | grep -Eq '^Version:[[:space:]]+1[[:space:]]*$' && exit 0
    area=$(printf '%s\n' "$head" | metadata_size)
    [ "${area:-0}" -ge 8192 ] || exit 1
    json=$(cryptsetup luksDump --dump-json-metadata "$1" </dev/null 2>/dev/null) || exit 1
    case $json in *'"keyslots"'*'"tokens"'*|*'"tokens"'*'"keyslots"'*) ;; *) exit 1 ;; esac
    used=$(printf '%s' "$json" | sed 's/^ *//' | tr -d '\n' | wc -c)
    [ "$used" -gt 0 ] || exit 1
    [ -n "${3:-}" ] || printf '%s\n' "$head" | enough_slots 1 || exit 4       # ($3: the bytes of one binding that goes first)
    sample=$(printf '%054d' 0 | clevis encrypt sss "$2" -y 2>/dev/null) && [ -n "$sample" ] || exit 1
    [ $((area - 4096 - used + ${3:-0})) -ge $((${#sample} + 448)) ] || exit 4
)
# Print a slot only if exactly one new sss binding appeared. An ambiguous
# result is never proof and never permission to remove either slot.
new_sss_slot() {
    local listed
    listed=$(clevis luks list -d "$1" </dev/null 2>/dev/null) || return 0
    printf '%s\n' "$listed" | awk -v old=" $2 " '
        /^[0-9]+: sss / {s=$1; sub(":", "", s); if (!index(old, " " s " ")) {fresh=s; n++}}
        END {if (n==1) print fresh}'
}
'''
REQUIRED_OPEN = r'''# Clevis gives a slot's key and does not say which part of its policy did. With an emergency key a disk opens with all the Tang servers it
# requires, or with that key on any one of them (unlock.tree_of). So the required part is asked alone: its share comes out of the token
# only when enough of them answer. It is the part that needs more than one server: with one required there is no emergency key (tree_of),
# and the slot's key is the proof. A policy without that choice has nothing to ask; one that cannot be read is no proof.
slot_token() { bash -c '. clevis-luks-common-functions && clevis_luks_read_slot "$1" "$2"' - "$1" "$2" </dev/null 2>/dev/null; }       # DEVICE SLOT
required_part() (       # TOKEN, as slot_token gives it or `clevis encrypt`
    said() { h=${1%%.*}; case $((${#h} % 4)) in 2) h=$h== ;; 3) h=$h= ;; esac; printf %s "$h" | tr -- '-_' '+/' | base64 -d 2>/dev/null; }
    need() { printf %s "$1" | sed -n 's/.*"t"[[:space:]]*:[[:space:]]*\([0-9][0-9]*\).*/\1/p'; }
    head=$(said "$1") || exit 1; case $head in *'"clevis"'*'"pin"'*'}') ;; *) exit 1 ;; esac      # (whole: cut short it proves nothing)
    case $head in *'"sss"'*) ;; *) exit 0 ;; esac
    [ -n "$(need "$head")" ] || exit 1
    [ "$(need "$head")" = 1 ] || exit 0
    parts=$(printf %s "$head" | sed -n 's/.*"jwe"[[:space:]]*:[[:space:]]*\[\([^]]*\)\].*/\1/p' | tr -d '" ' | tr ',' ' ')
    [ -n "$parts" ] || exit 1
    asked=
    for part in $parts; do
        head=$(said "$part") || exit 1; case $head in *'"clevis"'*'"pin"'*'}') ;; *) exit 1 ;; esac
        case $head in *'"sss"'*) ;; *) continue ;; esac
        [ -n "$(need "$head")" ] || exit 1
        [ "$(need "$head")" -gt 1 ] || continue
        asked=1
        printf %s "$part" | timeout "${2:-40}" clevis decrypt >/dev/null 2>&1 && exit 0
    done
    [ -z "$asked" ]
)
required_open() { local token; token=$(slot_token "$1" "$2") || return 2; required_part "$token"; }        # DEVICE SLOT. Status 2 means the token could not be read.
'''
TANG_ROOM += REQUIRED_OPEN + r'''# A token's sum, by its public part: another one after every binding, whoever made it (unlock.bound_note reads the same off the disk)
token_sum() { local jwe; jwe=$(slot_token "$1" "$2") && [ -n "$jwe" ] && printf %s "${jwe%%.*}" | sha256sum | cut -c1-32; }       # DEVICE SLOT
# Do the Tang servers of a policy give what is sealed with it now, all that it requires? Asked before a binding is made with it: one that is away
# costs no write to the LUKS header, at however many tries. POLICY
tang_answers() {
    local token
    token=$(printf x | clevis encrypt sss "$1" -y 2>/dev/null) && [ -n "$token" ] \
        && printf %s "$token" | timeout "${2:-40}" clevis decrypt >/dev/null 2>&1 && required_part "$token" "${2:-40}"
}
luks1() { [ "$(LC_ALL=C cryptsetup luksDump "$1" 2>/dev/null </dev/null | sed -n 's/^Version:[[:space:]]*//p')" = 1 ]; }         # DEVICE
no_room="The new binding does not fit the LUKS header."
unknown_room="The space needed in the LUKS header could not be checked."
'''


def metadata_bytes(size):
    # The sizes cryptsetup accepts, in bytes. An old report or a failed probe gives no extra routes.
    return int(size) if str(size) in ("16384", "32768", "65536", "131072", "262144", "524288", "1048576", "2097152", "4194304") else 0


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
still() { [ -n "$known" ] && [ "$kdev" = "$dev" ] && [ "$(headsum "$kdev")" = "$ksum" ]; }
'''


# On the machine: its data disks, as its role has set them up (roles.mount_lines: NAME LUKS-UUID PLACE WAY a line), and what
# opens and mounts them at boot (roles.DATA_OPENER_SH). They open with the machine's LUKS password too (unlock.data_disks);
# the scripts here and in unlock.py are about the disk its system is on, and find that one alone (atrest.OWN_DISKS).
DATA_TABLE = "/etc/kiwi-server/disks/table"
DATA_OPENER = "/usr/local/sbin/kiwi-data-disks"
# Which disk each of them was at the last apply (NAME LUKS-UUID ID a line), and no line for one that says nothing of itself. A copy of a
# disk has its LUKS UUID and not its ID: an erase leaves it (wipe.LOOK). An ID is a sum of what the disk says of itself, its WWN, else its
# serial number, with the partition's id and the name of a logical volume: a copy can be beside it on the same disk. Several disks (RAID,
# multipath): one each, and one in common is enough. `disk_id` says nothing for a disk without a number, and fails when it could not be asked
DATA_DEVICES = "/etc/kiwi-server/disks/devices"
DISK_ID = r"""disk_id() {
    rows_=$(lsblk -n -s -P -o NAME,TYPE,SERIAL,WWN,PARTUUID "$1" 2>/dev/null) || return 1
    # (from the device down to its disks: a partition belongs to the disk in the next row, one of a RAID to all of them)
    rows_=$(printf '%s\n' "$rows_" | awk -F'"' '$4 == "disk" || $4 == "loop" { n = 1; w = $8 != "" ? "wwn " $8 : $6 != "" ? "serial " $6 : ""; if (w != "") print w "|" p "|" o; p = ""; next }
        !n && p != "" { o = o " " p } { p = $4 == "part" ? $10 : "" } !n && !l && $4 == "lvm" { l = 1; o = o " " $2 } END { exit !n }') || return 1
    [ -n "$rows_" ] || return 0
    rows_=$(printf '%s\n' "$rows_" | sort -u | while IFS= read -r x_; do printf '%s' "$x_" | sha256sum | cut -c1-24; done | paste -sd, -)
    case $rows_ in ''|*[!0-9a-f,]*) return 1 ;; esac
    echo "$rows_"
}
same_disk() { for x_ in $(echo "$1" | tr , ' '); do case ",$2," in *",$x_,"*) return 0 ;; esac; done; return 1; }"""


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


# stdin: the one-time key (empty: only check), the key to replace it with, the key last given (may be empty).
# stdout: swapped|already|current <device>, or none; several <device>...: its system is on more than one (atrest.OWN_DISKS).
SWAP_SCRIPT = _PRELUDE + atrest.OWN_DISKS + r'''
IFS= read -r once; IFS= read -r next; IFS= read -r current
printf %s "$once" > "$d/once"; printf %s "$next" > "$d/next"; printf %s "$current" > "$d/current"
opens() { cryptsetup open --test-passphrase --key-file="$2" "$1" >/dev/null 2>&1; }
own_disk
if [ -s "$d/once" ] && opens "$dev" "$d/once"; then
    if ! cryptsetup luksChangeKey --batch-mode --key-file="$d/once" "$dev" "$d/next"; then
        echo "$dev: the key could not be replaced" >&2; exit 3
    fi
    if ! opens "$dev" "$d/next" || opens "$dev" "$d/once"; then
        echo "$dev: the replaced key did not check out" >&2; exit 3
    fi
    echo "swapped $dev"; exit 0
fi
if opens "$dev" "$d/next"; then echo "already $dev"; exit 0; fi
if [ -s "$d/current" ] && opens "$dev" "$d/current"; then echo "current $dev"; exit 0; fi
echo none
'''

# stdin: the disk's key, the device. A unit of the machine does it, so a connection that breaks or a killed apply does not end it: cryptsetup
# cannot go on with a disk that is open after its process died ("still in use", cryptsetup 2.8.8; the lab, 29 Dec 2026), only after a
# restart. The next run waits for the one that runs, and takes its result when it was over before.
REENCRYPT_SCRIPT = r'''
set -u
umask 077
IFS= read -r key; IFS= read -r dev
unit=kiwi-reencrypt done=/run/kiwi-reencrypt.done
if ! systemctl is-active --quiet $unit && [ "$(cat $done 2>/dev/null)" != "$dev" ]; then
    d=$(mktemp -d /run/kiwi-luks.XXXXXX) || exit 1
    printf %s "$key" > "$d/key"
    systemctl reset-failed $unit 2>/dev/null
    systemd-run --quiet --unit=$unit sh -c 'cryptsetup reencrypt --batch-mode --progress-frequency 30 --key-file="$1/key" "$2"; rc=$?
        rm -rf "$1"; [ $rc = 0 ] && echo "$2" > "$3"; exit $rc' sh "$d" "$dev" $done || { rm -rf "$d"; exit 1; }
fi
while systemctl is-active --quiet $unit; do sleep 2; echo .; done
if [ "$(cat $done 2>/dev/null)" = "$dev" ]; then rm -f $done; exit 0; fi
echo "$dev: its new volume key is not done: $(journalctl _SYSTEMD_UNIT=$unit.service -n 1 -o cat 2>/dev/null)" >&2
exit 3
'''


BOOT_KEY = _coreos_disk.BOOT_KEY
FORGET_BOOT_KEY = _PRELUDE + atrest.OWN_DISKS + _coreos_disk.FORGET_BOOT_KEY


def forget_boot_key(host, tgt):
    said = remote.run(tgt, FORGET_BOOT_KEY.replace("@PAUSE@", "10"))
    if said.split()[-1:] != [b"clean"]:
        raise KiwiError("%s: what its install left behind is still there. Apply it again." % host.name)


def _path(fleet, name, kind):
    return fleet.resolve_path("secrets/luks/%s.%s" % (name, kind))


def set_aside(fleet, name):
    """A machine leaves the fleet (`kiwi-server remove`): what is kept of its disk's keys goes to
    secrets/luks/removed/NAME/, not away. The disk is not wiped and still opens with that key; a
    machine added later under the same name makes its own. The names of the files moved."""
    d = fleet.resolve_path("secrets/luks")
    mine = sorted(f for f in (os.listdir(d) if os.path.isdir(d) else [])
                  if re.fullmatch(re.escape(name) + r"\.[a-z]+", f) and os.path.isfile(os.path.join(d, f)))
    return [_aside(os.path.join(d, f), name) for f in mine]


def _aside(path, name):
    """Keep the original file, even when two moves have the same time. The newest passwords are tried first."""
    folder = os.path.join(os.path.dirname(path), "removed", name)
    util.make_folder(folder)
    util._sync_parent(folder)
    util._sync_parent(os.path.dirname(folder))
    last = max((int(f[:20]) for f in os.listdir(folder) if re.match(r"[0-9]{20}\.", f)), default=0)
    at = max(time.time_ns(), last + 1)
    while True:
        kept = "%020d.%s" % (at, os.path.basename(path))
        to = os.path.join(folder, kept)
        try:
            moved = util._rename_new(path, to)
            if not moved:
                os.link(path, to)
            util._sync_parent(to)
            if not moved:
                os.remove(path)
            return kept
        except FileExistsError:
            at += 1


_KEYS = ("before", "key", "renew", "next", "once", "install")


def aside_keys(host, most=None):
    """LUKS passwords set aside under this machine's name, the newest first: a data disk that was not among its data disks
    when they went, or was the data disk of a machine of its name that was removed, still opens with one
    (unlock.open_data)."""
    if getattr(host, "fleet", None) is None:
        return []
    top, out = host.fleet.resolve_path("secrets/luks/removed"), []
    d = os.path.join(top, host.name)
    keys = tuple(".%s.%s" % (host.name, kind) for kind in _KEYS)
    mine = [os.path.join(d, f) for f in sorted(os.listdir(d) if os.path.isdir(d) else [], reverse=True) if f.endswith(keys)]
    # (set aside before 2.450.0: a folder a day)
    days = [x for x in sorted(os.listdir(top) if os.path.isdir(top) else [], reverse=True) if re.fullmatch(r"\d{4}-\d\d-\d\d", x)]
    for f in mine + [os.path.join(top, day, "%s.%s" % (host.name, kind)) for day in days for kind in _KEYS]:
        out += [ln for ln in reversed(_read(f).splitlines()) if ln and ln not in out]
    return out[:most]


def drop(fleet, name):
    """The disk of a machine that left has no key slot any more (wipe.py): what is kept of its keys opens nothing, except an
    old copy of that disk. It goes."""
    d = fleet.resolve_path("secrets/luks")
    for f in (os.listdir(d) if os.path.isdir(d) else []):
        if re.fullmatch(re.escape(name) + r"\.[a-z]+", f) and os.path.isfile(os.path.join(d, f)):
            os.remove(os.path.join(d, f))


def _read(path):
    try:
        return util.read_bytes(path).decode().rstrip("\r\n")       # spaces can be part of a password from the fleet file
    except (FileNotFoundError, NotADirectoryError):
        return ""
    except OSError as e:
        raise KiwiError("%s cannot be read (%s)" % (path, e.strerror or e))


def _make(path, chosen=""):
    """A LUKS password into its file: the one a person chose, else a generated one."""
    util.there(path)                    # a file that is there and empty: the disk may have the password it held
    util.make_folder(os.path.dirname(path))
    key = chosen or util.typed_password()
    util.write_bytes(path, key.encode(), 0o600)
    return key


def opens_itself_once(host):
    """CoreOS at a provider whose servers have no TPM and no drive (reinstall.py): its install media carry a one-time LUKS password, and
    until the first apply its disk opens with it from the boot partition. uCore restarts twice before that apply."""
    return systems.get(host.target).disk.opens_itself_once(host)


def _installed_once(host):
    """Has its installed system such a one-time password? By the record of its install, whatever its settings say since; without one
    (it was installed by hand, or not yet), by its settings."""
    from . import reinstall
    rec = reinstall.peek(host)
    return rec["once"] if rec else opens_itself_once(host)


def uses_one_time_key(host):
    """Installed with a one-time key that the first apply replaces: an encrypted Debian install,
    an encrypted board whose image kiwi-server built (armbian.encrypt with a builder), or CoreOS at some providers."""
    return _installed_once(host) or systems.get(host.target).one_time_password(host.cfg)


def _block(host):
    """The settings with its `reencrypt`: its own system's, else debian's (the others have none)."""
    s = systems.get(host.target)
    return host.cfg.get(s.BLOCK if s.PASSPHRASE else systems.LEGACY_REENCRYPT_BLOCK) or {}


def _set_key(host):
    """The LUKS password in its settings, "" on a system that takes none there: debian.passphrase, set for every machine, is Debian's."""
    return str(_block(host).get("passphrase") or "") if systems.get(host.target).PASSPHRASE else ""


def once_file(host):
    return _path(host.fleet, host.name, "once")


def supplied_key(host):
    """The password put on a Debian installer, even if the setting has changed since."""
    return _read(_path(host.fleet, host.name, "install")) if systems.get(host.target).PASSWORD_ON_MEDIA and atrest.written(host) else ""


def on_media(host):
    """(one-time password, the one set in the settings): what the newest install media have, one of the two. Apply and Unlock go by this."""
    once = one_time_key(host) if uses_one_time_key(host) else ""
    supplied = "" if once else supplied_key(host)
    if not once and not supplied and systems.get(host.target).PASSWORD_ON_MEDIA and atrest.written(host):
        once = one_time_key(host)      # a password set after the install media were made is not on them
    return once, supplied


def install_boot_file(host):
    return _path(host.fleet, host.name, "boot")


def _forget_install_boot(host):
    # A Boot SSH key accepted for one installation cannot vouch for the next one.
    if os.path.isfile(install_boot_file(host)):
        os.remove(install_boot_file(host))


def install_key(host):
    """The installer may still be on the shelf when the old disk next answers. Keep its password separately."""
    with _lock(host):
        if systems.get(host.target).PASSWORD_ON_MEDIA and _set_key(host):
            key = _set_key(host)
            path = _path(host.fleet, host.name, "install")
            previous = _read(path)
            if previous != key:
                keep_earlier(host, previous)        # someone may have used the previous installer already
                _forget_install_boot(host)
                _make(path, key)
            return key
        return _one_time(host)


def _one_time(host):
    # Media with a password from the settings came before these. A disk may have it, no new one will.
    before = _path(host.fleet, host.name, "install")
    if _read(before):
        keep_earlier(host, _read(before))
        _forget_install_boot(host)
        os.remove(before)
    path = once_file(host)
    key = _read(path)
    if not key:
        _forget_install_boot(host)
        key = _make(path)
        # stderr: `script` and --porcelain keep stdout for their payload
        print((":: made %s — %s's disk opens with this LUKS password; the first apply replaces it" if opens_itself_once(host) else
               ":: made %s — %s's disk asks for this LUKS password at its first boot; the first apply replaces it")
              % (path, host.name), file=sys.stderr)
    return key


def current_key(host):
    """Making install media says nothing about the disk that is in the machine."""
    return _read(key_file(host)) or _set_key(host)


def one_time_key(host):
    return _read(once_file(host))


def at_first_boot(host):
    """Installed with a one-time key and not yet applied: there is no key on record but that."""
    if systems.get(host.target).PASSWORD_ON_MEDIA:
        return _unasked(host, on_media(host)[0])
    return uses_one_time_key(host) and bool(one_time_key(host)) and not current_key(host)


def _met(host):
    """Was this machine ever set up? Then its SSH host key is on record for one of its addresses."""
    from . import remote
    path = host.fleet.resolve_path("secrets/known_hosts")
    if not os.path.isfile(path):
        return False
    port = remote.ssh_port(host)
    names = {n for a in remote.addresses(host) for n in (a, "[%s]:%d" % (a, port))}
    return any(names & set(line.split(None, 1)[0].split(",")) for line in util.read_text(path).splitlines() if line.strip())


def unasked(host):
    """A board that was never set up, with an image from a builder and armbian.passphrase: until its first apply it opens with the
    one-time password, not with that one. (A board that runs on its old card has been met: it keeps its own while an image waits.)"""
    return _unasked(host, one_time_key(host) if uses_one_time_key(host) else "")


def _unasked(host, key):
    # Media made for later say nothing about the disk in a machine we already met.
    return bool(key) and not _read(key_file(host)) and not _met(host) \
        and not _read(_path(host.fleet, host.name, "seen")).startswith(_mark(key) + " ")


def shown_key(host):
    """What a person types at the machine now. A setting changed after making the installer is not on it."""
    if systems.get(host.target).PASSWORD_ON_MEDIA:
        once, supplied = on_media(host)
        return (once or supplied) if _unasked(host, once or supplied) else current_key(host) or once or supplied
    return one_time_key(host) if at_first_boot(host) or unasked(host) else current_key(host)


TRY_DAYS = 30       # a machine's LUKS password is tried this often, and after each change
REJECTED = "The saved LUKS password did not unlock the disk."
ADVICE = "Do not restart it before you have another way to unlock its disk."


def disk_tag(key, password):
    """Use the desktop's sum, keyed for this machine. The shared state must
    not contain a password verifier for a password a person chose."""
    import hmac
    from . import clientagent
    return hmac.new(key.encode(), ("disk-check\n" + clientagent.disk_sum(password)).encode(), hashlib.sha256).hexdigest()


def tried(host, state):
    """The last check of the password still shown for this machine, without its tag."""
    from . import machineagent, unlock
    records = state.get("luks_tried")
    last = records.get(host.name) if isinstance(records, dict) else None
    if not isinstance(last, dict) or last.get("result") not in ("yes", "no", "unknown") or not host.fleet.has_seed():
        return
    try:
        if unlock._way(host) in ("not encrypted", "in RAM") or pending_key(host):
            return
        password = shown_key(host)
        if password and last.get("tag") == disk_tag(machineagent.key(host.fleet, host), password):
            at, checked = last.get("at"), last.get("checked")
            if type(at) is int and 0 < at < 10**11:
                return dict(at=at, result=last["result"], rejected=last.get("rejected") is True,
                            checked=checked if type(checked) is int and 0 < checked <= at else None)
    except (KiwiError, OSError, ValueError):
        return None


def tried_line(name, check):
    lines = []
    if check["checked"]:
        lines.append("The disk on %s %s the saved LUKS password on %s." % (
            name, "rejected" if check["rejected"] else "accepted", util.at(check["checked"], "%d %b %Y")))
    if check["result"] == "unknown":
        lines.append("The agent could not check the password on %s." % util.at(check["at"], "%d %b %Y"))
    return " ".join(lines)


def pending_key(host):
    """The new LUKS password of a change that was cut off, or "": the disk has it already, or still the one of shown_key. The next
    apply finds out."""
    shown = shown_key(host)
    return next((k for k in (_read(_path(host.fleet, host.name, kind)) for kind in ("next", "renew")) if k and k != shown), "") if shown else ""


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
        _aside(path, host.name)


def data_ids(host):
    """The LUKS UUIDs of the data disks that this machine's LUKS password opened when an apply looked (NAME.data). A disk that
    was taken out of its settings, or lies in a drawer, is among them until it is erased here: while there is one, no LUKS
    password of the machine is given up."""
    if getattr(host, "fleet", None) is None:
        return []
    return [ln for ln in _read(_path(host.fleet, host.name, "data")).splitlines() if ln]


def note_data(host, uuids, gone=()):
    """Its LUKS password opens these data disks now; those in `gone` were erased."""
    have, path = data_ids(host), _path(host.fleet, host.name, "data")
    now = [u for u in have + [u for u in dict.fromkeys(uuids) if u not in have] if u not in gone]
    if now == have:
        return
    if now:
        util.make_folder(os.path.dirname(path))
        util.write_bytes(path, ("\n".join(now) + "\n").encode(), 0o600)
    else:
        os.remove(path)


def make_key(host):
    """The LUKS password on record, made: the one a person chose for it (choose), else a generated one."""
    return _make(key_file(host), chosen(host))


OWN_LENGTH = 12         # of a password a person chose, at least: as the network password (control.MIN_PASSWORD)


def own_problem(password):
    """Why a LUKS password a person typed cannot be one, or "". It is typed at a boot screen and sent by Unlock disk: one
    line, of characters every console has."""
    if len(password) < OWN_LENGTH:
        return "a LUKS password needs %d characters at least" % OWN_LENGTH
    return untypable(password)


def untypable(password):
    """Why a boot screen, or Unlock disk, cannot give a disk this password, or ""."""
    if len(password) > 512:                             # (cryptsetup reads that much from a terminal)
        return "a LUKS password has 512 characters at most"
    if password != password.strip(" "):                  # (nobody sees one there: never cut off without a word)
        return "a LUKS password has no space at its start or end"
    if not re.fullmatch(r"[ -~]+", password):
        return "a LUKS password has letters without accents, digits, spaces and the usual symbols: a boot screen cannot type others"
    return ""


def own_file(host):
    return _path(host.fleet, host.name, "own")


def chosen(host):
    """The LUKS password a person chose for this machine, while its disk does not have it yet; else ""."""
    return _read(own_file(host))


def has(host, password):
    """Is this the LUKS password the machine's disk has already? Not said while one waits from a run that was cut off: the
    disk may have that one."""
    return bool(password) and password == current_key(host) and not _read(_path(host.fleet, host.name, "renew"))


def refuse_same(host, password):
    """Somebody typed the one its disk has, unsure whether it did: nothing is to do, and a run would generate another."""
    if has(host, password):
        raise util.NamedError("luks-password-same", "%s has this LUKS password already" % host.name)


def choose(host, password):
    """The LUKS password a person wants for a machine's disk (the owner, 23 Dec 2026: "if we set one, it uses them. If it's
    empty, it generates one"): kept in the secret store until the disk has it, which the next renew, or its first apply,
    gives it. "": none is wanted any more, the next one is generated. The one the disk has already: none waits any longer,
    and who asked says so (refuse_same) in place of a run."""
    password = password or ""
    why = own_problem(password) if password else ""
    if why:
        raise util.NamedError("luks-password", why)
    if password and not has(host, password):
        _make(own_file(host), password)
    elif os.path.isfile(own_file(host)):
        os.remove(own_file(host))


def _set_in_the_settings(host, new):
    """Debian or a board whose image a builder made: the disk just took `new` in place of the one-time password, and
    the one that is set goes in after it, as one a person chose (the owner, 28 Dec 2026: who set it relies on it). In two steps:
    the installed card may have that very password while the image waits, and the first step tells the two cards apart. One typed
    since (LUKS password… in the menu) is the newer word."""
    typed = str((host.cfg.get(systems.get(host.target).BLOCK) or {}).get("passphrase") or "")
    if not typed or typed == new or chosen(host):
        return
    why = untypable(typed)
    if why:
        util.warn("%s: %s.passphrase is not used, its disk keeps a generated LUKS password: %s" % (host.name, systems.get(host.target).BLOCK, why))
        return
    _make(own_file(host), typed)


def _chosen_is_on(host):
    """The disk has the one on record: is that the chosen one, it does not wait any longer."""
    if chosen(host) and chosen(host) == _read(key_file(host)):
        os.remove(own_file(host))


def wants_reencrypt(host):
    if _installed_once(host):           # its one-time password lay on the boot partition of a rented server
        return True
    setting = _block(host).get("reencrypt")
    return host.role == "master" if setting is None else bool(setting)


# the encrypted disks of a machine's system by their ids: a new install has new ones
DISKS_SCRIPT = atrest.OWN_DISKS + "for d in $(own_disks); do blkid -c /dev/null -o value -s UUID \"$d\"; done | sort | tr '\\n' ' '"


def several(host, said):
    """A script found the machine's system on more than one encrypted disk ("several DEV DEV"): KiwiError, nothing was changed."""
    words = str(said).split()
    if words[:1] == ["several"]:
        raise KiwiError("%s: its system is on more than one encrypted disk (%s). kiwi-server cannot tell which one to change, so "
                        "none was changed" % (host.name, ", ".join(words[1:])))


def _disks(tgt):
    try:
        return remote.run(tgt, DISKS_SCRIPT).decode(errors="replace").split()
    except (KiwiError, OSError):
        return []


def _lock(host):
    return util.dir_lock(host.fleet.resolve_path("secrets/luks.d/" + host.name))


def swap(host, tgt, keep=lambda: None):
    # Two applies that both read an absent .next can leave the disk with one password and the store with the other.
    with _lock(host):
        return _swap(host, tgt, keep)


def _taken_out(host, tgt):
    """The install gave its disk a one-time password that is not here any more: an apply took it out and was cut off later, or the file
    is lost. Then no secret goes to that disk."""
    waits, current = _path(host.fleet, host.name, "next"), current_key(host)
    out = remote.run(tgt, SWAP_SCRIPT, ("\n%s\n%s\n" % (_read(waits), current)).encode()) if current or _read(waits) else b""
    if out.split()[:1] == [b"already"]:
        util.settle(waits, key_file(host))
    elif out.split()[:1] != [b"current"]:
        raise KiwiError("%s: the one-time LUKS password of its install is gone (%s), and its disk opens with no other one on record. "
                        "Install it again." % (host.name, once_file(host)))


def _swap(host, tgt, keep):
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
    def then():             # one that a person chose since, for a disk that has another: it goes in now
        if chosen(host) and current_key(host):
            try:
                renew(host, tgt, keep)
            except KiwiError as e:      # the machine's own set-up goes on; the chosen one goes on waiting
                util.warn(str(e) if util.named(e, "data-disk-old-password") else    # (its system disk has it)
                          "%s: the LUKS password chosen for it waits: %s" % (host.name, e))
    once, supplied = on_media(host)
    from . import reinstall
    if reinstall.peek(host).get("once") and not once:
        _taken_out(host, tgt)
        keep()
        return then()
    if not once and not supplied:
        return then()
    # with a password in its settings nobody knows for sure which one its disk has: said, and the apply goes on
    lenient = bool(supplied or _set_key(host))
    next_path, key_path = _path(host.fleet, host.name, "install" if supplied else "next"), key_file(host)
    seen_path, mark = _path(host.fleet, host.name, "seen"), _mark(once)
    disks = None
    if once and _read(seen_path).startswith(mark + " "):
        disks = _disks(tgt)
        if disks and _read(seen_path) == "%s %s" % (mark, " ".join(disks)):
            return then()           # asked before: these disks are not the ones this key is for
    current, pending = current_key(host), _read(next_path)
    # (a chosen one that the disk in the machine may have already cannot tell that disk from the one of the install: it goes in after)
    new = pending or _make(next_path, "" if chosen(host) == current else chosen(host))
    keep()

    def unused():       # no disk took the one made just now. One from a run cut off on another SD card may be that card's only password
        if once and not pending:
            os.remove(next_path)
            keep()
    out = remote.run(tgt, SWAP_SCRIPT, ("%s\n%s\n%s\n" % (once, new, current)).encode())
    words = out.decode(errors="replace").split()
    state = words[0] if words else "none"
    try:
        several(host, out.decode(errors="replace"))
    except KiwiError as e:
        unused()
        if not lenient:
            raise
        util.warn(str(e))
        return
    if state == "current":          # a render made a key for a later install: this disk is not it
        if supplied:
            return then()
        unused()
        disks = _disks(tgt) if disks is None else disks
        if disks:
            util.write_bytes(seen_path, ("%s %s" % (mark, " ".join(disks))).encode(), 0o600)
        return then()
    if lenient and words == ["none"]:
        # A person may have changed it by hand. The install media can still be used later.
        unused()
        util.warn("Kiwi does not know the LUKS password for %s" % host.name)
        return
    if os.path.isfile(seen_path):
        os.remove(seen_path)
    if supplied and state != "already":
        raise KiwiError("%s: neither the LUKS password on record nor the one on its install media opens its disk" % host.name)
    if state not in ("swapped", "already"):
        raise KiwiError("no disk on the machine opens with %s or the LUKS password on record — installed from older install media? "
                        "Build new install media, or remove that file if the LUKS password was changed by hand" % once_file(host))
    # The previous system disk can still need that password even on a machine without a separate data disk.
    if current != new:
        keep_earlier(host, current)
    waited = _path(host.fleet, host.name, "renew")
    if once and _read(waited):              # a change that was cut off on the disk before this one: that disk may have it
        keep_earlier(host, _read(waited))
        os.remove(waited)
    if once and wants_reencrypt(host):
        util.say("%s: giving the disk a new volume key, this takes some minutes" % host.name)
        remote.run(tgt, REENCRYPT_SCRIPT, ("%s\n%s\n" % (new, words[1])).encode())
    if once and opens_itself_once(host) and not reinstall.peek(host):       # (installed by hand from such media: no record, no reinstall.finish)
        forget_boot_key(host, tgt)
    if once:
        _set_in_the_settings(host, new)     # (before the one-time one goes: a run that is cut off comes by here again)
    util.settle(next_path, key_path)
    if once:
        os.remove(once_file(host))
    if os.path.isfile(install_boot_file(host)):
        from . import unlock
        unlock.record_boot_key(host, util.read_text(install_boot_file(host)).splitlines())
        _forget_install_boot(host)
    _chosen_is_on(host)
    keep()
    if once:
        util.say("%s: the one-time LUKS password is replaced; the machine asks for the LUKS password in %s at every boot until it has a Clevis binding"
                 % (host.name, key_path))
    then()                              # (chosen while a run before this one, cut off, had made another)


def renew(host, tgt, keep=lambda: None, anew=False):
    """A new LUKS password for a machine that has one on record: somebody was told the old one, typed it on site, or left.
    The new one goes into the secret store first (`keep` writes it to the disk here), then into the disk in place of the old
    one, and is tried there; only then it is the one on record. A run that is cut off goes on where it was, with the same
    new one. The Tang servers' bindings are key slots of their own and stay. Its data disks in LUKS have the same password
    and take the new one with it (unlock.data_disks); one that is not there keeps the old one, which stays on record for
    it (earlier_keys), and this says so.

    `anew` (an offboarding, for a machine that had a new one waiting when it began): whoever read the network's data until
    then knows the one that waits, or put it there. The disk may have it already, so that run is finished first, and then
    another new one follows.

    One that a person chose (choose) is the new one. The disk may have the one that waits from a run that was cut off: that
    run is finished first here too. `anew` drops it: who left may know it as well.

    One run at a time, including the first apply: the new one on record is always the one its disk took."""
    with _lock(host):
        return _renew(host, tgt, keep, anew)


def _renew(host, tgt, keep, anew):
    from . import unlock
    key = current_key(host)
    if not key:
        raise KiwiError("%s has no LUKS password on record: nothing to replace" % host.name)
    if at_first_boot(host):
        raise KiwiError("%s still has the one-time LUKS password of its install: its first apply replaces it" % host.name)
    renew_path = _path(host.fleet, host.name, "renew")
    data = bool(unlock.data_rows(host) or data_ids(host))       # (one taken out of the settings may need the old one later)

    def put(key, new, waited):
        keep()
        words = remote.run(tgt, SWAP_SCRIPT, ("%s\n%s\n\n" % (key, new)).encode()).decode(errors="replace").split()
        if not words or words[0] not in ("swapped", "already"):
            if not waited:          # one from a run that was cut off stays: the disk may have it, and this is its only copy
                os.remove(renew_path)
            several(host, " ".join(words))
            raise KiwiError("%s: no disk there opens with the LUKS password on record, so it stays as it is. Was it changed by hand?%s"
                            % (host.name, " The new one from the run before is kept in %s" % renew_path if waited else ""))
        # the one it had stays on record beside the new one until each of its data disks took the new one too (one that is
        # not plugged in takes it at the apply after it is back): kept before the new one counts, so no run that is cut
        # off forgets it
        if data:
            keep_earlier(host, key)
        util.settle(renew_path, key_file(host))
        if os.path.isfile(opens_path(host)):
            os.remove(opens_path(host))
        _chosen_is_on(host)
        keep()
    if anew and chosen(host):
        os.remove(own_file(host))
        util.say("%s: the LUKS password chosen for it before is not used, a generated one is" % host.name)
    new, own = _read(renew_path), chosen(host)
    if new and (anew or own and own != new):
        put(key, new, True)
        key, new = new, ""
    if own and own == key:              # (it was the one that waited, and the disk has it now)
        _chosen_is_on(host)
        keep()
    else:
        put(key, new or _make(renew_path, own), bool(new))
    left = []
    if data:
        got = unlock.data_disks(host, tgt, password_only=True)
        keep()
        left = sorted(at for at, words in got.items() if words not in unlock.DATA_FINE)
    util.say("%s has a new LUKS password; the old one opens its disk no longer" % host.name)
    if left:
        raise util.NamedError("data-disk-old-password", "%s: its data disk at %s still opens with the old LUKS password: it takes "
                              "the new one at the next apply that finds it there" % (host.name, ", ".join(left)))
