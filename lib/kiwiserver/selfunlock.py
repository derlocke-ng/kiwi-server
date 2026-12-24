"""Self-unlock (docs/design/self-unlock.md): a machine's TPM unlocks its own disk at its next restart, once. For the
restart that has to happen while nobody is there and no Tang server answers. The owner, 24 Dec 2026.

The machine binds its disk to its TPM (Clevis's `tpm2` pin, PCR 7) in a key slot of its own, tries it, and removes it early in
its next start, whoever unlocked the disk, or when its hours are over. Its Tang servers and its LUKS password stay as they
are. The LUKS password this takes comes over SSH and never lies on the machine.

A stolen machine can be started with its disk unlocked while it is on: PCR 7 does not notice a changed kernel command line.
So it is off by default, for admins, and never on for longer than its hours.
"""
import re

from . import bootopen, luks, remote, unitsh, util
from .util import KiwiError

PATH = "/usr/local/sbin/kiwi-self-unlock"
UNIT = "kiwi-self-unlock.service"
NOTE = "/var/lib/kiwi-server/self-unlock"           # on the encrypted disk: the slot, until when, at which start it was turned on
STARTED = "/run/kiwi-server/self-unlock.start"      # its key slot was there at this start: the TPM may have unlocked the disk
ASK = "/run/kiwi-server/self-unlock.ask"            # its maintenance window waits for the control node to turn it on
# Self-unlock for updates is a line of the maintenance window's own script, which has it turned on before its restart and asks
# the guards again: a guard lets the restart through to such a script only
SWITCH = "grep -qsx self=updates /var/lib/kiwi-server/window-restart.sh /var/lib/kiwi-server/staged-reboot.sh"
FIRMWARE = "/run/kiwi-server/firmware-waits"        # its next restart installs firmware (firmware.MARK)
HOURS, MOST = 8, 168
UPDATE_SECONDS = 3600                               # for an update: from right before its restart, this long at most
ASKED = 600                                         # so long its maintenance window waits for the control node
RESTART, UPDATE = "restart", "update"               # why it is on

LOCKED = "Its TPM is locked after power cuts. Try again later."
# what the script answers with "no WORD": why it is not on, in words
WHY_NOT = {
    "ram": "It runs in RAM: no disk to unlock.",
    "tpm": "It has no TPM 2.0.",
    "disk": "Its disk does not open with the LUKS password on record.",
    "luks1": "Its disk is LUKS1. Self-unlock needs LUKS2.",
    "room": "Its LUKS header has no room for another key slot.",
    "locked": LOCKED,
    "tried": "Its TPM did not unlock the disk when tried.",
    "bind": "Its TPM did not take the key.",
    "before": "The key slot from before is still there.",
    "timer": "Its timer did not start.",
    "note": "Its disk is full or read-only.",
    "busy": "Another run of it has not ended.",
    "password": "No LUKS password came.",
}
INFO = "Through the TPM. Not secure if the machine is stolen: it unlocks its own disk."
THEFT = "Whoever steals the machine while this is on gets an open disk, also if it was switched off meanwhile."      # (before each yes)
FIRMWARE_WAITS = "A firmware update installs with this reboot: its TPM may not unlock the disk after it."

# The bindings of a disk without Self-unlock's own (`bindings DEV`): what lists, counts, renews or removes a disk's Clevis
# bindings leaves this one alone, by the slot the note names and only while a plain tpm2 pin is in it
BINDINGS = r'''bindings() { clevis luks list -d "$1" 2>/dev/null | grep -v "^$(sed -n 's/^slot=\([0-9][0-9]*\)$/\1/p' NOTE 2>/dev/null | grep . || echo none): tpm2 " || true; }
'''.replace("NOTE", NOTE)

# May the machine restart by itself now: Self-unlock is on, and no firmware update comes with the restart
READY = "[ -x %s ] && %s ready" % (PATH, PATH)

SCRIPT = r'''#!/bin/sh
# kiwi-server: Self-unlock (docs/design/self-unlock.md): its TPM unlocks this machine's disk at its next restart, once
#   on SECONDS WHY   stdin: the LUKS password. A key slot for the TPM, tried; it goes at the next start or after SECONDS
#   off [WHY]        taken back (WHY: only when it was turned on for that)
#   start            early in a start (its unit): the slot goes, whoever unlocked the disk
#   over             its hours are over without a restart (its timer)
#   ready            exit 0: it unlocks the disk at a restart now
#   state            for the machine's report: "on UNTIL WHY", "stuck" or nothing
set -u
PATH=$PATH:/usr/local/sbin:/usr/sbin:/sbin
umask 077
dir=/var/lib/kiwi-server
note=$dir/self-unlock
ran=/run/kiwi-server
over=kiwi-self-unlock-over
pcrs='{"pcr_bank":"sha256","pcr_ids":"7"}'
no() { rm -f "$ran/self-unlock.ask"; echo "no $*"; exit 1; }
has() { sed -n "s/^$1=//p" "$note" 2>/dev/null | head -n 1; }
boot() { cat /proc/sys/kernel/random/boot_id; }
# on the disk before anything it speaks of is: a power cut finds the note, or nothing to note
write() { printf '%s\n' "$@" > "$note.new" && sync "$note.new" && mv -f "$note.new" "$note" && sync "$dir"; }
slots() { cryptsetup luksDump "$dev" 2>/dev/null | sed -n '/^Keyslots:/,/^Tokens:/s/^  \([0-9][0-9]*\): luks2.*/\1/p'; }
pin() { clevis luks list -d "$dev" -s "$1" 2>/dev/null | sed -n 's/^[0-9]*: \([a-z0-9]*\) .*/\1/p'; }
# what Clevis writes a key slot with (a random key, so 1000 rounds of pbkdf2): nobody's LUKS password
clevis_made() { cryptsetup luksDump "$dev" 2>/dev/null | sed -n "/^  $1: luks2/,/^  [0-9]*: /p" | grep -q '^	Iterations: 1000$'; }
# Clevis tokens without a key slot: what is left when the power goes between the two
orphans() {
    cryptsetup luksDump "$dev" 2>/dev/null | sed -n '/^Tokens:/,/^Digests:/p' | awk '
        /^  [0-9]+: / { if (t != "") print t; t = ($2 == "clevis") ? $1 : ""; sub(":", "", t) } /^\tKeyslot:/ { t = "" } END { if (t != "") print t }'
}
device() { dev=$(blkid -c /dev/null -t UUID="$(has uuid)" -o device | head -n 1); [ -b "${dev:-/nothing}" ]; }
# its slot: the one the note names, when it is the TPM's, or a slot of Clevis's without a pin (the power went while it was made)
mine() {
    s=$(has slot)
    slots | grep -qx "$s" || return 1
    case $(pin "$s") in tpm2) return 0 ;; '') clevis_made "$s" ;; *) return 1 ;; esac
}
drop() {        # its slot and everything of it, then the note
    device || { echo "its disk is not found" >&2; return 1; }
    if mine; then
        [ "$(slots | grep -cvx "$s")" -gt 0 ] || { echo "slot $s is the only one" >&2; return 1; }
        out=$(cryptsetup luksKillSlot --batch-mode "$dev" "$s" 2>&1 </dev/null) || { echo "$out" >&2; return 1; }
    fi
    for t in $(orphans); do cryptsetup token remove --token-id "$t" "$dev" || return 1; done
    if mine; then return 1; fi
    rm -f "$note"; sync "$dir"
}
timer_off() { systemctl stop "$over.timer" 2>/dev/null; true; }
locked() { tpm2_getcap properties-variable 2>/dev/null | grep -q 'inLockout: *1'; }     # (the TPM counts power cuts: no key for a while)
is_on() { [ "$(has state)" = on ] && [ "$(has boot)" = "$(boot)" ] && [ "$(has until)" -gt "$(date +%s)" ]; }

mkdir -p "$dir"
(umask 022; mkdir -p "$ran")
case ${1:-} in
state)
    [ -f "$note" ] || exit 0
    # (while it is being turned on or taken back, another run has the lock: no state yet)
    if is_on; then echo "on $(has until) $(has why)"
    elif [ "$(has boot)" = "$(boot)" ] && [ "$(has until)" -gt $(( $(date +%s) - 120 )) ]; then :      # (its timer is at it)
    elif flock -n "$ran/self-unlock.lock" true && [ -f "$note" ]; then echo stuck; fi
    exit 0 ;;
ready) is_on && [ ! -e "$ran/firmware-waits" ]; exit ;;
esac
exec 9> "$ran/self-unlock.lock"
flock -w 120 9 || no busy
case ${1:-} in
on)
    secs=$2; why=$3
    IFS= read -r key || [ -n "$key" ] || no password
    [ "$(cat /sys/class/tpm/tpm0/tpm_version_major 2>/dev/null)" = 2 ] || no tpm
    if [ "$why" = update ] && is_on; then rm -f "$ran/self-unlock.ask"; echo "on $(has until)"; exit 0; fi
    ! locked || no locked
    if [ -f "$note" ]; then drop || no before; fi
    d=$(mktemp -d "$ran/self.XXXXXX") || exit 1
    trap 'rm -rf "$d"' EXIT
    printf %s "$key" > "$d/key"; key=
    dev=
    for one in $(blkid -c /dev/null -t TYPE=crypto_LUKS -o device); do
        if cryptsetup open --test-passphrase --key-file="$d/key" "$one" </dev/null >/dev/null 2>&1; then dev=$one; break; fi
    done
    [ -n "$dev" ] || no disk
    cryptsetup isLuks --type luks2 "$dev" || no luks1
    area=$(cryptsetup luksDump "$dev" | sed -n 's/^Metadata area:[^0-9]*\([0-9]*\).*/\1/p')
    used=$(dd if="$dev" bs=4096 skip=1 count=$((area / 4096 - 1)) 2>/dev/null | tr -d '\0' | wc -c)
    [ $((area - 4096 - used)) -ge 1536 ] || no room
    s=1; while slots | grep -qx "$s"; do s=$((s + 1)); done
    until=$(( $(date +%s) + secs )); uuid=$(cryptsetup luksUUID "$dev")
    systemctl reset-failed "$over.service" 2>/dev/null; timer_off
    systemd-run -q --unit="$over" --description="kiwi-server: Self-unlock is over" --on-active="$secs" --on-calendar="@$until" \
        --timer-property=AccuracySec=30 -p Type=oneshot -p Restart=on-failure -p RestartSec=60 "$0" over 9>&- || no timer
    write state=binding "uuid=$uuid" "slot=$s" "until=$until" "boot=$(boot)" "why=$why" || { timer_off; no note; }
    if ! clevis luks bind -y -k "$d/key" -d "$dev" -s "$s" tpm2 "$pcrs" > "$d/log" 2>&1 </dev/null; then
        tail -n 3 "$d/log" >&2
        drop && timer_off; if locked; then no locked; fi; no bind
    fi
    fine=
    for _ in 1 2 3; do
        if clevis luks pass -d "$dev" -s "$s" 2>/dev/null </dev/null > "$d/pass" \
                && cryptsetup open --test-passphrase --key-slot "$s" --key-file="$d/pass" "$dev" </dev/null 2>/dev/null; then
            fine=1; break
        fi
        sleep 1
    done
    [ -n "$fine" ] || { drop && timer_off; no tried; }
    write state=on "uuid=$uuid" "slot=$s" "until=$until" "boot=$(boot)" "why=$why" || { drop && timer_off; no note; }
    rm -f "$ran/self-unlock.ask"
    echo "on $until" ;;
off|over)
    [ -f "$note" ] || { timer_off; echo off; exit 0; }
    if [ "$1" = off ] && [ -n "${2:-}" ] && [ "$(has why)" != "$2" ]; then exit 0; fi
    drop || exit 1
    [ "$1" = over ] || timer_off
    echo off ;;
start)
    [ -f "$note" ] || exit 0
    [ "$(has boot)" != "$(boot)" ] || exit 0        # (its restart is still to come)
    # (its slot was there when the disk was unlocked: the TPM may have done it, bootopen.resolve)
    if [ ! -e "$ran/self-unlock.start" ] && device && mine; then (umask 022; echo "$(has why)" > "$ran/self-unlock.start"); fi
    drop ;;
*) echo "on, off, start, over, ready or state" >&2; exit 2 ;;
esac
'''

SERVICE = """[Unit]
Description=kiwi-server: Self-unlock ends, its TPM's key slot goes
DefaultDependencies=no
RequiresMountsFor=/var/lib/kiwi-server /usr/local/sbin
After=systemd-remount-fs.service systemd-tmpfiles-setup-dev.service
Before=sysinit.target shutdown.target
Conflicts=shutdown.target
ConditionPathExists=%s
StartLimitIntervalSec=0

[Service]
Type=oneshot
ExecStart=%s start
Restart=on-failure
RestartSec=60

[Install]
WantedBy=sysinit.target
""" % (NOTE, PATH)

# Debian's and Armbian's boot system asks the TPM only with clevis-tpm2 in it: at the first use, once. The mark stays until the
# boot system is made (a full /boot, a power cut), as for its Boot SSH (unlock.PREPARE_DROPBEAR)
PREPARE_DEBIAN = r'''
need=""
for p in clevis clevis-luks clevis-initramfs clevis-tpm2; do dpkg -s "$p" >/dev/null 2>&1 || need="$need $p"; done
due=/var/lib/kiwi-server/self-unlock.due
mkdir -p /var/lib/kiwi-server
w=/etc/initramfs-tools/hooks/kiwi-clevis-word
if [ -n "$need" ]; then
    : > $due
    get() { DEBIAN_FRONTEND=noninteractive apt-get -q -o DPkg::Lock::Timeout=120 "$@" >/dev/null </dev/null; }     # (its updates may run)
    # shellcheck disable=SC2086
    get install -y $need 2>/dev/null || { get update && get install -y $need; } || { echo "no packages"; exit 0; }
fi
cat > "$w.new" <<'KIWI_EOF'
CLEVIS_HOOK_HEREKIWI_EOF
if [ "$(cat "$w.new")" = "$(cat "$w" 2>/dev/null)" ]; then rm -f "$w.new"; else : > $due; chmod 0755 "$w.new"; mv -f "$w.new" "$w"; fi
if [ -e $due ]; then
    update-initramfs -u >/dev/null 2>&1 </dev/null || { echo "no initramfs"; exit 0; }
    rm -f $due; echo updated
fi
'''.replace("CLEVIS_HOOK_HERE", bootopen.CLEVIS_HOOK)
WHY_NOT["packages"] = "Its packages for the TPM did not install."
WHY_NOT["initramfs"] = "Its boot system was not made anew. Is /boot full?"

INSTALL = "set -eu\n" + r'''[ "$(cat /sys/class/tpm/tpm0/tpm_version_major 2>/dev/null)" = 2 ] || { echo "no tpm"; exit 0; }
''' + unitsh.PRELUDE + r'''PREPARE_HERE
install -d /usr/local/sbin
kiwi_put PATH_HERE 0755 <<'KIWI_SELF_EOF'
SCRIPT_HEREKIWI_SELF_EOF
kiwi_unit UNIT_HERE <<'KIWI_SELF_EOF'
SERVICE_HEREKIWI_SELF_EOF
kiwi_reload
kiwi_enable UNIT_HERE
if [ -e FIRMWARE_HERE ]; then echo firmware; fi
echo installed
'''


def install_text(host):
    """What puts Self-unlock's script and unit on a machine (and what Debian's boot system lacks for it)."""
    return (INSTALL.replace("PREPARE_HERE", PREPARE_DEBIAN if host.target in ("debian", "armbian") else "")
            .replace("PATH_HERE", PATH).replace("UNIT_HERE", UNIT).replace("FIRMWARE_HERE", FIRMWARE)
            .replace("SERVICE_HERE", SERVICE).replace("SCRIPT_HERE", SCRIPT))


def updates(host):
    """Self-unlock for updates: its update's restart unlocks the disk by itself (unlock.self)."""
    return (host.cfg.get("unlock") or {}).get("self") == "updates"


def hours(host, asked=None):
    """How long it stays on without a restart: what was asked for, else unlock.self_hours."""
    got = asked if asked not in (None, "") else (host.cfg.get("unlock") or {}).get("self_hours", HOURS)
    try:
        got = int(got)
    except (TypeError, ValueError):
        raise KiwiError("how many hours? 1 to %d" % MOST)
    if not 1 <= got <= MOST:
        raise KiwiError("1 to %d hours" % MOST)
    return got


def settings(host):
    """Its two settings, for the surfaces ({updates, hours}): one that validate refuses counts as the default."""
    try:
        return {"updates": updates(host), "hours": hours(host)}
    except KiwiError:
        return {"updates": updates(host), "hours": HOURS}


def _refused(out):
    """The words for the script's "no WORD", or ""."""
    m = re.search(r"^no ([a-z0-9]+)", out, re.M)
    return WHY_NOT.get(m.group(1), "It did not say why.") if m else ""


def turn_on(host, tgt, asked=None, why=RESTART, run=remote.run):
    """Its TPM unlocks its disk at its next restart, once: until when, seconds since 1970. KiwiError: why not, and nothing
    is left of it then. The LUKS password goes over SSH, on the script's input."""
    seconds = UPDATE_SECONDS if why == UPDATE else hours(host, asked) * 3600
    if host.target == "coreos-ram":
        raise KiwiError("%s: Self-unlock is not on. %s" % (host.name, WHY_NOT["ram"]))
    key = luks.current_key(host)
    if not key:
        raise KiwiError("%s: Self-unlock is not on. Its LUKS password is not on record: Apply puts one on record." % host.name)
    out = run(tgt, install_text(host)).decode(errors="replace")
    no = _refused(out)
    if not no and "firmware" in out.split():
        if why == UPDATE:
            raise KiwiError("%s: Self-unlock is not on. %s" % (host.name, FIRMWARE_WAITS))
        util.warn("%s: %s" % (host.name, FIRMWARE_WAITS))
    if not no:
        out = run(tgt, "%s on %d %s || true" % (PATH, seconds, why), (key + "\n").encode()).decode(errors="replace")
        no = _refused(out)
    got = re.search(r"^on (\d+)\s*$", out, re.M)
    if no or not got:
        raise KiwiError("%s: Self-unlock is not on. %s" % (host.name, no or "It did not say why."))
    return int(got.group(1))


def turn_off(host, tgt, why="", run=remote.run):
    """Taken back. `why`: only when it was turned on for that. KiwiError when its key slot is still there."""
    out = run(tgt, "[ ! -x %s ] && echo off || %s off %s 2>&1 || echo stays" % (PATH, PATH, why)).decode(errors="replace")
    if "stays" in out.split():
        raise KiwiError("%s: Self-unlock is still on: %s" % (host.name, (out.strip().splitlines() or [""])[0][:160]))


def said(raw, now, local_now):
    """What a machine's report says of it (facts.PROBE): {tpm2, self_unlock: {until, why} | {stuck}, self_started, self_ask}."""
    out = {}
    if "tpm" in raw:
        out["tpm2"] = raw["tpm"] == "2"
    words = str(raw.get("self_unlock") or "").split()
    if words[:1] == ["on"] and len(words) == 3 and words[1].isdigit() and words[2] in (RESTART, UPDATE):
        out["self_unlock"] = {"until": int(words[1]) - (now - local_now) if now else int(words[1]), "why": words[2]}
    elif words[:1] == ["stuck"]:
        out["self_unlock"] = {"stuck": True}
    if raw.get("self_started"):
        out["self_started"] = True
    if raw.get("firmware_waits") == "yes":
        out["firmware_waits"] = True
    if str(raw.get("self_ask") or "").isdigit():
        out["self_ask"] = int(raw["self_ask"])
    return out


# for facts.PROBE: the TPM, whether Self-unlock is on, whether it was at this start, and its maintenance window's question
PROBE = r"""kv tpm "$(cat /sys/class/tpm/tpm0/tpm_version_major 2>/dev/null)"
[ ! -x PATH ] || kv self_unlock "$(PATH state 2>/dev/null)"
[ ! -s STARTED ] || kv self_started "$(head -c 20 STARTED | tr -cd a-z)"
[ ! -e FIRMWARE ] || kv firmware_waits yes
[ -z "$(find ASK -mmin -MINUTES 2>/dev/null)" ] || kv self_ask "$(stat -c %Y ASK)"
""".replace("PATH", PATH).replace("STARTED", STARTED).replace("ASK", ASK).replace("FIRMWARE", FIRMWARE).replace("MINUTES", str(ASKED // 60))


def asked(body):
    """When a machine's maintenance window asked for Self-unlock (its report, bytes), as it says it; "" when it does not."""
    m = re.search(rb"^self_ask=(\d{1,12})$", body, re.M)
    return m.group(1).decode() if m else ""


def ended(had, body):
    """Did it end without a restart between these two reports of a machine (bytes): its hours over, or an update that did not
    restart it? Not when a person took it back before, or a restart used it."""
    was = re.search(rb"^self_unlock=on (\d{1,12}) ([a-z]+)$", had, re.M)
    now = re.search(rb"^now=(\d{1,12})$", body, re.M)
    if not was or not now or re.search(rb"^self_unlock=\S", body, re.M):
        return False
    if re.search(rb"^self_started=\S", body, re.M) and not re.search(rb"^self_started=\S", had, re.M):
        return False                    # (this start's: a restart had it)
    return was.group(2) == UPDATE.encode() or int(now.group(1)) >= int(was.group(1)) - 60


def cannot(way, facts):
    """Why this machine has no Self-unlock, in words for a person, or "" when it has. `way`: unlock._way; `facts`: its last
    report."""
    facts = facts or {}
    if way == "in RAM" or facts.get("encryption") == "ram":
        return WHY_NOT["ram"]
    if (facts.get("encryption") or way) in ("none", "not encrypted"):
        return "Its disk is not encrypted."
    if "tpm2" not in facts:
        return "It has not reported its TPM yet."
    return "" if facts["tpm2"] else WHY_NOT["tpm"]


def ask(name, s):
    """The question before it is turned on for the next reboot, [heading, body, verb], on every surface. `s`: shown()'s."""
    n = s.get("hours") or HOURS
    return ["Turn on Self-unlock for %s?" % name, "Its TPM unlocks its disk at the next reboot, once, within %d hour%s. %s" % (
        n, "" if n == 1 else "s", " ".join([THEFT] + ([s["firmware"]] if s.get("firmware") else []))), "Turn on"]


def shown(row, facts):
    """Self-unlock of one machine for every surface: `can`, else `why` not; on `until` (seconds since 1970) for a `restart` or
    an `update` (`for`), or `stuck`; and its settings, `updates` and `hours`. `row`: unlock.picture's, `facts`: its last report's."""
    why, on = cannot(row.get("way"), facts), (facts or {}).get("self_unlock") or {}
    return dict(row.get("self_unlock") or {}, can=not why, why=why, until=on.get("until"), stuck=bool(on.get("stuck")),
                **({"for": on["why"]} if on.get("why") else {}), **({"firmware": FIRMWARE_WAITS} if (facts or {}).get("firmware_waits") else {}))
