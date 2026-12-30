"""Self-unlock (docs/design/self-unlock.md): a machine's TPM unlocks its own disk at its next restart, once. For the
restart that has to happen while nobody is there and no Tang server answers. The owner, 24 Dec 2026.

The machine binds its disk to its TPM (Clevis's `tpm2` pin, PCR 7) in a key slot of its own, tries it, and removes it early in
its next start, whoever unlocked the disk, or when its hours are over. The disk's own LUKS header says which slot that is, so
nothing else on the machine has to be right for it. Its Tang servers and its LUKS password stay as they are. The LUKS password
this takes comes over SSH and never lies on the machine.

Whoever has the machine in their hands while it is on can start it with its disk unlocked and keep the disk's key: PCR 7 says
which Secure Boot keys the firmware has, not which system starts. So it is off by default, for admins, and for some hours only.
They count while the machine runs: one that is switched off meanwhile unlocks itself once when it is started, however late.
"""
import re

from . import targets as systems
from . import atrest, bootopen, luks, remote, unitsh, util
from .util import KiwiError

PATH = "/usr/local/sbin/kiwi-self-unlock"
UNIT = "kiwi-self-unlock.service"
ON = "/run/kiwi-server/self-unlock"                 # it is on, until when and for what: gone with the restart
STARTED = "/run/kiwi-server/self-unlock.start"      # its key slot was there at this start: the TPM may have unlocked the disk
ASK = "/run/kiwi-server/self-unlock.ask"            # its maintenance window waits for the control node to turn it on
# Self-unlock for updates is a line of the maintenance window's own script, which has it turned on before its restart and asks
# the guards again: a guard lets the restart through to such a script only
SWITCH = "grep -qsx self=updates /var/lib/kiwi-server/window-restart.sh /var/lib/kiwi-server/staged-reboot.sh"
FIRMWARE = "/run/kiwi-server/firmware-waits"        # firmware or Secure Boot keys changed since its start (firmware.WAITS)
HOURS, MOST = 8, 168
UPDATE_SECONDS = 3600                               # for an update: from right before its restart, this long at most
TANG_ASK = "/run/kiwi-server/tang.ask"              # ...or, for a planned restart, its Tang servers (targets.TANG_ASK)
ASKED = 600                                         # so long its maintenance window waits for the control node
RESTART, UPDATE = "restart", "update"               # why it is on
QUESTION = "[0-9a-f-]{36}"                          # what its maintenance window asks with

LOCKED = "Its TPM is locked after power cuts. Try again later."
# what the script answers with "no WORD": why it is not on, in words
WHY_NOT = {
    "ram": "It runs in RAM: no disk to unlock.",
    "tpm": "It has no TPM 2.0.",
    "disk": "Its disk does not open with the LUKS password on record.",
    "luks1": "Its disk is LUKS1. Self-unlock needs LUKS2.",
    "room": "Its LUKS header has no room for another key slot.",
    "locked": LOCKED,
    "system": "Its encrypted system disk was not found.",
    "several": "Its system is on more than one encrypted disk.",
    "header": "Its LUKS header could not be read.",
    "mark": "Its LUKS header did not take it.",
    "asked": "Its maintenance window no longer waits for it.",
    "tried": "Its TPM did not unlock the disk when tried.",
    "bind": "Its TPM did not take the key.",
    "before": "The key slot from before is still there.",
    "timer": "Its timer did not start.",
    "run": "Its /run could not be written.",
    "busy": "Another run of it has not ended.",
    "password": "No LUKS password came.",
    "firmware": "Its firmware or Secure Boot keys were updated: its TPM may not unlock the disk. Reboot it once without Self-unlock.",
}
LEFT = "What it made is still in its LUKS header: removing that is tried again every minute."      # "no WORD left"
INFO = "Its TPM checks the Secure Boot keys, not which system starts. Whoever has the machine for minutes while this is on can keep the disk's key."
THEFT = "Whoever steals the machine while this is on gets an open disk, also if it was switched off meanwhile."      # (before each yes)

# The disk's own LUKS header says which key slot is Self-unlock's: a token of this type beside Clevis's own, which names it.
# `self_slot DEV`: that slot. `bindings DEV`: the disk's Clevis bindings without it: what lists, counts, renews or removes a
# disk's bindings leaves this one alone, while a plain tpm2 pin is in it
TOKEN = "kiwi-self-unlock"
BINDINGS = r'''self_slot() {
    cryptsetup luksDump "$1" 2>/dev/null </dev/null | sed -n '/^Tokens:/,/^Digests:/s/^  \([0-9][0-9]*\): TOKEN$/\1/p' | while read -r kiwi_t; do
        cryptsetup token export --token-id "$kiwi_t" "$1" 2>/dev/null </dev/null | sed -n 's/.*"slot": *"\([0-9][0-9]*\)".*/\1/p'
    done | head -n 1
}
bindings() { clevis luks list -d "$1" 2>/dev/null </dev/null | grep -v "^$(self_slot "$1"): tpm2 " || true; }
'''.replace("TOKEN", TOKEN)

# The disk its TPM opens at a restart now (tried), in shell: Self-unlock is on, and no other firmware or Secure Boot keys come with it
READY = "[ -x %s ] && %s ready" % (PATH, PATH)

SCRIPT = r'''#!/bin/sh
# kiwi-server: Self-unlock (docs/design/self-unlock.md): its TPM unlocks this machine's disk at its next restart, once
#   on SECONDS WHY [ASKED]   stdin: the LUKS password. A key slot for the TPM, tried; it goes at the next start or after SECONDS
#                    (ASKED: only while its maintenance window asks for it with that word)
#   off [WHY]        taken back (WHY: only when it was turned on for that)
#   start            early in every start (its unit): the slot goes, whoever unlocked the disk
#   over             its hours are over without a restart (its timer)
#   left             what an `on` or `off` that broke off left goes (each minute, until it is gone)
#   ready            exit 0 and the disk: its TPM opens that one at a restart now, tried
#   state            for the machine's report: "on UNTIL WHY", "stuck" or nothing
# Which slot it is stands in the disk's own LUKS header, in a token of its own ({"type":"TOKEN_HERE","slot":"31"}): written while
# that slot is free, removed after it. No other slot is ever removed, and a header that cannot be read is no empty one. The
# token goes only when its slot is gone: as long as something is in that slot, the machine reports it.
# That it is on stands in /run, so it ends with the restart
set -u
PATH=$PATH:/usr/local/sbin:/usr/sbin:/sbin
umask 077
ran=/run/kiwi-server
on=$ran/self-unlock
ask=$ran/self-unlock.ask
began=$ran/self-unlock.start
lock=$ran/self-unlock.lock
stuck=$ran/self-unlock.stuck
over=kiwi-self-unlock-over
left=kiwi-self-unlock-left
pcrs='{"pcr_bank":"sha256","pcr_ids":"7"}'
asked=
boot() { head -c 8 /proc/sys/kernel/random/boot_id; }
# its maintenance window waits ten minutes with its question there. It gave up, or somebody said off: no slot any more
wanted() { [ -z "$asked" ] || { [ "$(cat "$ask" 2>/dev/null)" = "$asked" ] && [ -n "$(find "$ask" -mmin -10 2>/dev/null)" ]; }; }
no() { if [ -n "$asked" ] && wanted; then rm -f "$ask"; fi; echo "no $*"; exit 1; }
is_on() { until=0 why=; if [ -s "$on" ]; then read -r until why < "$on"; fi; [ "$until" -gt "$(date +%s)" ]; }
locked() { tpm2_getcap properties-variable 2>/dev/null | grep -q 'inLockout: *1'; }     # (the TPM counts power cuts: no key for a while)

OWN_DISKS_HERE
# a disk's LUKS header, read whole ($head), for what follows
head=
look() {
    head=$(LC_ALL=C cryptsetup luksDump "$1" 2>/dev/null </dev/null) || head=
    case $head in *Keyslots:*Tokens:*Digests:*|*"Key Slot 0:"*) return 0 ;; esac         # (LUKS1 has no tokens: nothing of ours)
    echo "the LUKS header of $1 cannot be read" >&2; return 1
}
slots() { printf '%s\n' "$head" | sed -n '/^Keyslots:/,/^Tokens:/s/^  \([0-9][0-9]*\): .*/\1/p'; }
ours() { printf '%s\n' "$head" | sed -n '/^Tokens:/,/^Digests:/s/^  \([0-9][0-9]*\): TOKEN_HERE$/\1/p'; }
says() { cryptsetup token export --token-id "$2" "$1" 2>/dev/null </dev/null | sed -n "s/.*\"$3\": *\"\([a-z0-9]*\)\".*/\1/p"; }    # DISK TOKEN FIELD
# the tokens a key slot has, "ID TYPE" each
tokens_of() {
    printf '%s\n' "$head" | sed -n '/^Tokens:/,/^Digests:/p' | awk -v s="$1" '
        /^  [0-9]+: / { t = $1; sub(":", "", t); type = $2 } /^\tKeyslot:/ && $2 == s { print t, type }'
}
# is slot $2 of disk $1, which our token names, what `on` makes: Clevis's for the TPM, however many rounds that Clevis gives it?
# One without a token is, when the power went while it was made: then with the 1000 rounds of a random key, as nobody's password
# has. "ours", "other", or nothing: it cannot be said
kind() {
    has=$(tokens_of "$2")
    if [ -z "$has" ]; then
        if printf '%s\n' "$head" | sed -n '/^Keyslots:/,/^Tokens:/p' | sed -n "/^  $2: /,/^  [0-9][0-9]*: /p" | grep -q '^	Iterations: 1000$'; then echo ours; else echo other; fi
        return
    fi
    if printf '%s\n' "$has" | grep -qv ' clevis$'; then echo other; return; fi
    case $(clevis luks list -d "$1" -s "$2" 2>/dev/null </dev/null | sed -n 's/^[0-9]*: \([a-z0-9]*\) .*/\1/p' | sort -u) in
    tpm2) echo ours ;; '') ;; *) echo other ;;
    esac
}
# disk $1 without the slot its own token names, then without the token; the power may go after each step. It fails while
# anything is not certain, and then nothing more is removed
clean() {
    look "$1" || return 1
    for t in $(ours); do
        s=$(says "$1" "$t" slot)
        [ -n "$s" ] || { echo "token $t of $1 cannot be read" >&2; return 1; }
        if slots | grep -qx "$s"; then
            case $(kind "$1" "$s") in
            ours)
                [ "$(slots | grep -cvx "$s")" -gt 0 ] || { echo "key slot $s of $1 is the only one" >&2; return 1; }
                for one in $(tokens_of "$s" | cut -d' ' -f1); do cryptsetup token remove --token-id "$one" "$1" </dev/null || return 1; done
                out=$(cryptsetup luksKillSlot --batch-mode "$1" "$s" 2>&1 </dev/null) || { echo "$out" >&2; return 1; }
                look "$1" || return 1
                if slots | grep -qx "$s"; then echo "key slot $s of $1 is still there" >&2; return 1; fi ;;
            other) echo "key slot $s of $1 is not as Self-unlock makes it: it stays, and so does the token that names it" >&2; return 1 ;;
            *) echo "key slot $s of $1 cannot be read" >&2; return 1 ;;
            esac
        fi
        cryptsetup token remove --token-id "$t" "$1" </dev/null || return 1
    done
    look "$1" && [ -z "$(ours)" ]
}
drop() {        # (what fails stays reported until it is through)
    rm -f "$on"
    disks=$(own_disks) bad=
    [ -n "$disks" ] || { echo "its encrypted system disk is not found" >&2; bad=1; }
    for disk in $disks; do clean "$disk" || bad=1; done
    if [ -n "$bad" ]; then : > "$stuck"; return 1; fi
    rm -f "$stuck"
}
ends() { for u in "$@"; do systemctl stop "$u" 2>/dev/null; done; true; }       # (one by one: with one of them not there it stops none)
timer() {       # UNIT WORD SECONDS [AT]: this script with that word then, and each minute until it is through
    ends "$1.timer" "$1.service"; systemctl reset-failed "$1.service" 2>/dev/null
    systemd-run -q --unit="$1" --description="kiwi-server: Self-unlock ends" --on-active="$3" ${4:+--on-calendar="@$4"} \
        --timer-property=AccuracySec=30 -p Type=oneshot -p Restart=on-failure -p RestartSec=60 "$0" "$2" 9>&-
}
timers_off() { ends "$over.timer" "$left.timer"; }
undo() {        # `on` broke off: what it made goes now, or each minute until it is gone
    if drop; then timers_off; no "$1"; fi
    timer "$left" left 60; no "$1" left
}
# (the last line: cryptsetup's warning on a machine low on memory comes before the key, unlock.ADD_KEY_SCRIPT)
opens() { timeout 40 clevis luks pass -d "$1" -s "$2" 2>/dev/null </dev/null | tail -n 1 | cryptsetup open --test-passphrase --key-slot "$2" --key-file=- "$1" >/dev/null 2>&1; }
# its TPM opens the system's disk now, through the slot its header names
works() {
    disk=$(own_disks)
    [ "$(printf '%s\n' "$disk" | grep -c .)" = 1 ] && look "$disk" 2>/dev/null || return 1
    s=$(says "$disk" "$(ours | head -n 1)" slot)
    [ -n "$s" ] && ! locked && opens "$disk" "$s"
}
there() { for disk in $(own_disks); do if look "$disk" 2>/dev/null; then [ -z "$(ours)" ] || return 0; else [ ! -e "$on" ] || return 0; fi; done; return 1; }

(umask 022; mkdir -p "$ran")
case ${1:-} in
state)
    if ! there; then [ ! -e "$stuck" ] || ! flock -n "$lock" true || [ ! -e "$stuck" ] || echo stuck; exit 0; fi
    if is_on; then echo "on $until $why"
    elif [ "$until" -gt $(( $(date +%s) - 120 )) ]; then :              # (its timer is at it)
    elif flock -n "$lock" true && there && ! is_on; then echo stuck; fi         # (another run at it has the lock: no state yet)
    exit 0 ;;
ready) if is_on && [ ! -e "$ran/firmware-waits" ] && works; then echo "$disk"; exit 0; fi; exit 1 ;;
esac
exec 9> "$lock"
flock -w 120 9 || no busy
case ${1:-} in
on)
    secs=$2 reason=$3 asked=${4:-}
    IFS= read -r key || [ -n "$key" ] || no password
    [ "$(cat /sys/class/tpm/tpm0/tpm_version_major 2>/dev/null)" = 2 ] || no tpm
    wanted || no asked
    [ ! -e "$ran/firmware-waits" ] || no firmware
    if [ "$reason" = update ] && is_on && works; then rm -f "$ask"; echo "on $until"; exit 0; fi
    ! locked || no locked
    dev=$(own_disks)
    case $(printf '%s\n' "$dev" | grep -c .) in 0) no system ;; 1) ;; *) no several ;; esac
    look "$dev" || no header
    case $head in *Keyslots:*) ;; *) no luks1 ;; esac
    drop || drop || undo before         # (a header that could not be read just once holds nothing up)
    # (the password in no file: a connection that ends in the middle leaves nothing of it)
    printf %s "$key" | cryptsetup open --test-passphrase --key-file=- "$dev" >/dev/null 2>&1 || no disk
    look "$dev" || no header
    area=$(printf '%s\n' "$head" | metadata_size)
    [ -n "$area" ] || no header
    printf '%s\n' "$head" | enough_slots 2 || no room
    # Count the NUL padding actually read. A short read cannot grant extra space.
    free=$(dd if="$dev" bs=4096 skip=1 count=$((area / 4096 - 1)) 2>/dev/null | tr -cd '\0' | wc -c)
    [ "$free" -ge 1632 ] || no room
    # a slot from the top: Clevis, cryptsetup and Kiwi Server's own bindings take the first free one from the bottom
    s=31; while slots | grep -qx "$s"; do s=$((s - 1)); done
    [ "$s" -gt 0 ] || no room
    until=$(( $(date +%s) + secs ))
    timer "$over" over "$secs" "$until" && timer "$left" left 300 || { timers_off; no timer; }
    printf '{"type":"TOKEN_HERE","keyslots":[],"slot":"%s","why":"%s","boot":"%s"}' "$s" "$reason" "$(boot)" | cryptsetup token import "$dev" || undo mark
    if ! out=$(printf '%s\n' "$key" | clevis luks bind -y -k - -d "$dev" -s "$s" tpm2 "$pcrs" 2>&1 9>&-); then
        printf '%s\n' "$out" | tail -n 3 >&2
        if locked; then undo locked; fi; undo bind
    fi
    key=
    look "$dev" || undo header
    [ "$(kind "$dev" "$s")" = ours ] || undo bind        # (what the next start would not take away does not stay)
    fine=
    for _ in 1 2 3; do if opens "$dev" "$s"; then fine=1; break; fi; sleep 1; done
    [ -n "$fine" ] || undo tried
    wanted || undo asked
    { echo "$until $reason" > "$on.new" && mv -f "$on.new" "$on"; } || undo run
    ends "$left.timer"
    rm -f "$ask"
    echo "on $until" ;;
off)
    if [ -n "${2:-}" ]; then is_on; [ "$why" = "$2" ] || exit 0
    else rm -f "$ask"; fi       # (a window's question too: what the control node still has waiting turns nothing on)
    if ! drop; then timer "$left" left 60; exit 1; fi
    timers_off
    echo off ;;
over) drop || exit 1 ;;
left) [ -e "$on" ] || drop || exit 1 ;;
start)
    [ ! -e "$on" ] || exit 0            # (its restart is still to come)
    # (its slot was there when the disk was unlocked: the TPM may have done it, bootopen.resolve)
    for disk in $(own_disks); do
        look "$disk" || { : > "$stuck"; exit 1; }
        for t in $(ours); do
            if [ "$(says "$disk" "$t" boot)" != "$(boot)" ] && [ ! -e "$began" ] && slots | grep -qx "$(says "$disk" "$t" slot)"; then
                (umask 022; says "$disk" "$t" why > "$began")
            fi
        done
    done
    drop ;;
*) echo "on, off, start, over, left, ready or state" >&2; exit 2 ;;
esac
'''.replace("TOKEN_HERE", TOKEN).replace("OWN_DISKS_HERE\n", atrest.OWN_DISKS + luks.METADATA_SIZE + luks.SLOTS)

SERVICE = """[Unit]
Description=kiwi-server: Self-unlock ends, its TPM's key slot goes
DefaultDependencies=no
RequiresMountsFor=/var/lib /usr/local/sbin
After=systemd-remount-fs.service systemd-tmpfiles-setup-dev.service
Before=sysinit.target shutdown.target
Conflicts=shutdown.target
StartLimitIntervalSec=0

[Service]
Type=oneshot
ExecStart=%s start
Restart=on-failure
RestartSec=60

[Install]
WantedBy=sysinit.target
""" % PATH

# Debian's and Armbian's boot system asks the TPM only with clevis-tpm2 in it: every kernel's is looked at and made where it lacks
# that (unlock.BOOT_IMAGES), and the one it starts by default must have it, or Self-unlock is not turned on
PREPARE_DEBIAN = r'''
boot_lock || { echo "no initramfs"; exit 0; }
dpkg_left
need=""
for p in clevis clevis-luks clevis-initramfs clevis-tpm2; do pkg_in "$p" || need="$need $p"; done
w=/etc/initramfs-tools/hooks/kiwi-clevis-word
if [ -n "$need" ]; then
    get() { DEBIAN_FRONTEND=noninteractive apt-get -q -o DPkg::Lock::Timeout=120 "$@" >/dev/null </dev/null; }     # (its updates may run)
    # shellcheck disable=SC2086
    get install -y $need 2>/dev/null || { get update && get install -y $need; } || { echo "no packages"; exit 0; }
fi
cat > "$w.new" <<'KIWI_EOF'
CLEVIS_HOOK_HEREKIWI_EOF
if [ "$(cat "$w.new")" = "$(cat "$w" 2>/dev/null)" ]; then rm -f "$w.new"; else chmod 0755 "$w.new"; mv -f "$w.new" "$w"; fi
said=$(boot_images 2>/dev/null) || true
boots=$(printf '%s\n' "$said" | sed -n 's/^image-boots //p')
# (a board's link to its boot image that stayed on another kernel is said beside the image itself: unlock.BOOT_IMAGES)
if [ -z "$boots" ] || printf '%s\n' "$said" | grep -q "^image $boots failed " \
        || ! printf '%s\n' "$said" | grep -qxF -e "image $boots ok" -e "image $boots made"; then echo "no initramfs"; exit 0; fi
'''.replace("CLEVIS_HOOK_HERE", bootopen.CLEVIS_HOOK)
WHY_NOT["packages"] = "Its packages for the TPM did not install."
WHY_NOT["initramfs"] = "Its boot system was not made anew. Is /boot full?"

PUT = r'''install -d /usr/local/sbin
kiwi_put PATH_HERE 0755 <<'KIWI_SELF_EOF'
SCRIPT_HEREKIWI_SELF_EOF
kiwi_unit UNIT_HERE <<'KIWI_SELF_EOF'
SERVICE_HEREKIWI_SELF_EOF
kiwi_reload
kiwi_enable UNIT_HERE
'''.replace("PATH_HERE", PATH).replace("UNIT_HERE", UNIT).replace("SERVICE_HERE", SERVICE).replace("SCRIPT_HERE", SCRIPT)
INSTALL = "set -eu\n" + r'''[ "$(cat /sys/class/tpm/tpm0/tpm_version_major 2>/dev/null)" = 2 ] || { echo "no tpm"; exit 0; }
''' + unitsh.PRELUDE + "PREPARE_HERE\n" + PUT + r'''sync                # (the unit is on the disk before the header names a slot: the power may go right after)
echo installed
'''


def install_text(host):
    """What puts Self-unlock's script and unit on a machine (and what Debian's boot system lacks for it)."""
    from . import unlock
    return INSTALL.replace("PREPARE_HERE", unlock.BOOT_IMAGES + PREPARE_DEBIAN if systems.get(host.target).BOOT == "initramfs-tools" else "")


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
    m = re.search(r"^no ([a-z0-9]+)( left)?", out, re.M)
    return " ".join([WHY_NOT.get(m.group(1), "It did not say why.")] + ([LEFT] if m.group(2) else [])) if m else ""


def turn_on(host, tgt, for_hours=None, why=RESTART, question="", run=remote.run):
    """Its TPM unlocks its disk at its next restart, once: until when, seconds since 1970. KiwiError: why not. The LUKS
    password goes over SSH, on the script's input. `question`: its maintenance window's (asked()), which it still has to
    ask when it is turned on."""
    seconds = UPDATE_SECONDS if why == UPDATE else hours(host, for_hours) * 3600
    if question and not re.fullmatch(QUESTION, question):
        raise KiwiError("%r is no question of a maintenance window" % question)
    if systems.get(host.target).IN_RAM:
        raise KiwiError("%s: Self-unlock is not on. %s" % (host.name, WHY_NOT["ram"]))
    key = luks.current_key(host)
    if not key:
        raise KiwiError("%s: Self-unlock is not on. Its LUKS password is not on record: Apply puts one on record." % host.name)
    out = run(tgt, install_text(host)).decode(errors="replace")
    no = _refused(out)
    if not no:
        try:
            out = run(tgt, "%s on %d %s || true" % (PATH, seconds, " ".join([why] + ([question] if question else []))), (key + "\n").encode()).decode(errors="replace")
        except KiwiError:
            raise KiwiError("%s: %s" % (host.name, _cut_off(tgt, run)))
        no = _refused(out)
    got = re.search(r"^on (\d+)\s*$", out, re.M)
    if no or not got:
        raise KiwiError("%s: Self-unlock is not on. %s" % (host.name, no or "It did not say why."))
    return int(got.group(1))


def _cut_off(tgt, run):
    """The connection ended while it was turned on, which goes on there without it: the machine is asked how it is now."""
    try:
        out = run(tgt, "flock -w 120 %s.lock true; %s state" % (ON, PATH)).decode(errors="replace")
    except KiwiError:
        return "The connection ended while Self-unlock was turned on, and it does not answer now. Its next report says whether it is on."
    got = re.search(r"^on (\d+) ", out, re.M)
    if got:
        return "The connection ended, but Self-unlock is on until %s." % util.at(int(got.group(1)))
    return "Self-unlock is not on: the connection ended." + (" " + LEFT if "stuck" in out.split() else "")


def turn_off(host, tgt, why="", run=remote.run):
    """Taken back. `why`: only when it was turned on for that. KiwiError when its key slot is still there. The machine gets the
    script again first: its files may be older than its disk's header (put back from a snapshot)."""
    out = run(tgt, "set -eu\n%s%s%s off %s 2>&1 || echo stays" % (unitsh.PRELUDE, PUT, PATH, why)).decode(errors="replace")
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
    if re.fullmatch(QUESTION, str(raw.get("self_ask") or "")):
        out["self_ask"] = raw["self_ask"]
    return out


# for facts.PROBE: the TPM, whether Self-unlock is on, whether it was at this start, and its maintenance window's question
PROBE = r"""kv tpm "$(cat /sys/class/tpm/tpm0/tpm_version_major 2>/dev/null)"
if [ -x PATH ]; then kv self_unlock "$(PATH state 2>/dev/null)"
elif [ -n "$(self_slot "$kiwi_disk")" ]; then kv self_unlock stuck; fi      # (its files are older than its disk's header)
[ ! -s STARTED ] || kv self_started "$(head -c 20 STARTED | tr -cd a-z)"
[ ! -e FIRMWARE ] || kv firmware_waits yes
[ -z "$(find ASK -mmin -MINUTES 2>/dev/null)" ] || kv self_ask "$(head -c 40 ASK | tr -cd 0-9a-f-)"
[ -z "$(find TQUESTION -mmin -5 2>/dev/null)" ] || kv tang_ask "$(head -c 40 TQUESTION | tr -cd 0-9a-f-)"
""".replace("TQUESTION", TANG_ASK).replace("PATH", PATH).replace("STARTED", STARTED).replace("ASK", ASK).replace("FIRMWARE", FIRMWARE) \
    .replace("MINUTES", str(ASKED // 60))


def asked(body, what="self_ask"):
    """The question of a machine's maintenance window for Self-unlock (its report, bytes), a new one each time; "" for none.
    `tang_ask`: its question for its Tang servers, before a planned restart."""
    from . import facts
    m = re.search(("^%s=(%s)$" % (what, QUESTION)).encode(), facts.directives(body), re.M)
    return m.group(1).decode() if m else ""


def ended(had, body):
    """Did it end without a restart between these two reports of a machine (bytes): its hours over, or an update that did not
    restart it? Not when a person took it back before, or a restart used it."""
    from . import facts
    had, body = facts.directives(had), facts.directives(body)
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
    if not facts["tpm2"]:
        return WHY_NOT["tpm"]
    return WHY_NOT["firmware"] if facts.get("firmware_waits") else ""


def ask(name, s):
    """The question before it is turned on for the next reboot, [heading, body, verb], on every surface. `s`: shown()'s."""
    n = s.get("hours") or HOURS
    return ["Turn on Self-unlock for %s?" % name, "Its TPM unlocks its disk at the next reboot, once, within %d hour%s. %s" % (
        n, "" if n == 1 else "s", THEFT), "Turn on"]


def shown(row, facts):
    """Self-unlock of one machine for every surface: `can`, else `why` not; on `until` (seconds since 1970) for a `restart` or
    an `update` (`for`), or `stuck`; and its settings, `updates` and `hours`. `row`: unlock.picture's, `facts`: its last report's."""
    why, on = cannot(row.get("way"), facts), (facts or {}).get("self_unlock") or {}
    return dict(row.get("self_unlock") or {}, can=not why, why=why, until=on.get("until"), stuck=bool(on.get("stuck")),
                **({"for": on["why"]} if on.get("why") else {}))
