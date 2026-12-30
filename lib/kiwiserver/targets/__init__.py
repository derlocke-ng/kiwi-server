"""The operating systems: one folder each, which says what it can do (its __init__.py) and holds what makes its install media.

coreos / ucore  -> Butane -> Ignition -> coreos-installer iso customize
debian          -> preseed.cfg + /kiwi-server files -> netinst ISO rebuilt with xorriso
armbian         -> the board's own disk image with the first boot written in, or one built encrypted on another machine
coreos_ram      -> the live ISO with its Ignition, started every time

All but the last hand the role script to a `kiwi-role.service` that runs it on first boot.

The rest of kiwi-server asks `get(host.target)` what a system can do and never compares its name (tests/test_targets.py). A
folder's __init__.py loads nothing of kiwi-server: the settings read it first. Every system answers all of NONE:

NAME, ORDER         its name in the settings (`target`), and its place where they are listed
LABEL, ABOUT        its name and its line for a person
COMPLIANCE          the name and update description for audit documents in each language
BLOCK, BLOCK_ORDER  its own block in the settings and its place in a fleet file
DEFAULTS, EXTEND    the settings in that block and which lists a machine adds to
MAPPING             require a mapping even when unused, and treat an empty section as omitted
SECTION, fields()   editor heading and fields
EXTRA_BLOCK         another system's settings shown alongside this one
ADVANCED, SHORT_SECTION  whether the group goes under Advanced and its shorter heading there
ADD                 the ways to add a machine with this system
MEDIA               its install media: the installer format, "board" (a disk image for a card), "live" (the system)
media               the folder's media.py. FILES maps output names to suffixes. render returns their contents
                    and modes, convert optionally compiles them, and build uses this render's outputs.
                    suffix names the download, TYPES gives its file types and ENDS includes stored variants.
                    describe supplies the list fields and instructions supplies the lines for README.txt.
                    RECORDED images need the install record of their own build. disks gives the extra devices.
                    VPN_JOIN can opt an installer out of joining the VPN during installation.
Optional settings   UNTESTED marks a choice in the editors. ROLE_FIELDS overrides role settings for one system.
                    settle_address confirms a profile through a new connection. CHECK_STAGED controls the staged update probe.
actions             the instructions and actions for those media in the command, page and apps
INSTALLS            they install it on a disk of the machine, which they erase: they need `disk`
NETBOOT             the netboot app can install it
ADOPT               a machine that runs it is taken over: "ssh", "starter" (installed by the starter stick), or ""
PASSPHRASE          its block takes a LUKS password (`passphrase`) and `reencrypt`
PASSWORD_ON_MEDIA   its installer is given the LUKS password: the settings' one, or a one-time one
disk                how an installed root opens, independently of the encryption planned for new media
                    password_at_boot and plain_without_password distinguish a missing key from a plain disk.
                    without_rings and can_unbind govern first apply and later changes. window_disk is the restart rule.
boot                the boot SSH server, port, authorized key options and boot image preparation
                    prepare, install_ssh and remove manage SSH. Optional before_bind and after_bind run on either
                    side of the common Clevis binding. timeouts runs after Boot SSH removal.
BOOT, BOOT_SSH_PORT what makes its boot system, which unlocks its disk: "initramfs-tools" (Dropbear), "dracut" (sshd), or ""
UPDATES             its OS updates: "apt", "zincati", "rpm-ostree", or "image" (started from a new one)
UPDATE_SERVICES     the OS services that must skip a deferred update, in drop-in order
recovery            rebuild commands, provider instructions and any checks for restoration after reboot
ROLLBACK            it keeps the OS image it ran before and supplies rollback.row and rollback.HOLD
FIREWALL            "nftables" (kiwi-server's own rules) or "firewalld"
baseline_settings(host, bundle), baseline_lines()    the role settings and shell step for its firewall
RUNTIME             its container runtime: "packages" (its role installs it) or "image" (it is part of the system)
IN_RAM              nothing of it rests on a disk, and a restart forgets everything
SWITCHES            installed as another system, it switches to its own image with restarts, before its first role
LIKE                extend_role(role) adds this system to compatible roles made for that one
encrypted(cfg)          do the settings encrypt its system disk
one_time_password(cfg)  do its install media bring a one-time LUKS password, which the first apply replaces
noswap(cfg)             can it mount RAM that is never written to swap
window_files(host), os_updates(host)    as the functions below

The master and provider choices supply new_master(host) for the first setup.
Systems offered for home machines supply setup_fields(network, ring, ...), returning fleet lines and
whether this machine can serve a second Tang ring. Choices supply ADD_LABEL and SETUP_LABEL.
Optional validate_disk(host) and validate_image(host) check the corresponding settings, including
inherited blocks where applicable. ROOT_ERROR, SSH_FROM_ERROR and PLAIN_RINGS_ERROR explain refusals.
Optional firmware_restart(how, words) supplies the fallback for a machine without a reported restart.
Each prepare_restart(script) repairs one legacy layout on any machine where it is present.
A system that needs watching after boot supplies persistence() for saving and restoring its state.
A system updated by replacing its live image supplies renewal to check and fetch the release.
Systems with a PXE installer supply media.netboot. Those that can be adopted supply adopt_files.
"""
import copy
import functools
import importlib
import pkgutil
import types

from . import _boot, _disk, _iso_actions, _media, _recovery
# Local files in the app have always used this fallback, independently of the fleet default.
from .coreos import NAME as LOCAL_MEDIA_DEFAULT  # noqa: F401
# Machines without password settings still inherit this one setting, never the Debian password.
from .debian import BLOCK as LEGACY_REENCRYPT_BLOCK, REBOOT_UNIT  # noqa: F401

ROLE_DIR = "/var/lib/kiwi-server"
ROLE_SCRIPT = ROLE_DIR + "/role.sh"
# the machine agent from the install media (docs/design/engine.md, "A new machine"): what puts it in place and its key,
# run once after the first role, then gone; the machine reports and keeps itself current from then on, no first push
AGENT_INSTALL = ROLE_DIR + "/agent-install.sh"
AGENT_INSTALL_KEY = ROLE_DIR + "/agent-install.key"


# a name none of them has (a setting not made yet, a typing error: validate says so): it can do nothing
NONE = types.SimpleNamespace(
    boot=_boot, disk=_disk, media=_media, actions=_iso_actions, recovery=_recovery, SECTION="", EXTRA_BLOCK="", ADVANCED=False, SHORT_SECTION="", fields=lambda: [],
    COMPLIANCE={}, ADD=(), BLOCK_ORDER=0, DEFAULTS={}, EXTEND=(), MAPPING=False,
    NAME="", ORDER=0, LABEL="", ABOUT="", BLOCK="", MEDIA="", INSTALLS=False, NETBOOT=False, ADOPT="", PASSPHRASE=False,
    PASSWORD_ON_MEDIA=False, BOOT="", BOOT_SSH_PORT=22, UPDATES="", UPDATE_SERVICES=(), ROLLBACK=False, FIREWALL="", RUNTIME="", IN_RAM=False,
    SWITCHES=False, LIKE="", encrypted=lambda cfg: False, one_time_password=lambda cfg: False, noswap=lambda cfg: False,
    baseline_settings=lambda host, bundle: [], baseline_lines=lambda: [],
    window_files=lambda host: [], os_updates=lambda host: ("", []))


@functools.lru_cache(maxsize=None)
def _found():
    folders = [importlib.import_module("%s.%s" % (__name__, m.name)) for m in pkgutil.iter_modules(__path__) if m.ispkg]
    return {s.NAME: s for s in sorted(folders, key=lambda s: s.ORDER)}


def every():
    """Every operating system, in the order they are listed."""
    return list(_found().values())


def get(name):
    """The operating system of that name (`target` in the settings): its folder here, or NONE."""
    return _found().get(str(name or ""), NONE)


def for_boot_disk(name):
    """The tools for an explicit boot-disk operation, including the old OpenSSH/Dracut fallback.
    This does not decide whether a machine has such a disk. Check get(name).boot.SERVER for Boot SSH.
    """
    from . import coreos
    system = get(name)
    return system if system.boot.SERVER else coreos


def actions_for_file(filename):
    """The job describes the file it actually made, even if the machine's settings have changed."""
    return next((s.actions for s in every() if filename.endswith(s.media.ENDS)), _iso_actions)


def build_done(hosts=()):
    """Warn about disk erasure first, then cards, then live images. A remote fetch always gives the disk warning."""
    return min((get(h.target).media.DONE for h in hosts), default=_media.DONE)[1]


def boot_words(target, scratch):
    """What repeated boots of this image do, if the image itself is the running system."""
    words = getattr(get(target).media, "boot_words", None)
    return words(scratch) if words else ""


def watch_target():
    """The watch timer can be installed before the fleet has any hosts."""
    return next(s for s in every() if hasattr(s, "persistence"))


def for_add(way):
    """The system chosen by a particular way of adding a machine."""
    return next(s for s in every() if way in s.ADD)


DEFAULT = for_add("default").NAME


def default_first():
    return sorted(every(), key=lambda s: s.NAME != DEFAULT)


def add_names():
    return [s.NAME for s in default_first() if "home" in s.ADD]


def choices():
    return [s for s in default_first() if "choice" in s.ADD]


def option(name, label):
    """The same trial status in the first network and Add, including readers that only display the label."""
    item = {"value": name, "label": label}
    if getattr(get(name), "UNTESTED", False):
        item["untested"] = True
    return item


def listed(names, conjunction):
    if len(names) < 2:
        return "".join(names)
    return "%s %s %s" % (", ".join(names[:-1]), conjunction, names[-1])


def choice_error(names):
    return "the operating system is " + listed(names, "or")


def unlock_line(ring):
    return "    unlock: { ssh: true%s }" % (", rings: [%s]" % ring if ring else "")


def editor_fields(block, defaults, **fields):
    """The editor shows an unset value as empty text and keeps its own copy of list defaults."""
    return [dict(spec, path=(block, key), default="" if defaults[key] is None else copy.deepcopy(defaults[key]))
            for key, spec in fields.items()]


def agent_files(host):
    """{path: (text, mode)} of the agent for the install media, or {} (a network without a control node)."""
    text, key = getattr(host, "agent_install", None), getattr(host, "agent_key", None)
    if not text or not key:
        return {}
    return {AGENT_INSTALL: (text, 0o700), AGENT_INSTALL_KEY: (key, 0o600)}
ROLE_MARKER = ROLE_DIR + "/role.done"

# The update window's restart, the same script on Debian, Armbian (window-restart.sh, from
# kiwi-reboot-if-required.timer) and uCore (staged-reboot.sh, from kiwi-staged-reboot.timer): into a staged
# rpm-ostree deployment, or for an update that waits for a restart (/run/reboot-required). Never after the
# window's end, by the clock (a machine asleep in between wakes past it). While fwupd writes a firmware
# update it holds a lock that blocks a shutdown, and a restart asked by root would not wait for it: the
# restart waits for that lock, and only that one (a session's lock that never goes would hold every
# update back), until the window's end; then it leaves the restart to the next window and writes who held
# it (HELD_FILE: the machine says so, a problem on its page). Not `systemctl reboot --check-inhibitors=yes`:
# that also refuses for every lock and every session, kiwi-server's own SSH among them. It waits the same way for
# the machine's own backup jobs while they run (the nightly backup, its restore test, a backup server's offsite
# copy: BACKUP_JOBS): how long they take nobody knows beforehand, so the window cannot be placed around them, and a
# window moved after its Tang servers' machines' (windows.py) may land on them; at the window's end the restart
# waits for the next one, says who held it (HELD_FILE), and that one does not wait for them (SKIPPED_FILE). Its rings are asked again right before the restart: they may have gone while it waited.
WINDOW_MARK = "kiwi-window-restart 6"       # what an older machine's copy lacks (firmware.prepare_script)
WINDOW_SCRIPT = ROLE_DIR + "/window-restart.sh"
HELD_FILE = "/run/kiwi-server/restart-held"
# a window whose restart a backup job held back to its end: "BEGIN JOB". The next window does not wait for backup
# jobs (the offsite copy resumes, the backup and the restore test try again on their timers): a backup that runs
# through every window would hold an update back for good
SKIPPED_FILE = ROLE_DIR + "/window-skipped"
RINGS_ANSWER = "/usr/local/sbin/kiwi-rings-answer"     # unlock.RINGS_ANSWER_PATH (a test keeps them the same)
AGENT = "/usr/local/sbin/kiwi-agent"                  # machineagent.SCRIPT_PATH
TANG_ASK = "/run/kiwi-server/tang.ask"                  # its maintenance window asks the control node to let its Tang servers answer
KEY_ONLY = "/usr/local/sbin/kiwi-key-only"             # unlock.KEY_ONLY_PATH (as RINGS_ANSWER)
GATE = "/usr/local/sbin/kiwi-standby"                  # partstandby.GATE_PATH (as RINGS_ANSWER)
APPLY_LOCK = "/run/kiwi-apply.lock"                   # machineagent.APPLY_LOCK: held by whatever applies there
GATE_ASKS = "kiwi-standby heard 2"                     # partstandby.HEARD: a gate that answers the window's question
# the backup jobs a restart waits for (modules backup and backup-server): running, not waiting to try again
BACKUP_JOBS = "kn-backup.service kn-backup-test.service '*-backup-offsite.service'"
# logind's locks (busctl's answer: a(ssssuu) N "what" "who" "why" "mode" uid pid ...) read token by token:
# the first that blocks a shutdown and is fwupd's, as "who (why)". Plain POSIX awk, no single quote.
FWUPD_LOCK_AWK = r"""
{ s = s $0 " " }
END {
    n = 0; i = 1; len = length(s)
    while (i <= len) {
        c = substr(s, i, 1)
        if (c == "\"") {
            if (!match(substr(s, i + 1), /^([^"\\]|\\.)*"/)) break
            n++; tok[n] = substr(s, i + 1, RLENGTH - 1); i += RLENGTH + 1
        } else if (c == " " || c == "\t") i++
        else { match(substr(s, i), /^[^ \t]+/); n++; tok[n] = substr(s, i, RLENGTH); i += RLENGTH }
    }
    if (tok[1] != "a(ssssuu)") exit
    for (j = 3; j + 5 <= n; j += 6) {
        if (index(":" tok[j] ":", ":shutdown:") && tok[j + 3] == "block" && (tok[j + 1] == "fwupd" || tok[j + 1] == "fwupdmgr")) {
            print tok[j + 1] " (" tok[j + 2] ")"
            exit
        }
    }
}"""
STAGED_PROBE = r'''if command -v rpm-ostree >/dev/null 2>&1 && rpm-ostree status --json 2>/dev/null | grep -Eq '"staged" *: *true'; then
    why="staged update found"
elif'''
WINDOW_RESTART = r'''#!/bin/sh
# kiwi-server: the update window's restart (%(mark)s; targets/__init__.py). Its timer starts it at the window's
# beginning. Never after the window's end; while fwupd writes a firmware update, or one of its backup jobs runs, it
# waits, until that end at most. With Self-unlock for updates it has that turned on first (selfunlock.py).
%(check)skiwi_skipped >/dev/null && exit 0
self=%(self)s
timer=${1:-kiwi-staged-reboot}
why=""
%(staged)s [ -e /run/reboot-required ]; then
    why="an update waits for a restart (/run/reboot-required)"
fi
if [ -z "$why" ]; then rm -f %(skipped)s; echo "no reboot required"; exit 0; fi
# the window: its timer's own time (as it was installed), else the settings', and how long it lasts
at=$(systemctl show -p TimersCalendar --value "$timer.timer" 2>/dev/null \
     | sed -n 's/.*OnCalendar=[^;]* \([0-2][0-9]:[0-5][0-9]\):[0-5][0-9] ;.*/\1/p' | head -n 1)
begin=$(date -d "today ${at:-%(time)s}" +%%s) || exit 0
[ "$begin" -le "$(date +%%s)" ] || begin=$((begin - 86400))
end=$((begin + %(minutes)d * 60))
# its backup jobs are waited for, unless they held the restart of a window before this one back to its end
jobs=1
if [ -s %(skipped)s ] && [ "$(cut -d' ' -f1 %(skipped)s)" != "$begin" ]; then jobs=0; fi
held() { busctl call org.freedesktop.login1 /org/freedesktop/login1 org.freedesktop.login1.Manager ListInhibitors 2>/dev/null | awk '%(awk)s'; }
# its own backup jobs while they run (not one that waits to try again): "kn-backup.service", or nothing
busy() { [ "$jobs" = 1 ] || return 0; systemctl list-units --no-legend --plain --state=activating,active,deactivating %(jobs)s 2>/dev/null \
         | awk '$4 != "auto-restart" && $4 != "exited" { print $1; exit }'; }
# Self-unlock for updates: this machine's report asks, and the control node turns it on. It answers within minutes or not at
# all (it is away, no TPM, no room): then its Tang servers and its LUKS password count, as without it. Not before a firmware
# update, which its TPM may take for another machine
self_on() { [ -x %(unlock)s ] && %(unlock)s ready >/dev/null; }
self_ask() {
    if [ -x %(agent)s ] && [ ! -e %(firmware)s ] && [ "$(cat /sys/class/tpm/tpm0/tpm_version_major 2>/dev/null)" = 2 ] \
            && lsblk -n -s -o TYPE "$(findmnt -n -o SOURCE --target /var/lib | sed 's/\[.*//')" 2>/dev/null | grep -qx crypt && ! self_on; then
        # (a question of its own: turned on for this one alone, not once this window has given up)
        mkdir -p /run/kiwi-server && cat /proc/sys/kernel/random/uuid > %(ask)s
        systemctl start --no-block kiwi-agent.service 2>/dev/null
        n=0; while [ $n -lt %(asked)d ] && [ -e %(ask)s ] && [ "$(left)" -gt 0 ]; do sleep 5; n=$((n + 5)); done
        rm -f %(ask)s
    fi
    if self_on; then echo "$why: Self-unlock is on"; return; fi
    n=$(left); [ "$n" -lt 1800 ] || n=1800
    if [ -x %(rings)s ] && [ "$n" -gt 0 ]; then %(rings)s "$n"; fi
}
left() { echo $((end - 60 - $(date +%%s))); }       # seconds until its window's last minute
stay() { [ ! -x %(unlock)s ] || %(unlock)s off update; exit 0; }
# an app here with a warm standby waits after the boot for the word of its standby or the control node (partstandby.py): the
# restart only while one of them answers. Asked of a gate that knows the question (%(asks)s; an older one, until its next apply,
# is not asked: as before). 0: they answer, or nothing here waits for them; 1: silent, $told the apps (APP:STANDBY, as many
# as fit the held line); 2: the check failed, $told its exit status
ask() {
    [ -x %(gate)s ] && grep -qF '%(asks)s' %(gate)s 2>/dev/null || return 0
    told=$(%(gate)s heard%(only)s 2>/dev/null); rc=$?
    case $rc in
        0) [ "$(cut -d' ' -f2 %(held)s 2>/dev/null)" != standby ] || rm -f %(held)s; return 0 ;;     # (that reason is gone)
        3) apps=''; for a in $told; do [ $((${#apps} + ${#a})) -lt 90 ] || break; apps="$apps $a"; done
           told=${apps# }; [ -n "$told" ] || told="?:?"; return 1 ;;
        *) told=$rc; return 2 ;;
    esac
}
# the window left out for them (HELD_FILE "FIRST standby N BEGIN APP:STANDBY..." or "... BEGIN failed STATUS": since when, how
# many windows in a row, each window once; gone with the next boot or with an answer), and why
left_out() {
    first=$(date +%%s) n=1 t='' k='' c='' b=''
    [ ! -f %(held)s ] || read -r t k c b _ < %(held)s
    if [ "$k" = standby ]; then case "$t$c$b" in ''|*[!0-9]*) ;; *) first=$t n=$c; [ "$b" = "$begin" ] || n=$((c + 1)) ;; esac; fi
    if [ "$1" = 1 ]; then what=$told; else what="failed $told"; fi
    mkdir -p /run/kiwi-server && echo "$first standby $n $begin $what" > %(held)s.new && mv -f %(held)s.new %(held)s
    if [ "$1" = 1 ]; then echo "$why, but neither the warm standby ($told) nor the control node answers: the next window"
    else echo "$why, but the check whether its warm standby answers failed (kiwi-standby heard: exit $told): the next window"; fi
    stay
}
# waited for first, until the window's last minute, before its turn among two masters or Self-unlock is asked for
while ask; r=$?; [ "$r" != 0 ] && [ "$(left)" -gt 0 ]; do sleep 30; done
[ "$r" = 0 ] || left_out "$r"
%(turn)swhile :; do
    kiwi_skipped >/dev/null && stay
    who=$(held); job=$(busy)
    [ -n "$who$job" ] || %(free)s
    if [ "$(date +%%s)" -ge $((end - 60)) ]; then
        if [ -n "$who" ]; then
            mkdir -p /run/kiwi-server && echo "$(date +%%s) $who" > %(held)s.new && mv -f %(held)s.new %(held)s
            echo "$why, but $who held the restart back until the window's end: the next window"
        else
            mkdir -p /run/kiwi-server && echo "$(date +%%s) $job" > %(held)s.new && mv -f %(held)s.new %(held)s
            echo "$begin $job" > %(skipped)s
            echo "$why, but $job still ran at the window's end: the next window, which does not wait for it"
        fi
        stay
    fi
    sleep 30
done
if [ "$(date +%%s)" -ge "$end" ]; then echo "$why, but its update window is over: the next window"; stay; fi
# its warm standby or the control node, asked again now: they may have gone while it waited (what it claimed is given back)
ask; r=$?
[ "$r" = 0 ] || left_out "$r"
# its rings, asked again now (0: none needed, or enough answer); a disk with its LUKS password only. Where they are silent for
# it, its report asks first (Planned restarts, docs/design/unlock.md): the control node has them answer for it for some minutes
# where its At boot lets it, and every required one must then give its key
if [ -x %(rings)s ] && ! %(rings)s >/dev/null && [ -x %(agent)s ]; then
    mkdir -p /run/kiwi-server && cat /proc/sys/kernel/random/uuid > %(tang_ask)s
    systemctl start --no-block kiwi-agent.service 2>/dev/null
    %(rings)s 90 >/dev/null || true
    rm -f %(tang_ask)s
fi
if [ -x %(rings)s ] && ! %(rings)s; then echo "$why, but the rings that open its disk do not answer: a later window"; stay; fi
if [ -x %(key)s ] && ! %(key)s; then echo "$why, but nobody would unlock its disk: a later window"; stay; fi
if [ "$(date +%%s)" -ge "$end" ]; then echo "$why, but its update window is over: the next window"; stay; fi
# an apply over SSH or the machine agent's own (they hold %(lock)s) ends first, and none begins until the reboot: one cut off
# in its middle left a disk's binding or its boot system half made (the review of 26 Dec 2026)
if command -v flock >/dev/null 2>&1; then
    exec 8>>%(lock)s
    n=$(left); [ "$n" -gt 0 ] || n=1
    if ! flock -w "$n" 8; then echo "$why, but an apply ran until the window's end: the next window"; stay; fi
fi
kiwi_skipped >/dev/null && stay
rm -f %(held)s %(skipped)s
echo "$why, rebooting"
mkdir -p /run/kiwi-server && echo "an update (its update window)" > /run/kiwi-server/going-down
%(go)ssystemctl reboot && exit 0
rm -f /run/kiwi-server/going-down
echo "$why, but the reboot was refused: the next window"
%(back)sstay
'''
# one of two masters in use reboots while the other one carries the network (turns.py): it waits for its turn, and gives it
# back where it does not reboot after all
WINDOW_TURN = r'''# one of two masters in use: only while the other one carries the network
turn() {
    [ -f %(path)s ] || return 0
    said=$(/bin/bash %(path)s restart "$end") || {
        said=$(printf '%%s\n' "$said" | tail -n 1)
        mkdir -p /run/kiwi-server && echo "$(date +%%s) master: $said" > %(held)s.new && mv -f %(held)s.new %(held)s
        echo "$why, but $said: the next window"
        stay
    }
    trap '/bin/bash %(path)s done' EXIT
    kiwi_skipped >/dev/null && stay
    who=$(held); job=$(busy)        # (that may have taken an hour)
    [ -z "$who$job" ] || { /bin/bash %(path)s done; return 1; }
}
'''


def window_restart_sh(host):
    """The update window's restart for this machine: its window's time and length from its settings."""
    from .. import selfunlock, turns, updateskip
    u, two, itself = host.updates(), turns.other(host) is not None, selfunlock.updates(host)
    # what comes once nothing holds it back: its turn (it may take an hour), then Self-unlock (minutes), and who holds it back is asked again
    free = {(False, False): "break",
            (True, False): "{ turn && break; continue; }",
            (False, True): "{ [ \"$self\" = updates ] || break; self=asked; self_ask; continue; }",
            (True, True): "{ turn || continue; [ \"$self\" = updates ] || break; self=asked; self_ask; [ -n \"$(held)$(busy)\" ] || break; "
                          "/bin/bash %s done; continue; }" % turns.PATH}[two, itself]
    staged = STAGED_PROBE if getattr(get(getattr(host, "target", "")), "CHECK_STAGED", True) else "if"
    return WINDOW_RESTART % {"staged": staged, "mark": WINDOW_MARK, "check": updateskip.CHECK, "time": u["time"], "minutes": int(u["length_minutes"]),
                             "self": "updates" if itself else "", "unlock": selfunlock.PATH,
                             "ask": selfunlock.ASK, "asked": selfunlock.ASKED, "firmware": selfunlock.FIRMWARE, "key": KEY_ONLY, "agent": AGENT,
                             "awk": FWUPD_LOCK_AWK, "held": HELD_FILE, "rings": RINGS_ANSWER, "tang_ask": TANG_ASK, "jobs": BACKUP_JOBS,
                             "skipped": SKIPPED_FILE, "gate": GATE, "asks": GATE_ASKS, "lock": APPLY_LOCK,
                             # the control node itself: its own answer says nothing about the time after its boot
                             "only": " standby" if "control" in (getattr(host, "modules", None) or ()) else "",
                             "turn": WINDOW_TURN % {"path": turns.PATH, "held": HELD_FILE} if two else "",
                             "free": free, "go": "trap - EXIT\n" if two else "",
                             "back": "/bin/bash %s done\n" % turns.PATH if two else ""}


def window_files(host):
    """[(path, text, mode, unit, beside)]: its maintenance window on the machine, as its install media write it, in
    the order they are written: the timer and script of its window's restart (Debian, Armbian, uCore; on Debian and
    Armbian the unit that runs the script too) or Zincati's strategy (CoreOS), and the unit that takes a new one
    (try-restart; never the restart's own unit: that would restart the machine now). The role's window step
    (roles.window_lines) writes them anew where they are there and differ: until then only install media wrote them,
    and a new time never reached a running machine. `beside`: one that is not there is written where that file is.
    None in RAM (coreos-ram): the boot from a new ISO is its update."""
    return get(host.target).window_files(host)


def os_updates(host):
    """(how its OS updates are installed, [(path, text)]) as the role keeps them on a running machine (roles.os_updates
    step): "apt", unattended-upgrades and its apt settings (Debian, Armbian: debian.install.update_files); "rpm-ostree", its
    timer that stages them (uCore); "instead-of-zincati", the same on Fedora CoreOS with Tang servers (coreos.install.stages);
    "", nothing (CoreOS: Zincati's strategy is a window file; in RAM: a new ISO). Its
    install media set them once (late_script, adopt, Ignition); this brings a later change of updates.enabled."""
    return get(host.target).os_updates(host)


def on_calendar(days, time_hhmm):
    """systemd OnCalendar= for 'these weekdays at HH:MM' (local time)."""
    days = [d for d in (days or []) if d]
    prefix = ",".join(days) + " " if days else ""
    return "%s*-*-* %s:00" % (prefix, time_hhmm)


def role_unit(host, extra_conditions=(), after=("network-online.target",)):
    """The first-boot unit. It stays enabled: the marker file is the only
    thing that stops it, so a failed run is retried on the next boot and
    shows up on the console instead of disappearing."""
    lines = [
        "[Unit]",
        "Description=Kiwi Server first-boot role setup (%s on %s)" % (host.role, host.hostname),
        "Documentation=https://github.com/derlocke-ng/kiwi-server",
        "After=%s" % " ".join(after),
        "Wants=network-online.target",
        "ConditionPathExists=!%s" % ROLE_MARKER,
    ]
    for c in extra_conditions:
        lines.append("ConditionPathExists=%s" % c)
    lines += [
        "",
        "[Service]",
        "Type=oneshot",
        "RemainAfterExit=yes",
        "ExecStart=/usr/bin/bash %s" % ROLE_SCRIPT,
        "SuccessExitStatus=76",     # the role took effect. Its agent must start even when an image waits.
        # its machine agent, when the media brought it: once, after a role that worked
        "ExecStartPost=-/usr/bin/bash -c '[ -f %s ] || exit 0; /usr/bin/bash %s < %s && rm -f %s %s'"
        % (AGENT_INSTALL, AGENT_INSTALL, AGENT_INSTALL_KEY, AGENT_INSTALL, AGENT_INSTALL_KEY),
        "StandardOutput=journal+console",
        "StandardError=journal+console",
        "TimeoutStartSec=0",
        "",
        "[Install]",
        "WantedBy=multi-user.target",
        "",
    ]
    return "\n".join(lines)
