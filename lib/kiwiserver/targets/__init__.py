"""Target backends: how a host's base system is installed and configured.

coreos / ucore  -> Butane -> Ignition -> coreos-installer iso customize
debian          -> preseed.cfg + /kiwi-server files -> netinst ISO rebuilt with xorriso

Both hand the role script to a `kiwi-role.service` that runs it on first boot.
"""
ROLE_DIR = "/var/lib/kiwi-server"
ROLE_SCRIPT = ROLE_DIR + "/role.sh"
# the machine agent from the install media (docs/design/engine.md, "A new machine"): what puts it in place and its key,
# run once after the first role, then gone; the machine reports and keeps itself current from then on, no first push
AGENT_INSTALL = ROLE_DIR + "/agent-install.sh"
AGENT_INSTALL_KEY = ROLE_DIR + "/agent-install.key"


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
WINDOW_MARK = "kiwi-window-restart 3"       # what an older machine's copy lacks (firmware.prepare_script)
WINDOW_SCRIPT = ROLE_DIR + "/window-restart.sh"
HELD_FILE = "/run/kiwi-server/restart-held"
# a window whose restart a backup job held back to its end: "BEGIN JOB". The next window does not wait for backup
# jobs (the offsite copy resumes, the backup and the restore test try again on their timers): a backup that runs
# through every window would hold an update back for good
SKIPPED_FILE = ROLE_DIR + "/window-skipped"
RINGS_ANSWER = "/usr/local/sbin/kiwi-rings-answer"     # unlock.RINGS_ANSWER_PATH (a test keeps them the same)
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
WINDOW_RESTART = r'''#!/bin/sh
# kiwi-server: the update window's restart (%(mark)s; targets/__init__.py). Its timer starts it at the window's
# beginning. Never after the window's end; while fwupd writes a firmware update, or one of its backup jobs runs, it
# waits, until that end at most.
timer=${1:-kiwi-staged-reboot}
why=""
if command -v rpm-ostree >/dev/null 2>&1 && rpm-ostree status --json 2>/dev/null | grep -Eq '"staged" *: *true'; then
    why="staged update found"
elif [ -e /run/reboot-required ]; then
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
%(turn)swhile :; do
    who=$(held); job=$(busy)
    [ -n "$who$job" ] || %(free)s
    if [ "$(date +%%s)" -ge $((end - 60)) ]; then
        if [ -n "$who" ]; then
            mkdir -p /run/kiwi-server && echo "$(date +%%s) $who" > %(held)s
            echo "$why, but $who held the restart back until the window's end: the next window"
        else
            mkdir -p /run/kiwi-server && echo "$(date +%%s) $job" > %(held)s
            echo "$begin $job" > %(skipped)s
            echo "$why, but $job still ran at the window's end: the next window, which does not wait for it"
        fi
        exit 0
    fi
    sleep 30
done
if [ "$(date +%%s)" -ge "$end" ]; then echo "$why, but its update window is over: the next window"; exit 0; fi
# its rings, asked again now (0: none needed, or enough answer)
if [ -x %(rings)s ] && ! %(rings)s; then echo "$why, but the rings that open its disk do not answer: a later window"; exit 0; fi
rm -f %(held)s %(skipped)s
echo "$why, rebooting"
mkdir -p /run/kiwi-server && echo "an update (its update window)" > /run/kiwi-server/going-down
%(go)s
'''
# one of two masters in use reboots while the other one carries the network (turns.py): it waits for its turn, and gives it
# back where it does not reboot after all
WINDOW_TURN = r'''# one of two masters in use: only while the other one carries the network
turn() {
    [ -f %(path)s ] || return 0
    said=$(/bin/bash %(path)s restart "$end") || {
        said=$(printf '%%s\n' "$said" | tail -n 1)
        mkdir -p /run/kiwi-server && echo "$(date +%%s) master: $said" > %(held)s
        echo "$why, but $said: the next window"
        exit 0
    }
    trap '/bin/bash %(path)s done' EXIT
    who=$(held); job=$(busy)        # (that may have taken an hour)
    [ -z "$who$job" ] || { /bin/bash %(path)s done; return 1; }
}
'''


def window_restart_sh(host):
    """The update window's restart for this machine: its window's time and length from its settings."""
    from .. import turns
    u, two = host.updates(), turns.other(host) is not None
    return WINDOW_RESTART % {"mark": WINDOW_MARK, "time": u["time"], "minutes": int(u["length_minutes"]),
                             "awk": FWUPD_LOCK_AWK, "held": HELD_FILE, "rings": RINGS_ANSWER, "jobs": BACKUP_JOBS,
                             "skipped": SKIPPED_FILE,
                             "turn": WINDOW_TURN % {"path": turns.PATH, "held": HELD_FILE} if two else "",
                             "free": "{ turn && break; continue; }" if two else "break",
                             "go": "trap - EXIT\nsystemctl reboot || /bin/bash %s done" % turns.PATH if two else "systemctl reboot"}


REBOOT_UNIT = "/etc/systemd/system/kiwi-reboot-if-required.service"


def window_files(host):
    """[(path, text, mode, unit, beside)]: its maintenance window on the machine, as its install media write it, in
    the order they are written: the timer and script of its window's restart (Debian, Armbian, uCore; on Debian and
    Armbian the unit that runs the script too) or Zincati's strategy (CoreOS), and the unit that takes a new one
    (try-restart; never the restart's own unit: that would restart the machine now). The role's window step
    (roles.window_lines) writes them anew where they are there and differ: until then only install media wrote them,
    and a new time never reached a running machine. `beside`: one that is not there is written where that file is.
    A Debian or Armbian machine installed before 2.338.0 has a unit that restarts at once, in one line, and no
    script (two of kiwi2's, 14 Dec 2026): it gets the script, then the unit that runs it. Its guards are the
    unit's drop-ins (unlock.py's rings and key-only), which stay. None in RAM (coreos-ram): the boot from a new ISO
    is its update."""
    from . import coreos, debian
    if host.target in ("debian", "armbian"):
        svc, timer = debian.reboot_units(host)
        return [(WINDOW_SCRIPT, window_restart_sh(host), 0o755, "", REBOOT_UNIT),
                (REBOOT_UNIT, svc, 0o644, "", ""),
                ("/etc/systemd/system/kiwi-reboot-if-required.timer", timer, 0o644, "kiwi-reboot-if-required.timer", "")]
    if host.target == "ucore":
        timer = next(u["contents"] for u in coreos.staged_reboot_units(host) if u["name"] == "kiwi-staged-reboot.timer")
        return [("/etc/systemd/system/kiwi-staged-reboot.timer", timer, 0o644, "kiwi-staged-reboot.timer", ""),
                (coreos.STAGED_REBOOT_SCRIPT, coreos.staged_reboot_sh(host), 0o755, "", "")]
    if coreos.stages(host):
        # Fedora CoreOS whose disk opens through Tang servers. One installed before it had any ran under Zincati: what
        # takes its place is written beside Zincati's own file, each beside the one before it
        units = {u["name"]: u["contents"] for u in coreos.staged_reboot_units(host)}
        service, timer = "/etc/systemd/system/kiwi-staged-reboot.service", "/etc/systemd/system/kiwi-staged-reboot.timer"
        return [(coreos.STAGED_REBOOT_SCRIPT, coreos.staged_reboot_sh(host), 0o755, "", coreos.ZINCATI_WINDOW),
                (service, units["kiwi-staged-reboot.service"], 0o644, "", coreos.STAGED_REBOOT_SCRIPT),
                (timer, units["kiwi-staged-reboot.timer"], 0o644, "kiwi-staged-reboot.timer", service)]
    if host.target == "coreos":
        return [(coreos.ZINCATI_WINDOW, coreos.zincati_config(host), 0o644, "zincati.service", "")]
    return []


def os_updates(host):
    """(how its OS updates are installed, [(path, text)]) as the role keeps them on a running machine (roles.os_updates
    step): "apt", unattended-upgrades and its apt settings (Debian, Armbian: debian.update_files); "rpm-ostree", its
    timer that stages them (uCore); "instead-of-zincati", the same on Fedora CoreOS with Tang servers (coreos.stages);
    "", nothing (CoreOS: Zincati's strategy is a window file; in RAM: a new ISO). Its
    install media set them once (late_script, adopt, Ignition); this brings a later change of updates.enabled."""
    from . import coreos, debian
    if host.target in ("debian", "armbian"):
        return "apt", debian.update_files(host)
    if host.target == "ucore":
        return "rpm-ostree", []
    if coreos.stages(host):
        return "instead-of-zincati", []
    return "", []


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
