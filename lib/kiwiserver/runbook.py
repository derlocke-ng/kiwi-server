"""The runbook (docs/design/runbook.md): what happens in which case, as the admins wrote it
beforehand in the fleet file. Fixed lists of cases and actions, no rule language; the first line
that fits a machine (and a part) wins; a case no line covers is told, and nothing is done, but for the
two that `acting` names (a certificate is renewed, `recovery:` is what is left for a machine that is gone).

    defaults:
      runbook:
        - { case: part-down, for: "role:node", do: restart, after: 2, tries: 3 }
        - { case: machine-gone, for: sorbet, do: restart, after: 15 }

The machine acts on its own cases (ON_MACHINE), the control node on machine-gone (watchdog.py), backup-overdue
and certificate-due (Control.backups_due, certificates_due). Nothing acts on cut-off yet: `stop` is taken, and
its words say that the apps keep running."""
import math

from . import targets as systems
from . import unitsh
from .util import KiwiError

# case: (who sees it, its actions, what it is in words)
CASES = {
    "part-down": ("machine", ("restart", "tell"), "an app is down"),
    # old snapshots are pruned from where the keys are (kiwi-server prune): a machine cannot delete its backups
    "disk-full": ("machine", ("prune-images", "tell"), "its disk fills up"),
    "update-failed": ("machine", ("roll-back", "tell"), "an update fails"),
    "cut-off": ("machine", ("keep-running", "stop", "tell"), "it is cut off from the network"),
    "machine-gone": ("control", ("restart", "tell"), "it is unreachable"),
    "backup-overdue": ("control", ("backup-now", "tell"), "its backup is overdue"),
    "certificate-due": ("control", ("apply", "tell"), "a certificate from the network's CA runs out"),
}
BACKUP_LATE = 36 * 60       # minutes: a backup older than this is overdue, unless its line's `after` says
BACKUP_CHECK = 6 * 60       # minutes between two checks for one (Control.loop)
BACKUP_AGAIN = 7 * 24 * 60  # minutes after which its `tries` start again: a spent count holds no backup off for good
NO_CONTROL = "no control node"
# what an action reads of its line, besides case, for and do (a restart of a machine that is gone: three a day, watchdog.A_DAY)
USES = {("part-down", "restart"): ("after", "tries"), ("disk-full", "prune-images"): ("at",),
        ("update-failed", "roll-back"): ("after", "tries"), ("machine-gone", "restart"): ("after", "standby"),
        ("machine-gone", "tell"): ("after", "standby"),
        ("backup-overdue", "backup-now"): ("after", "tries")}
KEYS = ("case", "for", "do", "after", "tries", "at")
DOING = {"none": "nothing is done", "restart": "restarted", "tell": "you are told", "prune-images": "old images of its apps are removed",
         "roll-back": "it goes back to the OS image before when an app that ran does not run any more",
         "keep-running": "it keeps running", "stop": "it keeps running, stopping its apps is not built yet",
         "backup-now": "a backup starts", "apply": "it is applied"}


def lines(cfg, where="runbook"):
    """The lines of a machine's (or the defaults') `runbook`, checked: [dict]."""
    raw = (cfg or {}).get("runbook") or []
    if not isinstance(raw, list):
        raise KiwiError("%s: a list of lines, each with case, for and do" % where)
    out = []
    for i, line in enumerate(raw):
        at = "%s[%d]" % (where, i)
        if not isinstance(line, dict):
            raise KiwiError("%s: a line is a map with case, for and do" % at)
        bad = [k for k in line if k not in KEYS]
        if bad:
            raise KiwiError("%s: unknown key %s (%s)" % (at, ", ".join(map(str, bad)), ", ".join(KEYS)))
        case = line.get("case")
        if not isinstance(case, str) or case not in CASES:
            raise KiwiError("%s: case is one of %s" % (at, ", ".join(CASES)))
        do = line.get("do")
        if do not in CASES[case][1]:
            raise KiwiError("%s: for %s, do is one of %s" % (at, case, ", ".join(CASES[case][1])))
        who = line.get("for", "all")
        if not isinstance(who, str) or not who.strip():
            raise KiwiError("%s: for is all, a machine's name, role:NAME, site:NAME or part:NAME" % at)
        if who.partition(":")[0] not in ("role", "site", "part") and ":" in who:
            raise KiwiError("%s: for is all, a machine's name, role:NAME, site:NAME or part:NAME" % at)
        for k in ("after", "tries", "at"):
            if k in line and (not isinstance(line[k], int) or isinstance(line[k], bool) or line[k] < 0):
                raise KiwiError("%s: %s is a whole number" % (at, k))
        if "at" in line and (case != "disk-full" or line["at"] > 100):
            raise KiwiError("%s: at is for disk-full, a percentage of the disk" % at)
        out.append(dict(line, **{"for": who.strip()}))
    return out


def fits(line, host, part=None):
    """Does `line` cover `host` (and `part`, for a case about a part)?"""
    who = line["for"]
    kind, _sep, name = who.partition(":")
    if who == "all":
        return True
    if kind == "role":
        return host.role == name
    if kind == "site":          # where it reports from (cli.site_of): the lines of the site it stands at
        from .cli import site_of
        return site_of(host) == name
    if kind == "part":
        return part == name if part is not None else name in (host.modules or [])
    return host.name == who


def for_machine(host):
    """{case: line or None} for `host`: the first line that fits it, for each case; its own lines
    (hosts.NAME.runbook) before the defaults'. A line `for: part:NAME` fits a machine that runs that part."""
    mine = (lines(host.overrides or {}, "hosts.%s.runbook" % host.name)
            + lines(host.fleet.defaults or {}, "defaults.runbook"))
    found = {case: next((l for l in mine if l["case"] == case and fits(l, host)), None) for case in CASES}
    if host.target not in OS_IMAGES and (found["update-failed"] or {}).get("do") == "roll-back":
        found["update-failed"] = None       # Debian and Armbian keep no OS image to go back to: told, as without the line
    return found


def overdue_after(line):
    """The minutes after which a backup counts as overdue for this line: its `after`, 36 hours without one, and never under
    6 hours, the usual time between checks."""
    return max(BACKUP_CHECK, line.get("after", BACKUP_LATE))


def acting(host, roles):
    """for_machine, as it is acted on: what the control node does without a line stands there too, and where a line's action
    cannot be done, its row says what happens instead and `why`, so a machine's page says what happens. certificate-due: an apply renews it, unless a line says
    tell. machine-gone: watchdog.policy (`recovery:` in the defaults, and what a line leaves out of it), a restart only
    where the control node can do one (watchdog.rebootable). backup-overdue: its minutes, on a machine with the backup
    app. Without a control node, its three cases are nobody's, and nobody is told of any (do: none). What a line sets and its action does not read (USES) is left out."""
    from . import machineagent, watchdog
    found = for_machine(host)
    if not machineagent.control_host(host.fleet):
        for case, line in found.items():
            if CASES[case][0] == "control" or not line or line["do"] == "tell":
                found[case] = {"case": case, "for": "all", "do": "none", "why": NO_CONTROL}
    else:
        kind = watchdog.kind(host, roles)
        try:
            after, do = watchdog.policy(host.fleet, kind, host)
            why = "" if do == "tell" or watchdog.rebootable(host) else \
                "no login at its hosting provider" if watchdog.at_provider(host) else "no suitable hosting provider"
        except KiwiError:       # `recovery:` cannot be read (the check of the fleet file says so): nothing is done by it
            after, do, why = 0, None, "its recovery setting cannot be read"
        # Even with tell the control node looks into the outage after this delay. Notifications have their own delay.
        gone = found["machine-gone"] or {"case": "machine-gone", "for": "all"}
        gone = dict(gone, do="tell" if why or do == "tell" else "restart", after=math.ceil(after))   # reinstall only reboots
        if why:
            gone["why"] = why
        if after and kind == "master" and any(s.standby_endpoint for s in host.fleet.standbys(host.name)):
            gone["standby"] = True
        found["machine-gone"] = gone
        if found["certificate-due"] is None:
            found["certificate-due"] = {"case": "certificate-due", "for": "all", "do": "apply"}
        late = found["backup-overdue"]
        if late and "backup" not in (host.modules or []):
            found["backup-overdue"] = dict(late, do="none", why="no backup app")
        elif late and late["do"] == "backup-now":
            found["backup-overdue"] = dict(late, after=overdue_after(late))
    for case, line in found.items():
        if line:
            if line.get("tries") == 0 and "tries" in USES.get((case, line["do"]), ()):      # not one try: left to a person at once
                line = dict(line, do="tell") if machineagent.control_host(host.fleet) else dict(line, do="none", why=NO_CONTROL)
            found[case] = {k: v for k, v in line.items() if k in ("case", "for", "do", "why") + USES.get((case, line["do"]), ())}
    return found


# the cases as rows: a title, and what is done under it
TITLES = {"part-down": "App down", "disk-full": "Disk fills up", "update-failed": "Update fails", "cut-off": "Cut off",
          "machine-gone": "Unreachable", "backup-overdue": "Backup overdue", "certificate-due": "Certificate expires"}
ACTS = {"none": "Nothing is done", "restart": "Restart", "tell": "You are told", "prune-images": "Old images removed", "roll-back": "Back to the OS image before",
        "keep-running": "Keeps running", "stop": "Keeps running (stop is not built yet)", "backup-now": "Back up", "apply": "Apply"}


def _after(line, long=False):
    """Its minutes in words, or "" where none count: " after 15 min", " after 36 h"."""
    n = line.get("after")
    if not n:
        return ""
    n, unit = (n // 60, ("h", "hour")) if n >= 120 and n % 60 == 0 else (n, ("min", "minute"))
    return " after %d %s" % (n, unit[1] + ("" if n == 1 else "s") if long else unit[0])


def _gone(line, long=False):
    if line["do"] == "restart":
        said = "the control node tries to reboot it" if long else "Try to reboot"
    else:
        said = "the control node checks and reports what it finds" if long else "Check and report"
    said += _after(line, long)
    if line.get("why"):
        said += " (%s)" % line["why"]
    elif line["do"] == "tell":
        said += ", no reboot"
    if line.get("standby"):
        said += ". Devices may use the standby master"
    return said


def words(case, line):
    """(title, line) of a case for a machine's page."""
    if line is None:
        return TITLES[case], "You are told, nothing is done"
    title = TITLES[case]
    if case == "machine-gone" and line.get("after"):
        return title, _gone(line)
    if case == "part-down" and line.get("for", "").startswith("part:"):
        title = "%s down" % line["for"][5:]
    said = ACTS[line["do"]] + _after(line) + \
        (" at %d %%" % line["at"] if line.get("at") is not None else "")
    if case == "certificate-due":
        said += " (network's CA only)"
    if line["do"] == "roll-back":
        said += " unless you must type the LUKS password"
    if line["do"] == "backup-now" and line.get("tries") is None:
        said += ", at each check until one works"
    if line.get("why"):
        said = ("Nobody is told: %s" if line["why"] == NO_CONTROL else said + " (%s)") % line["why"]
    if line.get("tries") and line["do"] != "tell":
        said += ", %d× at most%s" % (line["tries"], " in a week" if line["do"] == "backup-now" else "")
    return title, said


def sentence(case, line):
    """What happens in this case, in words."""
    what = CASES[case][2]
    if line is None:
        return "When %s: you are told; nothing is done." % what
    if case == "machine-gone" and line.get("after"):
        return "When %s: %s." % (what, _gone(line, long=True))
    if case == "part-down" and line.get("for", "").startswith("part:"):
        what = "%s is down" % line["for"][5:]
    do = DOING[line["do"]]
    parts = [do + _after(line, long=True)]
    if line.get("at") is not None:
        parts[0] += " at %d %%" % line["at"]
    if line["do"] == "backup-now" and line.get("tries") is None:
        parts.append("and again at each check until one works")
    if line["do"] == "roll-back":
        parts.append("only if nobody needs to type the LUKS password")
    if line.get("why"):
        parts = ["nobody is told, there is %s" % NO_CONTROL if line["why"] == NO_CONTROL else "%s (%s)" % (do, line["why"])]
    if line.get("tries") and line["do"] == "backup-now":        # (who is told, and when: facts.py, backup-old and backup-none)
        parts.append("at most %d time%s in a week" % (line["tries"], "" if line["tries"] == 1 else "s"))
    elif line.get("tries") and line["do"] != "tell":
        parts.append("at most %d time%s %s, then left to a person" % (line["tries"], "" if line["tries"] == 1 else "s",
                                                                      "a day" if case == "part-down" else "per OS image"))
    return "When %s: %s." % (what, ", ".join(parts))


def errors(fleet):
    """What is wrong in the runbook lines of the defaults and of every machine."""
    errs = []
    try:
        lines(fleet.defaults or {}, "defaults.runbook")
    except KiwiError as e:
        errs.append(str(e))
    for h in fleet.hosts.values():
        own = (h.overrides or {}).get("runbook")
        if own is None:
            continue
        try:
            lines({"runbook": own}, "hosts.%s.runbook" % h.name)
        except KiwiError as e:
            errs.append(str(e))
    return errs


# ---- step 2: the machine acts on its own lines (part-down) -----------------------------------

DIR = "/etc/kiwi-server/runbook"
SCRIPT_PATH = "/usr/local/sbin/kiwi-runbook"
UNIT = "kiwi-runbook"
ON_MACHINE = ("part-down", "disk-full", "update-failed")     # the cases the machine acts on itself, so far
OS_IMAGES = tuple(s.NAME for s in systems.every() if s.ROLLBACK)              # systems that keep the OS image they ran before: what roll-back goes back to
PER_PART = ("part-down",)                    # of these, the ones about a part (a line per container)

SCRIPT = r'''#!/bin/bash
# kiwi-server: this machine's runbook (docs/design/runbook.md). Every minute it does what the admins
# wrote beforehand for the cases this machine sees on itself, and nothing else. A container that a
# person stopped (kiwi-server service … stop) or that stopped cleanly is not down: only one that
# failed, exited with an error or is unhealthy. Each line of the conf: CONTAINER CASE DO AFTER TRIES
# (disk-full: - disk-full DO AT 0; update-failed: - update-failed DO AFTER TRIES).
d=${KIWI_RUNBOOK_DIR:-/etc/kiwi-server/runbook}; run=${KIWI_RUNBOOK_RUN:-/run/kiwi-server/runbook}
keep=${KIWI_RUNBOOK_KEEP:-/var/lib/kiwi-server/runbook}; held=${KIWI_STOPPED_DIR:-/run/kiwi-server/stopped}
[ -s "$d/conf" ] || exit 0
mkdir -p "$run" "$keep" || exit 0
exec 9>"$run/.lock"; flock -n 9 || exit 0
now=$(date +%s)
running() {
    if systemctl cat "$1.service" >/dev/null 2>&1; then systemctl is-active -q "$1.service"
    else [ "$(docker inspect -f '{{.State.Running}}' "$1" 2>/dev/null)" = true ]; fi
}
down() {    # CONTAINER: is it down? (0: yes)
    local c=$1 s code h
    if [ -e "$held/$c" ]; then                          # a person stopped it: it stays stopped,
        running "$c" || return 1                        # until it runs again (started, or an apply)
        rm -f "$held/$c"
    fi
    if systemctl cat "$c.service" >/dev/null 2>&1; then
        systemctl is-failed -q "$c.service" && return 0
        systemctl is-active -q "$c.service" || return 1  # stopped, asleep: not down
        h=$(podman inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{end}}' "$c" 2>/dev/null)
    elif command -v docker >/dev/null 2>&1 && docker inspect "$c" >/dev/null 2>&1; then
        read -r s code h < <(docker inspect -f '{{.State.Status}} {{.State.ExitCode}} {{if .State.Health}}{{.State.Health.Status}}{{end}}' "$c" 2>/dev/null)
        case $s in
            restarting) return 0 ;;
            exited|dead) case ${code:-0} in 0|137|143) return 1 ;; *) return 0 ;; esac ;;
        esac
    else
        return 1                                        # not on this machine (any more)
    fi
    [ "$h" = unhealthy ]
}
say() { logger -t kiwi-runbook "$*" 2>/dev/null; echo "$now $*" >> "$keep/log"; }
disk_full() {   # AT: the disk of the images at AT % or more: the stack's old images go, never one of somebody else's
    local at=$1 where pct now_pct rc=0 stack lock=${KIWI_APPLY_LOCK:-/run/kiwi-apply.lock}
    if command -v podman >/dev/null 2>&1; then where=/var/lib/containers/storage
    else where=/var/lib/docker; fi
    [ -d "$where" ] || where=/
    pct=$(df --output=pcent "$where" 2>/dev/null | tail -1 | tr -dc 0-9)
    [ -n "$pct" ] && (( pct >= at )) || { rm -f "$run/disk.told" "$run/disk.waiting"; return 0; }
    if [ "$act" != prune-images ]; then
        [ -e "$run/disk.told" ] || { say "the disk is at $pct %: left to a person"; touch "$run/disk.told"; }
        return 0
    fi
    last=$(cat "$keep/disk.pruned" 2>/dev/null || echo 0)
    (( now - last >= 3600 )) || return 0            # once an hour at most
    # (not while an apply runs: an image it has just pulled looks old until its container is made)
    stack=$(command -v kiwi-stack || echo /usr/local/bin/kiwi-stack)
    if [ -x "$stack" ]; then
        (
            if command -v flock >/dev/null 2>&1; then exec 8>>"$lock" && flock -n 8 || exit 75; fi
            # The update let go of the lock. Its services still have to answer the controller.
            # (a job that broke off leaves its mark: after a day it holds nothing back, a full disk would stop more than old images help)
            if [ -n "$(find "$keep/../checking-images" -mmin -1440 2>/dev/null)" ]; then
                [ -e "$run/disk.waiting" ] || { say "the disk is at $pct %: waiting for the update checks before removing old images"; touch "$run/disk.waiting"; }
                exit 75
            fi
            rm -f "$run/disk.waiting"
            "$stack" old-images quiet >/dev/null 2>&1 </dev/null
        ) || rc=$?
        [ "$rc" != 75 ] || return 0
    fi
    echo "$now" > "$keep/disk.pruned"
    now_pct=$(df --output=pcent "$where" 2>/dev/null | tail -1 | tr -dc 0-9)
    say "the disk was at $pct %: old images of its apps removed, now at ${now_pct:-?} %"
    if [ -n "$now_pct" ] && (( now_pct >= at )) && [ ! -e "$run/disk.told" ]; then
        say "the disk is still at $now_pct %: left to a person"; touch "$run/disk.told"
    fi
}
os_image() {    # booted|rollback: the checksum of that OS image, or nothing
    ostree admin status 2>/dev/null | awk -v w="$1" '
        w == "booted" && $1 == "*" { c = $3 } w == "rollback" && /\(rollback\)/ { c = $1 == "*" ? $3 : $2 }
        END { sub(/\.[0-9]+$/, "", c); print c }'
}
os_up() {       # the containers that run and are not unhealthy, and those that rest by somebody's will
    podman ps --format '{{.Names}} {{.Status}}' 2>/dev/null | awk '$2 == "Up" && !/unhealthy/ { print $1 }'
    find "$held" /run/kiwi-stack/sleeping -maxdepth 1 -type f -printf '%f\n' 2>/dev/null || true
}
update_failed() {   # AFTER TRIES: apps that ran before the restart into a new OS image and do not run in it: back to the one before
    local after=$1 tries=$2 cur known='' seen=0 back up gone n i
    if [ -s "$keep/os.hold" ] && [ $((now - $(cat "$keep/os.hold"))) -ge $((7 * 86400)) ]; then
        rm -f "$keep/os.hold"; say "OS updates are taken again"
        systemctl try-restart zincati.service 2>/dev/null; systemctl start --no-block zincati.service 2>/dev/null
    fi
    cur=$(os_image booted); [ -n "$cur" ] || return 0
    read -r known seen 2>/dev/null < "$keep/os.known"        # the image, when it was looked at; then what ran in it, a line each
    if [ -z "$known" ] || [ "$known" = "$cur" ]; then       # the image it knows: what runs in it, every ten minutes
        rm -f "$run/os.told"
        [ -n "$known" ] && [ $((now - seen)) -lt 600 ] && return 0
        { echo "$cur $now"; os_up; } > "$keep/os.known.new" && mv "$keep/os.known.new" "$keep/os.known"
        return 0
    fi
    up=$(cut -d. -f1 "${KIWI_UPTIME:-/proc/uptime}")
    [ "$up" -ge $((after * 60)) ] || return 0
    if command -v flock >/dev/null 2>&1 && ! flock -n "${KIWI_APPLY_LOCK:-/run/kiwi-apply.lock}" true; then return 0; fi     # an apply runs
    # looked at three times: one in a loop of restarts is up for a moment now and then
    for i in 1 2 3; do os_up | sort -u; [ $i = 3 ] || sleep "${KIWI_LOOK:-20}"; done | sort | uniq -c | awk '$1 >= 2 { print $2 }' > "$run/os.up"
    gone=$(tail -n +2 "$keep/os.known" | sort -u | while read -r c; do
        grep -qxF -- "$c" "$run/os.up" && continue
        [ -e "${KIWI_QUADLETS:-/etc/containers/systemd}/$c.container" ] && printf '%s ' "$c"      # (one taken out since is not missing)
    done)
    if [ -z "$gone" ]; then
        { echo "$cur $now"; cat "$run/os.up"; } > "$keep/os.known.new" && mv "$keep/os.known.new" "$keep/os.known"
        say "the new OS image ${cur:0:8} is well: what ran before it runs"
        return 0
    fi
    n=$(grep -c "^$cur " "$keep/os.back" 2>/dev/null || true); back=$(os_image rollback)
    if [ -z "$back" ] || [ "$back" = "$cur" ] || [ "${n:-0}" -ge "$tries" ]; then
        [ -e "$run/os.told" ] || { say "since the OS update to ${cur:0:8} not running: ${gone% }: left to a person"; touch "$run/os.told"; }
        return 0
    fi
    # one more reboot only where its disk opens without a person: with its LUKS password only, everything would be down
    # until someone types it (the lab, 16 December 2026); bound to Tang servers, once enough of them answer
    # (or while the control node says that it sends the password: kiwi-key-only, exit 0)
    if [ -x "${KIWI_KEY_ONLY:-/usr/local/sbin/kiwi-key-only}" ] && ! "${KIWI_KEY_ONLY:-/usr/local/sbin/kiwi-key-only}" >/dev/null; then
        [ -e "$run/os.told" ] || { say "since the OS update to ${cur:0:8} not running: ${gone% }: its disk opens with its LUKS password only, so going back is left to a person"; touch "$run/os.told"; }
        return 0
    fi
    if [ -x "${KIWI_RINGS_ANSWER:-/usr/local/sbin/kiwi-rings-answer}" ] && ! "${KIWI_RINGS_ANSWER:-/usr/local/sbin/kiwi-rings-answer}"; then return 0; fi
    say "since the OS update to ${cur:0:8} not running: ${gone% }: back to ${back:0:8}, OS updates wait"
    echo "$cur $now" >> "$keep/os.back"; echo "$now" > "$keep/os.hold"; sync
    rpm-ostree cleanup -p >/dev/null 2>&1
    if rpm-ostree rollback >/dev/null 2>&1; then
        mkdir -p /run/kiwi-server 2>/dev/null && echo "back to the OS image before (its runbook)" > /run/kiwi-server/going-down
        systemctl reboot
    else
        rm -f "$keep/os.hold"; say "the OS image before did not come back (rpm-ostree rollback): left to a person"
    fi
}
while read -r c case act after tries; do
    if [ "$case" = disk-full ]; then disk_full "${after:-90}"; continue; fi
    if [ "$case" = update-failed ]; then update_failed "${after:-15}" "${tries:-1}"; continue; fi
    [ "$case" = part-down ] || continue
    case $c in *[!a-z0-9_.-]*|"") continue ;; esac
    if ! down "$c"; then
        [ -e "$run/$c.since" ] && [ -e "$run/$c.acted" ] && say "$c runs again"
        rm -f "$run/$c.since" "$run/$c.acted" "$run/$c.told"
        continue
    fi
    [ -e "$run/$c.since" ] || echo "$now" > "$run/$c.since"
    since=$(cat "$run/$c.since")
    (( now - since >= ${after:-0} * 60 )) || continue
    n=$(awk -v t=$((now - 86400)) '$1 >= t' "$keep/$c.tries" 2>/dev/null | wc -l)
    if [ "$act" != restart ] || (( n >= ${tries:-3} )); then
        if [ ! -e "$run/$c.told" ]; then
            if [ "$act" = restart ]; then say "$c is down: restarted $n times today, left to a person"
            else say "$c is down: left to a person"; fi
            touch "$run/$c.told"
        fi
        continue
    fi
    if systemctl cat "$c.service" >/dev/null 2>&1; then systemctl restart "$c.service"; else docker restart "$c" >/dev/null; fi
    rc=$?
    echo "$now" >> "$keep/$c.tries"
    say "$c was down for $((now - since)) s: restarted (try $((n + 1)) of ${tries:-3} today$([ $rc = 0 ] || echo ", it failed: $rc"))"
    echo "$now" > "$run/$c.since"; touch "$run/$c.acted"
done < "$d/conf"
if [ -f "$keep/log" ] && [ "$(wc -l < "$keep/log")" -gt 400 ]; then
    tail -n 200 "$keep/log" > "$keep/log.new" && mv "$keep/log.new" "$keep/log"
fi
exit 0
'''

SERVICE = "[Unit]\nDescription=kiwi-server: this machine's runbook\n\n[Service]\nType=oneshot\nExecStart=%s\n" % SCRIPT_PATH
TIMER = ("[Unit]\nDescription=kiwi-server: this machine's runbook, every minute\n\n[Timer]\nOnBootSec=3min\n"
         "OnUnitActiveSec=1min\n\n[Install]\nWantedBy=timers.target\n")
INSTALL = "set -e\n" + unitsh.PRELUDE + r'''
install -d -m 0755 %(dir)s
cat > %(dir)s/conf.new <<'KIWI_EOF'
%(conf)sKIWI_EOF
mv %(dir)s/conf.new %(dir)s/conf
cat > %(path)s.new <<'KIWI_EOF'
%(script)sKIWI_EOF
chmod 0755 %(path)s.new && mv %(path)s.new %(path)s
kiwi_unit %(unit)s.service <<'KIWI_EOF'
%(service)sKIWI_EOF
kiwi_unit %(unit)s.timer <<'KIWI_EOF'
%(timer)sKIWI_EOF
%(hold)skiwi_reload
kiwi_enable --now %(unit)s.timer
'''
# the units that fetch a new OS image (Fedora CoreOS: Zincati, uCore: rpm-ostree's timer) stand back while the runbook holds
# updates after it went back. Written beforehand: each OS image has its own /etc, and the one gone back to has what was
# there before the update; the mark is in /var, which they share
HOLD = r'''for u in zincati rpm-ostreed-automatic; do
    install -d -m 0755 /etc/systemd/system/$u.service.d
    printf '[Unit]\nConditionPathExists=!/var/lib/kiwi-server/runbook/os.hold\n' > /etc/systemd/system/$u.service.d/95-kiwi-hold.conf
done
'''
NO_HOLD = ("rm -f /etc/systemd/system/zincati.service.d/95-kiwi-hold.conf /etc/systemd/system/rpm-ostreed-automatic.service.d/95-kiwi-hold.conf "
           "/var/lib/kiwi-server/runbook/os.*\n")
REMOVE = (NO_HOLD.strip() + "; [ -e %s ] || exit 0; systemctl disable -q --now %s.timer 2>/dev/null || true; "
          "rm -rf %s %s /etc/systemd/system/%s.service /etc/systemd/system/%s.timer; systemctl daemon-reload"
          % (SCRIPT_PATH, UNIT, DIR, SCRIPT_PATH, UNIT, UNIT))


def machine_lines(host, service_modules):
    """[(container, case, do, after, tries)] this machine acts on itself: for each container of its
    stack, the first line that fits its part, per case the machine sees on itself."""
    mine = (lines(host.overrides or {}, "hosts.%s.runbook" % host.name)
            + lines(host.fleet.defaults or {}, "defaults.runbook"))
    out = []
    for c, part in sorted((service_modules or {}).items()):
        for case in PER_PART:
            line = next((l for l in mine if l["case"] == case and fits(l, host, part)), None)
            if line and line["do"] != "tell":
                out.append((c, case, line["do"], int(line.get("after") or 0), int(line.get("tries", 3))))
    for case in ON_MACHINE:
        if case in PER_PART:
            continue
        line = next((l for l in mine if l["case"] == case and fits(l, host)), None)
        if not line or line["do"] == "tell":
            continue
        if case == "update-failed":
            if host.target in OS_IMAGES:
                out.append(("-", case, line["do"], int(line.get("after", 15)), int(line.get("tries", 1))))
            continue
        out.append(("-", case, line["do"], int(line.get("at", 90)), 0))
    return out


def conf(rows):
    return "".join("%s %s %s %d %d\n" % r for r in rows)


def after_apply(fleet, host, tgt, render, had=False, runner=None):
    """The machine's runbook: installed with its lines when it has any it acts on, taken away when it
    `had` some and has none now. `render(host)` gives (script, bundle). Returns its lines ([] for
    none), or None when it could not be set up."""
    from . import remote
    from . import util
    run = runner or remote.run
    try:
        if not had and not any(l["case"] in ON_MACHINE and l["do"] != "tell" for l in
                               lines(host.overrides or {}) + lines(host.fleet.defaults or {})):
            return []                   # nothing to act on, nothing set up before: not even a render
        rows = machine_lines(host, getattr(render(host)[1], "service_modules", None) or {})
        if not rows:
            if had:
                run(tgt, REMOVE)
            return []
        run(tgt, INSTALL % {"dir": DIR, "conf": conf(rows), "path": SCRIPT_PATH, "script": SCRIPT, "unit": UNIT,
                            "hold": HOLD if any(r[1] == "update-failed" for r in rows) else NO_HOLD,
                            "service": SERVICE, "timer": TIMER})
        util.say("%s: its runbook acts on %s" % (host.name, ", ".join(sorted({"%s (%s)" % ({"disk-full": "its disk", "update-failed": "its OS updates"}.get(r[1], r[0]), r[2])
                                                                          for r in rows}))))
        return rows
    except (KiwiError, OSError) as e:
        util.warn("%s: its runbook was not set up: %s" % (host.name, e))
        return None
