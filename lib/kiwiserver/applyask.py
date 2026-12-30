"""The two questions an apply can stop with, and what a person answers (docs/design/engine.md, "A question").

kiwi-stack asks in its log, and ends the apply there or leaves the app on its version:
- the backup before a new version failed: is the app to get it without one, this once?
- the container runtime changes, and both runtimes have data for an app: which data does it go on with?

The one place that reads those sentences (tests/test_apply_answers.py takes them out of roles/common/lib.sh, so that another
wording there fails here), and the one place that says what an answer is. An answer counts for one apply of one machine. It is
kept nowhere: not in the fleet file, not for Retry, not on the machine once that apply began.

An answer is written "without-backup:APP" or "data-from:APP:docker", several with commas between: in a job (its `module`), in an
order for a machine agent (its target, which the order's signature covers) and in the page's forms."""
import re
import shlex

from .util import KiwiError

APP = r"[a-z0-9][a-z0-9-]{0,62}"
RUNTIMES = ("docker", "podman")
ITEM = re.compile(r"without-backup:(%s)|data-from:(%s):(docker|podman)" % (APP, APP))
MOST = 40               # answers in one apply
LOG = "/var/log/kiwi-server-role.log"       # lib.sh's KS_LOG
WAITS = "/etc/kiwi-server/backup-waits"     # lib.sh's KS_WAITING: "APP SINCE WHY", for as long as an app waits
MARK = "kiwi-server: answered "             # in that log, before the apply that has the answers

# asks_of: what the newest apply in a log (stdin) asked, as kiwi-stack wrote it, after the answers it already had
SCAN = r'''asks_of() {
    awk '/^kiwi-server: answered / {told = $0; next}
        /^:: kiwi-(server|stack) [0-9]/ {n = 0; err = ""; had = told; told = ""; next}
        /^kiwi-agent: / {next}
        {told = ""}
        # (the question itself, whole: it names every app twice, and comes after a line for each)
        /^error: .*KIWI_(NO_BACKUP_FOR|DATA_FROM)=/ {err = substr($0, 1, 8000); next}
        / has data in both runtimes\. / || /, which it runs on now, and .* has data for it: / {
            if (n < 40) l[n++] = substr($0, 1, 700)
        }
        END {if (n || err != "") {if (had != "") print had; for (i = 0; i < n; i++) print l[i]; if (err != "") print err}}'
}
# A warning about data can precede an unrelated failure. Only the error that asks for a choice stops retries.
asks_person() {
    grep -Eq '^error: (the backup before the new version of .* failed .*KIWI_NO_BACKUP_FOR=|.*: (Docker|Podman) has data too \(above\), .*KIWI_DATA_FROM=)' "$1" 2>/dev/null
}
'''
# what a machine says of it, in its report and right after an apply that did not go through (plain sh: part of facts.SCRIPT). The
# machine agent keeps what its own apply asked (engine/asks): it goes back to the pieces before then, and that is the newest apply
# in the log. An apply over SSH since then counts instead, whether it asked something or not: the log is newer then (five seconds: tee
# writes its last lines after the agent went on)
SAYS = SCAN + r'''apply_asks() {
    asks_dir=${KIWI_ENGINE_DIR:-/var/lib/kiwi-server/engine} asks_log=${KIWI_ROLE_LOG:-''' + LOG + r'''}
    asks_kept=; asks_new=
    if [ -s "$asks_dir/failed" ] && [ -s "$asks_dir/asks" ] \
            && [ "$(stat -c %Y "$asks_log" 2>/dev/null || echo 0)" -le $(($(stat -c %Y "$asks_dir/asks") + 5)) ]; then asks_kept=$(cat "$asks_dir/asks"); fi
    if [ -r "$asks_log" ]; then asks_new=$(tail -n 400 "$asks_log" 2>/dev/null | asks_of); fi
    asks_said=$(printf '%s\n' "$asks_kept" | grep -v '^kiwi-server: answered ')      # (that line is in the agent's own log only)
    if [ -n "$asks_kept" ] && [ "${asks_new:-$asks_said}" = "$asks_said" ]; then echo apply_asks_by=agent; asks_new=$asks_kept; fi
    if [ -n "$asks_new" ]; then printf '%s\n' "$asks_new" | sed 's/^/apply_ask=/'; fi
    if [ -s "${KIWI_BACKUP_WAITS:-''' + WAITS + r'''}" ]; then head -n 40 "${KIWI_BACKUP_WAITS:-''' + WAITS + r'''}" | cut -c1-300 | sed 's/^/backup_waits=/'; fi
}
'''

_FACTS = r"/.*?, ([^,]+), last written (\d{4}-\d\d-\d\d \d\d:\d\d) UTC"
BACKUP_STOPS = re.compile(r"^error: the backup before the new version of (%s) failed\b.*\bKIWI_NO_BACKUP_FOR=\1$" % APP)
BOTH = re.compile(r"^warning: (%s) has data in both runtimes\. (Docker|Podman), which it runs on now: %s\. (Docker|Podman): %s$" % (APP, _FACTS, _FACTS))
OTHER = re.compile(r"^warning: (%s) has no volume \S+ in (Docker|Podman), which it runs on now, and (Docker|Podman) has data for it: %s$" % (APP, _FACTS))
WHICH = re.compile(r"^error: (%s(?:, %s)*): (?:Docker|Podman) has data too \(above\), .*\bKIWI_DATA_FROM=\"([^\"]+)\", or :(?:docker|podman)\." % (APP, APP))
# kiwi-stack's sentence as another one quotes it, cut off or not: what `plain` says instead
_QUOTED = re.compile(r"(?:error: )?the backup before the new version of (%s) failed\b" % APP)
_QUOTED_DATA = re.compile(r"(?:error: )?(%s(?:, %s)*): (?:Docker|Podman) has data too \(above\)" % (APP, APP))
# an app whose data disk is not mounted waits too: it is down for that, and no answer helps (lib.sh's KS_WAITS_DISK)
_DISK = re.compile(r"^the disk of .* is not mounted$")


# ---- an answer ---------------------------------------------------------------------------------------------------------

def none():
    return {"without_backup": [], "data_from": {}}


def parse(spec):
    """The answers in "without-backup:immich,data-from:paste:docker"; {"without_backup": [app], "data_from": {app: runtime}}.
    Refuses whatever is not exactly that: it reaches a root shell on a machine."""
    out = none()
    items = str(spec or "").split(",") if spec else []
    if len(items) > MOST:
        raise KiwiError("At most %d answers for one apply." % MOST)
    for item in items:
        m = ITEM.fullmatch(item)
        if not m:
            raise KiwiError("An answer for an apply is without-backup:APP or data-from:APP:docker (or :podman), not %r." % item[:80])
        if m[1]:
            if m[1] not in out["without_backup"]:
                out["without_backup"].append(m[1])
        elif out["data_from"].setdefault(m[2], m[3]) != m[3]:
            raise KiwiError("Choose the data of Docker or of Podman for %s, not both." % m[2])
    return out


def of_options(without=(), data=()):
    """The answers of the command's options --without-backup APP and --data-from APP:RUNTIME."""
    for x in without or ():
        if not re.fullmatch(APP, x):
            raise KiwiError("--without-backup takes the name of an app, not %r" % x[:80])
    for x in data or ():
        if not re.fullmatch(APP + ":(docker|podman)", x):
            raise KiwiError("--data-from takes APP:docker or APP:podman, not %r" % x[:80])
    return parse(",".join(["without-backup:" + x for x in without or ()] + ["data-from:" + x for x in data or ()]))


def spec(answers):
    """The one way they are written."""
    return ",".join(["without-backup:" + a for a in sorted(answers["without_backup"])]
                    + ["data-from:%s:%s" % (a, rt) for a, rt in sorted(answers["data_from"].items())])


def options(answers):
    """The command's options that say the same."""
    return ["--without-backup=" + a for a in sorted(answers["without_backup"])] + [
        "--data-from=%s:%s" % (a, rt) for a, rt in sorted(answers["data_from"].items())]


def names(items):
    items = list(items)
    return ", ".join(items[:-1]) + " and " + items[-1] if len(items) > 1 else "".join(items)


def apps(answers):
    return sorted(set(answers["without_backup"]) | set(answers["data_from"]))


def shared_out(answers, hosts):
    """{machine: its answers}: each answer goes to the one machine that has its app. `hosts`: {machine: its modules}."""
    out = {}
    for app in apps(answers):
        own = [name for name, modules in hosts.items() if app in (modules or [])]
        if not own:
            raise KiwiError("%s has no app %s." % (next(iter(hosts)), app) if len(hosts) == 1 else "None of these machines has the app %s." % app)
        if len(own) > 1:
            raise KiwiError("%s is on %s: an answer is for one machine. Apply that one alone." % (app, " and ".join(sorted(own))))
        mine = out.setdefault(own[0], none())
        if app in answers["without_backup"]:
            mine["without_backup"].append(app)
        if app in answers["data_from"]:
            mine["data_from"][app] = answers["data_from"][app]
    return out


def together(first, then):
    """Both; `then` counts where they differ."""
    return {"without_backup": sorted(set(first["without_backup"]) | set(then["without_backup"])),
            "data_from": dict(first["data_from"], **then["data_from"])}


def shell(answers):
    """What goes before a role script: kiwi-stack's two variables for that script alone, and a line in its log that says so."""
    said = spec(answers)
    if not said:
        return ""
    parse(said)             # (checked where it was asked for, and here, where it becomes a line of a root shell)
    return "export KIWI_NO_BACKUP_FOR=%s KIWI_DATA_FROM=%s; (umask 077; echo %s >> %s); " % (
        shlex.quote(" ".join(sorted(answers["without_backup"]))),
        shlex.quote(" ".join("%s:%s" % x for x in sorted(answers["data_from"].items()))), shlex.quote(MARK + said), LOG)


def said(answers):
    """In words, for Activity and for the question that says them again."""
    parts = (["%s without a backup" % names(sorted(answers["without_backup"]))] if answers["without_backup"] else []) + [
        "%s with the data of %s" % (app, rt.capitalize()) for app, rt in sorted(answers["data_from"].items())]
    return ", ".join(parts)


# ---- a question --------------------------------------------------------------------------------------------------------

def read(lines, waits=(), by=""):
    """What an apply asked: {by, had, backup: [{app, why, stops}], data: [{app, now, sides: {runtime: {size, last} or None}}]}, or
    None. `lines`: what asks_of gave; `waits`: those of backup-waits; `by`: "agent" where the machine agent's own apply asked."""
    had, backup, sides, now, which = none(), [], {}, {}, []
    for line in lines:
        line = line.strip()
        if line.startswith(MARK):
            try:
                had = parse(line[len(MARK):])
            except KiwiError:
                pass
            continue
        m = BACKUP_STOPS.match(line)
        if m:
            backup.append({"app": m[1], "why": "", "stops": True})
            continue
        m = BOTH.match(line)
        if m:
            now[m[1]] = m[2].lower()
            for rt, size, last in ((m[2], m[3], m[4]), (m[5], m[6], m[7])):
                sides.setdefault(m[1], {}).setdefault(rt.lower(), []).append((size, last))
            continue
        m = OTHER.match(line)
        if m:
            now[m[1]] = m[2].lower()
            sides.setdefault(m[1], {}).setdefault(m[3].lower(), []).append((m[4], m[5]))
            continue
        m = WHICH.match(line)
        if m:
            which = [x.partition(":")[0] for x in m[2].split()]
    data = []
    for app in which:
        if app in now:
            each = {rt: {"size": " + ".join(s for s, _l in sides[app][rt]), "last": max(l for _s, l in sides[app][rt])} if rt in sides[app] else None
                    for rt in RUNTIMES}
            data.append({"app": app, "now": now[app], "sides": each})
    for line in waits:
        m = re.match(r"^(%s) (\S+) (.*)$" % APP, line.strip())
        if m and not _DISK.match(m[3]) and not any(b["app"] == m[1] for b in backup):
            backup.append({"app": m[1], "why": m[3][:200], "stops": False})
    if not backup and not data:
        return None
    return {"by": by if any(b["stops"] for b in backup) or data else "", "had": spec(had), "backup": backup, "data": data}


def raw_read(text):
    """read() of the lines a machine says (SAYS)."""
    got = {"apply_ask": [], "backup_waits": [], "apply_asks_by": []}
    for line in (text.decode(errors="replace") if isinstance(text, bytes) else str(text or "")).splitlines():
        key, eq, value = line.partition("=")
        if eq and key in got:
            got[key].append(value)
    return read(got["apply_ask"], got["backup_waits"], "agent" if got["apply_asks_by"][-1:] == ["agent"] else "")


def full(asks, answers):
    """The answers to send: with those the stopped apply had already, or its next one would stop at what was answered before."""
    stopped = asks["data"] or any(b["stops"] and b["app"] in answers["without_backup"] for b in asks["backup"])
    return together(parse(asks["had"]), answers) if stopped else answers


def waits(asks):
    """Did the apply stop with a question? Another try asks the same."""
    return bool(asks and (asks["data"] or any(b["stops"] for b in asks["backup"])))


def fits(asks, answers):
    """Does the machine still ask what this answers? A page can stay open for days."""
    asks = asks or {"backup": [], "data": []}
    had = parse(asks.get("had") or "")
    waits, both = {b["app"] for b in asks["backup"]} | set(had["without_backup"]), {d["app"] for d in asks["data"]} | set(had["data_from"])
    new = [a for a in answers["without_backup"] if a in {b["app"] for b in asks["backup"]}] + [a for a in answers["data_from"] if a in {d["app"] for d in asks["data"]}]
    return bool(new) and set(answers["without_backup"]) <= waits and set(answers["data_from"]) <= both


def which_data(data):
    return "Docker and Podman both have data of %s" % names([d["app"] for d in data])


def sentences(asks, name, control):
    """What an apply of `name` stopped with or left open, in words that say what to do: the button on the control page and in Kiwi
    Server (`control`: this runs for them), or the command's option."""
    def command(answers):
        return "kiwi-server apply NETWORK %s %s" % (name, " ".join(options(full(asks, answers))))
    out = []
    for b in asks["backup"]:
        do = "choose Update without backup… on its page" if control else "without one, this once: " + command(dict(none(), without_backup=[b["app"]]))
        out.append(("the backup before the new version of %s failed. Repair it and apply again, or %s. The stack was not touched" if b["stops"] else
                    "%s stays on the version it runs: the backup before the new one failed. Repair it and apply again, or %s") % (b["app"], do))
    if asks["data"]:
        now = asks["data"][0]["now"]
        do = "Choose data… on its page says which one counts" if control else "Say which one counts: %s (or :%s)" % (
            command(dict(none(), data_from={d["app"]: d["now"] for d in asks["data"]})), next(rt for rt in RUNTIMES if rt != now))
        out.append("%s. %s. The stack was not touched, and the other data is kept" % (which_data(asks["data"]), do))
    return out


def plain(text):
    """A sentence of kiwi-stack's, as an agent quotes it, in words that name no variable of a shell."""
    m = _QUOTED.search(text)
    if m:
        return "the backup before the new version of %s failed" % m[1]
    m = _QUOTED_DATA.search(text)
    if m:
        return which_data([{"app": a} for a in m[1].split(", ")])
    return text
