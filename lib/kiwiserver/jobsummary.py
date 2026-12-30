"""What a job did, per machine, in a few words (the owner, 13 Dec 2026: an update failed at crumble-b, the log was gone,
and on the phone its lines are too wide to read). From an apply's or an update's log: each machine's state, the step
it is at or failed in, the reason in one line, and the machines left when a careful update stopped. Kiwi and the page
show this first; the full log stays behind it.

States: waiting, running, ok, failed, skipped (unreachable: nothing changed there), left (not reached: a machine before
it failed).
"""
import re

from . import facts, util

_PREFIX = re.compile(r"^(?:::\s+|warning:\s+|error:\s+)")
_ORDER = re.compile(r"^one after the other, each asked before the next: (.+)$")
_UPDATING = re.compile(r"^Updating (?:the network|[a-z0-9-]+(?:, [a-z0-9-]+)*)$")
_COMPLETE = re.compile(r"^([a-z0-9-]+): (?:update complete$|it has no service to ask now: it applies itself)")     # (the control node, last)
_SENDING = re.compile(r"^([a-z0-9-]+): sending the role script")
_BEGINS = re.compile(r"^([a-z0-9-]+): its update begins$")
_LEFT_OUT = re.compile(r"^([a-z0-9-]+) skips this maintenance window\.$")
_OK = re.compile(r"^([a-z0-9-]+): (?:its \d+ services? answers?|it has no service to ask|back from its reboot|not waited for)")
_POSTPONED = re.compile(r"^([a-z0-9-]+): its OS update waits for a reboot, but (.+): not rebooted")
UNLOCK_WAITS = re.compile(r"^([a-z0-9-]+): its OS update is installed and waits for its next reboot: ")
REBOOT_PENDING = "Reboot pending"       # (as facts says it of the machine)
_REBOOTING = re.compile(r"^([a-z0-9-]+): (?:its OS update waits for a reboot|rebooting$)")
_KEPT = re.compile(r"^([a-z0-9-]+): not rebooted: (.+)$")
_SKIPPED = re.compile(r"^([a-z0-9-]+) is (unreachable|asleep|switched off|the only master left|needed by [a-z0-9., @-]+): skipped, nothing changed there(?: \((.*)\))?")
_STOPPED = re.compile(r"^([a-z0-9-]+) (failed|is applied, and|is back from its reboot, and)(.*?)\.?\s*Stopped here\.? Not touched: (.+?)\.?$",
                      re.I)
_FAILED_LIST = re.compile(r"failed: ([a-z0-9, -]+)\s*$")
_NOT_TOLD = re.compile(r"^warning: ([a-z0-9-]+): its VPN server gets the new peers with its next update \(not reached now: (.+)\)$")

# Power on (wake.power_on, backlog 459): its packet out, then how it came up, or why not
_WOKE_SENT = re.compile(r"^([a-z0-9-]+): packet sent from ")
_WOKE = re.compile(r"^([a-z0-9-]+): is on( already)?( and waits for unlock)?(?:$|:)")
_WOKE_NOT = re.compile(r"^([a-z0-9-]+): ((?:not woken|did not come up)\b.*)$")

# (the book of waiting applies reads these: control._note_applied)
_APPLIED = re.compile(r"^([a-z0-9-]+): (?:applied\s*$|update complete\s*$|applying itself, detached\b|it is applying itself already\b)")

# its role is in, and a kernel's boot system or its Boot SSH was not made (cli.cmd_apply, its own line and the job's last one): whatever
# answers there later, Retry has it
_BOOT_LEFT = re.compile(r"^(?:([a-z0-9-]+): applied, but not all its boot systems are as set\b|not all boot systems are as set on ([a-z0-9, -]+): )")

_DONE = re.compile(r"^([a-z0-9-]+): applied\s*$")

STEP = {"running": "applying", "rebooting": "rebooting"}


_WAIT = re.compile(r"^([a-z0-9-]+): update (?:waits|held): (.+)$")
_IMAGE = re.compile(r"^([a-z0-9-]+): image waits: (.+)$")
ROLE_WAIT = re.compile(r"^([a-z0-9-]+): (applied\. .+tries again.*)$")
_DEFERRED = re.compile(r"^([a-z0-9-]+): (?:skipped: )?(its OS image .+)$")
AGAIN = "The machine tries again in six hours."


def image_waits(said, most=140, pending=None):
    """Update the last answer for each image. Keep only unresolved names in pending across boots."""
    waits, results = [], pending if pending is not None else {}
    for line in said.splitlines():
        if not line.startswith("images: "):
            continue
        for pair in line.split()[1:]:
            name, _, result = pair.partition("=")
            if name and result:
                if result in ("new", "current", "here"):
                    results.pop(name, None)
                else:
                    results[name] = result
    for name, result in results.items():
        why = {"network": "could not reach the image server", "rate-limit": "the image server limits downloads",
               "no-space": "needs more disk space", "unavailable": "the earlier image is unavailable",
               "held": "kept the earlier image because the new one failed before",
               "back": "went back because the new image failed",
               "backup": "waits for a backup"}.get(result.removeprefix("fetched-"), "could not fetch the image")
        if result.startswith("fetched-"):
            why = "downloaded but not in use (%s)" % why
        waits.append("%s — %s" % (_one_line(name, most - 3 - len(why)), why))
    return waits


def counts(line):
    """Does how a job went hang on this line of its log? The lines the summary reads (the order, a machine begun, well,
    restarted, skipped, the stop), the ones the book of waiting applies reads (applied), and a command's words as JSON
    (a move's record, what an erase or an export did)."""
    text = _PREFIX.sub("", line.strip())
    return line.startswith('{"') or bool(_NOT_TOLD.match(line)) or any(
        p.match(text) for p in (_ORDER, _UPDATING, _SENDING, _POSTPONED, _REBOOTING, _OK, UNLOCK_WAITS, _KEPT, _SKIPPED, _STOPPED, _APPLIED, _BOOT_LEFT, _WAIT, _IMAGE, ROLE_WAIT, _DEFERRED,
                                _WOKE_SENT, _WOKE, _WOKE_NOT, _BEGINS, _LEFT_OUT))


class Kept:
    """What is kept of a log that may grow without end, `most` bytes at most: its first quarter, its end, and between
    them the lines how the job went hangs on (counts), with one line that says how much is gone. So what is kept reads
    as the whole log did: each machine's result, Retry, the applies that wait. Fed piece by piece (add), read whole
    (text)."""
    CUT = b"[... %d kB of this log were cut here: its start, its end and how each machine went are kept ...]\n"

    def __init__(self, most):
        import collections
        self.most, self.head, self.said, self.tail = most, [], [], collections.deque()
        self.sizes = [0, 0, 0]              # of the three
        self.gone, self.part, self.full = 0, b"", False
        self.long = min(65536, most // 8)   # a line without an end (a progress bar) is taken in pieces of this
        self.room = most // 2 - len(self.CUT) - 16 - self.long

    def add(self, data):
        lines = (self.part + data).split(b"\n")
        self.part = lines.pop()
        while len(self.part) > self.long:
            lines.append(self.part[:self.long])
            self.part = self.part[self.long:]
        for ln in lines:
            ln += b"\n"
            if not self.full and self.sizes[0] + len(ln) <= self.most // 4:
                self.head.append(ln)
                self.sizes[0] += len(ln)
                continue
            self.full = True
            self.tail.append(ln)
            self.sizes[2] += len(ln)
            while self.sizes[2] > self.room and len(self.tail) > 1:
                old = self.tail.popleft()
                self.sizes[2] -= len(old)
                if counts(old.decode(errors="replace")) and self.sizes[1] + len(old) <= self.most // 4:
                    self.said.append(old)
                    self.sizes[1] += len(old)
                else:
                    self.gone += len(old)

    def skip(self, n):
        """`n` bytes of the log were not read at all (it grew faster than it is looked at)."""
        self.gone, self.part, self.full = self.gone + n, b"", True

    def text(self):
        return b"".join(self.head) + b"".join(self.said) + (self.CUT % max(1, self.gone // 1024) if self.gone else b"") \
            + b"".join(self.tail) + self.part


def summarize(hosts, lines, state="running", update=None):
    """{steps: [{name, state, step, error}], stopped, left}: `hosts` the job's machines, `lines` its log so far, `state`
    the job's (running, ok, failed)."""
    order = [h for h in hosts if not h.startswith("-")]
    steps = {h: {"name": h, "state": "waiting", "step": "", "error": ""} for h in order}
    stopped, left = "", []
    boot_left = set()
    waits, applied, plain, by_person = {}, {}, set(), set()     # (plain: through by "applied" alone, the last line of an ordinary apply)
    if update is None:
        update = any(_UPDATING.match(_PREFIX.sub("", line.strip())) or _COMPLETE.match(_PREFIX.sub("", line.strip())) for line in lines)

    def at(name):
        if name not in steps:
            steps[name] = {"name": name, "state": "waiting", "step": "", "error": ""}
            order.append(name)
        return steps[name]
    for raw in lines:
        line = _PREFIX.sub("", raw.strip())
        m = _ORDER.match(line)
        if m:
            named = [x.strip() for x in m.group(1).split(",") if x.strip()]
            order = named + [h for h in order if h not in named]
            continue
        m = _BOOT_LEFT.match(line)
        if m:
            boot_left.update(x.strip() for x in (m.group(1) or m.group(2)).split(","))
            continue
        m = _COMPLETE.match(line)
        if m:
            at(m.group(1)).update(state="ok", step="", error="")
            at(m.group(1)).pop("images", None)
            if "Some apps still wait." not in applied.get(m.group(1), ""):
                applied.pop(m.group(1), None)
            waits.pop(m.group(1), None)
            continue
        m = _IMAGE.match(line)
        if m:
            at(m.group(1)).setdefault("images", []).append(m.group(2))
            continue
        m = _WAIT.match(line)
        if m:
            waits[m.group(1)] = m.group(2)
            at(m.group(1))
            continue
        m = ROLE_WAIT.match(line)
        if m:
            applied[m.group(1)] = m.group(2)
            continue
        m = update and _DEFERRED.match(line)
        if m:
            at(m.group(1)).update(state="failed", step="", error=_one_line(m.group(2), 140))
            continue
        m = update and _APPLIED.match(line)
        if m:
            if "applying itself" in line:
                waits[m.group(1)] = "The machine has not confirmed this update."
            at(m.group(1)).update(state="running", step="updating")
            continue
        m = not update and _DONE.match(line)
        if m:
            if at(m.group(1))["state"] in ("waiting", "running"):
                steps[m.group(1)].update(state="ok", step="")
                plain.add(m.group(1))
            continue
        m = _BEGINS.match(line)
        if m:
            at(m.group(1)).update(state="running", step="updating")
            continue
        m = _LEFT_OUT.match(line)
        if m:
            at(m.group(1)).update(state="skipped", step="", said="left out", error="")
            continue
        m = _SENDING.match(line)
        if m:
            s = at(m.group(1))
            # A second pass lists all images still waiting, including those it did not fetch again.
            s.pop("images", None)
            waits.pop(m.group(1), None)
            applied.pop(m.group(1), None)
            boot_left.discard(m.group(1))
            if s["state"] in ("waiting", "running") or m.group(1) in plain:
                plain.discard(m.group(1))
                s.update(state="running", step=STEP["running"])
            continue
        m = UNLOCK_WAITS.match(line)
        if m:           # (updated: "update complete" follows. Its reboot is a person's, with the disk to unlock)
            by_person.add(m.group(1))
            continue
        m = _POSTPONED.match(line) or _KEPT.match(line)
        if m:
            at(m.group(1)).update(state="failed", step="", error=_one_line(m.group(2)))
            continue
        m = _REBOOTING.match(line)
        if m:
            at(m.group(1)).update(state="running", step=STEP["rebooting"])
            continue
        m = not update and _OK.match(line)
        if m:
            plain.discard(m.group(1))
            at(m.group(1)).update(state="ok", step="")
            continue
        m = _WOKE_SENT.match(line)
        if m:
            at(m.group(1)).update(state="running", step="starting")
            continue
        m = _WOKE.match(line)
        if m:           # (said: how it is; next: what it waits for, Unlock disk)
            at(m.group(1)).update(state="ok", step="", said="waits for unlock" if m.group(3) else "is on",
                                  **({"next": "unlock"} if m.group(3) else {}))
            continue
        m = _WOKE_NOT.match(line)
        if m and len(hosts) > 1 and m.group(2).startswith("not woken: "):      # (one of several: the others go on)
            why = m.group(2)[len("not woken: "):]
            at(m.group(1)).update(state="skipped", step="", said="not woken", error=_one_line(why[:1].upper() + why[1:]))
            continue
        if m:
            at(m.group(1)).update(state="failed", step="", error=_one_line(m.group(2)))
            continue
        m = _SKIPPED.match(line)
        if m:
            why = m.group(3) or ""
            at(m.group(1)).update(state="skipped", step="", error=m.group(2) + (": " + why if why and not _SSH.search(why) else ""))
            continue
        m = _STOPPED.match(line)
        if m:
            name, how, why, rest = m.groups()
            why = why.strip(" ,:.") or ("its apply failed" if how == "failed" else "")
            at(name).update(state="failed", step="", error=_one_line(why))
            left = [x.strip() for x in rest.split(",") if x.strip() and x.strip() != "none"]
            stopped = "%s failed: stopped there" % name
            continue
    for h, why in waits.items():
        s = at(h)
        if s["state"] != "failed":
            s.update(state="waiting", step="", said="Update unfinished", error=_one_line(why, 140))
    if state in ("ok", "failed", "stopped"):
        named = {}
        if state == "failed" and not stopped:
            m = _FAILED_LIST.search(" ".join(lines[-20:]))
            named = ({x.strip() for x in m.group(1).split(",")} if m else set()) | boot_left
        for h in plain if state != "ok" and not named and not left else ():      # (it failed and names nobody: one of these, after all)
            if steps[h]["state"] == "ok":
                steps[h]["state"] = "running"
        for h in sorted(boot_left):
            if at(h)["state"] != "failed":
                steps[h].update(state="failed", step="", error="Not all its boot systems are as set.")
        for h in order:
            s = steps[h]
            if h in left:
                s.update(state="left", step="")
            elif h in named:
                s.update(state="failed", error=s["error"] or _one_line(reason(lines, h)))
            elif h in waits:
                continue
            elif s["state"] in ("waiting", "running"):
                if update:
                    # A service can answer before a change of OS image even begins.
                    now = "failed" if s["state"] == "running" else "left"
                elif state == "ok":
                    now = "ok"
                elif named or left:             # the failed ones are named: one that ran went through
                    now = "ok" if s["state"] == "running" else "left"
                else:                           # not named: the one that was running is the one that failed
                    now = "failed" if s["state"] == "running" else "left"
                s.update(state=now, step="", error=_one_line(reason(lines, h)) if now == "failed" else s["error"])
        if state == "failed" and not stopped:
            stopped = reason(lines)
        for h, said in list(applied.items()) + [(h, REBOOT_PENDING) for h in sorted(by_person) if h not in applied]:
            if h in steps and steps[h]["state"] == "ok":
                steps[h]["said"] = said
    return {"steps": [steps[h] for h in order], "stopped": _one_line(stopped), "left": left}


# ssh's own words, when it does not get to a machine ("core@papaya.home: ssh: connect to host …: No route to host")
_SSH = re.compile(r"(?:(?P<name>[a-z0-9-]+): )?[\w-]+@(?P<at>[\w.:-]+?): ssh: .*")
_NAMES_ONLY = re.compile(r"^failed: [a-z0-9, -]+$")             # which ones, and no reason: each has an `error:` of its own before it
_SKIPPED_ALL = re.compile(r"^were unreachable and skipped: ([a-z0-9, -]+)$")
_STORE_PATH = re.compile(r"\s*\((?:secrets|control|output)/[^()\s]*\)")     # where the control node keeps it: of no use to who reads this


def not_told(lines, other=None):
    """{master: why} from enroll (wgplain.push_all). A master that took the file but has not loaded
    it yet says ready false too: only a failed push says it was not told. `other` takes the rest of stderr when asked."""
    out = {}
    for line in lines:
        m = _NOT_TOLD.match(line)
        if m:
            name, why = m.groups()
            out[name] = why
        elif other is not None and line.strip():
            other.append(line)
    return out


def untold_words(untold):
    """not_told's {master: why} as the page, Kiwi and Kiwi Server say it: one sentence a master."""
    return " ".join("%s was not told: %s." % (name, _one_line(plain(why, name)).rstrip(".")) for name, why in untold.items())


def reason(lines, host=""):
    """Why a job failed, in one line and in words: the last `error:` of its log that gives a reason (`host`: that machine's, where
    it has one), "" where the log has none."""
    errors = [util.without_command(raw.strip()[len("error:"):]).strip() for raw in lines if raw.strip().startswith("error:")]
    own = [x[len(host) + 2:] for x in errors if host and x.startswith(host + ": ")]
    said = next((x for x in reversed(own or errors) if x and not _NAMES_ONLY.match(x)), errors[-1] if errors else "")
    return _one_line(plain(said, host if own else ""), 300) or ("its log says why" if errors else "")


def plain(text, host=""):
    """A reason as a person reads it: a machine ssh does not get to is unreachable, and no file of the control node is named."""
    m = _SSH.search(text)
    if m:
        name = m.group("name") or host or (m.group("at") if re.match(r"[\d.:]+$", m.group("at")) else m.group("at").split(".")[0])
        text = text[:m.start()] + "%s is unreachable" % name
    m = _SKIPPED_ALL.match(text)
    if m:
        names = m.group(1).split(", ")
        text = "%s %s unreachable; nothing changed there" % (facts.listed(names), "is" if len(names) == 1 else "are")
    return " ".join(_STORE_PATH.sub("", text).split())


def _one_line(text, most=160):
    """A reason in one line, as the page and Kiwi show it: in words (the log keeps the command a line of it may name;
    a kiwi-server of now says it in words by itself when the control node runs it, util.Worded)."""
    words = " ".join(util.without_command(text).split())
    text = words or ("its log says why" if (text or "").strip() else "")    # a line that was only a command: not empty
    return text if len(text) <= most else text[:most - 1] + "…"


KEEP = {"errors": re.compile(r"^(?:error:|warning:)|\b(?:failed|not well|do not answer|unhealthy|refused)\b", re.I),
        "changes": re.compile(r"^::\s|\b(?:changed|restarted|applied|updated|rebooting|pulled|installed|removed)\b", re.I)}


# what a line says went well, in words an error has too: left out before it is looked at
_WELL = re.compile(r"\bno container reports unhealthy\b|\bits reports are refused from now on\b", re.I)


def shown(lines, show="all"):
    """The log as asked for: all of it, only its errors and warnings, or only what changed (`show`)."""
    pick = KEEP.get(show)
    return list(lines) if pick is None else [ln for ln in lines if pick.search(_WELL.sub("", ln))]
