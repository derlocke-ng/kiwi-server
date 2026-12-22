"""What a job did, per machine, in a few words (the owner, 13 Dec 2026: an update failed at crumble-b, the log was gone,
and on the phone its lines are too wide to read). From an apply's or an update's log: each machine's state, the step
it is at or failed in, the reason in one line, and the machines left when a careful update stopped. Kiwi and the page
show this first; the full log stays behind it.

States: waiting, running, ok, failed, skipped (unreachable: nothing changed there), left (not reached: a machine before
it failed).
"""
import re

from . import util

_PREFIX = re.compile(r"^(?:::\s+|warning:\s+|error:\s+)")
_ORDER = re.compile(r"^one after the other, each asked before the next: (.+)$")
_SENDING = re.compile(r"^([a-z0-9-]+): sending the role script")
_OK = re.compile(r"^([a-z0-9-]+): (?:its \d+ services? answers?|it has no service to ask|back from its reboot|not waited for)")
_REBOOTING = re.compile(r"^([a-z0-9-]+): (?:its OS update waits for a reboot|rebooting$)")
_KEPT = re.compile(r"^([a-z0-9-]+): not rebooted: (.+)$")
_SKIPPED = re.compile(r"^([a-z0-9-]+) is (unreachable|asleep): skipped, nothing changed there(?: \((.*)\))?")
_STOPPED = re.compile(r"^([a-z0-9-]+) (failed|is applied, and|is back from its reboot, and)(.*?)\.?\s*Stopped here\.? Not touched: (.+?)\.?$",
                      re.I)
_FAILED_LIST = re.compile(r"failed: ([a-z0-9, -]+)\s*$")

STEP = {"running": "applying", "rebooting": "rebooting"}


def summarize(hosts, lines, state="running"):
    """{steps: [{name, state, step, error}], stopped, left}: `hosts` the job's machines, `lines` its log so far, `state`
    the job's (running, ok, failed)."""
    order = [h for h in hosts if not h.startswith("-")]
    steps = {h: {"name": h, "state": "waiting", "step": "", "error": ""} for h in order}
    stopped, left = "", []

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
        m = _SENDING.match(line)
        if m:
            s = at(m.group(1))
            if s["state"] in ("waiting", "running"):
                s.update(state="running", step=STEP["running"])
            continue
        m = _REBOOTING.match(line)
        if m:
            at(m.group(1)).update(state="running", step=STEP["rebooting"])
            continue
        m = _OK.match(line)
        if m:
            at(m.group(1)).update(state="ok", step="")
            continue
        m = _KEPT.match(line)
        if m:
            at(m.group(1)).update(state="failed", step="", error=_one_line(m.group(2)))
            continue
        m = _SKIPPED.match(line)
        if m:
            at(m.group(1)).update(state="skipped", step="", error=m.group(2) + (": " + m.group(3) if m.group(3) else ""))
            continue
        m = _STOPPED.match(line)
        if m:
            name, how, why, rest = m.groups()
            why = why.strip(" ,:.") or ("its apply failed" if how == "failed" else "")
            at(name).update(state="failed", step="", error=_one_line(why))
            left = [x.strip() for x in rest.split(",") if x.strip() and x.strip() != "none"]
            stopped = "%s failed: stopped there" % name
            continue
    if state in ("ok", "failed"):
        named = {}
        if state == "failed" and not stopped:
            m = _FAILED_LIST.search(" ".join(lines[-20:]))
            named = {x.strip() for x in m.group(1).split(",")} if m else {}
        for h in order:
            s = steps[h]
            if h in left:
                s.update(state="left", step="")
            elif h in named:
                s.update(state="failed", error=s["error"] or _last_error(lines))
            elif s["state"] in ("waiting", "running"):
                if state == "ok":
                    now = "ok"
                elif named or left:             # the failed ones are named: one that ran went through
                    now = "ok" if s["state"] == "running" else "left"
                else:                           # not named: the one that was running is the one that failed
                    now = "failed" if s["state"] == "running" else "left"
                s.update(state=now, step="", error=_last_error(lines) if now == "failed" else s["error"])
        if state == "failed" and not stopped:
            stopped = _last_error(lines)
    return {"steps": [steps[h] for h in order], "stopped": _one_line(stopped), "left": left}


def _last_error(lines):
    for raw in reversed(lines):
        if raw.strip().startswith("error:"):
            return _one_line(raw.strip()[len("error:"):])
    return ""


def _one_line(text, most=160):
    """A reason in one line, as the page and Kiwi show it: in words (the log keeps the command a line of it may name;
    a kiwi-server of now says it in words by itself when the control node runs it, util.Worded)."""
    words = " ".join(util.without_command(text).split())
    text = words or ("its log says why" if (text or "").strip() else "")    # a line that was only a command: not empty
    return text if len(text) <= most else text[:most - 1] + "…"


KEEP = {"errors": re.compile(r"^(?:error:|warning:)|\b(?:failed|not well|do not answer|unhealthy|refused)\b", re.I),
        "changes": re.compile(r"^::\s|\b(?:changed|restarted|applied|updated|rebooting|pulled|installed|removed)\b", re.I)}


def shown(lines, show="all"):
    """The log as asked for: all of it, only its errors and warnings, or only what changed (`show`)."""
    pick = KEEP.get(show)
    return list(lines) if pick is None else [ln for ln in lines if pick.search(ln)]
