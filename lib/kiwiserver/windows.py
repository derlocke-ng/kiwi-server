"""Maintenance windows after the Tang servers' (backlog 75, the owner's yes of 13 Dec 2026).

A machine whose disk its Tang servers unlock at boot must not restart for updates while the machine that runs one
of them restarts: its window's restart asks them first (targets.WINDOW_RESTART, for up to 30 minutes since 2.357.0)
and waits a week when they stay silent. So a machine without its own `updates.time` whose Tang servers run on
machines with a maintenance window that overlaps its own starts AFTER (30 minutes after those windows end; into the
next day past midnight, its days move with it), as far as its Clevis binding needs: with `threshold: 1` of two Tang
servers, one whose machine is up is enough. Host.updates() gives that window, so everything that reads it follows:
the role's window step (roles.window_lines), the machine agent's window (pieces.window_of), the page and the app.

A machine's own `updates.time` is a person's choice: kept exactly, and a warning says when its window overlaps a
Tang server's machine's. A Tang server's machine whose own disk other Tang servers unlock (a chain) gets its window
first. Machines that unlock each other's disks (a cycle) keep their times, with the warning. A machine in RAM
(coreos-ram) has no window of its own (the boot from a new ISO is its update); one with `encryption: false` has no
disk to unlock.

Which machine runs a Tang server is read from the fleet file's settings (the tang module and its rings), not from
resolved modules: unlock.ring_servers resolves every machine, too much for every Host.updates().
"""
import datetime
import functools
import json
import re

DAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")      # (pieces.DAYS, as validate checks updates.days)
DAY = 24 * 60
WEEK = 7 * DAY
AFTER = 30          # minutes after a Tang server's machine's window ends: its restart, its boot, its Tang server up
YEAR = 2026         # the year time zones are compared in, every week of it: their clocks change on other weeks
# (Europe and the USA three weeks apart in spring, Sydney the other way round); fixed, so a render does not change
# with the date
_WEEKS = tuple(datetime.datetime(YEAR, 1, 7, 12, tzinfo=datetime.timezone.utc) + datetime.timedelta(days=7 * k)
               for k in range(53))
_TIME = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)$")


def _zone(tz):
    try:
        from zoneinfo import ZoneInfo
        return ZoneInfo(str(tz or "UTC"))
    except Exception:           # noqa: BLE001 -- a name the system does not know: UTC (pieces._window_starts does so)
        return datetime.timezone.utc


@functools.lru_cache(maxsize=None)
def _offsets(tz):
    """The time zone's offsets from UTC in minutes, one each week of YEAR."""
    zone = _zone(tz)
    return tuple(int(m.astimezone(zone).utcoffset().total_seconds() // 60) for m in _WEEKS)


@functools.lru_cache(maxsize=None)
def _gaps(tz):
    """{weekday: {local minutes that do not exist}}: the hour its clocks skip in spring (02:00 to 03:00 in Berlin),
    on the weekday they skip it in YEAR. A window started there would never open (`date -d "today 02:30"` fails)."""
    zone, utc, out = _zone(tz), datetime.timezone.utc, {}
    day = datetime.date(YEAR, 1, 1)
    for k in range(366):
        d = day + datetime.timedelta(days=k)
        if d.year != YEAR:
            break
        first = datetime.datetime(d.year, d.month, d.day, 0, 0, tzinfo=zone).utcoffset()
        last = datetime.datetime(d.year, d.month, d.day, 23, 59, tzinfo=zone).utcoffset()
        if last is None or first is None or last <= first:
            continue
        for m in range(DAY):
            t = datetime.datetime(d.year, d.month, d.day, m // 60, m % 60, tzinfo=zone)
            back = t.astimezone(utc).astimezone(zone)
            if (back.hour, back.minute) != (t.hour, t.minute):
                out.setdefault(d.weekday(), set()).add(m)
    return out


def parse(u):
    """(day numbers, start in minutes, length in minutes) of an updates block, or None: off, or written in a way
    nobody can read (validate says so). No days: every day."""
    u = u if isinstance(u, dict) else {}
    if not u.get("enabled", True):
        return None
    days = u.get("days") or []
    if not isinstance(days, list) or any(str(d) not in DAYS for d in days):
        return None
    m = _TIME.match(str(u.get("time") or ""))
    try:
        length = int(u.get("length_minutes") or 0)
    except (TypeError, ValueError):
        return None
    if not m or not 0 < length <= DAY:
        return None
    return ([DAYS.index(str(d)) for d in days] or list(range(7)), int(m.group(1)) * 60 + int(m.group(2)), length)


def _facts(h):
    """What the plan reads of a machine: its window as set, whether the time is its own, its time zone, whether it
    runs in RAM, the Tang servers that unlock its disk at boot (unlock.rings, how many of them must answer, and its
    switch; only where it opens by itself and has a disk to unlock) and the ones it runs."""
    cfg = getattr(h, "cfg", None) or {}
    u = cfg.get("updates") if isinstance(cfg.get("updates"), dict) else {}
    over = getattr(h, "overrides", None) or {}
    own = isinstance(over.get("updates"), dict) and over["updates"].get("time") is not None
    un = cfg.get("unlock") if isinstance(cfg.get("unlock"), dict) else {}
    rings, need, switch = [], 0, ""
    if isinstance(un.get("rings"), list) and un["rings"] and un.get("opens", "by-itself") != "by-a-person" \
            and cfg.get("encryption", True) is not False:
        rings = [str(r) for r in un["rings"]]
        t = un.get("threshold", 1)
        need = t if isinstance(t, int) and not isinstance(t, bool) and 1 <= t <= len(rings) else len(rings)
        switch = str(un["switch"]) if isinstance(un.get("switch"), str) and un["switch"] else ""
    raw = getattr(h, "role_settings_raw", None) or {}
    mods = raw.get("modules") if isinstance(raw, dict) else None
    mods = mods.split() if isinstance(mods, str) else mods if isinstance(mods, list) else []
    serves = []
    if "tang" in [str(m) for m in mods]:
        tang = raw.get("tang") if isinstance(raw.get("tang"), dict) else {}
        got = tang.get("rings") if isinstance(tang.get("rings"), dict) else None
        serves = [str(r) for r in (got or {"infra": "7500"})]       # (the tang module's own default)
    return {"updates": dict(u), "own": own, "tz": str(cfg.get("timezone") or "UTC"), "ram": str(cfg.get("target")) == "coreos-ram",
            "rings": rings, "need": need, "switch": switch, "serves": serves}


def _intervals(rings, tz):
    """The ring machines' windows in this machine's local minutes of the week: [(start, length with AFTER, machine)],
    each as it falls in every week of YEAR (a machine in another time zone)."""
    mine = _offsets(tz)
    out = []
    for name, w, rtz in rings:
        if w is None:
            continue
        days, start, length = w
        for shift in sorted({a - b for a, b in zip(mine, _offsets(rtz))}):
            out += [((d * DAY + start + shift) % WEEK, length + AFTER, name) for d in days]
    return out


def _hits(w, delta, intervals):
    """[(its opening, minutes to go on until that window no longer overlaps it, the machine)] for window `w` started
    `delta` minutes later."""
    days, start, length = w
    out = []
    for i, d in enumerate(days):
        s = (d * DAY + start + delta) % WEEK
        for b, span, name in intervals:
            into, ahead = (s - b) % WEEK, (b - s) % WEEK
            if into < span:             # it would start inside that window
                out.append((i, span - into, name))
            elif ahead < length:        # that window would start inside this one
                out.append((i, ahead + span, name))
    return out


def _blocked(w, delta, intervals, opens):
    """{its opening: [the machines restarting then]} where too few of its Tang servers are up then to unlock it."""
    by = {}
    for i, _n, name in _hits(w, delta, intervals):
        by.setdefault(i, [])
        if name not in by[i]:
            by[i].append(name)
    return {i: names for i, names in by.items() if not opens(set(names))}


def _gap(w, delta, tz):
    """Minutes on from `delta` until no opening of window `w` starts in an hour its clocks skip; 0 when none does."""
    gaps = _gaps(tz)
    days, start, _length = w
    for step in range(0, 181):
        if not any(((start + delta + step) % DAY) in gaps.get((d + (start + delta + step) // DAY) % 7, ()) for d in days):
            return step
    return 0


def _later(w, intervals, opens, tz):
    """(minutes the window moves until enough of its Tang servers are up at each of its openings, the machines it
    moves past), or (None, the machines) when no time in the week is."""
    delta, causes = 0, []
    for _ in range(8 * (len(intervals) + 2)):
        bad = _blocked(w, delta, intervals, opens)
        if not bad:
            skip = _gap(w, delta, tz) if delta else 0
            if not skip:
                return delta, causes
            delta += skip
            continue
        hits = [(i, n, name) for i, n, name in _hits(w, delta, intervals) if i in bad]
        # to the earliest moment one of them may change it: at each opening that lacks Tang servers, the first of its
        # windows to end; the latest of those
        step = max(min(n for i, n, _m in hits if i == j) for j in bad)
        causes += [m for _i, n, m in hits if n <= step and m not in causes]
        delta += step
        if delta >= WEEK:
            break
    return None, causes


def _moved(u, delta):
    """The updates block with its start `delta` minutes later: its days move along past midnight."""
    days, start, _length = parse(u)
    total = start + delta
    turn, at = total // DAY, total % DAY
    out = dict(u)
    out["time"] = "%02d:%02d" % (at // 60, at % 60)
    out["days"] = [DAYS[(DAYS.index(str(d)) + turn) % 7] for d in (u.get("days") or [])]
    return out


def plan(hosts):
    """{name: {updates (the window it keeps), after (the machines it starts after, when moved), warnings, rings
    ({machine: [its Tang servers there]}), kept ("full" when no later time is free)}} for machines (Host or alike)."""
    facts = {name: _facts(h) for name, h in hosts.items()}
    holder = {}
    for name, x in facts.items():
        for ring in x["serves"]:
            holder.setdefault(ring, name)
    ring_on = {}            # name -> {machine: [rings]}, in the order the rings are named
    for name, x in facts.items():
        on = {}
        for ring in x["rings"] + ([x["switch"]] if x["switch"] else []):
            m = holder.get(ring)
            if m and m != name and ring not in on.get(m, []):
                on.setdefault(m, []).append(ring)
        ring_on[name] = on
    # a machine in RAM restarts in no window: as a Tang server's machine it is never in the way either
    window = {name: None if x["ram"] else parse(x["updates"]) for name, x in facts.items()}
    movable = {name for name, x in facts.items() if not x["own"] and window[name] is not None and ring_on[name]}

    def opens(name):
        """Does its disk open while the machines `down` restart? Enough of its Tang servers (a ring no machine of
        the network runs answers as ever), and its switch."""
        x = facts[name]

        def check(down):
            up = [r for r in x["rings"] if holder.get(r) == name or holder.get(r) not in down]
            return len(up) >= x["need"] and not (x["switch"] and holder.get(x["switch"]) in down - {name})
        return check

    def reaches(start, goal):
        seen, todo = set(), [start]
        while todo:
            n = todo.pop()
            for m in ring_on.get(n, {}):
                if m == goal:
                    return True
                if m in movable and m not in seen:
                    seen.add(m)
                    todo.append(m)
        return False
    cyclic = {n for n in movable if reaches(n, n)}
    out, done = {}, {}

    def ring_windows(name, pick):
        return [(m, None if facts[m]["ram"] else parse(pick(m)["updates"]), facts[m]["tz"]) for m in ring_on[name]]

    def resolve(name):
        if name in done:
            return done[name]
        x = facts[name]
        e = {"updates": dict(x["updates"]), "after": [], "warnings": [], "rings": ring_on[name], "kept": ""}
        done[name] = e
        if name not in movable or name in cyclic:
            return e
        delta, causes = _later(window[name], _intervals(ring_windows(name, resolve), x["tz"]), opens(name), x["tz"])
        if delta is None:
            e["kept"] = "full"
        elif delta:
            e["updates"], e["after"] = _moved(x["updates"], delta), causes
        return e
    for name in facts:
        out[name] = resolve(name)
    # a window kept as set (its own time, machines that unlock each other's disks, no time free) where too few of
    # its Tang servers are up
    for name, e in out.items():
        if e["after"] or window[name] is None or not ring_on[name]:
            continue
        bad = _blocked(window[name], 0, _intervals(ring_windows(name, lambda m: out[m]), facts[name]["tz"]), opens(name))
        who = []
        for names in bad.values():
            who += [m for m in names if m not in who]
        if who:
            kind = "cycle" if name in cyclic else e["kept"] or "own"
            e["warnings"].append(clash_words(who, ring_on[name], kind))
    return out


def clash_words(machines, ring_on, kind="own"):
    """The warning of a machine whose window stays where a Tang server's machine may be restarting."""
    rings = [r for m in machines for r in ring_on.get(m, [])]
    where = ("where its Tang server %s runs" if len(rings) == 1 else "where its Tang servers %s run") % _and(rings)
    tail = {"own": "their maintenance windows overlap (updates.time)",
            "cycle": "their maintenance windows overlap, and they unlock each other's disks (updates.time on one of them)",
            "full": "their maintenance windows overlap, and no later time is free (updates.time)"}[kind]
    return "restarts while %s may restart, %s: %s" % (_and(machines), where, tail)


def _and(names):
    names = list(names)
    return names[0] if len(names) == 1 else ", ".join(names[:-1]) + " and " + names[-1]


def why(entry):
    """Why a window was moved, for its ⓘ: "" when it is as set."""
    after = (entry or {}).get("after") or []
    if not after:
        return ""
    count = sum(len((entry.get("rings") or {}).get(m) or []) for m in after)
    servers = "its Tang server runs there" if count == 1 else "its Tang servers run there"
    if len(after) == 1:
        return "After %s's maintenance window: %s" % (after[0], servers)
    return "After the maintenance windows of %s: %s" % (_and(after), servers)


def _key(hosts):
    return json.dumps({n: _facts(h) for n, h in hosts.items()}, sort_keys=True, default=str)


def of(host):
    """A machine's entry of its network's plan (kept on the fleet until what it reads changes)."""
    fleet = getattr(host, "fleet", None)
    hosts = getattr(fleet, "hosts", None)
    hosts = dict(hosts) if isinstance(hosts, dict) else {}
    hosts.setdefault(host.name, host)       # (a machine made apart from its fleet's list)
    key = _key(hosts)
    kept = getattr(fleet, "_windows", None) if fleet is not None else None
    if not kept or kept[0] != key:
        kept = (key, plan(hosts))
        if fleet is not None:
            try:
                fleet._windows = kept
            except AttributeError:
                pass
    return kept[1].get(host.name) or {"updates": dict((getattr(host, "cfg", None) or {}).get("updates") or {}),
                                      "after": [], "warnings": [], "rings": {}, "kept": ""}


def from_data(data):
    """The plan from a fleet file's data as it is written (the settings form's: no Fleet made)."""
    import types
    from . import config
    from .util import KiwiError
    data = data if isinstance(data, dict) else {}
    try:
        defaults = config.deep_merge(config.DEFAULTS, config._sections(data.get("defaults") or {}, "defaults"))
    except KiwiError:
        return {}
    fleet = types.SimpleNamespace(defaults=defaults)
    hosts = {}
    for name, over in (data.get("hosts") or {}).items():
        try:
            hosts[str(name)] = config.Host(fleet, str(name), over or {})
        except (KiwiError, TypeError, AttributeError):
            continue
    try:
        return plan(hosts)
    except Exception:           # noqa: BLE001 -- a form still opens with settings nobody can read
        return {}


def words(updates):
    """A window as a person reads it ("Sunday from 05:30"), or ""."""
    from . import pieces
    u = updates if isinstance(updates, dict) else {}
    if not u.get("enabled", True):
        return ""
    return pieces.window_words(pieces.window_of(u))
