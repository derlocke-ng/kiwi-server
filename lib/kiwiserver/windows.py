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
(coreos-ram) has no disk to unlock, and the control node restarts it from a newer OS image in its window
(control.image_tick); one with `encryption: false` has no disk to unlock either.

The machines on the way to a Tang server count the same (backlog 99): the master whose Tang port forward passes a
Tang server at home on to a machine at another site (unlock.relays: no unlock.via, not one LAN; or unlock.via to the
master's public address, as kiwi-server fills it in), and the control node where it opens the way to a Tang server
forwarded into the machine's initramfs (unlock.via to 127.0.0.1) and the Tang server's own machine does not
(unlock.openers). Such a Tang server answers only while its machine and the one on the way are up.

Which machine runs a Tang server is read from the fleet file's settings (the tang module and its rings), not from
resolved modules: unlock.ring_servers resolves every machine, too much for every Host.updates().

By role and app as well (backlog 481): after a boot, an app with a warm standby (keep_ready) waits until its standby or
the control node says that it still runs there (partstandby.py, "Never twice"). So a machine that runs such an app and
has no updates.time of its own starts after the maintenance windows of its standbys' machines and of the control node,
30 minutes after their end, and neither of them may restart in its window: all of them, not a threshold as with Tang
servers. The control node moves for its own reasons only (its Tang servers, its own apps' standbys); whoever needs its
word comes after it. Two machines that keep each other's apps: the machine named first in the fleet file keeps its time
(that reason of it is dropped), the other one starts after it; in a ring of three or more, the one that keeps the
first one's warm standby waits for it instead. Where such a reason meets a Tang server's in a cycle, the
Tang server's order wins and the app's reason is dropped. A window kept where they still meet has the warning.
"""
import datetime
import functools
import ipaddress
import json
import re
import urllib.parse

from . import targets as systems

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


def problems(u):
    """The same bounds for the fleet, the planner and what the machine agent can read."""
    errors = []
    if not isinstance(u, dict):
        return ["updates must be a mapping"]
    for key in ("enabled", "release"):
        if key in u and not isinstance(u[key], bool):
            errors.append("updates.%s must be true or false" % key)
    days = u.get("days")
    if days is None:                # (days: with nothing after it in YAML: every day, as before)
        days = []
    if not isinstance(days, list) or any(str(d) not in DAYS for d in days):
        errors.append("updates.days must be a list of %s" % "/".join(DAYS))
    if not _TIME.fullmatch(str(u.get("time") or "")):
        errors.append("updates.time must be HH:MM (24h)")
    length = str(u.get("length_minutes"))
    if not re.fullmatch("[0-9]{1,4}", length) or not 0 < int(length) <= DAY:
        errors.append("updates.length_minutes must be an integer from 1 to %d" % DAY)
    return errors


def parse(u):
    """(day numbers, start in minutes, length in minutes) of an updates block, or None: off, or written in a way
    nobody can read (validate says so). No days: every day."""
    if problems(u) or not u.get("enabled", True):
        return None
    days = u.get("days") or []
    m = _TIME.match(str(u["time"]))
    length = int(u["length_minutes"])
    return ([DAYS.index(str(d)) for d in days] or list(range(7)), int(m.group(1)) * 60 + int(m.group(2)), length)


def restart_warning(host):
    """The window restart script reserves its last minute. Zincati and RAM images use other paths."""
    window = parse(host.cfg.get("updates"))
    if not window or window[2] > 1:
        return ""
    system = systems.get(host.target)
    if system.UPDATES in ("apt", "rpm-ostree") or system.UPDATES == "zincati" and system.os_updates(host)[0]:
        return "This maintenance window is too short to restart in and needs at least two minutes."
    return ""


def warning_row(host):
    """The warning beside Updates on the page and in the app, including any overlap."""
    overlap = of(host)["overlap"]
    short = restart_warning(host)
    if not short:
        return overlap
    if overlap:
        return dict(overlap, line=short + " " + overlap["line"])
    return {"title": "Maintenance window", "line": short, "info": ""}


def _facts(h):
    """What the plan reads of a machine: its window as set, whether the time is its own, its time zone, whether it
    the Tang servers that unlock its disk at boot (unlock.rings, how many of them must answer; only
    where it opens by itself and has a disk to unlock), the way to them (unlock.via, unlock.openers), the
    ones it runs, and what makes it a machine on the way: its LAN and site, a master's public address, the control
    node."""
    cfg = getattr(h, "cfg", None) or {}
    u = cfg.get("updates") if isinstance(cfg.get("updates"), dict) else {}
    over = getattr(h, "overrides", None) or {}
    own = isinstance(over.get("updates"), dict) and over["updates"].get("time") is not None
    un = cfg.get("unlock") if isinstance(cfg.get("unlock"), dict) else {}
    rings, need, via, openers = [], 0, {}, None
    if isinstance(un.get("rings"), list) and un["rings"] and un.get("at_boot") != "on-demand" \
            and systems.get(cfg.get("target")).disk.window_disk(cfg):
        rings = [str(r) for r in un["rings"]]
        t = un.get("threshold", 1)
        need = t if isinstance(t, int) and not isinstance(t, bool) and 1 <= t <= len(rings) else len(rings)
        via = {str(r): str(v) for r, v in (un.get("via") or {}).items() if v} if isinstance(un.get("via"), dict) else {}
        openers = [str(x) for x in un["openers"]] if isinstance(un.get("openers"), list) else None
    raw = getattr(h, "role_settings_raw", None) or {}
    from . import config
    mods = config.configured_modules(h)
    serves, opens_way = config.serves_rings(h), False
    if serves:
        # an opener for its own Tang servers only with an encrypted disk (its key lies there: unlock.openers)
        from . import unlock
        try:
            opens_way = unlock._encrypted(h)
        except (AttributeError, KeyError, TypeError):
            opens_way = False
    net = cfg.get("network") if isinstance(cfg.get("network"), dict) else {}
    master = getattr(h, "role", "") == "master" and not getattr(h, "standby_of", None)
    vs = raw.get("vpn-server") if isinstance(raw.get("vpn-server"), dict) else {}
    ready = cfg.get("keep_ready") if isinstance(cfg.get("keep_ready"), dict) else {}
    return {"updates": dict(u), "own": own, "tz": str(cfg.get("timezone") or "UTC"),
            "keeps": {str(p): str(m) for p, m in ready.items() if m},      # {app: the machine of its warm standby}
            "rings": rings, "need": need, "serves": serves, "via": via, "openers": openers,
            "opener": opens_way, "lan": "" if net.get("dhcp", True) else str(net.get("address") or ""),
            "site": _site(h, net), "master": master, "standby": bool(getattr(h, "standby_of", None)),
            "public": str(vs.get("wg_host") or "").lower() if master else "", "control": "control" in mods}


def _site(h, net):
    """Its site as unlock.one_lan has it: where it reports from (cli.site_of), else its settings'."""
    from . import unlock
    try:
        return unlock._site(h)
    except (AttributeError, KeyError, TypeError, ValueError):
        return str(net.get("site") or "home")


def _one_lan(a, b):
    """Do machines `a` and `b` (their facts) reach each other on their LAN at boot: fixed addresses, one site
    (unlock.one_lan)?"""
    try:
        mine, theirs = ipaddress.ip_interface(a["lan"]), ipaddress.ip_interface(b["lan"])
    except ValueError:
        return False
    return theirs.ip in mine.network and a["site"] == b["site"]


def _ways(facts, holder):
    """{machine: {Tang server: (the machine on the way to it, "forward" or "opener")}}: the master whose Tang port
    forward passes it on (unlock.relays), the control node that opens the way where the Tang server's own machine
    does not (unlock.openers, recovery.start_alone). The first master is the one that forwards (cli's scan)."""
    masters = [n for n, x in facts.items() if x["master"]]
    relay = masters[0] if masters and facts[masters[0]]["public"] else ""
    public = {facts[m]["public"]: m for m in masters if facts[m]["public"]}
    control = next((n for n, x in facts.items() if x["control"]), "")
    out = {}
    for name, x in facts.items():
        got = {}
        for ring in x["rings"]:
            m, via, by = holder.get(ring), x["via"].get(ring, ""), None
            if not m or m == name:
                continue
            if via.startswith("http://127.0.0.1:"):         # forwarded into its initramfs: by whom
                if ring in x["rings"] and not (facts[m]["opener"] and (x["openers"] is None or m in x["openers"])):
                    by = (control, "opener")
            elif via:                                       # written down: the master whose public address it is
                by = (public.get((urllib.parse.urlsplit(via).hostname or "").lower(), ""), "forward")
            elif ring in x["rings"] and not x["standby"] and not facts[m]["master"] and not _one_lan(x, facts[m]):
                by = (relay, "forward")                     # filled in by kiwi-server (unlock.relays)
            if by and by[0] and by[0] not in (name, m):
                got[ring] = by
        out[name] = got
    return out


def _intervals(rings, tz):
    """The ring machines' windows in this machine's local minutes of the week: [(start, length with AFTER, machine)],
    each as it falls in every week of YEAR (a machine in another time zone). (name, window, time zone[, minutes after]):
    without AFTER where this machine only keeps a warm standby of that one's apps (it may begin where that window ends)."""
    mine = _offsets(tz)
    out = []
    for name, w, rtz, *after in rings:
        if w is None:
            continue
        days, start, length = w
        for shift in sorted({a - b for a, b in zip(mine, _offsets(rtz))}):
            out += [((d * DAY + start + shift) % WEEK, length + (after[0] if after else AFTER), name) for d in days]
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
    """{name: {updates (the window it keeps), after (the machines it starts after, when moved), warnings, overlap ({title,
    line, info} of its first warning, or None), rings ({machine: [its Tang servers there]}), ways ({machine: [(Tang
    server, "forward" or "opener")]}: the machines on the way to them), roles ({machine: [("standby", app), ("control",
    "") or ("app", app)]}: the warm standbys of its apps there, the control node, an app there whose warm standby it
    keeps), kept ("full" when no later time is free)}} for machines (Host or alike)."""
    facts = {name: _facts(h) for name, h in hosts.items()}
    order = list(facts)             # as the fleet file names them
    holder = {}
    for name, x in facts.items():
        for ring in x["serves"]:
            holder.setdefault(ring, name)
    ring_on = {}            # name -> {machine: [rings]}, in the order the rings are named
    for name, x in facts.items():
        on = {}
        for ring in x["rings"]:
            m = holder.get(ring)
            if m and m != name and ring not in on.get(m, []):
                on.setdefault(m, []).append(ring)
        ring_on[name] = on
    by = _ways(facts, holder)           # name -> {ring: (the machine on the way, kind)}
    way_on = {name: {} for name in facts}
    for name, got in by.items():
        for ring, (m, kind) in got.items():
            way_on[name].setdefault(m, []).append((ring, kind))
    # the machines whose word an app with a warm standby waits for after a boot: its standby's, the control node
    control = next((n for n, x in facts.items() if x["control"]), "")
    role_on = {}            # name -> {machine: [("standby", app) or ("control", "")]}
    for name, x in facts.items():
        on = {}
        for part, m in sorted(x["keeps"].items()):
            if m in facts and m != name:
                on.setdefault(m, []).append(("standby", part))
        if on and control and control != name:
            on.setdefault(control, []).append(("control", ""))
        role_on[name] = on
    # every machine whose restart may keep its disk locked: its Tang servers' and the ones on the way to them
    tang_near = {name: list(dict.fromkeys(list(ring_on[name]) + list(way_on[name]))) for name in facts}
    window = {name: parse(x["updates"]) for name, x in facts.items()}
    movable = {name for name, x in facts.items() if not x["own"] and window[name] is not None and (tang_near[name] or role_on[name])}
    live = {name: [m for m in role_on[name]] for name in facts}     # the app reasons that count; dropped ones leave
    dropped = {name: {} for name in facts}             # name -> {machine: "tang", "pair" or "control"}

    def near_of(name):
        return list(dict.fromkeys(tang_near[name] + live[name]))

    def reach(start):
        """The machines `start` waits for, on and on through the ones that move (itself among them)."""
        seen, todo = {start}, [start]
        while todo:
            n = todo.pop()
            for m in near_of(n):
                if m not in seen:
                    seen.add(m)
                    if m in movable:
                        todo.append(m)
        return seen

    flipped = set()

    def drop(a, b, why):
        """a keeps its time for b; b, which keeps a warm standby of a's apps, does not restart in a's window either
        (neither of the two may): it waits for a instead, where it moves. Also where a runs a Tang server of b's: that
        reason need not move b, with enough of its other Tang servers up. What b had for a stays (added to, not replaced)."""
        live[a] = [m for m in live[a] if m != b]
        dropped[a][b] = why if why != "pair" or any(k == "standby" for k, _p in role_on[a][b]) else "control"
        apps = [("app", p) for k, p in role_on[a][b] if k == "standby"]
        if apps and (a, b) not in flipped and b in movable and a not in live[b]:
            flipped.add((b, a))
            got = role_on[b].setdefault(a, [])
            got += [r for r in apps if r not in got]
            live[b].append(a)

    def first_on_cycle(tang):
        """The first app reason a -> b, a and b as the fleet file names them, on a cycle as the reasons are now: with a Tang
        server's reason u -> v in it (on from b to u, and from v back to a), or (`tang` False) of app reasons alone. With a
        Tang server's reason, the first one whose drop has b wait for a instead (a warm standby of a's apps on b), where one
        is: a dropped control node's word leaves the two in one window."""
        R = {n: reach(n) for n in movable}
        tangs = [(u, v) for u in order if u in movable for v in tang_near[u] if v in movable]
        found = [(a, b) for a in order if a in movable for b in sorted(live[a], key=order.index)
                 if b in movable and (any(u in R[b] and a in R[v] for u, v in tangs) if tang else a in R[b])]
        turns = [(a, b) for a, b in found if any(k == "standby" for k, _p in role_on[a][b])] if tang else []
        return (turns or found or [None])[0]
    # a cycle with a Tang server's reason in it: the Tang server's order wins, the app's reason a->b is dropped. One at a time,
    # each looked for again after the drop before it: one drop may have broken another cycle already
    for _ in range(len(order) ** 2 + 1):
        got = first_on_cycle(True)
        if not got:
            break
        drop(*got, "tang")
    # cycles of app reasons alone (two machines that keep each other's apps): the one named first keeps its time
    for _ in range(len(order) ** 2 + 1):
        got = first_on_cycle(False)
        if not got:
            break
        first = got[0]
        R = {n: reach(n) for n in movable}
        for b in [b for b in sorted(live[first], key=order.index) if b in movable and first in R[b]]:
            drop(first, b, "pair")
    near = {name: near_of(name) for name in facts}

    def opens(name, roles):
        """Does its disk open, and may its apps start, while the machines `down` restart? Enough of its Tang servers,
        each with its machine and the one on the way to it up (a ring no machine of the network runs answers as ever);
        and none of `roles` (the machines of its apps' warm standbys, the control node) down."""
        x, way = facts[name], by[name]

        def answers(r, down):
            return (holder.get(r) == name or holder.get(r) not in down) and (r not in way or way[r][0] not in down)

        def check(down):
            up = [r for r in x["rings"] if answers(r, down)]
            return len(up) >= x["need"] and not any(m in down for m in roles)
        return check

    def reaches(start, goal):
        seen, todo = set(), [start]
        while todo:
            n = todo.pop()
            for m in near.get(n, []):
                if m == goal:
                    return True
                if m in movable and m not in seen:
                    seen.add(m)
                    todo.append(m)
        return False
    cyclic = {n for n in movable if reaches(n, n)}      # (Tang servers' reasons alone by now: as before)
    # neither of the two restarts in the app's window: where an app's machine keeps its time (a time of its own, machines that
    # unlock each other's disks), its warm standbys' machines wait for it, where they move (no time of their own, not the
    # control node). Every other one says where they meet (below). Not where it waits for that machine already
    for a in order:
        for b, rs in list(role_on[a].items()):
            apps = [("app", p) for k, p in rs if k == "standby"]
            if not apps or b == a or a in role_on[b]:
                continue
            role_on[b][a] = apps
            if (a not in movable or a in cyclic) and window[a] is not None and window[b] is not None and not facts[b]["own"] \
                    and b != control and b not in cyclic:
                movable.add(b)
                live[b].append(a)
                near[b] = near_of(b)
    out, done = {}, {}

    def ring_windows(name, names, pick, roles):
        """[(machine, its window, its time zone, minutes after it)]: none after the window of a machine whose apps' warm
        standbys this one keeps and nothing else (`roles`: its reasons there)"""
        return [(m, parse(pick(m)["updates"]), facts[m]["tz"],
                 0 if m not in tang_near[name] and roles.get(m) and all(k == "app" for k, _p in roles[m]) else AFTER) for m in names]

    def resolve(name):
        if name in done:
            return done[name]
        x = facts[name]
        e = {"updates": dict(x["updates"]), "after": [], "warnings": [], "overlap": None, "rings": ring_on[name],
             "ways": way_on[name], "kept": "",
             # (a reason dropped and the other one's added: only that)
             "roles": {m: [r for r in role_on[name][m] if m not in dropped[name] or r[0] == "app"] for m in live[name]}}
        done[name] = e
        if name not in movable or name in cyclic:
            return e
        delta, causes = _later(window[name], _intervals(ring_windows(name, near[name], resolve, e["roles"]), x["tz"]),
                               opens(name, live[name]), x["tz"])
        if delta is None:
            e["kept"] = "full"
        elif delta:
            e["updates"], e["after"] = _moved(x["updates"], delta), causes
        return e
    for name in facts:
        out[name] = resolve(name)
    # a window kept as set (its own time, machines that unlock each other's disks, no time free, an app's reason dropped)
    # where too few of its Tang servers, or not all of its apps' warm standbys and the control node, are up
    for name, e in out.items():
        every = list(dict.fromkeys(tang_near[name] + list(role_on[name])))
        if window[name] is None or not every or (e["after"] and not dropped[name]):
            continue
        bad = _blocked(parse(e["updates"]), 0, _intervals(ring_windows(name, every, lambda m: out[m], role_on[name]), facts[name]["tz"]),
                       opens(name, list(role_on[name])))
        who = []
        for names in bad.values():
            who += [m for m in names if m not in who]
        if who:
            kind = "cycle" if name in cyclic else e["kept"] or ("own" if facts[name]["own"] else "") or \
                next((dropped[name][m] for m in who if m in dropped[name]), "own")
            e["warnings"].append(clash_words(who, ring_on[name], kind, way_on[name], role_on[name]))
            e["overlap"] = overlap_words(who, ring_on[name], way_on[name], role_on[name])
    return out


def _things(machines, ring_on, ways, named, roles=None):
    """What runs on those machines for this one, in words: its Tang servers, the Tang port forward to them, the
    opener of them (`named`: with the Tang servers' names), the warm standbys of its apps, the control node; and "runs"
    or "run"."""
    rings = [r for m in machines for r in ring_on.get(m, [])]
    out = []
    if rings:
        out.append(("its Tang server" if len(rings) == 1 else "its Tang servers") + (" " + _and(rings) if named else ""))
    for kind, words in (("forward", "the Tang port forward to %s"), ("opener", "the opener of %s")):
        got = list(dict.fromkeys(r for m in machines for r, k in (ways or {}).get(m, []) if k == kind))
        if got:
            out.append(words % (("its Tang server" if len(got) == 1 else "its Tang servers") + (" " + _and(got) if named else "")))
    parts = list(dict.fromkeys(p for m in machines for k, p in (roles or {}).get(m, []) if k == "standby"))
    if parts:
        out.append(("the warm standby of %s" if len(parts) == 1 else "the warm standbys of %s") % _and(parts))
    if any(k == "control" for m in machines for k, _p in (roles or {}).get(m, [])):
        out.append("the control node")
    apps = list(dict.fromkeys(p for m in machines for k, p in (roles or {}).get(m, []) if k == "app"))
    if apps:
        out.append(_and(apps))      # (an app whose warm standby this machine keeps)
    return _and(out), "run" if len(out) > 1 or len(rings) > 1 or len(parts) > 1 or len(apps) > 1 else "runs"


def clash_words(machines, ring_on, kind="own", ways=None, roles=None):
    """The warning of a machine whose window stays where a Tang server's machine (or one on the way to it, `ways`), the
    machine of a warm standby of its apps or the control node (`roles`) may be restarting."""
    where = "where %s %s" % _things(machines, ring_on, ways, True, roles)
    tail = {"own": "their maintenance windows overlap (updates.time)",
            "cycle": "their maintenance windows overlap, and they unlock each other's disks (updates.time on one of them)",
            "full": "their maintenance windows overlap, and no later time is free (updates.time)",
            "pair": "their maintenance windows overlap, and they keep each other's warm standbys (updates.time on one of them)",
            "control": "their maintenance windows overlap, and the control node waits for it too (updates.time on one of them)",
            "tang": "their maintenance windows overlap, and the order of the Tang servers comes first (updates.time)"}[kind]
    return "restarts while %s may restart, %s: %s" % (_and(machines), where, tail)


OVERLAP = "Maintenance windows overlap"
LINE = 50           # characters of the line under it (docs/design/look.md, the owner's 50)


def _short(machines, ring_on, ways, roles):
    """What runs on those machines for this one, as short as the line under a title has it."""
    rings = list(dict.fromkeys(r for m in machines for r in ring_on.get(m, [])))
    out = []
    if rings:
        out.append(("its Tang server %s" if len(rings) == 1 else "its Tang servers %s") % _and(rings))
    if any((ways or {}).get(m) for m in machines):
        out.append("the way to its Tang server")
    parts = list(dict.fromkeys(p for m in machines for k, p in (roles or {}).get(m, []) if k == "standby"))
    if parts:
        out.append("%s's warm standby" % parts[0] if len(parts) == 1 else "warm standbys of %s" % _and(parts))
    if any(k == "control" for m in machines for k, _p in (roles or {}).get(m, [])):
        out.append("the control node")
    apps = list(dict.fromkeys(p for m in machines for k, p in (roles or {}).get(m, []) if k == "app"))
    if apps:
        out.append(_and(apps))
    return _and(out) if out else ""


def overlap_words(machines, ring_on, ways=None, roles=None):
    """{title, line, info} of that warning where a person reads it (the machine's Updates row): who restarts then too,
    and why that matters; where the why does not fit the line, it is behind the ⓘ (`info`, else "")."""
    from .facts import listed
    verb = "restarts" if len(machines) == 1 else "restart"
    line = "%s %s then too: %s" % (_and(machines), verb, _short(machines, ring_on, ways, roles))
    if len(line) <= LINE:
        return {"title": OVERLAP, "line": line, "info": ""}
    line = "%s %s then too" % (_and(machines), verb)
    if len(line) > LINE:
        line = "%s %s then too" % (listed(machines, LINE - len(" restart then too")), verb)
    what, run = _things(machines, ring_on, ways, True, roles)
    return {"title": OVERLAP, "line": line, "info": "%s %s there" % (what[:1].upper() + what[1:], run)}


def _and(names):
    names = list(names)
    return names[0] if len(names) == 1 else ", ".join(names[:-1]) + " and " + names[-1]


def why(entry):
    """Why a window was moved, for its ⓘ: "" when it is as set."""
    after = (entry or {}).get("after") or []
    if not after:
        return ""
    servers = "%s %s there" % _things(after, entry.get("rings") or {}, entry.get("ways") or {}, False, entry.get("roles") or {})
    if len(after) == 1:
        return "After %s's maintenance window: %s" % (after[0], servers)
    return "After the maintenance windows of %s: %s" % (_and(after), servers)


def _key(hosts):
    # (the fleet file's order counts: the machine named first keeps its time in a cycle)
    return json.dumps([[n, _facts(h)] for n, h in hosts.items()], sort_keys=True, default=str)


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
                                      "after": [], "warnings": [], "overlap": None, "rings": {}, "ways": {}, "roles": {},
                                      "kept": ""}


def from_data(data, fleet_dir=None, inherit_ssh=None):
    """The plan from a fleet file's data as it is written (the settings form's: no Fleet made). `fleet_dir`: the network's
    folder, where the secrets say what the file does not (a Fedora CoreOS or uCore disk encrypted by the starter stick, with
    no ring, is told by its LUKS password on record: unlock._way)."""
    import types
    from . import config
    from .util import KiwiError
    data = data if isinstance(data, dict) else {}
    try:
        defaults = config.deep_merge(config.DEFAULTS, config._sections(data.get("defaults") or {}, "defaults"))
    except KiwiError:
        return {}
    fleet = types.SimpleNamespace(defaults=defaults)
    if fleet_dir:
        fleet.dir = fleet_dir
        fleet.resolve_path = lambda p: config.Fleet.resolve_path(fleet, p)
    hosts = {}
    for name, over in (data.get("hosts") or {}).items():
        try:
            # Settings also shows what the switch would be without this machine's own choice.
            if str(name) == inherit_ssh and isinstance((over or {}).get("unlock"), dict):
                over = dict(over, unlock={k: v for k, v in over["unlock"].items() if k != "ssh"})
            hosts[str(name)] = config.Host(fleet, str(name), over or {})
        except (KiwiError, TypeError, AttributeError):
            continue
    try:
        fleet.hosts = hosts
        config.boot_ssh_reasons(fleet)
        entries = plan(hosts)
        for name, entry in entries.items():
            entry["boot_ssh"] = hosts[name].cfg["unlock"]["ssh"]
        return entries
    except Exception:           # noqa: BLE001 -- a form still opens with settings nobody can read
        return {}


def without_own_time(data, host, fleet_dir=None):
    """A machine's entry of the plan as it would be without an updates.time of its own (from_data), or None. Moved
    (`after`), the time Defaults have typed on that machine is a choice of its own, kept (form.Kept, backlog 99)."""
    import copy
    data = copy.deepcopy(data) if isinstance(data, dict) else {}
    block = (data.get("hosts") or {}).get(host)
    if isinstance(block, dict) and isinstance(block.get("updates"), dict):
        block["updates"].pop("time", None)
    return from_data(data, fleet_dir).get(host)


# ---- one window for everything on a machine (backlog 264): its apps' weekly image update --------------------------------
# kiwi-stack's `kiwi-stack update` (pull, restart, prune) has a timer of its own, by its role's weekly_update: Sunday
# 00:00, each machine at its own fixed time within two hours. It did not look at the machine's maintenance window, so an
# app restarted on a Sunday night although the window said Wednesday (the outside review of 20 Dec 2026, U4). Where the
# fleet file chooses a window, the image update runs in it: the role's window step writes a drop-in for kiwi-stack's
# timer (roles.window_file_lines). Where nobody chose one, and where weekly_update is set, nothing changes. Two masters
# in use do not start at the same time: they share their time in halves, the first master first. That keeps their
# starts apart (IMAGES_NEED at least). Whether the first one's update has ended and it is back, the second one asks it
# itself before it starts (turns.py).
IMAGES_TIMER = "/etc/systemd/system/kiwi-stack-update.timer"
IMAGES_DROPIN = IMAGES_TIMER + ".d/10-kiwi-window.conf"
IMAGES_NEED = 30                # minutes an image update gets: before its window ends, before the other master's begins
IMAGES_OWN = (6, 0, 120)        # kiwi-stack's own time: Sunday, 00:00, within two hours


def chosen(host):
    """Did the fleet file choose this machine's maintenance window (days or a time, in its own block or in Network settings)?
    The built-in one, Sunday 03:30, is nobody's choice."""
    mine = (getattr(host, "overrides", None) or {}).get("updates")
    net = (getattr(getattr(host, "fleet", None), "defaults_raw", None) or {}).get("updates")
    return any(isinstance(u, dict) and (u.get("days") is not None or u.get("time") is not None) for u in (mine, net))


def _images_slot(host):
    """(day, start in minutes, length in minutes, whether it is the machine's window) the weekly image update of a
    machine has, or None where its role's weekly_update is set (also to nothing: never): that is kept exactly. Its
    maintenance window where the fleet file chose one and its updates are on: the first of its days (every day: Sunday,
    as before). Else kiwi-stack's own time."""
    raw = getattr(host, "role_settings_raw", None) or {}
    if "weekly_update" in raw:
        return None
    try:
        w = parse(host.updates()) if chosen(host) else None
    except (AttributeError, KeyError, TypeError, ValueError):
        w = None
    if not w:
        return IMAGES_OWN + (False,)
    days, start, length = w
    return (IMAGES_OWN[0] if len(days) == 7 else min(days), start, length, True)


def images(host):
    """(systemd OnCalendar day and time, RandomizedDelaySec in minutes) for the weekly image update of a machine, or
    None: kiwi-stack's timer as it is. Inside its maintenance window, so that it has IMAGES_NEED minutes left when it
    starts last. Two masters in use whose times meet take turns within that time: the first master the first half,
    the second the other, so their starts are IMAGES_NEED minutes apart at least (docs/design/two-masters.md)."""
    slot = _images_slot(host)
    if slot is None:
        return None
    day, start, length, window = slot
    half = None
    masters = []
    try:
        masters = [m for m in host.fleet.masters()] if getattr(host, "role", "") == "master" and not getattr(host, "standby_of", None) else []
    except (AttributeError, KeyError, TypeError):
        masters = []
    if len(masters) == 2 and host.name in [m.name for m in masters]:
        other = next(m for m in masters if m.name != host.name)
        theirs = _images_slot(other)
        # (one time zone for both, as a network has it: clocks that differ are compared nowhere here)
        same = str((getattr(host, "cfg", None) or {}).get("timezone")) == str((getattr(other, "cfg", None) or {}).get("timezone"))
        if same and theirs is not None and _meet((day, start, length), theirs[:3]):
            # the same time for both, the first master's: one half each
            first = _images_slot(masters[0])
            day, start, length, window = first
            half = max(length // 2, IMAGES_NEED)
            if host.name != masters[0].name:
                total = start + half
                day, start = (day + total // DAY) % 7, total % DAY
            length = half
    if not window and half is None:
        return None                         # nobody chose a window, and no other master to keep clear of: as it is
    spread = max(0, min(IMAGES_OWN[2], length - IMAGES_NEED))
    return "%s *-*-* %02d:%02d:00" % (DAYS[day], start // 60, start % 60), spread


def _meet(a, b):
    """Do two weekly times (day, start, length) overlap?"""
    sa, sb = a[0] * DAY + a[1], b[0] * DAY + b[1]
    return any(s1 < s2 + b[2] and s2 < s1 + a[2] for s1 in (sa, sa + WEEK, sa - WEEK) for s2 in (sb,))


def images_dropin(host):
    """(the drop-in's text, whether it is written where it is not there yet) for kiwi-stack's weekly image update on
    this machine. With a time of its own (images): its calendar and its delay. Else a drop-in that changes nothing,
    written only where one is there: a window somebody chose and took back again. Not this time is checked by the
    service on each firing and retry (updateskip.services), so the timer can keep the same calendar."""
    got = images(host)
    if got is None:
        return "# kiwi-server: its apps' weekly image update at kiwi-stack's own time (weekly_update)\n[Timer]\n", False
    when, spread = got
    return ("# kiwi-server: its apps' weekly image update inside its maintenance window (windows.images)\n"
            "[Timer]\nOnCalendar=\nOnCalendar=%s\nRandomizedDelaySec=%dmin\n" % (when, spread)), True


def words(updates):
    """A window as a person reads it ("Sunday from 05:30"), or ""."""
    from . import pieces
    u = updates if isinstance(updates, dict) else {}
    if not u.get("enabled", True):
        return ""
    return pieces.window_words(pieces.window_of(u))
