"""One definition of each place, drawn twice: Kiwi Server draws it with libadwaita's widgets, the control page as
HTML in libadwaita's measures (uihtml.py). The owner, 8 Dec 2026, after two rounds of making the two look alike by
hand: "it still differs a lot"; then "like i prefer the gtk gui". So Kiwi Server is the reference, and a place is
said here once, in its words and its order, from the same data both read; neither can drift from the other.

A place is plain data (dicts and lists, JSON as it is: the Kiwi app could draw it as well):

    place  {key, title, sub, back: {to, label}, hero, tabs: [{key, title, icon, to}], tab, parts}
    part   {kind: "tiles", tiles, most}  a row of numbers, each leads where it comes from
           {kind: "group", title, desc, info, link, rows, buttons}   AdwPreferencesGroup / a boxed list
           {kind: "fold", title, parts}  an expander with groups inside
           {kind: "slot", name, title, desc}   drawn by each side itself (the network map, forms): not moved yet
    row    {title, sub, dot, tag, pills, value, copy, buttons, menu, gap, go, where, lines, button_row, mark}  (tag: a
           small pill after the words ("this controller"); gap: an empty place as wide as a ⋮ where the row has none, so
           a list's buttons stay in one column; button_row: AdwButtonRow, the whole row one button that does `go`;
           mark: (kind, name), what tests find the row by; lines: 0 shows title and subtitle whole)
           {…, icon: [name, level, tip]}  an icon before the words (level ok, warn, bad, dim: its colour)
           {…, expand: [rows]}  AdwExpanderRow: the row opens to the rows inside
           {…, expand, opens: label}  and a button with that label at its end opens it (Review on a sign-up request)
           {…, property: True}  AdwActionRow.property: the title small and dimmed above its text
           {…, switch: {on, do, tip}}  a GtkSwitch at the end; `do` is what turning it does
           {…, choice: {value, options: [(value, label)], do}}  a drop-down that acts at once: `do` % the value chosen
           {…, parts: [[app, title]]}  a chip each with the app's name at the end, its title when pointed at
    button {label, do, style ("", "suggested", "destructive", "flat"), ask: [heading, body, verb], icon}  (a group's
           `buttons` stand in its heading, small and flat, after its ⓘ)
    menu   [{label, line, do, ask}]
    tile   {value, label, level, go, tip}
           {kind: "table", counts, filter, buttons, menu, bar, cols, groups, empty}  the Machines table (machines())
           {kind: "note", text, links: [(label, go)], warn}  a dimmed line under the rest (warn: a warning's colour and icon)
           {kind: "note", text, said: [text | {words, go}]}  ...whose words that name a thing lead to it (said_link)
           {kind: "form", title, info, do, fields: [{name, label, hint, pattern, required}], submit}  a group of entry
           rows (AdwEntryRow; on the page a form) and its button: `do` gets what was typed, by the fields' names;
           a `submit` with an `ask` asks first
           {kind: "table", …, widths, cols, groups: [{title, rows: [{name, sub, go, cells: {col: cell()}, menu}]}]}  a
           table whose rows say their cells (Devices, Desktops)
           {kind: "filters", items: [{label, on, do}], info}  linked toggle buttons, one of them on (the audit log's)
           {kind: "status", icon, title, desc, buttons}  AdwStatusPage: a place with nothing in it yet, and what to do
           {kind: "sheet", do, parts, buttons, note, controller}  groups of setting rows (`field()`) saved with one Save at their foot
           (Access rules, Linked networks); Settings' sections are drawn in one the same way ({kind: "pages"})
           {kind: "many", parts, long}  groups that are one long list (Services), made by long_lists()
    group  {…, long: {key, search: {q, name, go, keep, label}}}  a long list (long_lists()): its search, and a row {…, more: "50 of 260"},
           the button Show 50 more; a table has `long` and `more` too. `list`: the groups with the same word are one list;
           row {…, needs, follows, find, stays}: does it need somebody, does it stay with the row above it, more words for the
           search, is it none of the list; group {…, few}: a list that is long from more rows on
    group  {…, key, fold}  fold: the group opens to its rows (Kiwi Server: a toggle in its heading; the page: <details>)
    field  row {…, field: {name, kind (switch, entry, choice, text, hidden), value, hint, options, help}}: a setting
    form   fields [{name, label, hint, pattern, required, value, number, kind: "text"}], a choice {…, kind: "choice",
           options: [(value, label)]} (AdwComboRow; on the page a select)

`do` and `go` say what happens, never how: a place ("/machines", "/hosts/quince?tab=settings") or something to do
("run:apply:quince", "sync"); each side looks it up in its own table. `where` keeps a row to one side: "app" for what
is about this computer (its VPN, its copy of the network), "page" for what only the control node has. A side that
has no way for a `do` leaves the button out.

The data is one dict, `net`, made by each side from what it has (Kiwi Server from `list`/`status --porcelain`, the
page from the control node's state): see `machine()` for a machine's fields.
"""
import calendar
import datetime
import json
import re
import textwrap
import time
import urllib.parse
from collections import Counter

from . import targets as systems
from .form import ADVANCED_SECTIONS, BOOT_SSH_HELP, SECTION_LABELS
from . import addflow, addone, applyask, areas, bootopen, card, careful, facts, health, jobsummary, luks as luksmod, machtable, may, partstandby, providers, scim, selfunlock, timeline, util, volumeleft

WORDS = {"ok": "OK", "warn": "Warning", "bad": "Critical", "down": "Unreachable",
         "unknown": "Checking…", "new": "Not installed", "asleep": "Suspended", "restarting": "Restarting",
         "starting": "Starting", "off": "Switched off"}
FRESH = ("enroll", "build", "install", "bare")          # `list --porcelain`'s phases before a first apply
QUIETABLE = ("vpn-firewall", "disk-plain", "data-disk-plain", "data-disk", "swap-plain", "clock", "memory", "failed-units", "update-missed", "crash-loop",
             "unhealthy", "not-applied", "reboot-waits", "image-waits", "image-failed", "master-away", "master-link", "one-admin-device")


def word(state):
    return WORDS.get(state) or str(state).capitalize()


def duration(seconds):
    s = int(seconds)
    if s < 90:
        return "%d s" % s
    if s < 3600:
        return "%d min" % (s / 60)
    big, small = ((s // 3600, "h"), (s % 3600 // 60, "min")) if s < 86400 else ((s // 86400, "d"), (s % 86400 // 3600, "h"))
    return " ".join("%d %s" % x for x in (big, small) if x[0])        # ("5 h", never "5 h 0 min")


def short(seconds):
    return " ".join(duration(max(0, seconds)).split(" ")[:2])


# ---- the pieces ----
# how long a text of a place may be, in characters (docs/design/look.md, Words; the owner, 12 Dec 2026: "people
# tend to hate reading long ass texts"). Longer only behind an ⓘ. Kiwi Server, the page and Kiwi keep to the same
# numbers; tests/test_short_texts.py checks every place.
TEXT_LIMITS = {"label": 30, "title": 40, "sub": 60, "line": 60, "desc": 80, "text": 80, "info": 140}


def info_of(*parts):
    """What an ⓘ says: its sentences, as many whole as fit in its limit (an arrow's "→ " left out). No sentence is cut: ours
    are written to fit (tests/test_short_texts.py, test_place_words.py), somebody else's (a program's error, a list of
    names) stands there whole."""
    said = ""
    for x in parts:
        x = str(x or "").strip()
        x = capital(x[2:] if x.startswith("→ ") else x)
        for one in re.split(r"(?<=[.?!])\s+(?=[A-Z“])", x) if x else []:
            one = one if one[-1] in ".?!…)”" else one + "."
            if said and len(said) + 1 + len(one) > TEXT_LIMITS["info"]:
                return said
            said = (said + " " + one).strip()
    return said


def beside(text, most=TEXT_LIMITS["sub"]):
    """Somebody else's words (a request's, a report's) as a row's (line, info): the line has them where they fit whole,
    else the ⓘ does. A line is never cut from a longer text (the owner, 22 Dec 2026)."""
    text = str(text or "").strip()
    return (text, "") if len(text) <= most else ("", info_of(text))


def failed(title, error, **kw):
    """What did not work, as a row: what it was, and why under it (its first sentence whole; the others behind the ⓘ)."""
    said = re.split(r"(?<=[.?!])\s+(?=[A-Z“])", capital(str(error or "").strip()), maxsplit=1)
    return row(title, said[0], info=info_of(*said[1:]), icon=["dialog-warning-symbolic", "bad", ""], lines=0, **kw)


def row(title, sub="", **kw):
    return dict(kw, title=title, sub=sub)


def button(label, do, style="", ask=None, icon=""):
    return {"label": label, "do": do, "style": style, "ask": list(ask) if ask else None, "icon": icon}


def group(title="", rows=(), desc="", info="", link="", **kw):
    return dict(kw, kind="group", title=title, desc=desc, info=info, link=link, rows=list(rows))


# ---- long lists (backlog 396; the owner, 29 Dec 2026: the same for every list: 50 rows, a search, what needs somebody on top, Show 50 more) ----
LONG = 8            # a list with more rows than that has its search (Devices had it first, from nine rows on)
STEP = 50           # a list shows so many rows, and so many more with each Show 50 more


def list_view(params):
    """What of an address's parameters says how the place's lists are looked at: q (a table's own filter), q-LIST (a list's search),
    n-LIST (how many of its rows); and what else the place shows (Activity's `show`, the map's `map`)."""
    return {k: str(v) for k, v in dict(params or {}).items() if (k in ("q", "show", "map") or k[:2] in ("q-", "n-")) and str(v).strip()}


def list_address(here, view, **changes):
    """The address of the place `here` with its lists looked at as `view` says, and these changes ("" takes one away)."""
    found = {k: str(v) for k, v in dict(view, **{k.replace("__", "-", 1): v for k, v in changes.items()}).items() if str(v)}
    return here + ("?" + urllib.parse.urlencode(sorted(found.items())) if found else "")


def needs(r):
    """Does this row need somebody (a problem, a warning)? `needs` in the row says it where its colours do not."""
    if r.get("needs") is not None:
        return bool(r["needs"])
    levels = [r.get("dot"), (r.get("state") or ("", ""))[1]] + [k for _t, k in r.get("pills") or []] + [
        c.get("pill") for c in (r.get("cells") or {}).values()]
    return any(x in ("bad", "warn") for x in levels)


def row_words(r):
    """What a list's search looks at in a row: its name, its line, its value, its pills and cells (`find`: more of it)."""
    out = [r.get("title"), r.get("name"), r.get("sub"), r.get("value"), r.get("tag"), r.get("find")] + [t for t, _k in r.get("pills") or []]
    out += list(r.get("tags") or []) + list((r.get("state") or ())[:1]) + [c.get("text") for c in (r.get("cells") or {}).values()]
    return " ".join(str(x) for x in out if x).lower()


def _pick(groups, q, most, own=False):
    """[[row]] -> ([[row shown]], how many fit the search, how many there are, the rows left out). A row that `follows` stays
    with the one above it, a group with something that needs somebody comes first, and in it that row. `own`: the list has its
    own order and search (Machines, Devices): only a list that is cut is put in another order."""
    items = []                          # [group, needs somebody, fits, [rows]]
    words = str(q or "").lower().split()
    for i, (title, rows) in enumerate(groups):
        for r in rows:
            if r.get("follows") and items and items[-1][0] == i:
                items[-1][3].append(r)
            else:
                items.append([i, False, False, [r]])
    for x in items:
        said = " ".join([groups[x[0]][0].lower()] + [row_words(r) for r in x[3]])
        x[1], x[2] = any(needs(r) for r in x[3]), all(w in said for w in words)
    fit = [x for x in items if x[2]]
    if not own or len(fit) > most:
        fit.sort(key=lambda x: not x[1])
    shown, out = fit[:most], {}
    for x in shown:                     # (in the order their groups first come)
        out.setdefault(x[0], []).extend(x[3])
    kept = {id(x) for x in shown}
    return out, len(fit), len(items), [r for x in items if id(x) not in kept for r in x[3]]


def _carried(rows):
    """The settings in rows that are left out of a form, as hidden fields: a Save sends them as they were."""
    out = []
    for r in rows:
        for x in [r] + list(r.get("expand") or []):
            f = x.get("field")
            if f and f["value"] and f["kind"] != "hidden":
                out.append(field("", f["name"], "hidden", "yes" if f["kind"] == "switch" else f["value"]))
    return out


def long_lists(place, here, params=None):
    """The place with every long list as the page and Kiwi Server show it: from nine rows on a search, and what needs somebody
    on top; 50 rows, then Show 50 more. `here`: the place's address; `params`: its parameters (list_view). A list is a group's
    rows (its settings stay where they are), a table, or the groups that name one list (`list`: Services, a group a machine).
    Overview's groups have no search. A group's `few`: up to so many rows it has none either (a list that is longer in every network);
    a row that `stays` is none of the list. What a row opens to is cut the same, without a search. A part gets `long` = {key, search: {q, name, go, keep, label} or None}; the button is a row."""
    view, home_ = list_view(params), place.get("key") == "home"

    def asked(key):
        n = view.get("n-" + key) or ""
        return view.get("q-" + key) or "", max(STEP, int(n)) if re.fullmatch("[0-9]{1,6}", n) else STEP

    def search(key, title):
        if home_:
            return None
        name = "q-" + key
        return {"q": view.get(name) or "", "name": name, "go": here, "label": "Search" if not title else "Search %s" % (title[:1].lower() + title[1:]),
                "keep": {k: v for k, v in view.items() if k not in (name, "n-" + key)}}

    def more(key, shown, fit):
        """The button under a list that has more: Show 50 more, and of how many."""
        if shown >= fit:
            return None
        return row("Show %d more" % min(STEP, fit - shown), button_row=True, more="%d of %d" % (shown, fit),
                   go=list_address(here, view, **{"n__" + key: shown + STEP}))
    fixed = lambda r: bool(r.get("field") or r.get("stays"))       # noqa: E731

    def opened(r):
        """A row that opens to more than 50 others: the first 50, and the button."""
        inner = r.get("expand") or []
        if len(inner) <= STEP:
            return r
        key = machtable.slug("-".join(r.get("mark") or (r["title"],)))
        most = asked(key)[1]
        button_ = more(key, most, len(inner))
        return dict(r, expand=inner[:most] + ([button_] if button_ else []) + _carried(inner[most:]), long={"key": key, "search": None})
    none = row("No match", "Nothing in this list has these words", lines=0, needs=False)

    def of_group(p):
        p = dict(p, rows=[opened(r) for r in p["rows"]])
        items, few = [r for r in p["rows"] if not fixed(r)], p.get("few") or LONG
        key = machtable.slug(str(p.get("key") or p.get("title") or "")).replace(":", "-")
        q, most = asked(key)
        if not key or len(items) <= few and not q:
            return p
        out, fit, all_, left = _pick([("", items)], q, most)
        first = next((i for i, r in enumerate(p["rows"]) if not fixed(r)), 0)
        last = max((i for i, r in enumerate(p["rows"]) if not fixed(r)), default=0)
        button_ = more(key, sum(1 for r in out.get(0, []) if not r.get("follows")), fit)
        rows = p["rows"][:first] + (out.get(0) or [none]) + ([button_] if button_ else []) + [r for r in p["rows"][first:last] if fixed(r)] \
            + p["rows"][last + 1:] + _carried(left)
        return dict(p, rows=rows, long={"key": key, "search": search(key, p.get("title")) if all_ > few else None})

    def of_table(p):
        key, own = p.get("mark") or "machines", bool(p.get("filter"))
        total = sum(len(g["rows"]) for g in p["groups"])
        q, most = asked(key)
        q = "" if own else q
        if total <= (STEP if own else LONG) and not q:
            return p
        out, fit, _all, _left = _pick([(g["title"], g["rows"]) for g in p["groups"]], q, most, own)
        groups = []
        for i, rows in out.items():
            g, names = p["groups"][i], {r["name"] for r in rows}
            groups.append(dict(g, rows=rows, **{k: [n for n in g[k] if n in names] for k in ("machines", "desktops") if k in g}))
        return dict(p, groups=groups, more=more(key, sum(len(r) for r in out.values()), fit), long={"key": key, "search": None},
                    filter=dict(p["filter"], keep={k: v for k, v in view.items() if k not in ("q", "n-" + key)}) if own else dict(search(key, p.get("title")), placeholder="Search") if search(key, "") else None,
                    empty=p.get("empty") or ("" if groups else "No match."))

    def of_many(ps):                    # (long by its groups: a few machines with two services each are no long list)
        key = ps[0]["list"]
        q, most = asked(key)
        if len(ps) <= (ps[0].get("few") or LONG) and sum(len(p["rows"]) for p in ps) <= STEP and not q:
            return ps
        out, fit, _all, _left = _pick([("%s %s" % (p["title"], p.get("desc") or ""), p["rows"]) for p in ps], q, most)
        shown = [dict(ps[i], rows=rows) for i, rows in out.items()] or [group("", [none])]
        button_ = more(key, sum(len(r) for r in out.values()), fit)
        return [{"kind": "many", "long": {"key": key, "search": search(key, key)}, "parts": shown + ([group("", [button_])] if button_ else [])}]

    def walk(parts):
        out, i = [], 0
        while i < len(parts):
            p = parts[i]
            if p.get("list"):
                same = [p]
                while i + len(same) < len(parts) and parts[i + len(same)].get("list") == p["list"]:
                    same.append(parts[i + len(same)])
                out += of_many(same)
                i += len(same)
                continue
            out.append(of_group(p) if p["kind"] == "group" else of_table(p) if p["kind"] == "table" else
                       dict(p, parts=walk(p["parts"])) if p["kind"] in ("sheet", "fold") else p)
            i += 1
        return out
    return dict(place, parts=walk(place.get("parts") or []))


def go_row(title, sub, label, do, style=""):
    """A thing to do, said in a row: what it is, what it does, and its button (Kiwi Server's go_row)."""
    return row(title, sub, buttons=[button(label, do, style)], go=do)


def menu_lines(entries):
    """A menu's entries in their sections, None between two (each side draws a line): `section` (a number), and what
    `apart` says (Remove…, Delete…) last, in a section of its own (GNOME HIG; the UX review of 8 Dec 2026)."""
    keyed = [((e.get("section") or 0) if not e.get("apart") else 99, i, e) for i, e in enumerate(entries or [])]
    out, last = [], None
    for sec, _i, e in sorted(keyed, key=lambda x: (x[0], x[1])):
        if last is not None and sec != last:
            out.append(None)
        out.append(e)
        last = sec
    return out


def no_stray_lines(items, line=None):
    """Lines between entries only: never at the top, at the end or two in a row (what a side leaves out may leave them)."""
    out = []
    for x in items:
        if x == line and (not out or out[-1] == line):
            continue
        out.append(x)
    while out and out[-1] == line:
        out.pop()
    return out


def for_side(parts, side):
    """The parts and rows one side draws: without what is the other's (`where`), and without a group left empty. `side`:
    "app" (Kiwi Server), "page" (a browser), or ("page", "controller"), the page's place as Kiwi draws it: what the page
    says in a card of its own (a slot) stands there as a "controller" part."""
    out, sides = [], (None, side) if isinstance(side, str) else (None,) + tuple(side)
    for p in parts:
        if p.get("where") not in sides:
            continue
        if p["kind"] == "group":
            rows = [dict(r, expand=[x for x in r["expand"] if x.get("where") in sides]) if r.get("expand") else r
                    for r in p["rows"] if r.get("where") in sides]
            if not rows and p["rows"]:
                continue
            p = dict(p, rows=rows)
        elif p["kind"] == "fold":
            p = dict(p, parts=for_side(p["parts"], side))
        out.append(p)
    return out


# ---- a machine, as both sides know it ----
def not_installed(phase, said, seen, applied):
    """Never set up yet: nothing was applied to it and it never answered (`said`: the last look at it, `seen`: its last
    answer; a look it did not answer is none). A wrong setting (phase invalid) does not make an installed machine one, nor
    is it one that waits at its first start for its LUKS password."""
    said = said or {}
    waits = bool(said.get("locked")) or said.get("stage") == "waits" or any(p.get("key") == "boot-key" for p in said.get("problems") or [])
    return not said.get("ok") and not waits and not seen and not applied and phase in FRESH + ("invalid",)


def machine(name, listed, said, now=None, saved_after=False, changed=(), last_seen=0, locked=False):
    """One machine from the listing (`list --porcelain`: role, modules, phase, applied …) and the last look at it
    (`status --porcelain`: state, ok, facts, problems …): the fields every place reads."""
    listed, said = listed or {}, said or {}
    phase = listed.get("phase") or ("invalid" if listed.get("errors") else "")
    try:
        applied = float(listed.get("applied") or 0)
    except (TypeError, ValueError):
        applied = 0
    ok = bool(said.get("ok")) if said else False
    new = not_installed(phase, said, last_seen, applied)
    whole = any(((src.get("engine") or {}).get("whole")) for src in (listed, said))
    state = "new" if new else "bad" if phase == "invalid" else (said.get("state") or "unknown") if said else "unknown"
    problems = [dict(p, text=e) for e in listed.get("errors") or [] for p in (settings_problem(name),)][:1] if phase == "invalid" and not new else []
    problems += [p for p in said.get("problems") or []] if said and not new else []
    pending = ""
    if not locked and not whole:
        if name in (changed or ()) or (saved_after and saved_after > applied):
            pending = "Not applied"
        elif phase in ("build", "install") and not new:
            pending = "Not applied yet"
    return {"name": name, "role": listed.get("role") or "bare", "standby_of": listed.get("standby_of") or "",
            "second_of": listed.get("second_of") or "",           # the second master in use: the first one's name
            "going_back": bool(listed.get("going_back")),         # ... on its way to its standby master, and what that waits for
            "standby_waits": listed.get("standby_waits") if isinstance(listed.get("standby_waits"), dict) else None,
            "hostname": listed.get("hostname") or "", "modules": listed.get("modules") or [], "phase": phase,
            "site": listed.get("site") or "home", "vpn_ip": listed.get("vpn_ip") or "", "applied": applied,
            # another site than its settings say, where it reports from, and since when ({site, since}: `list`'s reported)
            "reported": listed.get("reported") if isinstance(listed.get("reported"), dict) else None,
            "address": listed.get("address") or "", "places": [p for p in listed.get("places") or [] if isinstance(p, dict)],
            "state": state, "ok": ok, "stage": said.get("stage") or "",
            # (as the Machines table takes it: machtable works out "new" and "unlock" itself)
            "table_state": "unknown" if locked else "bad" if phase == "invalid" and not new else said.get("state") or "unknown", "answered": bool(said), "new": new, "problems": problems,
            "notes": said.get("notes") or [], "details": said.get("details") or [], "facts": said.get("facts") or {}, "story": said.get("story") or "",
            "locked": bool(said.get("locked")), "output": said.get("output") or "", "pending": pending,
            "join_waiting": bool(listed.get("join_waiting")),
            "at_boot": listed.get("at_boot") or "",           # its At boot (docs/design/unlock.md), for a machine that waits
            "opened": said.get("opened") if isinstance(said.get("opened"), dict) else None,       # (the control node's: opened_row)
            "firmware": None, "last_seen": last_seen or 0, "wol": bool(listed.get("wol")),
            # whether Power on can wake it, as it last said (`list`'s wake: wake.able); None: network.wol alone says it
            "wake": listed.get("wake") if isinstance(listed.get("wake"), dict) else None,
            "luks_kept": bool(listed.get("luks_kept")),           # its LUKS password is on record: Show, logged
            "luks_disk": bool(listed.get("luks_disk")), "luks_waits": bool(listed.get("luks_waits")),    # New LUKS password…
            "opens": listed.get("opens") or "",                   # how its disk opens at boot (cli.disk_opens)
            "unlock_sent": bool(listed.get("unlock_sent")),       # after a person's Reboot the control node sends its LUKS password
            "unlock_too": bool(listed.get("unlock_too")),         # Reboot asks with the switch Unlock it too (cli._unlocks_too)
            # added with the Debian it runs: waits for its adoption, or for its first apply after it (machtable)
            "adopts": machtable.not_adopted(listed) and phase != "invalid", "adopted": machtable.not_set_up(listed),
            "provider": listed.get("provider") or "",             # its hosting provider (vps.provider): Restart at provider
            # its reinstall over the network (GET /api/machines/NAME/netboot, `netboot --porcelain`): None when not asked
            "netboot": listed.get("netboot") if isinstance(listed.get("netboot"), dict) else None,
            # its local AI: engine, ai.model, Studio's context, whether it has Studio's key (`list`'s ai; backlog 41)
            "ai": listed.get("ai") if isinstance(listed.get("ai"), dict) else None,
            "unbacked": list(listed.get("unbacked") or []),       # what it keeps while nobody turned its backups on (cli.unbacked)
            # its apps another machine keeps ready, and what is known of a start there (partstandby.for_list); `starts`: what each
            # side fills in with partstandby.offers, which needs the last look at the other machines too
            "keep_ready": listed.get("keep_ready") or {}, "standby": listed.get("standby") if isinstance(listed.get("standby"), dict) else None,
            "starts": [],
            # a backup server's offsite copy: {place, time} (`list`'s offsite); None: it is no backup server
            "offsite": listed.get("offsite") if isinstance(listed.get("offsite"), dict) else None,
            # the control node's (engine_words): in the page's listing, in the last look it gives Kiwi Server
            "engine": next((x["engine"] for x in (listed, said) if (x.get("engine") or {}).get("state")), None),
            # its settings the System fold says (system_settings), as `list --porcelain` has them: operating system,
            # install disk, its maintenance window as it keeps it (with why and an overlap), what the VPN reaches on it;
            # `mesh`: a second master's range for phones (each side puts it in: it needs the masters in use)
            "target": listed.get("target") or "", "disk": str(listed.get("disk") or ""),
            "updates": listed.get("updates") if isinstance(listed.get("updates"), dict) else None,
            "timezone": listed.get("timezone"),
            **{key: source[key] for source in (listed, said) for key in ("updates_next", "updates_skipped", "updates_skip_full",
                "updates_until", "updates_reported", "updates_pending", "updates_allowed") if key in source},
            "updates_why": listed.get("updates_why") or "",
            "updates_overlap": listed.get("updates_overlap") if isinstance(listed.get("updates_overlap"), dict) else None,
            "vpn_open": list(listed.get("vpn_open") or []), "mesh": ""}


def engine_words(e):
    """How a machine that keeps itself current stands to what the network says for it (pieces.state), in words."""
    if e["state"] == "current":
        return "Keeps itself current: it runs what the network says for it."
    if e["state"] == "held":
        n = len(e["held"])
        return "%s restart%s in its maintenance window%s. Everything else of the change is in place." % (
            ", ".join(e["held"]), "s" if n == 1 else "", " (%s)" % e["window"] if e["window"] else "")
    if e["state"] == "failed":
        return "What %s did not apply here%s: %s. %s" % (
            "the network says for it" if e.get("first") else "changed",
            " (tried %d time%s)" % (e["tries"], "" if e["tries"] == 1 else "s") if e["tries"] else "", e["said"] or "no word of why",
            "It is not set up yet." if e.get("first") else "It runs what it ran before.")
    if e.get("away"):
        return "No report since %s: it follows once it is back." % e["away"]
    if e.get("first"):
        return "It sets itself up: it is fetching what the network says for it."
    return "It is fetching what changed; it follows within a minute."

def engine_row(m, listed=True):
    """A machine whose change waits for its maintenance window, failed, or is being fetched: what waits, and its button (Restart
    now, Try again). `listed`: among others, under its name. Only what failed has a colour."""
    e, name = m["engine"], m["name"]
    if e["state"] == "held":
        what = ", ".join(e["held"])
        # (on its own page the row leads to where its maintenance window is set: 514 step 2)
        return row(name if listed else "Restart scheduled", what + (", " + e["window"] if e["window"] else ""), lines=2,
                   go=None if listed else settings_at(name, "base:OS updates"),
                   info="The rest of the change is in place. Through the VPN, if just switched on for an app, starts with this restart.",
                   buttons=[button("Restart now", "held-now:" + name, ask=["Restart %s now?" % what, "%s away for a moment on %s." % (
                       "It is" if len(e["held"]) == 1 else "They are", name), "Restart now"])])
    failed = e["state"] == "failed"
    return row(name if listed else "Change not applied" if failed else "Change on its way", engine_words(e), dot="bad" if failed else None,
               go="/hosts/%s" % name if listed else None, lines=4, buttons=[button("Try again", "again:" + name)] if failed else [])


def settings_at(name, section):
    """Where a machine's setting is set: its Settings tab at that section (base:SECTION, mod:MODULE, parts, role), as
    both sides open it (514: a row that states a setting leads there)."""
    return "/hosts/%s?tab=settings&section=%s" % (name, urllib.parse.quote(section, safe=":"))


# ---- sentences that name a setting (514 step 3: "set where shown") ----
# A sentence is built once for the page, Kiwi Server and Kiwi: its pieces, text and [words, go] where the words name a
# setting or a place and lead there. Each side draws the words as its link; said_plain() is the sentence without them.
def said_link(words, go):
    return {"words": words, "go": go}


def said_plain(pieces):
    return "".join(p if isinstance(p, str) else p["words"] for p in pieces)


def said_links(pieces):
    """The words of a sentence that lead somewhere, [{words, go}] (Kiwi's /api/steps carries them beside the text)."""
    return [dict(p) for p in pieces if not isinstance(p, str)]


def install_done_words(name, on_done, start):
    """Step 2 of an install, as the Next step and Rebuild say it: what the machine does once started from its media
    (`start`: "them", "the USB stick"); what it does at the end is its setting After install (install.on_done)."""
    at = settings_at(name, "base:Machine")
    if on_done == "reboot":
        return ["Start the machine from %s. It erases its disk, installs itself and " % start, said_link("reboots", at), "."]
    out = "ISO or USB stick" if start == "them" else "USB stick" if start == "the USB stick" else "install media"
    return ["Start the machine from %s. It erases its disk, installs itself and " % start, said_link("powers itself off", at),
            ": take the %s out and power it on again." % out]


def media_start(m):
    """Step two on the page and in the setup API, including its link to After install."""
    if m["ram_boot"]:
        return [m["ram_boot"]]
    return install_done_words(m["name"], m["on_done"], "them" if m["role"] == "master" else "the USB stick")


def no_role_words(name):
    """A machine with no role yet: where it gets one."""
    return ["Set it in its settings, under ", said_link("Role", settings_at(name, "role")), "."]


def rebuild_data_words(name, modules, role):
    """What a machine installed anew gets back (Rebuild…): its backups unless Restore after rebuild (backup) is hold, a
    master its VPN from the network's copy, else nothing (with no backups among its apps)."""
    if "backup" in (modules or []):
        return ["Then it restores its data automatically, unless its ", said_link("Restore after rebuild", settings_at(name, "mod:backup")),
                " is hold."]
    if role == "master":
        return ["Its VPN state comes back from the network's copy (", said_link("Recovery plan", "/recovery"), ")."]
    return [said_link("No backups", settings_at(name, "parts")), ": it starts empty."]


def kept_words(b):
    """Erase everywhere: how long the backups keep the person's data (erase.backups: {text, at}); `at` is the backup
    server whose retention is meant, where it is set."""
    if not (b or {}).get("text"):
        return ["No backup holds it."]
    words = "the backup settings"
    return ["The backups keep it until they are pruned: %s (" % b["text"],
            said_link(words, settings_at(b["at"], "mod:backup-server")) if b.get("at") else words, ")."]


def tags(modules, facts=None):
    """What a machine is for the others, from its apps; and its site's virtual IP while it holds it."""
    out = [w for part, w in (("control", "control node"), ("gateway", "gateway node"), ("backup-server", "backup server"))
           if part in (modules or [])]
    vip = (facts or {}).get("vip") or {}
    if vip.get("holds"):
        out.append("virtual IP %s" % vip.get("address"))
    return out


def capital(text):
    text = str(text or "")
    return text[:1].upper() + text[1:]


def job_failed(job):
    """Why a job failed, above its log: its reason (`error`), or that each of its machines has its own."""
    steps = [s for s in (job.get("summary") or {}).get("steps") or [] if s.get("error")]
    if len(steps) > 1 or not job.get("error"):
        return "Failed. Each machine below says why." if steps else "Failed. Its log says why."
    return "Failed: %s%s" % (job["error"], "" if job["error"].endswith((".", "?", "!")) else ".")


JOB_KEPT = ("Not erased: data disk ", "Not deleted: the network backup", "Not known whether deleted: the network backup", "Not deleted: its ISO")      # (wipe's words)


def job_ended(what, ok, said=""):
    """How a job ended, in one line, from what it was said to do ("Backing up papaya…"): done, or failed and why, its last
    `error:` or else its last line."""
    what = str(what or "").rstrip("…. ") or "The job"
    lines = [x.strip() for x in str(said or "").splitlines() if x.strip()]
    if ok:          # (a machine removed whose data disk was not erased, wipe.not_erased, or whose network backup stays on its boot partition: never "done")
        untold = jobsummary.not_told(lines)
        if untold:
            return what + ": " + jobsummary.untold_words(untold)
        kept = next((x[x.index(w):] for x in reversed(lines) for w in JOB_KEPT if w in x), "")
        return what + (": " + kept if kept else ": done")
    why = jobsummary.reason(lines)
    if not why:
        for step in jobsummary.summarize([], lines, "failed", update=True)["steps"]:
            if step.get("said") == "Update unfinished":
                return "Update unfinished on %s: %s" % (step["name"], step["error"])
        why = jobsummary.plain(lines[-1] if lines else "")
    return what + ": failed" + (": " + why if why else "")


# ---- the applying bar (521 A): under the header bar of every place while a job runs, and the way to it ----
# the owner, 26 Dec 2026, on the drawn pictures: "The discard save and then ... applying 7 of 12, 1 failed, open job ...
# I like the applying bar ... that it gets blue"
BAR_DOING = {"apply": "Applying", "update": "Updating", "self-update": "Updating", "setup": "Setting up",
             "remove": "Removing", "remove-erase": "Removing",
             "boot-keys": "Boot SSH keys"}     # (a controller's key came or went: the boot systems get it, docs/design/unlock-kit.md)
BAR_DONE = {"apply": "Applied", "update": "Updated", "self-update": "Updated", "setup": "Set up",
            "remove": "Removed", "remove-erase": "Removed", "boot-keys": "Boot SSH keys"}
BAR_KEEP = 86400            # seconds a failed job's bar stays unopened; then Activity has it


def bar_steps(job):
    """(done, failed, total, left) of a job whose log says how each machine went (jobsummary): done counts the ones
    through, failed or not; `left` the ones skipped (unreachable, asleep) by name."""
    steps = (job.get("summary") or {}).get("steps") or []
    done = sum(1 for x in steps if x.get("state") in ("ok", "failed", "skipped", "left"))
    return (done, sum(1 for x in steps if x.get("state") == "failed"), len(steps),
            [x["name"] for x in steps if x.get("state") == "skipped"])


def bar_job(job):
    """A job as the bar says it while it runs, or once it failed."""
    action, hosts = job.get("action") or "", job.get("hosts") or []
    done, failed_n, total, _skipped = bar_steps(job)
    running = job.get("state") in ("waiting", "running")
    if action in BAR_DOING:
        title = (BAR_DOING if running else BAR_DONE)[action]
        count = "waiting" if job.get("state") == "waiting" else (
            "%d of %d" % (done if running else done - failed_n, total)) if total else ""
    else:
        title = ("%s %s" % (timeline.DOING.get(action, capital(action)), ", ".join(hosts))).strip().rstrip(":") if running \
            else timeline.FAILED.get(action) or "%s failed" % capital(action)
        title = title if len(title) <= TEXT_LIMITS["title"] else title[:TEXT_LIMITS["title"] - 1] + "…"
        count = "waiting" if job.get("state") == "waiting" else ""
    if job.get("rc") == 75 and job.get("state") == "stopped" or (not running and not failed_n and any(
            s.get("said") == "Update unfinished" for s in (job.get("summary") or {}).get("steps") or [])):
        title = "Update unfinished"
    return {"level": "run" if running else "bad", "title": title, "count": count,
            "failed": "%d failed" % failed_n if failed_n else "", "fraction": (done / total) if total and running else None,
            "go": "/jobs/%s" % job["id"], "button": "Open job", "job": job["id"]}


def applying(jobs=(), engine=None, seen=(), now=None):
    """The bar of a running job (`jobs`: the newest, newest first, each with its summary where it has one: control.job);
    else, once the newest one failed, that one until it is opened (`seen`: the ids opened) or a day old; else the
    machines that fetch a saved change themselves (`engine`: {machine: control.engine()'s state}) while some have not
    got it yet. None: nothing runs. -> {level ("run", "bad"), title, count, failed, fraction, go, button, job}"""
    now = now or time.time()
    jobs = [j for j in jobs or () if j.get("id")]
    run = next((j for state in ("running", "waiting") for j in jobs if j.get("state") == state), None)
    if run:
        return bar_job(run)
    last = next((j for j in jobs if j.get("ended")), None)
    if last and last["id"] not in seen and now - float(last.get("ended") or 0) < BAR_KEEP \
            and (last.get("state") in ("failed", "stopped") or bar_steps(last)[1]):
        return bar_job(last)
    near = {n: e for n, e in (engine or {}).items() if e and not e.get("away")}
    behind = [n for n, e in near.items() if e.get("state") == "follows"]
    if behind:
        return {"level": "run", "title": "Applying", "count": "%d of %d" % (len(near) - len(behind), len(near)),
                "failed": "", "fraction": (len(near) - len(behind)) / len(near), "go": "/", "button": "Show", "job": ""}
    return None


def bar_ended(job):
    """What the toast says when the bar's job ended well (the bar goes then): "Applied to 9 machines", with the ones
    skipped (unreachable, asleep: the network applies them when they are back)."""
    if job.get("said"):
        return job["said"]
    by_person = [x["name"] for x in (job.get("summary") or {}).get("steps") or [] if x.get("said") == jobsummary.REBOOT_PENDING]
    if by_person:               # (updated, 758: the control node's own jobs say it themselves)
        return careful.reboot_yourself(by_person)
    done, _f, total, skipped = bar_steps(job)
    action = job.get("action") or ""
    if action not in BAR_DONE or not total:
        return job_ended(timeline.DOING.get(action, capital(action)), True)
    said = {"apply": "Applied to %s", "boot-keys": "Boot SSH keys on %s"}.get(action, BAR_DONE[action] + " %s")
    if skipped:
        return (said % "%d of %d" % (total - len(skipped), total)) + " · %s when back" % facts.listed(skipped, 24)
    return said % ("%d machines" % total if total > 1 else (job.get("hosts") or ["1 machine"])[0])


def settings_problem(name):
    """A machine whose settings the network's file does not take: what is wrong stands at the setting itself."""
    return {"level": "bad", "key": "settings", "title": "Settings incomplete", "line": "It takes no changes until they are",
            "hint": "", "actions": [{"label": "Settings", "do": "/hosts/%s?tab=settings" % name}]}


def problem_words(p, side=None):
    """A problem's title and the line under it (facts.WORDS). `side` "app": a controller may be off the VPN itself, the
    control page is on it."""
    title, line = facts.WORDS.get(p.get("key") or "", ("Problem", ""))
    title = p.get("title") or title.format(who=p.get("part") or p.get("who") or "App")
    line = "Check its power and your VPN" if p.get("key") == "unreachable" and side == "app" else p.get("line", line)
    return title, line or ""


def in_words(p, side=None, most=50):
    """A problem in one line, where there is no room for two: "Unreachable · Check power and network", or its title alone
    where both are too long for it."""
    both = " · ".join(x for x in problem_words(p, side) if x)
    return both if len(both) <= most else problem_words(p, side)[0]


def chips(m, now=None):
    """One look at a machine, app by app: set up or not, its last apply, its backup, its fullest disk. [(text, kind)]."""
    now = now or time.time()
    out, f = [], m["facts"]
    if m["phase"] and m["phase"] != "applied" and not m["new"]:         # (a new one: its pill says it)
        out.append(("not installed", "warn"))
    if m["applied"]:
        out.append(("last apply: done %s ago" % duration(max(0, now - m["applied"])), "ok"))
    b = f.get("backup")
    if "backup" in m["modules"]:
        if b and b.get("last") and b.get("age") is not None:
            out.append(("backup %s ago" % duration(b["age"]), "ok" if b["age"] < 129600 else "bad"))
        elif f:                 # (one that has not answered says nothing of its backups)
            out.append(("no backup seen yet", "warn"))
    disks = [d for d in f.get("disks") or [] if d.get("size")]
    if disks:
        pct = max(0, min(100, int(round(100 * max(d["used"] / d["size"] for d in disks)))))
        out.append(("disk %d %%" % pct, "bad" if pct >= 92 else "warn" if pct >= 80 else "ok"))
    return out


ASKS = {"prune": ("Remove the old backups on {host}?", "It keeps what its retention policy says.", "Prune")}


def _filled(text, host, p):
    return text.format(host=host, target=p.get("target") or "", who=p.get("who") or p.get("target") or "")


def muted(p):
    """A warning a machine leaves out (its setting `quiet`), as a note of it: Unmute brings it back (`quiet`: its key)."""
    title, line = problem_words(p)
    return {"title": "Muted: %s" % title, "line": line, "info": "Unmute or its settings bring it back.", "quiet": p.get("key") or ""}


def problem_actions(host, p, every=False):
    """A problem's buttons (facts.ACTIONS, one table for every side): what helps, done from the problem itself; bordered
    buttons, apart from the chevron that opens the machine (the UX review of 8 Dec 2026: "Backups ›" read as one control).
    Its actions marked `more` are under the row's ⋮ (problem_menu); `every`: those too, as buttons (Kiwi's Overview)."""
    buttons = []
    for a in p.get("actions") or []:
        if a.get("more") and not every:
            continue
        if a.get("do"):
            do = _filled(a["do"], host, p)
            ask = a.get("ask") or ASKS.get(do.split(":")[0])        # (its own question: Go back…, of facts.ACTIONS)
            buttons.append(button(a["label"], do, "", [_filled(x, host, p) for x in ask] if ask else None))
        elif a.get("run") == "firmware":
            buttons.append(button(a["label"] + "…", "firmware:%s" % host))
        elif a.get("run"):
            ask = ("Apply to %s now?" % host, "Apps that changed restart for a moment.", "Apply") if a["run"] == "apply" else None
            buttons.append(button(a["label"], "run:%s:%s" % (a["run"], host), "", ask))
        elif a.get("page") or a.get("app"):
            buttons.append(button(a["label"], a.get("page") or "/" + a["app"]))
    if p.get("level") == "warn" and p.get("key") in QUIETABLE:
        buttons.append(button("Mute", "mute:%s:%s" % (host, p["key"])))      # (a button that looks like one: on a phone too)
    return buttons


def problem_menu(host, p):
    """A problem's further actions (facts.ACTIONS marked `more`: Keep the new version…, Restart, Log of a container its
    update did not leave well), as the entries of the row's ⋮."""
    out = []
    for a in p.get("actions") or []:
        if a.get("more") and a.get("do"):
            ask = a.get("ask")
            out.append({"label": a["label"], "line": "", "do": _filled(a["do"], host, p),
                        "ask": [_filled(x, host, p) for x in ask] if ask else None})
    return out


def still_runs(part, on):
    return "If %s still runs on %s, switch %s off first: nobody can see that from here, and what it writes is lost." % (part, on, on)


def start_there(x, label=""):
    """Start on NAME: an app of a machine that does not answer, on its warm standby (partstandby.offers). Asked first, in three
    sentences: how old the replica is and what is lost, the app that may still run, what becomes of the machine."""
    on, part, pair = x["on"], x["part"], x.get("pair")
    return button(label or "Start on %s" % x["to"], "switch-gone:%s:%s" % (part, on), "suggested",
                  ["Start %s on %s?" % (part, x["to"]), "Its replica is from %s: what %s wrote after that is lost (%s). %s%s When %s answers, it %s." % (
                      partstandby.clock_words(x["copied"]), on, "kept there for 14 days" if pair else "it stays there",
                      partstandby.files_words(x["files"], x.get("newer")) + ". " if x.get("files") else "", still_runs(part, on), on,
                      "becomes the warm standby" if pair else "no longer runs %s" % part), "Start"])


def replica_line(x):
    return "Replica from %s on %s%s" % (partstandby.clock_words(x["copied"]), x["to"],
                                        ", files in part from %s" % partstandby.clock_words(x["files"]) if x.get("files") else "")


def standby_app_rows(m, move=True):
    """A machine that does not answer: each of its apps with a warm standby, with Start on NAME or why not, the way from its
    newest backup beside them, and the apps that were started there already."""
    name, known, rows = m["name"], m.get("standby") or {}, []
    for x in known.get("started") or []:
        if not x.get("done"):
            if not x.get("gone") and not m["ok"]:       # (an ordinary switchover: it goes on once this machine can stop the app)
                rows.append(row("%s: switchover cut off" % x["part"], "Goes on when %s answers" % name, dot="warn", buttons=[button(
                    "Start on %s" % x["to"], "switch-gone:%s:%s" % (x["part"], name), "suggested",
                    ["Start %s on %s?" % (x["part"], x["to"]), "Its switchover was cut off, and what %s wrote after the last copy is lost. %s" % (
                        name, still_runs(x["part"], name)), "Start"])]))
                continue
            # (with its button from the start: a network without a control node has nobody that tries it again)
            what, label, do = ("start", "Start on %s" % x["to"], "switch-gone") if x.get("gone") else ("switchover", "Switch over", "switch")
            rows.append(row("%s: %s cut off" % (x["part"], what), "Nothing runs it now", dot="warn", info=CUT_OFF_WHY,
                            buttons=[button(label, "%s:%s:%s" % (do, x["part"], name), "suggested")]))
        elif not m["ok"]:
            rows.append(row("%s on %s" % (x["part"], x["to"]), "Since %s%s" % (partstandby.clock_words(x["at"]), (
                ", with the replica from %s" % partstandby.clock_words(x["copied"])) if x.get("copied") else ""), dot="ok",
                go="/hosts/%s" % x["to"], info="%s does not start it again. What it wrote after the replica stays there, for 14 days at least." % name))
    starts = m.get("starts") or []
    for x in starts:
        rows.append(row(x["part"], replica_line(x), buttons=[start_there(x)]) if x["can"] else
                    row(x["part"], x["why"], dot="warn", info=STANDBY_WHY))
    if starts:
        at = known.get("backup")
        rows.append(row("Newest backup", "From %s, for every app" % partstandby.clock_words(at) if at else "None known",
                        buttons=[button("Move…", "move-gone:" + name, "flat")] if at and move else []))
    return rows


def _written(utc):
    """kiwi-stack's "2026-12-27 08:10" (UTC) in the network's time, and how long ago: the choice goes by it."""
    t = calendar.timegm(time.strptime(utc, "%Y-%m-%d %H:%M"))
    return "%s ago (%s)" % (facts.lasts_s(max(0, time.time() - t)), util.at(t, "%d %b %Y, %H:%M"))


def which_data_place(name, asks):
    """Choose data…: the data each runtime has for an app, as the apply that stopped said it, the runtime the app is on first. One
    app: a button for each. Several: one form, since the next apply wants to know it of all of them."""
    data = (asks or {}).get("data") or []
    had = applyask.parse(asks["had"]) if data else None
    also = " As in the last apply: %s." % applyask.said(had) if data and applyask.spec(had) else ""
    parts = []
    for d in data:
        rows = []
        for rt in sorted(applyask.RUNTIMES, key=lambda rt: rt != d["now"]):
            has, other = d["sides"][rt], next(x for x in applyask.RUNTIMES if x != rt).capitalize()
            answer = applyask.spec(applyask.full(asks, dict(applyask.none(), data_from={d["app"]: rt})))
            ask = ["Go on with the data of %s?" % rt.capitalize(), "%s on %s starts with it. The data of %s is kept.%s" % (d["app"], name, other, also), "Apply"]
            rows.append(row(rt.capitalize(), "%s, last written %s" % (has["size"], _written(has["last"])) if has else "No data", mark=("runtime", rt),
                            buttons=[button("Use this data", "answer:%s:%s" % (answer, name), "", ask)] if len(data) == 1 else []))
        parts.append(group(d["app"], rows, desc="It runs on %s now" % d["now"].capitalize(), info="What you do not choose is kept." if d is data[0] else ""))
    if len(data) > 1:
        parts.append({"kind": "form", "title": "Go on with", "key": "which-data", "do": "answer-data:" + name, "desc": also.strip(),
                      "submit": button("Apply", "answer-data:" + name, "suggested"),
                      "fields": [{"name": "data-from:" + d["app"], "label": d["app"], "kind": "choice", "value": d["now"],
                                  "options": [(rt, rt.capitalize()) for rt in sorted(applyask.RUNTIMES, key=lambda rt, d=d: rt != d["now"])]} for d in data]})
    return {"key": "which-data", "title": name, "sub": "Choose data", "back": {"to": "/hosts/" + name, "label": name}, "parts": parts or [
        {"kind": "status", "icon": "emblem-ok-symbolic", "title": "Nothing to choose", "desc": "%s does not ask this any more." % name}]}


CUT_OFF_WHY = "It was begun and did not come to its end. A control node tries it again automatically, three times."


STANDBY_WHY = "Start on its standby needs its machine silent for 3 minutes and a whole replica newer than the backup."


def problem_rows(items, with_host, starts=None):
    """The problems as rows: a dot, what is wrong and one fact under it, what to do behind the ⓘ, its buttons. An
    unreachable machine's line names the VPN on a controller (Kiwi Server's alone: the control page is on it). `starts`:
    {machine: its apps that may start on their standby}: one has its button here, several are on the machine's page."""
    rows = []
    for host, p in items:
        for side in (("app", "page") if problem_words(p, "app") != problem_words(p, "page") else (None,)):
            title, line = problem_words(p, side)
            more = {"menu": problem_menu(host, p)} if problem_menu(host, p) else {}
            left = line if with_host and line not in in_words(p, side) else ""
            can = [x for x in (starts or {}).get(host) or [] if x["can"]] if p.get("key") == "unreachable" else []
            more_buttons = [start_there(can[0], "Start %s…" % can[0]["part"])] if len(can) == 1 else [button("Warm standby", "/hosts/%s" % host)] if can else []
            rows.append(row(host if with_host else title, in_words(p, side) if with_host else line, dot=p.get("level") or "warn",
                            buttons=more_buttons + problem_actions(host, p), go="/hosts/%s" % host if with_host else None, lines=3, where=side,
                            info=info_of(left, p.get("hint") or ("" if p.get("title") else p.get("text"))), **more))
    return rows


# ---- Overview (the area "home") ----
def numbers(ms):
    # (a standby master is no machine of its own in the fleet file, but its master's standby: not counted here)
    hosts = [m for m in ms if not m["new"] and not m["standby_of"]]
    awake = [m for m in hosts if m["state"] not in machtable.RESTS]
    answers = [m for m in awake if m["answered"]]
    good = [m for m in answers if m["ok"]]
    saved = [((m["facts"].get("backup") or {}).get("age"), m["name"]) for m in hosts if m["ok"] and m["facts"].get("backup")]
    backup = None
    if saved:
        never = [h for age, h in saved if age is None]
        if never:
            backup = ("never", "%s was not saved yet" % never[0], "bad")
        else:
            age, who = max(saved)
            backup = (short(age), "oldest backup: %s" % who, "bad" if age > facts.BACKUP_BAD else "warn" if age > facts.BACKUP_LATE else None)
    return {"hosts": len(awake), "asleep": len(hosts) - len(awake), "answers": len(answers), "online": len(good),
            "running": sum(m["facts"].get("running") or 0 for m in good),
            "expected": sum(m["facts"].get("expected") or 0 for m in good),
            "attention": [(m["name"], p) for m in hosts for p in m["problems"]], "backup": backup}


def store_tile(store, locked):
    """Overview's tile for the secret store, where a person is needed; None for one that is open: the sidebar says that, and a
    word beside the numbers reads as one of them."""
    if (store or {}).get("kind") == "plain":
        return {"value": "plain files", "label": "secret store: not protected", "level": "warn", "go": None, "tip": ""}
    return {"value": "closed", "label": "secret store", "level": "warn", "go": None, "tip": ""} if store and locked else None


def unbacked_part(net):
    """Overview's one row for the machines that keep data and have no backup app: nobody turned their backups on. No
    warning, since nothing is wrong now: it stays until they have one, or somebody says that a machine needs none (⋮, kept
    as a muted warning of that machine). Without a master no backup can go anywhere: nothing to say yet."""
    ms = [m for m in net["machines"] if m.get("unbacked") and m["phase"] not in machtable.FRESH + ("invalid",)]
    if not ms or not any(m["role"] == "master" for m in net["machines"]):
        return []
    names = [m["name"] for m in ms]
    return [group("Backups", [row("Not backed up", "%s: %s" % (names[0], facts.listed(ms[0]["unbacked"], 36)) if len(names) == 1
                                  else facts.listed(names, 50), mark=("for", "unbacked"),
                                  buttons=[button("Set up…", "/backups")],
                                  menu=[{"label": "Not needed", "line": "%s stays without a backup" % n, "do": "mute:%s:no-backup" % n}
                                        for n in names])], key="unbacked")]


def waiting_part(net):
    """The machines that wait for unlock at boot now, each with Unlock disk, and Unlock all for several (the owner, 24 Dec 2026:
    "It could be in disk unlock. It could be on the machine. It could be on overview since it waits"). [] when none waits."""
    if net.get("locked"):
        return []
    waits = [m for m in net.get("machines") or [] if machtable.state(m) == "unlock"]
    pcs = net.get("pcs_waiting") or []
    if not waits and not pcs:
        return []
    rows = [row(m["name"], waiting_line(m), dot="warn", lines=0,
                go="/hosts/%s" % m["name"], machine=m["name"],
                buttons=[button("Unlock disk", "run:unlock:%s" % m["name"], "suggested")]) for m in waits]
    # (a PC or laptop has its own button only: "Unlock all" is for the machines, and never opens a laptop that somebody took)
    rows += [row(n, "Away from home" if n in (net.get("pcs_away") or []) else "PC or laptop", dot="warn", lines=0, go="/desktops/%s" % n,
                 buttons=[button("Unlock disk", "run:unlock:%s" % n, "suggested")]) for n in pcs]
    return [group("Waiting for unlock", rows, key="unlock-waits",
                  buttons=[button("Unlock all", "unlock-all:%s" % ",".join(m["name"] for m in waits), "flat")] if len(waits) > 1 else [])]


def home(net):
    ms, locked = net["machines"], net.get("locked")
    n, c = numbers(ms), counts(net)
    by = c["by"]

    def filtered(keys):             # a tile leads to the machines its number counts, in the table
        return "/machines" + ("?q=" + "+".join("state:%s" % k for k in keys) if keys else "")
    others = ", ".join("%d %s" % (x["n"], x["words"]) for x in c["list"] if x["key"] not in ("ok", "warn", "bad", "unlock"))
    # the counts as chips under the problems (521 B1, the owner: the tiles were "big and chunky", "clunky on the
    # smartphone"); the machines with problems are counted on the first line, which leads to them (summary)
    tiles = [
        {"value": "%d/%d" % (c["reachable"], c["total"]) if n["answers"] else "–", "label": "machines reachable",
         "level": "bad" if by.get("down") else None, "go": filtered(["down"] if by.get("down") else []),
         "tip": ("Not reachable now: " + others) if others else "The machines"},
        {"value": "%d/%d" % (n["running"], n["expected"]) if n["answers"] else "–", "label": "containers running",
         "level": "bad" if n["running"] < n["expected"] else None, "go": "/services", "tip": "The services"}]
    if n["backup"]:
        tiles.append({"value": n["backup"][0], "label": n["backup"][1], "level": n["backup"][2], "go": "/backups", "tip": "Backups"})
    no_vpn = bool(ms) and not any(m["role"] == "master" for m in ms)        # (the master runs it)
    if net.get("device_count") is not None and not no_vpn:
        tiles.append({"value": str(net["device_count"]), "label": "devices on your VPN", "go": "/devices", "tip": "Devices"})
    tiles += [t for t in [store_tile(net.get("store"), locked)] if t]
    parts = [group("", [failed("Machines not checked", net["error"])], where="page")] if net.get("error") else []
    if net.get("unsaved"):              # (Control.unsaved)
        parts.append(group("", [failed(net["unsaved"]["title"], net["unsaved"]["text"])]))
    if (net.get("reset") or {}).get("state") in ("waiting", "ready"):
        parts.append(reset_part(net["reset"], net.get("side"), net.get("viewer_own")))
    if net.get("emergency_logins"):
        parts.append(emergency_part(net["emergency_logins"], net.get("mode") == "accounts"))
    parts += waiting_devices(net.get("joining"), overview=True) + new_devices(net.get("joining"), overview=True)
    # what waits for a person first, then the counts (521 B1: "Only the problems maybe could move up")
    waiting = {m["name"] for m in ms if machtable.state(m) == "unlock"}
    attention = [(name, p) for name, p in n["attention"] if name not in waiting]     # (listed with its Unlock disk)
    parts += [dict(summary(net, n), key="summary")] + waiting_part(net)
    if attention:
        parts.append(group("Problems", problem_rows(attention, True, {m["name"]: m.get("starts") for m in ms}), key="problems"))
    parts.append({"kind": "tiles", "tiles": tiles, "most": len(tiles), "chips": True})
    two, carries = machtable.masters_now(machtable.masters_in_use(net.get("info") or {}), [] if locked else ms)
    if two:
        parts.append(group("Masters", [row(x["name"], " · ".join(w for w in (x.get("address") or x.get("mesh") or "", x["away_from"]) if w), pills=[(x["words"], x["level"] if x["level"] in ("ok", "warn", "bad") else "dim")],
                                           go="/hosts/%s" % x["name"]) for x in two],
                           desc=(carries + ".") if carries else "", key="masters",
                           info="Every machine and device has the same VPN address on both masters. When one is unreachable, the other carries the network."))
    if net.get("restored"):             # (the page has its banner, with a tick for each controller)
        parts.append(restored_part(net["restored"]))
    if (net.get("store") or {}).get("kind") == "plain":
        parts.append(group("Protect the secret store", [row(
            "Plain files on this controller", "Protect encrypts it and gives you a recovery key",
            info="This controller then opens it by itself when you are logged in. Write the recovery key down.",
            buttons=[button("Protect", "protect", "suggested")], lines=4)]))
    if (net.get("here") or {}).get("on_vpn") is False:
        parts.append(group("Not on VPN", [row(
            "Services unreachable", "Split tunnel: network only",
            buttons=[button("Connect", "connect", "suggested")], lines=4)],
            where="app"))
    silent = net.get("silent") or []
    if silent:
        now = time.time()
        parts.append(group("Services down", [row(x.get("label") or x.get("site") or "", "It does not answer at %s%s." % (
            x.get("site") or "", ", for %s" % short(now - x["since"]) if x.get("since") else ""), dot="bad", lines=2,
            buttons=[button("Open %s" % x["host"], "/hosts/%s" % x["host"])], machine=x["host"],
            url="https://%s" % x["site"] if x.get("site") else "") for x in silent], key="down",
            info="The service gave no page; its machine may still say that everything runs. Apply sets it up again; its Log is on its Services tab."))
    # what waits on the control node (a machine gone, changes to apply, a newer release): its own list
    parts.append({"kind": "slot", "name": "notices", "where": "page"})
    # changes not applied yet, as the control node judges them: a group of the place, so that Kiwi shows what the page
    # shows (owner, 13 Dec 2026: the page said crumble-b waits, Kiwi said all is well). Kiwi Server has its foot bar.
    waits = [m for m in net.get("machines") or [] if m.get("pending") == "Not applied"]
    regrouped = [{"name": n, "waits": w} for n, w in sorted(((net.get("info") or {}).get("groups_wait") or {}).items())]
    if regrouped:
        parts.append(group("Not applied yet", [row(d["name"], "Waits for Apply. " + groups_wait(d), lines=0, dot="warn", go="device-group:%s" % d["name"]) for d in regrouped],
                           key="groups-wait", where="app"))
    if waits or regrouped:
        parts.append(group("Not applied yet", [row(d["name"], "Waits for Apply. " + groups_wait(d), lines=0, dot="warn", go="/devices/%s/group" % d["name"])
                                                for d in regrouped] + [row(m["name"], "Changed since its last apply", dot="warn", go="/hosts/%s" % m["name"],
                                                    buttons=[button("Apply", "apply:%s" % m["name"], "suggested")])
                                                for m in waits], key="waiting", where="page"))
    # a machine that keeps itself current and does not stand where the network says: what failed or is on its way. What waits for
    # its maintenance window is on the machine's page: nothing is wrong and nobody is needed (the owner, 19 Dec 2026)
    behind = [m for m in net.get("machines") or [] if m.get("engine") and m["engine"]["state"] not in ("current", "held")]
    if behind:
        parts.append(group("Changes", [engine_row(m) for m in behind], key="changes"))
    rel = net.get("release") or {}
    if rel.get("newer"):            # a newer kiwi-server release is out (control.release_tick): said, with its button
        parts.append(group("Update", [row("kiwi-server %s is out" % rel["newest"], "This network runs %s" % rel["running"],
                                          dot="warn", buttons=[button("Update network", "update-all", "suggested")])],
                           key="release"))
    if rel.get("major"):            # a later major: said, and never taken by Update network (a person starts it)
        parts.append(group("Update", [row("kiwi-server %s is out" % rel["major"],
                                          "A new major release. Update network stays on %s.x." % rel["running"].split(".")[0],
                                          dot="warn", lines=2)], key="release-major"))
    if rel.get("silent"):           # nobody says which release is the newest: a problem, with since when
        parts.append(group("Update", [row("Newest release unknown", "%s (%s). Update network stays on %s." % (
            "No answer for %s" % short(time.time() - rel["answered"]) if rel.get("answered") else "No answer since this page started",
            "ghcr.io, api.github.com", rel["running"]), dot="bad", lines=2)], key="release-unknown"))
    if net.get("emergencies"):          # (the channels are set under Notifications: 514)
        parts.append(group("Incident", [incident_row(e) for e in net["emergencies"]],
                           desc="Sent on every channel, every 15 minutes until acknowledged",
                           buttons=[button("Notifications", "/settings?section=base:Notifications", "flat")]))
    limits = (net.get("info") or {}).get("limits") or []        # (of the network, not of one machine: clientagent.killswitch_over)
    if limits:
        parts.append(group("Kill switch limits", [row(x["title"], x["line"], dot="warn", lines=0, info=x["info"]) for x in limits],
                           desc="For this network's desktops", key="limits"))
    parts += unbacked_part(net)
    parts.append({"kind": "slot", "name": "next"})          # Getting started / What next: each side's own guide
    parts.append({"kind": "slot", "name": "picture", "title": "Network map",
                  "desc": "Green: up. Grey: down or not installed. Dashed: remote site."})
    info, rows = net.get("info") or {}, []
    # each row that says how a thing is set leads to where it is set (514, step 1); the domain and the VPN subnet only
    # there, never in place: a change renames or re-addresses every machine
    if info.get("domain"):
        rows.append(row("Domain", value="." + info["domain"], copy=True, go="/settings?section=base:Machine"))
    master = next((m for m in ms if m["vpn_ip"] and m["vpn_ip"] == info.get("master_ip") and not m["standby_of"]), None)
    if info.get("mesh") and not no_vpn:     # (the master's Mesh subnet, its Role section: Network settings has no such field)
        rows.append(row("VPN subnet", value=info["mesh"], copy=True,
                        **({"go": "/hosts/%s?tab=settings&section=role" % master["name"]} if master else {})))
    if master:
        rows.append(row("Master", value="%s, %s" % (master["name"], info["master_ip"]), copy=True, go="/hosts/%s" % master["name"]))
        standbys = [m for m in ms if m["standby_of"] == master["name"]]
        if standbys:
            rows.append(row("Standby master", value=", ".join("%s, %s" % (m["name"], m["address"].split("/")[0]) if m["address"]
                                                            else m["name"] for m in standbys),
                            go="/hosts/%s" % standbys[0]["name"]))
        peers = master["facts"].get("peers")
        if peers:
            rows.append(row("Tunnels", value="%d of %d connected" % (peers["recent"], peers["total"])))
    if rows:
        parts.append(group("Network", rows, key="network"))
    alone = not any(m["role"] == "master" for m in ms)
    parts.append(group("Shortcuts", key="shortcuts", rows=[
        row("Update network", "Every machine to its settings, newest versions", go="update-all", act=True),
        row("Machines", "The state of each, add one, update the network", go="/machines"),
        row("Services", "Open what runs on them, with its logins", go="/services"),
        row("Add device", "Without a master: your services on site" if alone else
            "Phone or PC: VPN, desktop, controller", go="add:device")]
        + ([] if alone else [row("Access rules", "VPN groups, linked networks", go="/access")])))
    return {"key": "home", "title": "Overview", "sub": checked_line(net), "parts": parts}


def restored_part(r):
    """The control node was restored from a network backup, and the machines do not follow it yet (Control.restored)."""
    who = r.get("controllers") or []
    return group("Restored network", [
        row("Backup of %s" % util.at(r["made"], "%d %b %Y %H:%M") if r.get("made") else "Not published yet",
            "Machines keep what they run until you publish it", dot="warn", lines=0,
            info="A network backup can be older than they are. Check first: was an app moved or a machine added since?",
            buttons=[button("Publish network", "restored-publish", "suggested", ask=[
                "Publish the restored network?", "Every machine then follows it, as after a change.", "Publish network"])])] + (
        [row("Controllers", ", ".join(who), lines=0, go="/controllers",
             info="Each opens the secret store again. Remove who was removed since that network backup, before you publish.")] if who else []),
        key="restored", where="app")


RESET_INFO = "Password and recovery key both lost: an admin controller asks for new ones. It waits 24 hours; any controller can stop it."


def reset_part(r, side="app", own=()):
    """A credential reset under way (credreset.py): who asked, how long it waits, and what who looks may do: `can`. Nothing
    is asked before Stop: one click ends it. Stop and Confirm name the request they mean. Finish: in Kiwi Server (`side`), and
    in a Kiwi that has the screen for it (`own`: `reset`), at /credential-reset."""
    here = side == "page" and "reset" in (own or ())
    left, this = r.get("left") or 0, ":%s:%s" % (r["by"], r.get("at"))
    said = "Confirmed by %s" % r["confirmed"] if r.get("confirmed") else "%s left" % short(left) if left else "Waited 24 hours"
    if side == "page" and not here and "finish" in (r.get("can") or ()):
        said += " · Finish in Kiwi Server"
    if r.get("begun"):
        said = "Both are new. The disk failed in the last step"
    buttons = {"finish": button("Finish…", "/credential-reset" if here else "reset-finish", "suggested"),
               "confirm": button("Confirm", "reset-confirm" + this, ask=["Confirm the credential reset?", "%s can then replace the network password and "
                                                                  "the recovery key at once." % r["by"], "Confirm"]),
               "stop": button("Stop", "reset-stop" + this, "destructive")}
    return group("Credential reset", [row("Asked by %s" % r["by"], " · ".join(x for x in (r.get("person") or "", said) if x), dot="bad", lines=2,
                                          buttons=[buttons[x] for x in ("finish", "confirm", "stop") if x in (r.get("can") or ())
                                                   and (x != "finish" or side != "page" or here)])],
                 desc="Replaces the network password and the recovery key", info="Not one of you? Stop it, then remove that controller.",
                 key="reset")


def emergency_part(logins, accounts_mode=False):
    """The emergency logins that nobody confirmed (emergencylogin.py): whose, when, why the network password was taken and from where.
    `can`: That was me and Not me for the person it names, Dismiss for another admin."""
    def one(r):
        denied, at = r["state"] == "not-me", ":" + r["id"]
        buttons = {"mine": button("That was me", "emergency-mine" + at, "suggested"),
                   "not-mine": button("Not me", "emergency-not-mine" + at, "destructive", ["Was it not you?", "The other admins are told." if r.get("controller") else "That login ends, and the other admins are told.", "Not me"]),
                   "dismiss": button("Dismiss", "emergency-dismiss" + at)}
        name = r["name"] or "No name"
        return row(name if r["known"] or not r["name"] else "%s · unknown name" % name,
                   " · ".join(x for x in ("Not %s" % name if denied else "", util.at(r["at"], "%d %b %H:%M"), r["text"], r.get("controller") or "", r.get("address") or "") if x),
                   dot="bad" if denied else "warn", lines=2, buttons=[buttons[x] for x in ("mine", "not-mine", "dismiss") if x in r["can"]])
    # The reader's own answers first, then dismissals. Fill up to five without hiding an answer.
    ordered = sorted(logins, key=lambda r: (not r["can"], "dismiss" in r["can"]))
    rows = [one(r) for i, r in enumerate(ordered) if i < 5 or r["can"]]
    if len(logins) > len(rows):
        rows.append(row("%d more" % (len(logins) - len(rows))))
    return group("Emergency login", rows, desc="Not confirmed yet" if accounts_mode
                 else "With the network password, not confirmed yet",
                 info="The name is what somebody typed. That person confirms it with their own account.", key="emergency-logins")


JOIN_ANSWERS = ("allow", "refuse", "not-me", "again")
NEW_FACTOR = "The second factor is new."


def _joins(r):
    """Whose a device that joins is, what it is and from where."""
    return " · ".join(x for x in ("Tried a second time" if r.get("again") else "", "Nobody logged in yet" if r.get("elsewhere") else "",
                                  r.get("person") or "", r.get("kind") or "",
                                  "from %s" % r["from"] if r.get("from") else "") if x)


def waiting_devices(j, overview=False):
    """The devices that wait for a yes, with whose they are, their fingerprint and from where (joinlogin.py). `j`: {waiting,
    joined, stopped} as the control node says them to who looks (GET /api/controllers/waiting). `overview`: only what this person
    can answer, and none that nobody logged in to (`elsewhere`): whoever is at that device looks under Controllers."""
    j, waiting = j or {}, []
    for r in j.get("waiting") or []:
        if overview and r.get("elsewhere"):
            continue
        at = "%s:%s" % (r["name"], r["fingerprint"])
        gets = "It becomes your device, with your role." if r.get("elsewhere") else \
            "It gets the role of %s." % r["person"] if r.get("person") else "It becomes a controller."
        buttons = {"allow": button("Allow", "join-allow:" + at, "suggested", ["Allow %s?" % r["name"], "Its screen shows %s? %s" % (r["fingerprint"], gets), "Allow"]),
                   "refuse": button("Refuse", "join-refuse:" + at)}
        can = r.get("can") or ()
        if can or not overview:
            waiting.append(row(r["name"], "%s\n%s" % (_joins(r), r["fingerprint"]), dot="warn", lines=2, buttons=[buttons[w] for w in ("allow", "refuse") if w in can]))
    return [group("Waiting devices", waiting, info="Compare the fingerprint with the one on the device's screen. Without an answer the request ends after 15 minutes.",
                  key="joining")] if waiting else []


def link_notices(j):
    """The personal lines of Overview and Controllers, including when a computer has been offline for a day."""
    now = time.time()
    notices = [row("Reset link", value=line["text"]) for line in (j or {}).get("odd") or [] if now - 86400 < line["at"] <= now + 300]
    return [group("", notices)] if notices else []


def new_devices(j, overview=False):
    """What joined by a login lately, with Not me, and the accounts whose logins add no device after it. `overview`: only this
    person's own, for a day."""
    j, parts = j or {}, link_notices(j)
    joined = [row(r["name"], "%s\n%s" % (_joins(r), util.at(r["at"], "%d %b %H:%M")), lines=2, buttons=[
        button("Not me…" if r["mine"] else "Not theirs…", "join-not-me:" + r["name"], "",
               ["Put %s out?" % r["name"], "No other device joins by the login of %s until the password is changed." % r["person"], "Put out"])])
        for r in j.get("joined") or [] if not overview or (r["mine"] and time.time() - r["at"] < 86400)]
    if joined:
        parts.append(group("New devices", joined, info="Joined by a login in the last seven days. Not me puts the device out.", key="joined"))
    until = {"again": "Since %s, until the password is changed once more", "admin": "Since %s, until another admin allows it"}
    stopped = [row(s["name"], until.get(s.get("ends"), "Since %s, until the password is changed") % util.at(s["at"], "%d %b %H:%M"), dot="bad", buttons=[
        button("Allow again", "join-again:" + s["name"], "", ["Allow joins again?", "Whoever knows the password of %s can log in a new device again." % s["name"], "Allow"])]
        if s["can"] else []) for s in j.get("stopped") or []]
    if stopped and not overview:
        parts.append(group("Joins stopped", stopped, info="Somebody said Not me. A new password or another admin lets this account add devices again.", key="joins-stopped"))
    return parts


def incident_row(e):
    """An incident: a machine the network needs is gone, since when, who acknowledged it, else its Acknowledge; what the
    look at it found behind the ⓘ."""
    at = e.get("since") or 0
    since = "Since %s" % util.at(at, "%H:%M" if util.local(at).date() == util.local(time.time()).date() else "%d %b %H:%M") if at else ""
    return row("%s is unreachable" % str(e.get("key") or "").partition(":")[2], " · ".join(x for x in (
        since, "acknowledged by %s" % e["by"] if e.get("by") else "") if x), info=info_of(e.get("text")), dot="bad",
               buttons=[] if e.get("by") else [button("Acknowledge", "ack:%s" % (e.get("key") or ""))])


def summary(net, n):
    """Overview's first line: how the network is, in one sentence (the control page's banner, now Kiwi Server's too)."""
    ms = [m for m in net["machines"] if not m["standby_of"]]
    running = [m for m in ms if m["phase"] not in FRESH + ("invalid",)]
    c = counts(net)
    by, total = c["by"], c["total"]
    bad, warn = by.get("bad", 0) + by.get("down", 0), by.get("warn", 0)
    silent, sub = net.get("silent") or [], ""
    if ms and not running:
        text, level, sub = "Network created", "ok", "Next: install its machines"
    elif any(m.get("moving") for m in ms) and not bad:
        text, level = "%s sets itself up" % next(m["name"] for m in ms if m.get("moving")), "dim"
    elif net.get("polling") or not net.get("checked"):
        text, level = "Checking your machines…", "dim"
    elif net.get("asking") and not bad:     # (the control node just started: nothing is open before each has reported)
        text, level, sub = "Asking the machines…", "dim", "No report yet: %s" % facts.listed(net["asking"], 40)
    elif bad:
        text, level = "%d of %d machines critical or unreachable" % (bad, total), "bad"
    elif silent:
        text, level = "%d %s unreachable" % (len(silent), "service is" if len(silent) == 1 else "services are"), "bad"
    elif warn or by.get("unlock"):
        # what waits for a person, counted as Machines counts it: never green while one waits for its unlock (521: it said
        # "Nothing is wrong. 1 waiting for unlock.", and "Everything runs" beside a machine whose disk is locked)
        text, level = " · ".join("%d %s" % (by[k], one if by[k] == 1 else many) for k, one, many, _l in machtable.STATES
                                 if k in ("unlock", "warn") and by.get(k)), "warn"
    elif by.get("ok", 0) == total and not by.get("restarting") and not by.get("starting") and not by.get("off"):
        text, level = "All %d machines are OK" % total if total != 1 else "The machine is OK", "ok"
    else:                           # (nothing wrong, and some not answering for a reason: restarting, suspended, not installed …)
        text, level = "Nothing is wrong. %s." % ", ".join("%d %s" % (x["n"], x["words"]) for x in c["list"]).capitalize(), "ok"
    icon = {"ok": "emblem-ok-symbolic", "bad": "dialog-warning-symbolic", "warn": "dialog-warning-symbolic"}.get(level, "view-refresh-symbolic")
    # (the link of the tile "with warnings" before, 521 B1: the machines this line counts, in the table)
    worry = [k for k in ("bad", "down", "unlock", "warn") if by.get(k)] if level in ("bad", "warn") and (bad or not silent) else []
    go = {"go": "/machines?q=" + "+".join("state:%s" % k for k in worry)} if worry else {}
    return group("", [row(text, sub, icon=[icon, level, ""], lines=0, mark=("summary", level), **go)])


def going(down, ending=None):
    """What an open page shows when the control node itself goes down on purpose (control.down), before it goes and while it is
    away: {title, line, back, quiet}, neutral; None when it stays. `back`: it comes back by itself, so the page says that it
    loads again (one that may). `ending` (control.ending): a job that ends with this node's restart; `quiet`: shown only
    while the node is away, as it answers until then. Another machine that restarts is a state in the lists: Restarting."""
    x = next((x for x in down or [] if x.get("control")), None)
    quiet = not x and bool(ending)
    x = x or ending
    if not x:
        return None
    line = "Planned%s, since %s." % (" by %s" % x["by"] if x.get("by") else "", util.at(x["at"]))
    if x["why"] == "poweroff":
        return {"title": "%s is switched off" % x["name"], "line": line, "back": False, "quiet": False}
    return {"title": "%s %s" % (x["name"] or "The control node", "updates" if x["why"] == "update" else "restarts"),
            "line": line + (" Then its disk waits for its LUKS password: send it with Kiwi or Kiwi Server." if x.get("unlock") else ""),
            "back": not x.get("unlock"), "quiet": quiet}


def heard_down(got, at, now, away=False):
    """What Kiwi Server makes of the last `down` it heard of the control node ({down, say}, at `at`), which it keeps while that
    node is away: (the machines still down on purpose, what to show of the node itself or None). As control.down ends it: a
    restart that takes longer than one may is a fault. `away`: the node does not answer (`quiet`: shown only then)."""
    from . import watchdog
    late = now - at > watchdog.PLANNED_WAIT
    down = [x for x in (got or {}).get("down") or [] if x["why"] == "poweroff" or not late]
    ending = (got or {}).get("say") or {}
    return down, going(down) or (ending if ending.get("quiet") and away and not late else None)


NODE_SILENT = re.compile(r"the control node at \S+ does not answer: .*|the control node (?:does|did) not answer", re.I | re.S)


def node_silent(text, say):
    """A sentence that says the control node does not answer, while it restarts as planned (`say`: heard_down): why it does not."""
    return NODE_SILENT.sub(lambda _m: say["title"] + ". " + say["line"], text) if say else text


def checked_line(net):
    if net.get("asking"):
        return "asking the machines…"
    if net.get("polling") and not net.get("checked"):
        return "checking the machines…"
    return checked_at(util.at(net["checked"], "%H:%M:%S"), net.get("node_away")) if net.get("checked") else ""


def checked_at(when, node_away=False):
    """`node_away`: the network has a control node and it does not answer, so this computer asked the machines itself."""
    return "checked %s%s" % (when, ", control node does not answer" if node_away else "")


# ---- a machine ----
# (the icons by the names Kiwi Server asks its icon theme for: the page draws the same ones, uihtml.theme_icon)
TABS = (("overview", "Overview", "computer-symbolic"), ("services", "Services", "view-app-grid-symbolic"),
        ("settings", "Settings", "emblem-system-symbolic"), ("backups", "Backups", "drive-harddisk-symbolic"),
        ("history", "Audit log", "document-open-recent-symbolic"))


def story(m, now=None):
    """The line that tells a machine's story: what was done to it last, and what the last look saw."""
    now = now or time.time()
    if m["new"]:
        return ""
    f = m["facts"]
    bits = [m["story"]] if m["story"] else []
    if m["applied"]:
        bits.append("Applied %s ago." % short(now - m["applied"]))
    b = f.get("backup")
    if b and b.get("age") is not None:
        bits.append("Last backup %s ago." % short(b["age"]))
    elif b:
        bits.append("Not backed up yet.")
    if m["ok"] and f.get("expected"):
        bits.append("All %d containers run." % f["expected"] if f["running"] >= f["expected"]
                    else "%d of %d containers run." % (f["running"], f["expected"]))
    elif m["answered"] and not m["ok"] and not m["story"] and m["last_seen"]:
        bits.append("Last report %s ago." % short(now - m["last_seen"]))
    return " ".join(bits)


def as_line(bits, most=TEXT_LIMITS["line"]):
    """Words joined with " · " into one line, in their order, each that still fits (the hostname is the page's
    heading too)."""
    out = []
    for x in [x for x in bits if x]:
        if len(" · ".join(out + [x])) <= most:
            out.append(x)
    return " · ".join(out)


def server_title(at):
    return "Server snapshots" if providers.allows(at, "snapshots") else "Rescue system" if providers.allows(at, "rescue") else "Restart at provider"


def machine_menu(m):
    """The entries of areas.MACHINE_MENU this machine has: an app's side and the page's offer the same ones."""
    at = m.get("provider")
    return [("luks-new", "LUKS password…", "Your own, or a generated one", e[3]) if m["new"] and e[0] == "luks-new" else
            (e[0], server_title(at) + "…", "At its hosting provider", e[3]) if e[0] == "vps-server" and not providers.supports(at, "snapshots", "rescue", "power") else e
            for e in areas.MACHINE_MENU
            if (e[0] != "mtu" or m["role"] == "node") and (e[0] != "in-use" or m["standby_of"] or m.get("going_back"))
            and (e[0] != "standby" or m["second_of"])
            and (not e[0].startswith("vps-") or providers.allows(at, e[0][4:]))
            and (e[0] != "reboot-self" or not selfunlock.cannot(m.get("opens"), m.get("facts")))
            and (e[0] != "luks" or m.get("luks_kept"))
            and (e[0] != "luks-new" or m.get("luks_kept") or m["new"] and m.get("luks_disk"))
            and not (m["new"] and e[0] in areas.MACHINE_MENU_INSTALLED)]


def machine_place(net, name, tab="overview"):
    m = next(x for x in net["machines"] if x["name"] == name)
    locked = net.get("locked")
    first = next((x["name"] for x in net["machines"] if x["role"] == "master" and x["new"] and x is not m), "")
    # one that waits for unlock: yellow, as in Machines and on Overview (machtable's "unlock"), not as its last report says
    waits = m["locked"] and not locked
    hero = {"dot": "warn" if waits else m["state"], "title": name,
            "pill": ("secret store closed", "dim") if locked else (machtable.WORDS["unlock"].capitalize(), "warn") if waits else
                    (word(m["state"]), m["state"] if m["state"] in ("ok", "warn", "bad", "down", "new") else "dim"),
            "line": as_line([machtable.kind(m["role"], m["standby_of"])] + tags(m["modules"]) + [m["hostname"], checked_line(net)]),
            "story": "" if locked else story(m), "pending": "" if locked else m["pending"],
            "chips": [] if locked else chips(m)}
    place = {"key": "machine", "title": name, "sub": m["hostname"], "back": {"to": "/machines", "label": "Machines"},
             # Install media and Inspect first in their section, as Kiwi Server's submenus: a place of their own each (›)
             "menu": [{"label": label, "line": line, "do": "machine:%s:%s" % (key, name), "section": sec, "more": True}
                      for key, label, line, sec, _entries in areas.MACHINE_SUBMENUS] +
                     [dict({"label": label, "line": line, "do": "machine:%s:%s" % (key, name), "section": sec},
                           **(netboot_entry(m) if key == "netboot" else {}))
                      for key, label, line, sec in machine_menu(m)],
             "hero": hero, "tab": tab,
             "tabs": [{"key": k, "title": t, "icon": i, "to": "/hosts/%s?tab=%s" % (name, k)} for k, t, i in TABS],
             "parts": with_places(machine_overview(m, first, net.get("titles")), places_part(m, net)) if tab == "overview" else machine_services(m, net) if tab == "services" else
             machine_backups(m, net) if tab == "backups" else [{"kind": "slot", "name": tab}]}
    return place


def places_part(m, net):
    """A second master in use that machines have no VPN address on yet (the first one is each machine's own): one row that
    gives them theirs (masters.give_places, desktops and devices with it), once this master is applied."""
    if m["role"] != "master" or m["standby_of"] or net.get("locked"):
        return []
    name = m["name"]
    without = [x["name"] for x in net["machines"] if any(p.get("master") == name and not p.get("address") for p in x["places"][1:])]
    if not without:
        return []
    said = dict(off=True) if m["pending"] else dict(buttons=[button("Give addresses", "master-places:%s" % name, "suggested")])
    return [group("VPN addresses", [row("Missing here", "Apply %s first" % name if m["pending"] else facts.listed(without, 50), **said)],
                  info="Every machine, desktop and device gets its own VPN address on %s too, and keeps the key it has." % name,
                  key="places")]


def with_places(parts, more):
    """`more` after the banners on top."""
    at = next((i for i, p in enumerate(parts) if p["kind"] != "banner"), len(parts))
    return parts[:at] + more + parts[at:]


def master_rows(rep):
    """A standby master put in use, before it is done (masters.preview): (what changes, what comes after), as rows. The
    page's place and Kiwi Server's question say the same."""
    name, first, places = rep["name"], rep["first"], rep.get("places") or {}
    now = [row("Second master", "It stays beside %s" % first if rep.get("stays") else "Beside %s, no longer its standby" % first)]
    if not rep.get("standby_left"):
        now.append(row("No standby master", "%s has none then" % first))
    now += [row(title, value=str(value)) for title, value in (
        ("Public endpoint", rep.get("wg_host")), ("VPN address", rep.get("address")), ("Phone range", rep.get("subnet"))) if value]
    now += [row(w.get("machine") or "Network", w["text"], dot="warn", lines=0) for w in rep.get("warnings") or []]
    then = [] if rep.get("stays") else [row("Apply %s" % name, "It makes VPN server keys of its own")]
    then.append(row("Apply %s" % first, "For the link between the two"))
    count = ["%d %s" % (len(places[k]), k if len(places[k]) > 1 else k[:-1]) for k in ("machines", "desktops", "devices") if places.get(k)]
    if count:
        then.append(row("Give addresses", "%s, on its Overview" % ", ".join(count)))
    nodes = sorted(set(places.get("machines") or []) | set(rep.get("mesh") or []))
    if nodes:
        then.append(row("Apply the nodes", facts.listed(nodes, 50)))
    if places.get("devices"):
        then.append(row("New QR codes", "Each phone and tablet scans its own again"))
    return now, then


def first_away(net, name):
    """The first master of the standby master `name`, while it is away: its standby carries the network then, with its VPN
    server keys. Put in use, it would make keys of its own, and every machine and device would lose the VPN. "" while the
    first master is up, or nobody looked yet."""
    m = next((x for x in net["machines"] if x["name"] == name), {})
    first = next((x for x in net["machines"] if m.get("standby_of") and x["name"] == m["standby_of"]), None)
    return first["name"] if first and first["answered"] and first["state"] not in ("ok", "warn", "bad") else ""


def away_words(first, name):
    """Why Use as master waits: (in a row, as an answer)."""
    return "Not now: %s is away" % first, "%s is away and %s carries the VPN: bring %s back first" % (first, name, first)


def master_ask(rep):
    """The one question before a standby master is put in use: [heading, body, verb]."""
    return ["Use %s as a master?" % rep["name"],
            "It stays in use beside %s. Nothing is applied yet." % rep["first"] if rep.get("stays") else
            "It stops being the standby master of %s. Nothing is applied yet. Use as standby is the way back." % rep["first"],
            "Use as master"]


def master_preview_text(rep):
    """The preview as lines, for Kiwi Server's question: what changes, then what comes after."""
    line = lambda r: "%s: %s" % (r["title"], r["sub"] or r.get("value") or "")      # noqa: E731
    now, then = master_rows(rep)
    return "\n".join([line(r) for r in now] + ["", "Next steps:"] + ["%d. %s" % (i, line(r)) for i, r in enumerate(then, 1)])


def master_place(name, rep, away=""):
    """A standby master's ⋮, Use as master…: what changes, what comes after, and the one button. `rep`: masters.preview, or
    {error}; `away`: first_away, no button then."""
    if rep.get("error"):
        parts = [{"kind": "banner", "title": rep["error"], "level": "bad"}]
    else:
        now, then = master_rows(rep)
        parts = [group("What changes", now), group("Next steps", then, desc="Yours, after it"),
                 group("", [row("Use as master", away_words(away, name)[0], off=True,
                                info="%s carries the VPN with the keys of %s now. In use, it would make its own." % (name, away)) if away else
                            row("Use as master", "Changes the settings, applies nothing",
                                buttons=[button("Use as master…", "master-use:%s" % name, "suggested", master_ask(rep))])])]
    return {"key": "master-use", "title": "Use as master", "sub": name, "back": {"to": "/hosts/%s" % name, "label": name}, "parts": parts}


def standby_rows(rep):
    """The second master in use a standby master again, before its next step is done (masters.plan): (what changes, what comes after),
    as rows."""
    name, first, places, stage = rep["name"], rep["first"], rep.get("places") or {}, rep["stage"]
    now = [row(x["machine"], x["text"], dot="bad", lines=0) for x in rep.get("blocked") or []]
    if stage == "rest":
        return now + [row("Its old keys and places", "What is left of them goes")], []
    if rep.get("groups"):
        now.append(row("Internet through %s" % first, "For %s" % facts.listed(rep["groups"], 50)))
    if stage == "devices":
        who = facts.listed(rep["devices"], 40)
        now += [row("New WireGuard configs", who), row("%s stays in use" % name, "Until each used its new one for ten minutes")]
        return now, [row("New QR codes", "%s scan again" % who if len(rep["devices"]) > 1 else "%s scans again" % who),
                     row("The rest", "Goes on here. Without a control node: once more")]
    if stage == "first":
        now += [row("%s goes on alone" % first, "Without the link between the two"),
                row("%s stays in use" % name, "Until %s was seen to carry the network" % first)]
    else:
        now.append(row("Standby master", "Of %s, no longer beside it" % first))
    now += [row("Public endpoint", value=str(rep["endpoint"]))] if rep.get("endpoint") else []
    count = ["%d %s" % (len(places[k]), k if len(places[k]) > 1 else k[:-1]) for k in ("machines", "desktops", "devices") if places.get(k)]
    now += [row("Places on it go", ", ".join(count))] if count else []
    now += [row("Keeps its own", ", ".join(rep["kept"]), lines=0)] if rep.get("kept") else []
    now += [row("Takes from %s" % first, ", ".join(rep["goes"]), lines=0)] if rep.get("goes") else []
    if stage == "first":
        return now, [row("Apply %s" % first, "It takes the link away"), row("The rest", "Goes on here. Without a control node: once more")]
    then = [row("Apply %s" % name, "Its own keys until then, then those of %s" % first)]
    if places.get("machines"):
        then.append(row("Apply the nodes", facts.listed(places["machines"], 50)))
    if rep.get("configs"):
        then.append(row("New QR codes", "When it suits: the VPN goes on"))
    return now, then


def standby_ask(rep):
    """The one question before the way back: [heading, body, verb]."""
    return ["Use %s as a standby?" % rep["name"],
            {"devices": "%s stays in use until the devices have their new configs. Nothing is applied yet." % rep["name"],
             "first": "%s stays in use until %s was seen to carry everyone. Nothing is applied yet." % (rep["name"], rep["first"]),
             "rest": "Its keys of before are not needed any more."}.get(
                 rep["stage"], "%s carries everyone then. Nothing is applied yet. Use as master is the way back." % rep["first"]), "Use as standby"]


def standby_done(rep):
    """What was done just now, for the line on top of the machine's page."""
    name, first = rep.get("name"), rep.get("first")
    return {"devices": "New QR codes for %s: it goes on once each used its new config" % ", ".join(rep.get("devices") or []),
            "first": "%s becomes the standby master of %s: apply %s next" % (name, first, first),
            "rest": "%s runs as a standby master: its keys of before are gone" % name}.get(
                rep.get("stage"), "%s is the standby master of %s again: apply it next" % (name, first))


def standby_preview_text(rep):
    """The preview as lines, for Kiwi Server's question."""
    line = lambda r: "%s: %s" % (r["title"], r["sub"] or r.get("value") or "")      # noqa: E731
    now, then = standby_rows(rep)
    return "\n".join([line(r) for r in now] + ["", "Next steps:"] + ["%d. %s" % (i, line(r)) for i, r in enumerate(then, 1)])


def standby_place(name, rep):
    """The second master's ⋮, Use as standby…: what changes, what comes after, and the one button; none while somebody would lose
    the VPN by it (rep's blocked). `rep`: masters.plan as the command says it, or {error}."""
    if rep.get("error"):
        parts = [{"kind": "banner", "title": rep["error"], "level": "bad"}]
    else:
        now, then = standby_rows(rep)
        parts = [group("What changes", now)] + ([group("Next steps", then, desc="Yours, after it")] if then else []) + [
                 group("", [row("Use as standby", "Not now", off=True) if rep.get("blocked") else
                            row("Use as standby", "Changes the settings, applies nothing",
                                buttons=[button("Use as standby…", "standby-use:%s" % name, "suggested", standby_ask(rep))])])]
    return {"key": "standby-use", "title": "Use as standby", "sub": name, "back": {"to": "/hosts/%s" % name, "label": name}, "parts": parts}


# ---- Power on (Wake-on-LAN; backlog 459: a job that ended 'ok' while nothing woke) ----
def wake_of(m):
    """Power on as the machine last said it can be woken: {can, why, line, info, go} (wake.able, `list`'s wake). A side
    without that word goes by network.wol, as before."""
    w = m.get("wake")
    return w if isinstance(w, dict) else {"can": bool(m.get("wol")), "why": "", "line": "", "info": "", "go": ""}


def power_on_rows(m):
    """Power on's row where it cannot wake the machine, or it is not known: why, in one line, and the row leads to where
    that is set (Settings, LAN), with Wake-on-LAN as its button. None where it simply wakes (its Power on stands beside)."""
    w = wake_of(m)
    if not w.get("line"):
        return []
    go = settings_at(m["name"], w["go"]) if w.get("go") else None
    return [row("Power on", w.get("line") or "", info=w.get("info") or "", go=go,
                buttons=[button("Wake-on-LAN", go, "flat")] if go else [])]


def power_on_ended(name, step, ok):
    """How Power on ended, for the job page, Kiwi Server's word after it and Kiwi: (line, next button or None). It is on,
    on and waiting for unlock (Unlock disk next), or did not come up and why: never "done" for a packet alone."""
    step = step or {}
    if step.get("next") == "unlock":
        return "%s is on and waits for unlock." % name, button("Unlock disk", "run:unlock:%s" % name, "suggested")
    if ok and step.get("said") == "is on":
        return "%s is on." % name, None
    why = str(step.get("error") or "").strip()
    end = "" if why.endswith(".") else "."
    return ("%s %s%s" % (name, why, end) if why.startswith("did not") else "%s was %s%s" % (name, why, end) if why.startswith("not woken")
            else "%s did not come up%s." % (name, ": " + why if why else "")), None


NEW_ADDRESS = {"new-address": "new address", "new-addresses": "several addresses", "elsewhere": "unknown address"}    # (bootrelay.dials)


def power_on_several(steps, ok):
    """How Power on for several ended: (line, [{name, state, line, go, button}]). A row each: it is on, it waits for unlock
    with Unlock disk next, it was not woken and why (leading to where that is set), or it did not come up and why."""
    lines, rows = [], []
    for s in steps:
        name, said, why = s["name"], s.get("said") or "", str(s.get("error") or "").rstrip(".")
        nxt = button("Unlock disk", "run:unlock:%s" % name, "suggested") if s.get("next") == "unlock" else None
        out = said == "not woken"
        rows.append({"name": name, "state": "wait" if nxt else "off" if out else s["state"], "line": " · ".join(x for x in (said, why) if x),
                     "go": settings_at(name, "base:LAN") if out and why == NO_WAKE else "", "why": why if out else "", "button": nxt})
        if not out:
            lines.append(power_on_ended(name, s, s["state"] == "ok")[0])
    return " ".join(lines) or "None of them was woken.", rows


def machine_banner(m, now=None):
    """A machine's one state that wants something, on top of it with its one next step (the UX review of 8 Dec 2026:
    "why is it red" ended in text): waiting for unlock (Unlock disk), unreachable (Power on where its LAN can wake it, else
    Check now), with its last report."""
    now, name = now or time.time(), m["name"]
    if m["locked"]:
        was = " · restarted %s" % clock_was(m["last_seen"], now) if m.get("last_seen") else ""
        return {"kind": "banner", "title": "Waiting for unlock%s" % was,
                "level": "warn", "button": button("Unlock disk", "run:unlock:%s" % name, "suggested")}
    dials = next((p["key"] for p in m.get("problems") or [] if p.get("key") in NEW_ADDRESS), "")
    if dials:                   # (no master lets its tunnel in until then)
        return {"kind": "banner", "title": "Waits for unlock: %s" % NEW_ADDRESS[dials], "level": "warn" if dials == "new-address" else "bad",
                "button": button("New address…", "machine:new-address:%s" % name, "suggested")}
    if m["answered"] and not m["ok"] and m["state"] == "down" and providers.allows(m.get("provider"), "restart") and not m["locked"]:
        # a rented server that does not answer: off and on at its hosting provider is the next step there
        seen = " · seen %s ago" % short(now - m["last_seen"]) if m["last_seen"] else ""
        return {"kind": "banner", "title": "Unreachable%s" % seen, "level": "bad",
                "button": button("Restart at provider", "machine:vps-restart:%s" % name, "suggested")}
    if any(p.get("key") == "boot-key" for p in m.get("problems") or []):     # (unlock would not send it the disk's key)
        return {"kind": "banner", "title": "Waits for unlock: boot key not on record", "level": "bad",
                "button": button("Boot key…", "machine:boot-key:%s" % name, "suggested")}
    if m["answered"] and not m["ok"] and m["state"] not in machtable.RESTS + ("new",):
        seen = " · seen %s ago" % short(now - m["last_seen"]) if m["last_seen"] else ""
        if wake_of(m)["can"]:   # (Power on: another machine of its LAN wakes it; the glossary's word, 527)
            return {"kind": "banner", "title": "Unreachable%s" % seen,
                    "level": "bad", "button": button("Power on", "run:wake:%s" % name, "suggested")}
        return {"kind": "banner", "title": "Unreachable%s" % seen, "level": "bad",
                "button": button("Check now", "check:%s" % name, "suggested")}
    if m.get("going_back"):         # (masters.stand_by: a master in use until the first one carries the network without it)
        waits = [x["machine"] for x in (m.get("standby_waits") or {}).get("blocked") or []]
        return {"kind": "banner", "title": "Becomes a standby%s" % (" · waits for %s" % facts.listed(waits, 30) if waits else ""), "level": "plain",
                "button": button("Show", "machine:standby:%s" % name)}
    return None


# ---- reinstall over the network (netboot.py; GET /api/machines/NAME/netboot) ----
def netboot_ask(m):
    """The question before a machine is reinstalled over the network: [heading, body, verb, switch]. Kiwi Server draws
    it as an AdwAlertDialog with an AdwSwitchRow, the page as its alert dialog with a switch; the switch's name is what
    the answer carries (restart: the machine restarts at once)."""
    node = (m.get("netboot") or {}).get("node") or "its netboot node"
    return ["Reinstall %s over the network?" % m["name"],
            "Its disk is wiped at its next network boot, and %s installs it again." % node,
            "Reinstall", {"name": "restart", "label": "Restart now"}]


def netboot_entry(m):
    """The ⋮ entry's own: its question, or greyed with the reason when it cannot be (`can` false)."""
    nb = m.get("netboot") or {}
    if nb.get("can") is False:
        why = str(nb.get("cant_why") or "")
        if why.startswith(m["name"] + ": "):
            why = why[len(m["name"]) + 2:]
        return {"off": True, "line": nb.get("cant_line") or beside(capital(why))[0] or "Not possible now"}
    return {"ask": netboot_ask(m)}


def clock_at(t, now=None):
    """HH:MM of a time ahead, "tomorrow HH:MM" when it is not today."""
    now = now or time.time()
    return util.at(t) if util.local(now).date() == util.local(t).date() else "tomorrow " + util.at(t)


def clock_was(t, now=None):
    """HH:MM of a time gone by; "yesterday HH:MM", or its date before that (clock_at is for times ahead)."""
    now = now or time.time()
    day, then = util.local(now).date(), util.local(t).date()
    if then == day:
        return util.at(t)
    return ("yesterday " if (day - then).days == 1 else util.at(t, "%-d %b ")) + util.at(t)


def waiting_line(m, at=None, now=None):
    """A waiting machine's line, the same wherever it is listed (docs/design/unlock.md): "Restarted 04:12. On demand.". `at`: about
    when it went down, its last report (`last_seen`) unless given; none known: its At boot alone."""
    from . import unlock
    labels = {v: label for v, label, _l in unlock.AT_BOOT}
    at = m.get("last_seen") if at is None else at
    how = labels.get(m.get("at_boot") or "automatic", "Automatic")
    return "Restarted %s. %s." % (clock_was(at, now), how) if at else "%s." % how


def local_time(iso, now=None):
    """restic's time (nanoseconds, an offset) in the network's time zone, 'Tue 10 Nov 19:01', with its year when that is not this one."""
    if not timeline._ts(iso):
        return iso[:16]
    this_year = util.at(time.time() if now is None else now, "%Y")
    return timeline.said_at(iso, "%a %d %b %H:%M" if timeline.said_at(iso, "%Y") == this_year else "%a %d %b %Y %H:%M")


def netboot_banner(m, now=None):
    """A machine's reinstall over the network in one line, with its one step: it waits on its netboot node (a quiet
    Cancel), its installer is being made, it fetched it, or it did not happen (why; Reinstall… when it can)."""
    nb, name = m.get("netboot") or {}, m["name"]
    state, node = nb.get("state"), nb.get("node") or "its netboot node"
    if state in ("waiting", "held"):
        title = ("Waits for its reinstall on %s until %s" % (node, clock_at(nb["until"], now)) if nb.get("until")
                 else "Its reinstall on %s is being prepared" % node)
        return {"kind": "banner", "title": title, "level": "warn", "key": "netboot",
                "button": button("Cancel", "netboot-cancel:%s" % name, "flat")}
    if state == "fetched":
        return {"kind": "banner", "title": "Reinstalling from %s" % node, "level": "ok",
                "key": "netboot"}
    if state == "failed":
        why = nb.get("why") or "its installer could not be made"
        again = button("Reinstall…", "machine:netboot:%s" % name, "", netboot_ask(m)) if nb.get("can") else None
        return dict({"kind": "banner", "title": "Not reinstalled: %s" % why, "level": "bad", "key": "netboot"},
                    **({"button": again} if again else {}))
    return None


MOVED_AFTER = 86400         # seconds a machine reports from another site before its page says so


def site_row(m, now=None):
    """A machine that has reported from another site than its settings say for more than a day: one quiet row, and
    Take SITE writes that site into its settings (network.site). Never a problem: it is listed there already."""
    r, now = m.get("reported") or {}, now or time.time()
    site, since = str(r.get("site") or ""), r.get("since")
    if not site or site == m["site"] or not isinstance(since, (int, float)) or now - since < MOVED_AFTER:
        return None
    return row("Reports from %s" % site, "Settings say %s" % m["site"], lines=0,
               buttons=[button("Take %s" % site, "take-site:%s:%s" % (site, m["name"]), "flat")])


def note_row(n, host=""):
    """A machine's note (facts.Note: its title, its line, what its ⓘ says) as a row. One that states a setting leads to
    where it is set (`go`: Disk unlock for its unlock, 514 step 2); a muted warning has Unmute (its key out of the
    machine's setting `quiet` again, as Mute put it there)."""
    quiet = n.get("quiet")
    return row(n["title"], n.get("line") or "", info=n.get("info") or "", go=n.get("go") or None,
               buttons=[button("Unmute", "unmute:%s:%s" % (host, quiet), "flat")] if quiet and host else [])


def opened_row(m, now=None):
    """Who opened its disk at its last start (the owner, 20 Dec 2026: "was that a TPM, or a Tang server I don't know?")."""
    o = m.get("opened") or {}
    if not o.get("at"):
        return None
    title, how = bootopen.words(o)
    when, today = bootopen.clock(o["at"], now)
    fits = len(title) <= TEXT_LIMITS["title"]       # (several long names: all of them behind the ⓘ)
    # "Unlocked by crumble at 08:29"; a day back, or beside long names, the time stands under it
    whole = "%s at %s" % (title if fits else "Unlocked at boot", when)
    inside = today and len(whole) <= TEXT_LIMITS["title"]
    return row(whole if inside else title if fits else "Unlocked at boot", " · ".join(x for x in (how, "" if inside else when) if x), lines=0,
               dot="warn" if o.get("stranger") or o.get("full") else None,
               info=info_of("SSH key %s" % o["key"] if o.get("key") else "", "From %s" % o["from"] if o.get("from") else "", "" if fits else title))


def silenced_row(s):
    """A message kiwi-stack keeps out of the machine's log (its ks_silence; the owner, 18 Dec 2026: "silence both, but
    make that visible"): its program in the title, the message behind the ⓘ."""
    said = str(s.get("message") or "")
    said = said if len(said) <= 90 else said[:89].rsplit(" ", 1)[0] + "…"
    return row("Silenced: %s" % s["name"], "Since %s" % s["since"] if s.get("since") else "",
               info=info_of("“%s”" % said if said else "", "Re-tested at each apply; undone once fixed"))


SSH_HOST_KEY = "SSH host key"
SSH_COMPARE = "Compare it with the one on the machine."
SSH_ASKED = "Compare the SSH host key"        # how adopt's own question begins; before it stands why it asks, if another key was known
SSH_KEY_INFO = "On the machine: ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub. A hosting provider shows it in its console."
ADOPTED_WORDS = ("It is adopted and not set up yet.", "Set up installs its apps. Its system and its data stay.")
NOT_ADOPTED_WORDS = ("It runs Debian already and is not adopted yet.", "Adopt it with an SSH key or password. It keeps its system and its data.")


def first_step(m, first=""):
    """A machine that was never installed, for a controller (the page and Kiwi Server have the slot next-step): what it waits
    for and the button that leads there. No warning: nothing is wrong with it. `first`: a master that is not installed
    either, which gives it its WireGuard config."""
    name, phase = m["name"], m["phase"]
    actions = systems.get(m.get("target")).actions
    if phase in actions.FIRST:
        words, act = actions.FIRST[phase], button(actions.LABEL, "machine:media:%s" % name, "suggested")
    else:
        words, act = "Waits for its settings", button("Settings", "/hosts/%s/settings" % name, "suggested")
    if m.get("adopts") or m.get("adopted"):         # (its button is under Next step, right below)
        return group("", [row("Not set up" if m.get("adopted") else "Not adopted",
                              "Adopted, its apps are missing" if m.get("adopted") else "It runs Debian already")], where="controller", key="first-step")
    if phase == "enroll" and first:
        words, act = "The master comes first", button(first, "/hosts/%s" % first, "suggested")
    elif phase == "enroll":
        words, act = "Waits for its VPN", button("Machines", "/machines", "suggested")
    elif phase == "build" and providers.installs(m.get("provider")):
        words = "Waits for its provider"
    elif phase in ("build", "install") and providers.takes_no_iso(m.get("provider")):
        words, act = "No install at %s yet" % providers.get(m["provider"]).name, button("Settings", "/hosts/%s/settings" % name, "suggested")
    return group("", [row("Not installed", words, buttons=[act])], where="controller", key="first-step")


JOIN_WAITING = "An account takeover is pending. Apply this machine with the secret store open."


def machine_overview(m, first="", titles=None):
    name, f, parts = m["name"], m["facts"], []
    banner = machine_banner(m)
    if banner:
        parts.append(banner)
    if m.get("join_waiting"):
        parts.append({"kind": "note", "text": JOIN_WAITING, "links": []})
    if banner and banner["button"]["do"] in ("run:wake:%s" % name, "check:%s" % name) and power_on_rows(m):
        parts.append(group("", power_on_rows(m)))       # unreachable: why Power on cannot wake it, under its banner
    # the banner says it, with Unlock disk: not a second time under Problems (docs/design/look.md, one fact once)
    shown = {"locked"} if banner and m["locked"] else set()
    problems = [p for p in m["problems"] if p.get("key") not in shown]
    banner = netboot_banner(m)
    if banner:
        parts.append(banner)
    if m["state"] == "new":
        parts += [first_step(m, first), {"kind": "slot", "name": "next-step", "title": "Next step"}]
    if problems:
        parts.append(group("Problems", problem_rows([(name, p) for p in problems], False)))
    peers = f.get("unknown_peers") if m["role"] == "master" and not m["standby_of"] and m["ok"] else []
    if peers:
        rows = []
        for peer in peers:
            key = peer["key"]
            ask = ["Remove VPN peer %s from %s?" % (key[:8], name),
                   "%s. This removes the VPN peer from every master. Its connection stops now. Keep it if you added it by hand." % facts.peer_line(peer), "Remove"]
            rows.append(row("WireGuard key " + key[:8], facts.peer_line(peer), lines=0,
                            buttons=[button("Remove", "peer-remove:%s:%s" % (key, name), "destructive", ask)] if peer.get("remove", True) else []))
        parts.append(group("VPN server", [row(util.count(len(rows), "unknown VPN peer"), dot="warn", expand=rows)], key="unknown-peers"))
    if standby_app_rows(m):
        parts.append(group("Warm standby", standby_app_rows(m), desc="Its apps another machine keeps ready", key="standby"))
    if m.get("engine") and m["engine"]["state"] != "current":
        parts.append(group("", [engine_row(m, listed=False)], key="changes"))
    # Power on for one that sleeps, Apply over an IP address, Install and reboot now: shared rows now, so Kiwi has them
    # too (the research of 13 Dec 2026, D7; they were the page's own HTML)
    if m["state"] in machtable.RESTS:
        why = (m["details"] or [{}])[0]
        # suspended by its window: the row leads to where Suspend from/until are set, and without Wake-on-LAN to where
        # that is switched on (514 step 2). Off on demand has no field (on_demand): it stays as it is
        slept = m["state"] == "asleep" and why.get("title") == "Suspended"
        # Power on only where it can wake it, as it last said; else its own row says why and leads to Wake-on-LAN (459)
        on = m["state"] == "starting"           # (it runs already: nothing to power on)
        can = wake_of(m)["can"] and not on
        parts.append(group("", [row(word(m["state"]), why.get("line") or "", info=why.get("info") or "",
                                    go=settings_at(name, "base:Machine") if slept else None,
                                    buttons=[button("Power on", "run:wake:%s" % name, "suggested")] if can else
                                    [button("Wake-on-LAN", settings_at(name, "base:LAN"), "flat")] if slept and not power_on_rows(m) else [])]
                           + ([] if on else power_on_rows(m))))
    if m["answered"] and not m["ok"] and "resolve" in m["output"]:
        parts.append(group("Address", [row("Its name does not resolve from here", "No other address of it is on record",
                                           info="Applied once over its IP address, Kiwi Server remembers that address.",
                                           buttons=[button("Apply over IP address…", "apply-at:%s" % name)])], where="app"))
        addr = str(m.get("address") or "")
        parts.append({"kind": "form", "title": "Address", "do": "apply-at:%s" % name, "where": "page",
                      "info": "Its name does not resolve from here, and no other address is on record. Applied once over its "
                              "IP address, it is remembered.",
                      "submit": button("Apply over IP address", "apply-at:%s" % name),
                      "fields": [{"name": "at", "label": "IP address", "hint": "192.168.1.30", "required": True,
                                  "value": addr.split("/")[0] if addr and addr != "dhcp" else "",
                                  "pattern": r"[0-9]{1,3}(\.[0-9]{1,3}){3}"}]})
    # its LUKS password: under ⋮ (machine:luks), shown on asking, each time in the audit log (the owner, 13 Dec 2026:
    # not in its Overview); a controller keeps it in no place (Kiwi asks /api/hosts/NAME/luks-password)
    details = [x for x in [opened_row(m) if m["ok"] else None] if x] + [note_row(n, name) for n in ([] if m["state"] in machtable.RESTS else m["details"])] \
        + [silenced_row(s) for s in (f or {}).get("silenced") or [] if s.get("name")]
    if m.get("updates_skipped"):        # (only while it is so: Not this time itself stands with its maintenance window, under System)
        details.insert(0, row("Update skipped", "Next one: %s" % day_clock(m["updates_reported"], m.get("timezone")),
                              info=skip_info(m) if m.get("updates_pending") else "",
                              buttons=[button("Undo", "updates-skip:off:%s" % name, "flat")]
                              if m.get("updates_until") and m.get("updates_allowed", True) else []))
    if f.get("volume_left"):
        folders = f["volume_left"]
        words = facts.volume_left_words(folders)
        ask = ["Remove the old app data on %s?" % name, words + " This permanently deletes the data inside.", "Remove"]
        details.append(row("Old app data", words, lines=0, buttons=[
            button("Remove…", "remove-left:%s:%s" % (volumeleft.seen(name, folders), name), "destructive", ask)] if m["ok"] else []))
    if details:
        parts.append(group("Details", details))
    moved = site_row(m)
    if moved:
        parts.append(group("", [moved]))
    if f:
        tiles = [{"value": short(f["uptime"]), "label": "uptime"}] if f.get("uptime") else []
        if f.get("load") and f.get("cpus"):
            used = min(1, f["load"][0] / f["cpus"])
            tiles.append({"value": "%d %%" % (used * 100), "label": "CPU", "level": "warn" if used > .9 else None})
        if (f.get("memory") or {}).get("total"):
            used = 1 - f["memory"]["available"] / f["memory"]["total"]
            tiles.append({"value": "%d %%" % (used * 100), "label": "RAM", "level": "warn" if used > .9 else None})
        disks = [(d["used"] / d["size"], d["mount"]) for d in f.get("disks") or [] if d.get("size")]
        if disks:
            used, mount = max(disks)
            tiles.append({"value": "%d %%" % (used * 100), "label": facts.disk_word(mount).lower() if len(disks) > 1 else "disk",
                          "level": "bad" if used > .95 else "warn" if used > .85 else None})
        if tiles:
            parts.append({"kind": "tiles", "tiles": tiles, "most": 4})
    if f and f.get("drives"):
        parts.append(disks_group(f["drives"], name, f.get("disks")))
    # (each action once: the row is its button, the UX review of 8 Dec 2026; its Settings are its tab; Preview only where
    # it can work)
    rows = []
    if m["pending"]:
        rows.append(row(m["pending"], "Apply: apps that changed restart for a moment",
                        buttons=[button("Apply", "apply:%s" % name, "suggested")], lines=0))
    rows.append(row("Check now", "A status check of the machine. Changes nothing.", go="check:%s" % name, act=True))
    rows.append(row("Preview", "Shows what Apply would change. Changes nothing.", go="preview:%s" % name, act=True)
                if m["ok"] or m["new"] else row("Preview", "%s; Preview needs it" % (
                    WORDS[m["state"]] if m["state"] in machtable.RESTS else "Unreachable"), off=True))
    fw = m.get("firmware")
    if m["ok"] and fw:
        rows.append(row("Install firmware updates…", facts.listed(fw["names"], TEXT_LIMITS["sub"]),
                        go="firmware:%s" % name, act=True))         # (what restarts: in its question)
        if fw.get("needs_restart"):     # the same, and it reboots at once to finish them
            rows.append(row("Install and reboot now…", "Finishes them, its apps stop meanwhile",
                            go="firmware-now:%s" % name, act=True))
    if m["new"]:
        rows.append(row("Reboot, Power off, Update", "Not installed yet: its Next step comes first", off=True))
    parts.append(group("Actions", rows))
    menu = [label.rstrip("…") for k, label, _l, _s in machine_menu(m) if k != "reboot-self"]       # (Reboot says it already)
    parts.append({"kind": "note", "text": "%s and more: under ⋮ at the top." % ", ".join(menu[:2])})
    # its settings first, the same rows on every side (514), then what each side knows of it itself (the slot)
    parts.append({"kind": "fold", "title": "System",
                  "parts": [x for x in (system_settings(m, titles),) if x] + [{"kind": "slot", "name": "details"}]})
    return parts


# ---- a machine's settings as its System fold says them (514, the list's step 3: "set where shown") ----
# What a row may set in place, one field of its Settings form each, with that form's own checks (the page posts it to
# /hosts/NAME/settings, Kiwi Server types it into the form as its Save does): Automatic OS updates and its maintenance
# window, safe in place (they take effect with its next report). Its name, operating system, role, install disk, IP
# address and range for phones rename, re-address or wipe: those rows lead to the field only.
SET_HERE = ("updates.enabled", "updates.days", "updates.time", "updates.length_minutes")
DAY_NAMES = {"Mon": "Monday", "Tue": "Tuesday", "Wed": "Wednesday", "Thu": "Thursday", "Fri": "Friday", "Sat": "Saturday",
             "Sun": "Sunday"}
WINDOW_LENGTHS = (30, 60, 90, 120, 180, 240, 360)
MESH_INFO = "For devices with the plain WireGuard app, which tell masters apart by range. This master translates it to the VPN subnet."


def set_here(name, value, host):
    """The `do` that sets one field of SET_HERE on a machine: set-here:FIELD:VALUE:MACHINE (a value may hold a colon)."""
    return "set-here:%s:%s:%s" % (name, value, host)


def set_here_parts(rest):
    """(field, value, machine) of a set-here's rest; None for a field that is not one of SET_HERE."""
    head, _c, host = str(rest or "").rpartition(":")
    name, _c, value = head.partition(":")
    return (name, value, host) if name in SET_HERE and host else None


def window_days(days):
    """A maintenance window's days as the Days list has them: in the week's order, every day where none are named."""
    have = {str(d)[:3].capitalize() for d in days or []}
    return " ".join(d for d in DAY_NAMES if d in have) or " ".join(DAY_NAMES)


SKIP_INFO = "Not this time skips one window. OS and app updates and restarts wait. You can skip up to 14 days."


def skip_info(m):
    if m.get("updates_pending"):
        return ("The machine has yet to confirm the new time." if m.get("updates_until") else
                "The machine has yet to confirm Undo.") + " It gets the change with its next report."
    if m.get("updates_skip_full"):
        return "Skipping another window would take it past 14 days."
    return SKIP_INFO


def day_clock(at, zone=None):
    """Sunday 3 January, 03:30, on the machine's clock (the owner's yes of 29 Dec 2026 to that form)."""
    t = util.local(at, util.zone_named(zone))
    return "%s %d %s" % (t.strftime("%A"), t.day, t.strftime("%B, %H:%M"))


def window_rows(m):
    """Automatic OS updates as a switch, and while they are on its maintenance window, a row that opens to its days, its
    start and its length, each chosen in place (the same three fields as OS updates in its Settings), its OS updates
    settings one click away; where it stays in a window another machine it needs restarts in, that warning."""
    name, up = m["name"], m.get("updates") or {}
    on = up.get("enabled", True) is not False
    rows = [row("Automatic OS updates", ("Installed: it reboots in its maintenance window" if (m["facts"] or {}).get("reboot") else
                                         "It reboots in its maintenance window when it must") if on else "Off: only Update installs them",
                switch={"on": on, "do": set_here("updates.enabled", "no" if on else "yes", name), "tip": "Automatic OS updates"},
                mark=("set", "updates.enabled"))]
    if not on:
        return rows
    from . import windows as windowsmod
    days, start = window_days(up.get("days")), str(up.get("time") or "")
    try:
        length = int(up.get("length_minutes") or 0)
    except (TypeError, ValueError):
        length = 0
    sets = [(" ".join(DAY_NAMES), "Every day"), ("Mon Tue Wed Thu Fri", "Monday to Friday"), ("Sat Sun", "Saturday and Sunday")] + \
        [(d, n) for d, n in DAY_NAMES.items()]
    if days not in [v for v, _l in sets]:
        sets.insert(0, (days, ", ".join(DAY_NAMES[d] for d in days.split())))
    times = ["%02d:%02d" % (h, q) for h in range(24) for q in (0, 30)]
    if start and start not in times:
        times = sorted(times + [start])
    lengths = list(WINDOW_LENGTHS) if length in WINDOW_LENGTHS or not length else sorted(WINDOW_LENGTHS + (length,))
    words = windowsmod.words(up)
    rows.append(row("Maintenance window", "%s for %s" % (capital(words), duration(length * 60)) if words and length else "–",
                    info=m.get("updates_why") or "", mark=("set", "window"), expand=[
                        row("Days", choice={"value": days, "options": sets, "do": set_here("updates.days", "%s", name)}),
                        row("Start", choice={"value": start, "options": [(t, t) for t in times],
                                             "do": set_here("updates.time", "%s", name)}),
                        row("Length", choice={"value": str(length), "options": [(str(x), duration(x * 60)) for x in lengths],
                                              "do": set_here("updates.length_minutes", "%s", name)}),
                        row("OS updates settings", "All of them, on its Settings tab", go=settings_at(name, "base:OS updates"))]))
    if m.get("updates_next"):
        buttons = [] if m.get("updates_skip_full") else [button("Not this time", "updates-skip:on:%s" % name)]
        if m.get("updates_until") and not m.get("updates_skipped"):
            buttons.append(button("Undo", "updates-skip:off:%s" % name, "flat"))
        rows.insert(1, row("Next update", day_clock(m["updates_next"], m.get("timezone")),
                           mark=("set", "updates-next"), info=skip_info(m), buttons=buttons if m.get("updates_allowed", True) else []))
    over = m.get("updates_overlap")
    if isinstance(over, dict) and over.get("title"):        # (its window stays where another one it needs restarts: windows.overlap_words)
        rows.append(row(over["title"], over.get("line") or "", icon=["dialog-warning-symbolic", "warn", ""], info=over.get("info") or "",
                        lines=0))
    return rows


def system_settings(m, titles=None):
    """The settings a machine's System fold says, one group on every side (the page and Kiwi Server drew the fold each
    their own way, with other rows): each row leads to the field that sets it, Automatic OS updates and its maintenance
    window are set in place (window_rows). `titles`: {app: its title}, its chips' tooltips."""
    name, rows = m["name"], []
    machine = settings_at(name, "base:Machine")
    rows.append(row("Name", value=m["hostname"] or name, copy=True, go=machine, mark=("set", "hostname")))
    rows.append(row("Operating system", value=m.get("target") or systems.DEFAULT, go=machine, mark=("set", "target")))
    rows.append(row("Role", value=m["role"], go=machine, mark=("set", "role")))
    if m["modules"]:            # a chip each, the app's name; its title when pointed at (as in Machines)
        rows.append(row("Apps", parts=[[x, (titles or {}).get(x) or ""] for x in m["modules"]], go=settings_at(name, "parts"),
                        mark=("set", "modules")))
    if m.get("disk"):
        rows.append(row("Install disk", value=m["disk"], go=machine, mark=("set", "disk")))
    if m.get("address"):
        rows.append(row("IP address", value="by DHCP" if m["address"] == "dhcp" else m["address"], copy=True,
                        go=settings_at(name, "base:LAN"), mark=("set", "address")))
    if m.get("vpn_open"):
        rows.append(row("Open on the VPN", value=machtable.vpn_open_line(m["vpn_open"]), info=machtable.VPN_OPEN_INFO,
                        go="/access", mark=("set", "vpn_open")))
    if m.get("mesh"):           # (a second master in use: its range for phones with the plain WireGuard app)
        rows.append(row("Range for phones", value=m["mesh"], copy=True, info=MESH_INFO, go=settings_at(name, "mod:vpn-server"),
                        mark=("set", "mesh")))
    if m.get("updates") is not None:
        rows += window_rows(m)
    return group("Settings", rows, key="settings")


# what each disk is, as a machine reports it (facts.disks_of; docs/design/disks.md): (pill, its colour). The report does
# not read the disk: one without a filesystem may hold data all the same, and Use for data… looks (datadisk.LOOK_SH)
TRAN = {"nvme": "NVMe", "sata": "SATA", "sas": "SAS", "ata": "ATA", "mmc": "eMMC"}
DISK_IS = {"system": ("system", "dim"), "data": ("data disk", "ok"), "empty": ("no filesystem", "acc"), "has-data": ("has data", "warn"), "unreadable": ("unreadable", "bad")}


def size_word(n):
    """A disk's size as its maker says it (decimal: a 2 TB disk is 2 TB)."""
    n = float(n or 0)
    return "%.1f TB" % (n / 1e12) if n >= 1e12 else "%.0f GB" % (n / 1e9) if n >= 1e9 else "%.0f MB" % (n / 1e6)


def disk_fill(drive, filesystems):
    """How full a disk is: (used, size) in bytes of what is mounted from it, or None where the machine did not say. Several mounts of
    one filesystem (/sysroot and /var of a system disk) are one."""
    seen = {(f["used"], f["size"]) for f in filesystems or [] if f.get("size") and f.get("mount") in (drive.get("mounts") or [])}
    return (1024 * sum(u for u, _s in seen), 1024 * sum(s for _u, s in seen)) if seen else None      # (reported in KiB)


def disk_health(h):
    if not h:
        return ""
    words = ["Health OK" if h["state"] == "OK" else h["state"], h["reason"]]
    worn = h.get("worn")
    if worn is not None:
        if h.get("emmc"):
            words.append("Over 100 % worn" if worn == 100 else "%d–%d %% worn" % (worn, worn + 10))
        else:
            words.append("%d %% worn" % worn)
    if h.get("reallocated"):
        words.append(util.count(h["reallocated"], "reallocated sector"))
    if h.get("temperature") is not None:
        words.append("%d °C" % h["temperature"])
    return " · ".join(x for x in words if x)


def disks_group(drives, host="", filesystems=()):
    """A machine's Disks: each whole disk it reported by what it is for (System disk, Data disk NAME, not used), how full it is
    (`filesystems`: facts' disks), with its model, size and connection, and whether it is encrypted. USB sticks are not listed:
    they are no disk for data. An empty disk and one that has data: Use for data… (docs/design/disks.md), which opens the
    machine's disks as it has them now (`host`)."""
    rows = []
    for d in drives:
        if d.get("is") == "usb":
            continue
        kind, mounts = d.get("is"), d.get("mounts") or []
        where = ", ".join(mounts) if kind == "data" else ""
        title = "System disk" if kind == "system" else facts.disk_word(mounts[0]) if kind == "data" and mounts else "Not used"
        fill = disk_fill(d, filesystems)
        used = fill[0] / fill[1] if fill else None
        locked = any(x.get("fstype") == "crypto_LUKS" for x in d.get("holds") or [])
        said = [d.get("model") or d.get("name") or "", size_word(d.get("size")) if d.get("size") else "",
                TRAN.get(d.get("tran") or "", (d.get("tran") or "").upper()) if d.get("tran") not in (None, "", "usb") else "",
                "encrypted" if locked else "", disk_health(d.get("health"))]
        rows.append(row(title, ("%s of %s used\n" % (size_word(fill[0]), size_word(fill[1])) if fill else "") + " · ".join(x for x in said if x),
            pills=[] if kind in ("system", "data") else [DISK_IS.get(kind) or (kind or "?", "dim")], lines=0,
            # (a data disk's mount is changed at Disks…: the setting Data disks' own button opens the same; 514 step 2)
            **({"bar": (used, "bad" if used > .95 else "warn" if used > .85 else "ok")} if fill else {}),
            info=info_of(". ".join(x for x in ("Mounted at %s" % where if where else "", "Device %s" % d["name"] if d.get("name") else "") if x)),
            buttons=[button("Use for data…", "disks:" + host)] if host and kind in ("empty", "has-data") else
            [button("Disks…", "disks:" + host, "flat")] if host and kind == "data" else []))
    return group("Disks", rows or [row("No disk reported yet")],
                 info="From the last status report. A data disk separates app data from the system. Disk health needs smartmontools or nvme-cli (NVMe).")


# a machine's Disks place (/hosts/NAME/disks) and its Use for data… (/hosts/NAME/disks/use), as data for a controller: the
# page draws its own templates of them, with the same buttons (tests/test_datadisk_surfaces.py holds the two side by side)
DISK_WAYS = {"use": "Use it", "keep": "Keep its data", "erase": "Erase it"}
DISKS_SAID_NOTHING = "It said nothing about its disks."
ERASE_UNDONE = "Erasing cannot be undone."


def disks_place(host, got, added="", free_info=""):
    """The disks a machine has, as it answered just now (control.disks: {drives, disks, mounts}): each whole disk with
    Use for data… where it can be one, each filesystem that is not mounted with Add data disk; Apply after one was added
    (`added`: its line)."""
    parts = []
    if added:
        parts.append(group("", [row("Data disk added", "Apply mounts it", buttons=[button("Apply %s" % host, "run:apply:" + host, "suggested")])]))
    drives = [d for d in got.get("drives") or [] if d.get("is") != "usb"]
    rows = []
    for d in drives:
        pill = DISK_IS.get(d.get("is")) or (d.get("is") or "?", "dim")
        on_it = d.get("what") if d.get("is") in ("empty", "has-data", "unreadable") else ""
        why = d.get("why") if not d.get("ways") and d.get("is") in ("empty", "has-data", "unreadable") else ""
        rows.append(row(d.get("model") or d.get("name") or "Disk", d.get("type_name") or d.get("path") or "", pills=[pill],
                        value=size_word(d.get("size")) if d.get("size") else None, lines=0,
                        info=info_of("On it: %s." % on_it if on_it else "", (why[:1].upper() + why[1:] + ".") if why else ""),
                        buttons=[button("Use for data…", "/hosts/%s/disks/use?disk=%s" % (host, urllib.parse.quote(d.get("type_name") or "", safe="")))]
                        if d.get("ways") else []))
    if rows:
        parts.append(group("Disks", rows))
    set_up = {m[0] for m in got.get("mounts") or []}
    rows = []
    for r in got.get("disks") or []:
        line = r.get("mounts") or ""
        sub = " · ".join(x for x in (r.get("SIZE"), r.get("TYPE"), r.get("FSTYPE"), r.get("LABEL"),
                                     ("at " + r["MOUNTPOINT"]) if r.get("MOUNTPOINT") else "") if x)
        free = line and line.split()[0] not in set_up
        rows.append(row(r.get("NAME") or "?", sub + (" · a data disk" if line and not free else ""),
                        buttons=[button("Add data disk", "data-disk:%s:%s" % (line, host))] if free else []))
    if rows:
        parts.append(group("Block devices", rows, info=free_info))
    if not parts:
        parts.append({"kind": "note", "text": DISKS_SAID_NOTHING, "links": []})
    return {"key": "disks", "title": "Disks", "sub": host, "back": {"to": "/hosts/%s/settings" % host, "label": "Settings"}, "parts": parts}


def disk_use_place(host, d):
    """Use for data… of one disk (a drive of control.disks with its `ways`): what is on it, and a form for each way, with
    what it does under its title; Erase it takes the disk's name typed. Each sends the mark of what was shown (datadisk.py)."""
    name = d.get("type_name") or ""
    parts = [group("", [row("Name", name)]), {"kind": "note", "text": "On it: %s." % (d.get("what") or "nothing known"), "links": []}]
    for w in d.get("ways") or []:
        said = (d.get("lines") or {}).get(w) or {}
        do = "disk-use:%s:%s:%s:%s" % (w, d.get("mark") or "", urllib.parse.quote(name, safe=""), host)
        erase = w == "erase"
        # (what it does, as its form's line under the way's name, as the page's line under each choice: a note above
        # the form read as the end of the way before it on a phone)
        parts.append({"kind": "form", "title": DISK_WAYS[w], "desc": said.get("text") or "", "key": "use-" + w, "do": do,
                      "info": info_of(ERASE_UNDONE if erase else "", said.get("info") or ""),
                      "fields": [{"name": "typed", "label": "Its name", "hint": name, "required": True, "pattern": re.escape(name)}] if erase else [],
                      "submit": button("Use for data", do, "destructive" if erase else "suggested")})
    return {"key": "disk-use", "title": "Use for data", "sub": d.get("title") or name,
            "back": {"to": "/hosts/%s/disks" % host, "label": "Disks"}, "parts": parts}


# ---- Machines ----
# the table's columns: (key, its heading, what the heading means); a narrower window leaves out the last ones (HIDE)
MACHINE_COLS = (("tick", "", ""), ("name", "MACHINE", ""), ("state", "STATE", ""), ("parts", "APPS", ""),
                ("use", "CPU RAM SSD", "CPU load per core, RAM in use, the fullest disk"), ("backup", "BACKUP", ""),
                ("applied", "APPLIED", "Last apply"))
# the load's three bars, each under its own word (521 C, the owner: a column must say what it shows); where the column is
# left out (a phone), the same as a line under the machine's name: "CPU 10 % · RAM 32 % · SSD 23 %"
LOAD_HEADS = ("CPU", "RAM", "SSD")
HIDE = {"medium": ("parts", "applied"), "narrow": ("parts", "applied", "use")}     # (Kiwi Server's breakpoints: 1150, 760 px)


def machine_tip(m, net, now):
    """What a machine's state says when one points at it: its problems, else how it is (Kiwi Server's machine_line),
    and when it last reported."""
    if net.get("locked"):
        return "secret store closed"
    said = "\n".join(in_words(p) for p in m["problems"])
    if said:
        return said
    if m["new"]:
        return "not installed yet"
    f = m["facts"]
    if not m["answered"]:
        return "checking…" if net.get("polling") else "pending"
    if not m["ok"] and m["state"] in machtable.RESTS:
        return " · ".join(x for x in (word(m["state"]), (m["details"] or [{}])[0].get("line")) if x)
    if not m["ok"]:
        return "unreachable" + (", last report %s ago" % duration(now - m["last_seen"]) if m["last_seen"] else "")
    bits = ["up %s" % duration(f["uptime"])] if f.get("uptime") else []
    if f.get("expected"):
        bits.append("%d/%d running" % (f.get("running") or 0, f["expected"]))
    if m["last_seen"]:
        bits.append("last report %s ago" % short(now - m["last_seen"]))
    return " · ".join(bits)


def machine_cells(m, net, now, masters):
    """One machine's row of the table, as words and numbers: Kiwi Server's machine_row."""
    locked, f = net.get("locked"), {} if net.get("locked") else m["facts"]
    more = ([m["site"]] if masters and m["site"] != "home" else []) + ([m["mesh"]] if m.get("mesh") else []) \
        + tags(m["modules"], f) + (["moved here"] if m.get("moved") else []) + (["apply waits"] if m.get("waiting") else [])
    chips, extra = machtable.part_chips(m["modules"])
    titles = net.get("titles") or {}
    away = not locked and m["st"] in AWAY
    wakes = wake_of(m["x"])
    use = load_of(f)
    b = f.get("backup")
    backup = ("%s ago" % short(b["age"]), "warn" if b["age"] > 172800 else "") if b and b.get("age") is not None else \
        ("never", "bad") if b else ("–", "")
    return {"name": m["name"], "go": "/hosts/%s" % m["name"], "tick": m["phase"] not in machtable.FRESH, "tags": more,
            # for the question before Reboot: its disk waits for its LUKS password after; the control page goes with it
            "waits": m["x"]["opens"].startswith("by a person") and not m["x"].get("unlock_sent"), "control": "control" in m["modules"],
            "too": bool(m["x"].get("unlock_too")),          # (and whether it asks with the switch Unlock it too)
            # for the bar's Power on: it does not answer, and whether a packet wakes it, or why not (wake.able)
            "away": away, "wakes": away and bool(wakes["can"]),
            "why": {"line": wakes["line"] or NO_WAKE, "go": settings_at(m["name"], wakes["go"]) if wakes.get("go") else "",
                    "badge": "WoL off" if wakes.get("why") in ("off", "", None) else "no WoL"}
            if away and not wakes["can"] else None,
            "sub": m["kind"], "tip": "%s reports from %s; its settings say %s" % (m["name"], m["site"], m.get("written_site"))
            if m.get("moved") else "",
            "state": ("secret store closed", "dim", "") if locked else
                     (machtable.WORDS[m["st"]], {"bad": "bad", "warn": "warn", "ok": "ok"}.get(machtable.LEVEL[m["st"]], "dim"),
                      machine_tip(m["x"], net, now)),
            "parts": (chips, extra, ", ".join(titles.get(x) or x for x in machtable.parts_first(m["modules"]))),
            "use": use, "load": " · ".join("%s %d %%" % (w, x * 100) for w, x in use if x is not None),
            # its apps lead to where they are set: its Settings tab's Apps (514 step 2)
            "parts_go": "/hosts/%s?tab=settings&section=parts" % m["name"],
            "backup": backup, "applied": "%s ago" % short(now - m["applied"]) if m["applied"] else "–"}


def load_of(f):
    """A machine's load from its report, the Machines table's three bars: [(word, used 0..1 or None)] for CPU (load per
    core), RAM and the fullest disk, always the three in that order (each under its word); [] when it reported none."""
    cpu = min(1, f["load"][0] / f["cpus"]) if f.get("load") and f.get("cpus") else None
    ram = 1 - f["memory"]["available"] / f["memory"]["total"] if (f.get("memory") or {}).get("total") else None
    disks = [(d["used"] / d["size"], d.get("mount") or "") for d in f.get("disks") or [] if d.get("size")]
    # (of several disks the fullest, by its name: the machine's page has them all)
    use = [("CPU", cpu), ("RAM", ram), (facts.disk_word(max(disks)[1]) if len(disks) > 1 else "SSD", max(disks)[0] if disks else None)]
    return use if any(x is not None for _w, x in use) else []


def table_input(net):
    """The machines as machtable.table takes them: the Machines table's rows and every count of machines by state."""
    locked = net.get("locked")
    ranges = machtable.mesh_of(machtable.masters_in_use(net.get("info") or {}))
    return [{"name": m["name"], "role": m["role"], "standby_of": m["standby_of"], "mesh": ranges.get(m["name"], ""),
             "kind": machtable.kind(m["role"], m["standby_of"]), "site": m["site"], "modules": m["modules"],
             "phase": m["phase"], "stage": m["stage"], "state": "unknown" if locked else m["table_state"],
             "locked": m["locked"], "facts": {} if locked else m["facts"], "applied": m["applied"],
             "waiting": m.get("waiting"), "x": m} for m in net["machines"]]


def counts(net):
    """The machines by state, once for every summary that counts them (the UX review of 8 Dec 2026: Overview's tiles, its
    first line, the sidebar's foot and Machines' counts said four different numbers): machtable's states (Critical,
    Unreachable, Waiting for unlock, Warning, Being installed, Not installed, Pending, Suspended, OK) over what the
    Machines table lists. {all, total: all but those away on purpose, by: {state: n}, list: [{key, words, n, level}], reachable}."""
    t = machtable.table(table_input(net), "", net.get("titles") or {})
    by = {c["key"]: c["n"] for c in t["counts"]}
    # (one that restarts or was switched off on purpose is no "5 of 6": left out while it is)
    return {"all": t["all"], "total": t["all"] - by.get("restarting", 0) - by.get("starting", 0) - by.get("off", 0), "by": by, "list": [] if net.get("locked") else t["counts"],
            "reachable": sum(by.get(k, 0) for k in ("ok", "warn", "bad", "unlock"))}


AWAY = ("off", "asleep", "down")        # the states Power on is for (machtable.STATES): switched off, suspended, unreachable
NO_WAKE = "Wake-on-LAN is off"


def ticked_first(machines, away, wakes):
    """The one button in sight of the bar for the ticked ones, the others in its ⋮ (backlog 575): Power on where every ticked
    machine is away and one of them can be woken, else Apply; with only desktops ticked, Update OS. TABLE_JS picks alike."""
    return "ticked:desk-update" if not machines else "ticked:wake" if away == machines and wakes else "ticked:apply"


def power_on_ask(names, not_woken, too=True):
    """Power on's question for the ticked machines: {heading, body, names, not: [{name, line, go}], switch, verb}. `too`: a disk of theirs
    would wait for a person without the switch Unlock it too; else there is none."""
    return {"heading": "Power on %s?" % (names[0] if len(names) == 1 else "%d machines" % len(names)), "body": POWER_ON_BODY,
            "names": ", ".join(names), "not": not_woken, "switch": UNLOCK_TOO if too else "", "verb": "Power on"}


def power_on_one(m):
    """Power on's question for one machine: [heading, body, verb, switch], or None where it goes at once: its disk opens by itself."""
    return ["Power on %s?" % m["name"], "Another machine of its LAN wakes it.", "Power on", UNLOCK_SWITCH] if m.get("unlock_too") else None


POWER_ON_BODY = "Another machine of their LAN wakes them. It waits until each one answers."
UNLOCK_TOO = "Unlock it too"
# the switch in the question of Reboot and Power on, on unless a person turns it off: then the job goes with at=no-unlock
UNLOCK_SWITCH = {"name": "no-unlock", "label": UNLOCK_TOO, "off": True}
POWER_ON_NONE = "None of them can be woken"
POWER_ON_ALREADY = "it is on"


def ticked_bar():
    """The bar for what is ticked on Machines: what can be done with several machines, and with several desktops. Both
    sides draw every button of it (Kiwi Server had a list of its own, without Update and Restart: 22 Dec 2026), one in
    sight (ticked_first) and the others in the ⋮ beside it."""
    return {"hint": "Select several to act on:", "more": "More actions",
            # (its question names who is woken and who is not and why: power_on_ask. `switch`: the question's switch for Kiwi, which draws
            # the bar from here; `when`: only with a ticked row that has this field)
            "machines": [dict(button("Power on", "ticked:wake", ask=["Power on the ticked machines?", POWER_ON_BODY, "Power on"]),
                              tip="Another machine of their LAN wakes the ticked machines", switch=dict(UNLOCK_SWITCH, when="too")),
                         dict(button("Check now", "ticked:status"), tip="A status check of the ticked machines"),
                         dict(button("Preview", "ticked:plan"),
                              tip="Shows what Apply would change on the ticked machines. Changes nothing."),
                         dict(button("Apply", "ticked:apply", ask=["Apply to the ticked machines now?",
                                                                   "Apps that changed restart for a moment.", "Apply"]),
                              tip="Sets the ticked machines up the way the settings say now"),
                         # (one machine or a few, the control node too: Update network for just these, 13 Dec 2026)
                         dict(button("Update", "ticked:update", ask=["Update the ticked machines?", "OS and apps, one after the other; a reboot "
                                                                     "where an update needs it.", "Update"]),
                              tip="OS and app updates of the ticked machines, one after the other"),
                         # (the page's script puts the ticked machines' names into its question: power.several)
                         dict(button("Reboot", "ticked:reboot", ask=["Reboot the ticked machines?", "One after the other, the next "
                                                                     "when the one before is back.", "Reboot"]),
                              tip="The ticked machines restart one after the other", switch=dict(UNLOCK_SWITCH, when="too"))],
            "desktops": [dict(button("Update OS", "ticked:desk-update"), tip="The ticked desktops' OS update, now"),
                         dict(button("Restart", "ticked:desk-restart", ask=["Restart the ticked desktops?", "Whoever is logged in has 5 "
                                                                            "minutes to save. Only managed desktops restart.", "Restart"]),
                              tip="The ticked managed desktops restart: a new system image starts with it"),
                         dict(button("Apply profile", "ticked:desk-profile"),
                              tip="The network's CA and VPN set up again on the ticked desktops")]}


def machines(net, q="", now=None):
    """Machines: the counts (each a filter), the filter, what to do for every machine, the bar for the ticked ones, and
    the table: the masters, then each site with its machines and the people's desktops that stand there (machtable)."""
    now = now or time.time()
    locked = net.get("locked")
    ms = table_input(net)
    desks = [dict(d) for d in net.get("desktops") or []]
    machtable.where(ms, desks)
    t = machtable.table(ms, q, net.get("titles") or {}, desks)
    words = t["q"].lower().split()

    def filtered(text):
        return "/machines" + ("?q=" + urllib.parse.quote_plus(text) if text else "")
    counts = [{"label": "%d machine%s" % (t["all"], "" if t["all"] == 1 else "s"), "level": "plain", "on": not t["q"],
               "go": "/machines", "tip": "Show all"}]
    counts += [{"label": "%d %s" % (c["n"], c["words"]), "level": c["level"], "on": "state:" + c["key"] in words,
                "go": filtered(machtable.toggled(t["q"], "state", c["key"])), "tip": "Show only these"} for c in t["counts"]]
    groups = []
    for g in t["groups"]:
        rows = [machine_cells(m, net, now, g["masters"]) for m in g["machines"]]
        rows += [{"name": d["name"], "desk": True, "go": "/desktops/%s" % d["name"], "tick": True, "sub": d["kind"], "tags": [],
                  "tip": "Open %s" % d["name"],
                  "state": ("secret store closed", "dim", "") if locked else
                           (machtable.DESKTOP_WORDS.get(d["state"], d["state"]), d["level"], d["line"]),
                  "system": (d["system"] or "–", " · ".join(x for x in (d["system"], d["line"]) if x))}
                 for d in g.get("desktops") or []]
        groups.append({"title": g["site"], "slug": g["slug"], "n": len(rows), "fine": g["fine"],
                       "counts": [("%d %s" % (c["n"], c["words"]), c["level"]) for c in g["counts"]], "rows": rows,
                       "machines": [r["name"] for r in rows if not r.get("desk") and r["tick"]],
                       "desktops": [r["name"] for r in rows if r.get("desk")]})
    if not ms:
        empty = "No machines yet. Add machine starts with a new one."
    elif not t["shown"] and not t["desks"]:
        empty = "No machine matches. Try state:unreachable, site:NAME, app:NAME or part of a name."
    else:
        empty = ""
    table = {"kind": "table", "counts": counts, "groups": groups, "empty": empty, "cols": MACHINE_COLS, "hide": HIDE,
             "filter": {"q": t["q"], "placeholder": "Filter: a name, state:unreachable, site:%s, app:dns, role:node"
                                                    % machtable.slug("home" if "home" in t["sites"] or not t["sites"] else t["sites"][0])},
             # (in sight at every width: the owner looked for it on his phone, 12 Dec 2026; look.md: an action people look
             # for is never only in a ⋮)
             "buttons": [dict(button("Update network…", "update-all"),
                              tip="Every machine to the network's settings and the newest versions of what it runs"),
                         button("Add machine", "add:machine", "suggested")],
             "menu": [{"label": "Render every machine", "line": "Their files, to look at; nothing is applied", "do": "render-all"},
                      {"label": "Make all media…", "line": "Install media for every machine", "do": "build-all"},
                      {"label": "Network settings", "line": "What every machine takes unless it sets its own",
                       "do": "/settings"}],
             # (nothing to tick, before the first machine is installed: no bar)
             "bar": ticked_bar() if any(r["tick"] for g in groups for r in g["rows"]) else None}
    parts = [table]
    if t["filtered"] and (t["shown"] or t["desks"]):
        parts.append({"kind": "note", "text": "%d of %d shown. This view has its own address: bookmark it." % (t["shown"], t["all"]),
                      "where": "page"})
    return {"key": "machines", "title": "Machines", "sub": checked_line(net), "parts": parts}


# ---- Services ----
# a service's own admin page, by the first part of its name (the program's, for what is inside it: users, rooms)
ADMIN_PATH = {"cloud": "/settings/admin", "vault": "/admin", "immich": "/admin", "photos": "/admin", "paperless": "/admin/",
              "git": "/-/admin", "jabber": "/admin/", "xmpp": "/admin/", "pay": "/server/users", "auth": "/admin", "pihole": "/admin/",
              "portainer": "/", "opencloud": "/admin-settings"}


def services(net, now=None):
    """Services: each machine's services in a group of its own (Kiwi Server's), each a row that opens it, with what is
    known of it: up or down and its availability where the control node watches it (`health`: the page), the
    Internet or Tor where it is open there; its settings, its admin page and its logins under ⋮."""
    now = now or time.time()
    domain = "." + str((net.get("info") or {}).get("domain") or "home")
    known, onion = net.get("health"), net.get("onion") or {}
    groups, n = [], {"up": 0, "down": 0, "public": 0, "tor": 0}
    for m in net["machines"]:
        if m["phase"] in machtable.FRESH or m["standby_of"]:
            continue
        rows = service_rows(m, known, onion, n, domain, now)
        if rows:
            groups.append(group(m["name"], rows, desc=" · ".join(x for x in (machtable.kind(m["role"], m["standby_of"]), m["hostname"]) if x), list="services"))
    if not groups:
        nodes = [m["name"] for m in net["machines"] if m["role"] == "node" and not m["standby_of"]]
        return {"key": "services", "title": "Services", "sub": "", "parts": [{
            "kind": "status", "icon": "view-app-grid-symbolic", "title": "No services yet",
            "desc": "What your machines run for people shows here. A machine gets them as apps.",
            "buttons": [button("Apps of %s…" % n, "/hosts/%s?tab=settings&section=parts" % n, "" if i else "suggested")
                        for i, n in enumerate(nodes[:3])] or [button("Add machine…", "add:machine", "suggested")]}]}
    tiles = ([{"value": str(n["up"]), "label": "up", "level": "ok" if n["up"] else None},
              {"value": str(n["down"]), "label": "down", "level": "bad" if n["down"] else None}] if known is not None else [])
    tiles += [{"value": str(n["public"]), "label": "on the Internet"}, {"value": str(n["tor"]), "label": "onion services"}]
    parts = [{"kind": "tiles", "tiles": tiles, "most": 4}] + groups
    # every name over HTTPS from each master's Pi-hole, the public ones as a stranger reaches them (`check`; the research
    # of 13 Dec 2026: the job was there, no button)
    parts.append(group("", [row("Names", "Every site's name, asked as a visitor asks it",
                                buttons=[button("Check names", "run:check:", "flat")])]))
    parts.append({"kind": "note", "text": "Settings: what kiwi-server sets. Admin page: the program's own."
                                          + (" Bars: 90 days." if known is not None else ""),
                  "links": [("Onion services and client authorization", "/access#tor"), ("Status page", "/status")]})
    return {"key": "services", "title": "Services", "sub": "", "parts": parts}


def service_items(m, known, onion, domain=".home", now=None):
    """One machine's services as data, once for its rows (service_rows) and for Kiwi (services_json): each with what is
    known of it, where it is open (the Internet, Tor) and what its ⋮ offers."""
    now = now or time.time()
    sites, logins = m.get("sites") or {}, m.get("logins") or []
    with_login = {(x.get("address") or "").split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0] for x in logins}
    checks = {o.get("address"): o for o in (m["facts"].get("onion") or [])}
    out = []
    for site, label in sites.items():
        label = label or health.label(site)
        first, module = site.split(".", 1)[0], health.module_of(site)
        h = (known or {}).get(site) or {}
        tor = onion.get("%s.%s" % (first, m["name"]))
        menu = []
        if module:
            menu.append({"label": "Settings", "line": "Web addresses, registration, sizes, switches",
                         "do": "/hosts/%s?tab=settings&section=mod:%s" % (m["name"], module)})
        if ADMIN_PATH.get(first):
            menu.append({"label": "Admin page", "line": "%s admin UI" % label,
                         "do": "https://%s%s" % (site, ADMIN_PATH[first])})
        if site in with_login:
            menu.append({"label": "Logins…", "line": "What to type when it asks you to log in", "do": "logins:%s" % m["name"]})
        uptime = h.get("uptime")
        x = {"site": site, "label": label, "watched": known is not None, "asked": bool(h.get("asked")), "down": bool(h.get("down")),
             "public": not site.endswith(domain), "since": "for %s" % short(now - h["since"]) if h.get("since") and h.get("asked") else "",
             "uptime": ("%s %%" % ("%.2f" % uptime if uptime < 100 else "100")) if uptime is not None else None,
             "ms": h.get("ms"), "bars": h.get("bars"), "menu": menu, "onion": None}
        if tor:
            check = checks.get(tor["address"])
            who = "only " + ", ".join(tor["clients"]) if tor.get("clients") else "public"
            x["onion"] = {"text": "Onion service: %s" % who, "address": "http://" + tor["address"],
                          "answers": check["ok"] if check else None}
        out.append(x)
    return out


def service_rows(m, known, onion, n=None, domain=".home", now=None):
    """One machine's services, each a row that opens it (what is known of it, its settings, admin page and logins under
    ⋮), its onion address under it, and its Logins: Services and the machine's Services tab."""
    n = n if n is not None else {"up": 0, "down": 0, "public": 0, "tor": 0}
    rows = []
    for x in service_items(m, known, onion, domain, now):
        pills = []
        if x["watched"]:
            pills.append(("Down", "bad") if x["down"] else ("Up", "ok") if x["asked"] else ("Pending", "dim"))
            n["down" if x["down"] else "up"] += 1 if x["asked"] else 0
        if x["public"]:
            pills.append(("Internet", "warn"))
            n["public"] += 1
        if x["onion"]:
            pills.append(("Tor", "dim"))
            n["tor"] += 1
        rows.append(row(x["label"], x["site"] + (" · " + x["since"] if x["since"] else ""),
                        go="https://" + x["site"], link=True, pills=pills, spark=x["bars"], gap=True, value=x["uptime"],
                        tip="%s: %s ms" % (x["label"], x["ms"]) if x["ms"] is not None else "", menu=x["menu"]))
        o = x["onion"]
        if o:
            shown = onion_words(o["address"])
            rows.append(row(o["text"], shown, copy=shown == o["address"].split("://", 1)[-1], gap=True,
                            pills=[("answers" if o["answers"] else "no answer", "dim" if o["answers"] else "bad")]
                            if o["answers"] is not None else [],
                            buttons=[dict(button("Copy the address", "copy:" + o["address"], "flat", icon="edit-copy-symbolic"),
                                          only_icon=True)]))
    if m.get("logins"):
        rows.append(go_row("Logins", "What to type when a service asks you to log in", "Logins…", "logins:%s" % m["name"],
                           "suggested"))
    return rows


KINDS_INFO = ("Yours ends with your account. Shared changes when an admin leaves. Program: a script or device. "
              "Emergency: when your account fails.")
LOGIN_CHIPS = {"own": "Yours", "shared": "Shared", "program": "Program", "emergency": "Emergency"}


def logins_place(net, name, shown=None, api=False):
    """Logins of a machine, a page of its own (backlog 742): what a person types to get into each of its apps and into the
    machine itself, whose each login is, and the passwords one at a time. `shown`: the one just asked for, {key, password};
    `api`: for a controller that draws the page, whose button asks the control node for that one password. Where nobody has
    an account every login is the admins', and nothing is said about it."""
    from . import logins as loginsmod
    m, shown = next((x for x in net.get("machines") or [] if x["name"] == name), {}), shown or {}
    accounts = any("accounts" in (x.get("modules") or []) for x in net.get("machines") or [])
    ask = "/api/machines/%s/logins/%%s" % name if api else "login-show:%%s:%s" % name

    def of(x, title="", what=None, chips=(), plain=False):
        """The rows of one login: itself, and its password once it was asked for."""
        web = (x.get("address") or "").startswith(("https://", "http://"))
        user = x["user"] or ("Password only" if x["has_password"] else "")
        there = x["address"] if x.get("address") and not web else ""
        on = shown.get("key") == x["key"]
        head = row(title or x["label"], " · ".join(w for w in (user if what is None else what, there) if w), info=info_of(x["note"]) if not plain else "",
                   pills=list(chips), mark=("login", x["key"]), anchor=x["key"], buttons=[] if on or not x["has_password"] else [button("Show password", ask % x["key"])],
                   **dict({"value": x["who"]} if x.get("who") and (accounts or x["kind"] == "program") else {}, **({"go": x["address"], "link": True} if web else {})))
        return [head] + ([row(shown["password"], "Password", copy=True, lines=0, password=True, follows=True, buttons=[
            button("Copy", "copy:" + shown["password"], "flat"), button("Hide", "logins:%s" % name, "flat")])] if on else [])
    apps, machine = [], []
    for x in loginsmod.control_page(m.get("logins") or [], net.get("mode") == "accounts"):
        chip = [(LOGIN_CHIPS[x["kind"]], "dim")] if accounts and x["kind"] in LOGIN_CHIPS else []
        if x["module"] in ("console", "disk"):
            machine += of(x, what=x["user"], chips=chip)
        elif x["module"] in ("gateway", "dns") and not x["has_password"]:       # (no login: what the devices at home are pointed at)
            machine.append(row(x["label"], "For the devices at home", info=x["note"], lines=0))
        elif x["module"] == "control" and not x["sso"] and accounts:
            apps += of(x, what="Network password", chips=chip)
        elif x.get("changed"):          # (as the last rotation found: only what a person types back into the app makes it fit)
            whose = [("Yours", "dim")] if x["sso"] else chip
            apps.append(row(x["label"], "Single sign-on" if x["sso"] else x["user"] or "Password only", pills=[("Changed in the app", "warn")] + whose, mark=("login", x["key"]),
                            info="The app has another password than the one kept here.",
                            open=shown.get("key") == x["key"], expand=of(x, "Password kept here", "Set it in the app, then it works again", chip if x["sso"] else (), True)))
        elif x["sso"] and x["kind"] == "emergency":
            apps.append(row(x["label"], "Single sign-on", pills=[("Yours", "dim")], mark=("login", "sso-" + x["key"]), open=shown.get("key") == x["key"],
                            expand=of(x, x["user"] or "Password only", "", chip)))
        else:
            apps += of(x, what="Single sign-on" if x["sso"] else None, chips=chip)
    parts = [group("Apps", apps, info=KINDS_INFO if accounts else "", key="logins", few=1000)] if apps else []
    parts += [group("Machine", machine)] if machine else []
    return {"key": "logins", "title": "Logins", "sub": name, "back": {"to": "/hosts/%s?tab=services" % name, "label": name}, "parts": parts or [
        {"kind": "status", "icon": "dialog-password-symbolic", "title": "No logins", "desc": "Nothing on %s asks for a password." % name}]}


def onion_words(address):
    """An onion address as a line says it: without http://, its middle left out where it is longer than a line (Copy
    takes the whole)."""
    a, most = str(address or "").split("://", 1)[-1], TEXT_LIMITS["sub"]
    return a if len(a) <= most else a[:20] + "…" + a[21 - most:]


def bar_level(pct):
    """A day's bar on Services, as every side colours it: none, up, dip, part or down."""
    return "none" if pct is None else "up" if pct >= 99.9 else "dip" if pct >= 99 else "part" if pct >= 90 else "down"


# ---- the places as data, for Kiwi (the phone app draws them in its own widgets) ----
def home_json(net, picture=None):
    """Overview as data (GET /api/home), from the place the page draws (home()), top to bottom in its words: the first
    line, the machines waiting for unlock, the tiles, the masters (two in use), the services down, the problems, the
    Network card (each fact with `to`, where it is set or None), the shortcuts, and
    the network map's layout (`picture`: picture.layout's boxes, lines and zones, or None). The restored banner, the
    setup steps and incidents are /api/machines', /api/steps' and /api/status'."""
    place = home(net)
    parts = place["parts"]
    by = {x.get("key"): x for x in parts if x.get("key")}
    first = by["summary"]["rows"][0]
    tiles = next(x for x in parts if x.get("kind") == "tiles")["tiles"]
    rows = lambda key: (by.get(key) or {}).get("rows") or []        # noqa: E731
    # the group Waiting for unlock as the page draws it (waiting_part): each machine's line and its buttons, Unlock all
    # for several (Kiwi's Overview equals the page's: 527)
    waits = by.get("unlock-waits") or {}
    every = (waits.get("buttons") or [None])[0]
    problems = []
    waiting = {m["name"] for m in net["machines"] if machtable.state(m) == "unlock"}      # in "waiting", as home() leaves them out
    for host, p in numbers(net["machines"])["attention"]:
        if host in waiting:
            continue
        problems.append({"machine": host, "level": p.get("level") or "warn", "key": p.get("key") or "",
                         "text": in_words(p, "page"), "hint": p.get("hint") or "",
                         "target": p.get("target") or "", "actions": p.get("actions") or [],
                         "buttons": [{k: b[k] for k in ("label", "do", "ask")} for b in problem_actions(host, p, every=True)]})
    return {"sub": place["sub"], "locked": bool(net.get("locked")),
            "banner": {"text": first["title"], "level": first["mark"][1], "to": first.get("go")},
            "waiting": [{"machine": r["machine"], "text": r["sub"], "buttons": [{k: b[k] for k in ("label", "do", "ask")} for b in r["buttons"]]}
                        for r in waits.get("rows") or []],
            "waiting_all": {"label": every["label"], "do": every["do"]} if every else None,
            "tiles": [{"value": t["value"], "words": t["label"], "level": t.get("level") or "plain", "to": t.get("go"),
                       "tip": t.get("tip") or ""} for t in tiles],
            "masters": [{"name": r["title"], "text": r["sub"], "words": r["pills"][0][0], "level": r["pills"][0][1]}
                        for r in rows("masters")],
            "carries": (by.get("masters") or {}).get("desc") or "",
            "down": [{"title": r["title"], "text": r["sub"], "machine": r["machine"], "url": r["url"]} for r in rows("down")],
            "problems": problems,
            "limits": [{"title": r["title"], "text": r["sub"], "hint": r["info"]} for r in rows("limits")],
            "facts": [{"label": r["title"], "value": r["value"], "to": r.get("go")} for r in rows("network")],
            "shortcuts": [{"to": r["go"], "title": r["title"], "text": r["sub"]} for r in rows("shortcuts")],
            "map": picture}


def services_json(net, now=None):
    """Services as data (GET /api/services), from what the page draws (services(), service_items()): its tiles, each
    machine's services, the note at its foot. A service's `up` is None while the control node does not watch it yet
    (the page's Pending); `bars` are its 90 days, each with the level the page colours it."""
    now = now or time.time()
    place = services(net, now)
    domain = "." + str((net.get("info") or {}).get("domain") or "home")
    known, onion = net.get("health"), net.get("onion") or {}
    groups = []
    for m in net["machines"]:
        if m["phase"] in machtable.FRESH or m["standby_of"]:
            continue
        items = service_items(m, known, onion, domain, now)
        if not items and not m.get("logins"):
            continue
        groups.append({"machine": m["name"], "kind": machtable.kind(m["role"], m["standby_of"]), "hostname": m["hostname"] or "",
                       "logins": bool(m.get("logins")),
                       "services": [{"title": x["label"], "address": x["site"], "url": "https://" + x["site"], "since": x["since"],
                                     "up": (not x["down"]) if x["watched"] and x["asked"] else None, "asked": x["asked"],
                                     "uptime": x["uptime"], "ms": x["ms"], "public": x["public"], "tor": bool(x["onion"]),
                                     "onion": x["onion"],
                                     "bars": [dict(b, level=bar_level(b.get("pct"))) for b in x["bars"] or []],
                                     "menu": [{"label": e["label"], "line": e["line"], "to": e["do"]} for e in x["menu"]]}
                                    for x in items]})
    tiles = next((x["tiles"] for x in place["parts"] if x.get("kind") == "tiles"), [])
    foot = next((x for x in place["parts"] if x.get("kind") == "note"), None)
    empty = next((x for x in place["parts"] if x.get("kind") == "status"), None)
    return {"tiles": [{"value": t["value"], "words": t["label"], "level": t.get("level") or "plain"} for t in tiles],
            "groups": groups,
            "foot": {"text": foot["text"], "links": [{"label": a, "to": b} for a, b in foot.get("links") or []]} if foot else None,
            "empty": {"title": empty["title"], "text": empty["desc"]} if empty else None}


def machine_table_more(net, q=""):
    """What the page's Machines table shows beyond machtable.table_json, from its own rows (machines()): per machine
    its second line (`tags`) and its last backup ({text, level}), per desktop its kind, its state's words and level.
    {"machines": {name: {...}}, "desktops": {name: {...}}} for /api/machine-table."""
    table = next(x for x in machines(net, q)["parts"] if x.get("kind") == "table")
    out = {"machines": {}, "desktops": {}}
    for g in table["groups"]:
        for r in g["rows"]:
            if r.get("desk"):
                out["desktops"][r["name"]] = {"kind": r["sub"], "words": r["state"][0], "level": r["state"][1] or "plain"}
            else:
                out["machines"][r["name"]] = {"tags": r["tags"], "backup": {"text": r["backup"][0], "level": r["backup"][1] or "plain"}}
    return out


# ---- Backups ----
def size_kib(kib):
    for unit in ("KiB", "MiB", "GiB", "TiB"):
        if kib < 1024 or unit == "TiB":
            return "%.0f %s" % (kib, unit) if unit == "KiB" else "%.1f %s" % (kib, unit)
        kib /= 1024


def backups(net):
    """Backups as Kiwi Server has them: the network backup first, then each machine's backups in a group of its own
    (its last backup and where its copies are, a rebuilt machine that waits, a backup server's repository), then the
    machines nothing is backed up on."""
    # (Back up now with nowhere to put it: greyed with the reason, never refused after the click)
    rows = [go_row("Network backup", "Its settings and keys, to the network's machines", "Back up now", "backup-now")
            if any(m["phase"] not in FRESH for m in net["machines"]) else
            row("Network backup", "No machine is set up yet to keep it: Backup to file", off=True),
            go_row("Backup to file", "An encrypted file to keep somewhere else", "Back up…", "backup-file"),
            dict(go_row("Restore network", "On this controller, from such a file", "Restore…", "restore"), where="app"),
            dict(go_row("Restore network", "On a new control node, or in Kiwi Server", "Recovery plan", "/recovery"), where="page")]
    parts = [group("Network backup", rows, info="Network settings and keys. Backup plus recovery key restore the network; keep it offsite. Only the recovery key decrypts it.")]
    # every machine in one list, its ⓘ once (the UX review of 8 Dec 2026: a group, an ⓘ and two buttons per machine):
    # its last backup with Open… and Restore… beside it (the owner, 22 Dec 2026: "give Restore its own button";
    # the row opens it too), and under its ⋮ Back up now and where else it could back up to; a rebuilt machine that
    # waits and a backup server's repository below it; a machine nothing is backed up on opens its apps
    rows, plain, waiting, servers = [], [], net.get("locked"), []
    for m in net["machines"]:
        if m["standby_of"] or m["phase"] in machtable.FRESH:
            continue
        f, name = m["facts"], m["name"]
        if f.get("backup_store") or m.get("offsite"):
            servers.append(m)
        if f.get("backup"):
            rows += [dict(r, follows=True) if i else r for i, r in enumerate(
                backup_rows(m, listed=True, places=backup_places(net, name) if "backup" in m["modules"] else []))]
        elif m["answered"] and "backup" not in m["modules"]:
            plain.append(name)
        elif "backup" in m["modules"]:      # (it says nothing now, or is gone: its backups open on the server that keeps them)
            rows.append(row(name, "Unreachable" if lost(m) else "No report yet", dot="bad" if lost(m) else "", mark=("backup", name),
                            gap=True, buttons=[button("Open…", "backup-open:%s" % name)]))
    for n in plain:
        to = backup_places(net, n)
        rows.append(row(n, "Not backed up", dot="warn", go="/hosts/%s?tab=settings&section=parts" % n, gap=True, mark=("backup", n),
                        buttons=[button(to[0]["label"], to[0]["do"], "", to[0]["ask"])] if to else [], menu=to[1:]))
    if rows:
        parts.append(group("Machines", rows, info=BACKUP_INFO + " Second copy: Back up to (⋮) or an external provider.",
                           link="modules/backup/module.yaml"))
    elif net["machines"] and not waiting:
        parts.append({"kind": "status", "icon": "drive-harddisk-symbolic", "title": "No backups yet",
                      "desc": "Backup client on the machine with your data, Backup server on another one.",
                      "buttons": [button("Machines", "/machines", "suggested")]})
    if servers:                 # where they are kept: apart from whose they are (the owner, 19 Dec 2026)
        parts.append(group("Backup servers", [r for m in servers for r in server_rows(m, net)], desc="Where the backups are kept",
                           info=STORED_INFO, link="modules/backup-server/module.yaml", key="servers"))
    parts.append({"kind": "note", "text": "One file: look in the app's trash first.", "links": [("Recovery plan", "/recovery")]})
    return {"key": "backups", "title": "Backups", "sub": "", "parts": parts}


BACKUP_INFO = "Nightly, encrypted, one backup per app. Restore lists all that are kept."
STORED_INFO = "A repository per machine, encrypted with its own key. Offsite copy: all of them once more at another place, encrypted again."


def backup_targets(net, name):
    """[(is it a backup server already?, machine)] this machine could back up to, and does not yet: the backup servers first."""
    has = next((h.get("backs_up_to") for h in (net.get("info") or {}).get("hosts") or [] if h.get("name") == name), None) or []
    if not any(x["name"] == name and x["role"] == "node" for x in net["machines"]):
        return [], has          # (a master's VPN state goes to the machines with the network backup)
    return sorted((("backup-server" in x["modules"], x["name"]) for x in net["machines"]
                   if x["name"] != name and x["name"] not in has and not x["standby_of"] and x["role"] == "node"
                   and x["phase"] not in machtable.FRESH + ("invalid",)), key=lambda t: (not t[0], t[1])), has


def backup_entry(name, to, is_one, has):
    """Both sides are set by the one job (setup.back_up_to)."""
    return {"label": "Back up to %s%s" % (to, " too" if has else ""),
            "line": "It is a backup server already" if is_one else "It gets the app Backup server", "do": "backup-to:%s:%s" % (to, name),
            "ask": ["Back up %s to %s?" % (name, to), "%s is backed up there every night from now on.%s Both are brought up to date now." % (
                name, "" if is_one else " %s gets the app Backup server." % to), "Back up"]}


def backup_places(net, name):
    """Where else this machine could back up to, for its ⋮: one entry per machine; where a list has its search, the way to it."""
    to, has = backup_targets(net, name)
    if len(to) > 4:         # (a short menu)
        return [button("Back up to…", "/backups/%s/to" % name)]
    return [backup_entry(name, n, is_one, has) for is_one, n in to]


def backup_to_place(net, name):
    """Back up to…: each machine this one could back up to, with the search of the long lists."""
    to, has = backup_targets(net, name)
    entries = [(n, backup_entry(name, n, is_one, has)) for is_one, n in to]
    rows = [row(n, e["line"], buttons=[button("Back up…", e["do"], "", e["ask"])]) for n, e in entries]
    parts = [group("Machines", rows, info=BACKUP_INFO, key="to")] if rows else [
        {"kind": "status", "icon": "drive-harddisk-symbolic", "title": "No other machine", "desc": "There is none it could back up to."}]
    return {"key": "backup-to", "title": "Back up to", "sub": name, "back": {"to": "/backups", "label": "Backups"}, "parts": parts}


def copies_to(b):
    """Where a machine's last backup went, "To papaya, lychee": a server that got it more than an hour before the others is
    behind, and says how old its copy is."""
    out = []
    for c in b.get("copies") or []:
        if c.get("age") is not None:
            name = c["server"].split(".")[1] if c["server"].startswith("backup.") else c["server"]
            out.append(name + (" (%s ago)" % duration(c["age"]) if c["age"] - (b.get("age") or 0) > 3600 else ""))
    return "To " + ", ".join(out) if out else ""


def backup_rows(m, listed=False, places=()):
    """A machine's own backups: its last one and where its copies are, a rebuilt machine that waits (the machine's Backups
    tab; `listed`: a row of Backups' one list, the machine's name first)."""
    f, name = m["facts"], m["name"]
    b, rows = f.get("backup"), []
    if b:
        last = "%s ago" % duration(b["age"]) if b.get("last") and b.get("age") is not None else "never"
        copies = copies_to(b)
        level = "bad" if last == "never" or (b.get("age") or 0) > 129600 else None
        if listed:
            late = "Late: last backup" if level and last != "never" else "Backup"      # (the red dot in words)
            some = last != "never" or b.get("held")
            said = "No backup yet" if last == "never" else "%s %s%s" % (late, last, " t" + copies[1:] if copies else "")
            rows.append(row(name, said if len(said) <= TEXT_LIMITS["sub"] else "%s %s" % (late, last),
                            info=info_of(copies) if len(said) > TEXT_LIMITS["sub"] else "", dot=level or "ok",
                            # (nothing to restore before its first backup; a rebuilt one that waits has its old ones)
                            # (the owner, 29 Dec 2026: three buttons a machine are too many. Back up now is in the ⋮ then)
                            buttons=[button("Open…", "backup-open:%s" % name), button("Restore…", "snapshots:%s" % name)] if some
                            else [button("Back up now", "backup-now:%s" % name)],
                            go="snapshots:%s" % name, mark=("backup", name),
                            menu=([button("Back up now", "backup-now:%s" % name)] if some else []) + list(places), gap=True))
        else:
            rows.append(row("Backup %s" % last, copies, dot=level,
                            buttons=[button("Back up now", "backup-now:%s" % name), button("Open…", "backup-open:%s" % name, "flat"),
                                     button("Restore…", "snapshots:%s" % name, "flat")]))
        if b.get("held"):
            rows.append(row("%s: rebuilt, waiting" % name if listed else "Rebuilt: waiting", b["held"], lines=3, buttons=[
                button("Restore all", "restore-all:%s" % name, "", [
                    "Restore everything?", "Every app of %s comes back from its newest backup. What it has now is replaced. "
                                           "Apps stop for a moment." % name, "Restore"]),
                button("Back up without restoring", "start-new:%s" % name, "", [
                    "Back up without restoring?", "%s keeps what it has now and backs that up; the old backups stay until "
                                                  "pruned." % name, "Back up without restoring"])]))
    if not listed:                      # (Backups' one list has a machine a line: its page and Home say it)
        rows += problem_rows([(name, p) for p in m["problems"] if p.get("key") == "restore-broke"], False)
    return rows


# ---- Open a backup (openbackup.py; docs/design/open-a-backup.md): the machine's apps, then an app's files as they were ----
def size_short(n):
    """A file's size as a file manager says it: 88 kB, 4.2 MB, 61 GB (decimal)."""
    n, units = float(n or 0), ["B", "kB", "MB", "GB", "TB"]
    while n >= 999.5 and len(units) > 1:
        n, units = n / 1000, units[1:]
    return "%s %s" % ("%.1f" % n if n < 9.95 and units[0] not in ("B", "kB") else "%.0f" % n, units[0])


def backup_day(t, clock=True):
    """When a backup was made or a file changed: 26 Dec 2026, 03:14, in the network's time zone. `t`: seconds, or restic's time."""
    t = timeline._ts(t) if isinstance(t, str) else t
    return "%d %s" % (int(util.at(t, "%d")), util.at(t, "%b %Y, %H:%M" if clock else "%b %Y")) if t else ""


OPENS_INFO = "Files open on the backup server, also when the machine is off. Each folder opened and each download is a line in Activity."


def backup_apps_place(name, got, titles=None, error=""):
    """Open…: what the backup servers keep of a machine, app by app; no word from the machine itself, which can be gone."""
    rows, titles = [], titles or {}
    for a in (got or {}).get("apps") or []:
        since = util.at(a["oldest"], "%b" if util.at(a["oldest"], "%Y") == util.at(time.time(), "%Y") else "%b %Y")
        sub = [util.count(a["backups"], "backup") + " since %d %s" % (int(util.at(a["oldest"], "%d")), since)]
        sub += [size_short(a["size"])] if a.get("size") else []
        rows.append(row(titles.get(a["app"]) or a["app"], " · ".join(sub), buttons=(
            [button("Open files…", "backup-files:%s:%s" % (a["app"], name))] if a.get("opens") else []) + [
                button("Restore…", "snapshots:%s" % name)]))
    missed = [failed(x["source"], x["error"]) for x in (got or {}).get("missed") or []]
    parts = []
    if rows:
        newest = max(got["apps"], key=lambda a: a["newest"])
        parts.append(group("Apps", rows, info=OPENS_INFO, desc="Last backup %s, on %s" % (backup_day(newest["newest"]), newest["on"]),
                           key="apps"))
    elif not missed and not error:
        parts.append({"kind": "status", "icon": "drive-harddisk-symbolic", "title": "No backups", "desc": "Its backup server keeps none of it."})
    if missed:
        parts.append(group("Not read", missed, key="missed"))
    return {"key": "backup-apps", "title": name, "sub": "Backups", "back": {"to": "/backups", "label": "Backups"}, "parts": parts}


KIND_OF = {"image": "jpg jpeg png gif webp heic heif avif tif tiff bmp svg raw dng cr2 cr3 nef arw", "video": "mp4 mov mkv avi webm m4v 3gp mpg mts"}
KIND_OF = {ext: kind for kind, exts in KIND_OF.items() for ext in exts.split()}
# Nextcloud's folders beside a person's files: what they are in words, and the folder that has them
CLOUD_ASIDE = ((["files_trashbin", "files"], "Deleted files"), (["files_versions"], "Older versions"))


def month_words(key):
    """2026-12 as a heading: December 2026."""
    return datetime.date(int(key[:4]), int(key[5:7]), 1).strftime("%B %Y")


def backup_files_place(name, got, titles=None, error=""):
    """Files of an app as they were in one backup (drafts of 28 Dec 2026): the pick of the backup, the crumbs, the years to jump to,
    then the folders and the files, by month where the newest come first. `got`: openbackup.answer_ls's answer."""
    app = got["backup"]["app"] if got else "cloud"
    place = {"key": "backup-files", "title": (titles or {}).get(app) or app, "sub": "Backup of %s" % name,
             "back": {"to": "/backups", "label": "Backups"}, "parts": []}
    if not got:
        return place
    b, path, people = got["backup"], got["path"], got["whose"] == "people"
    place["sub"] = "Backup of %s, on %s" % (name, b["source"])
    base = {"app": app, "source": b["source"], "id": b["id"], "root": got["root"], "path": path, "sort": got["sort"]}
    label = {r["root"]: r["label"] for r in b["roots"]}

    def to(**other):
        return dict(base, **other)
    # the crumbs: a person's folder is their files (what lies beside them is in the ⋮); a shared folder has its name
    crumbs = [("All", to(root=b["roots"][0]["root"], path=[]))]
    top, rest = 0, []
    if people and path:
        crumbs.append((path[0], to(path=[path[0], "files"])))
        top = 2
        for at, said in CLOUD_ASIDE:
            if path[1:1 + len(at)] == at:
                crumbs.append((said, to(path=path[:1 + len(at)])))
                top = 1 + len(at)
        place["menu"] = [{"label": said, "line": "Of %s, in this backup" % path[0], "do": "backup-ls:%s:%s" % (name, json.dumps(to(path=[path[0]] + at)))}
                         for at, said in CLOUD_ASIDE]
    elif not people:
        crumbs.append((label.get(got["root"]) or "Files", to(path=[])))
    rest = [(x, to(path=path[:i + 1])) for i, x in enumerate(path) if i >= top]
    crumbs += rest
    rows, month = [], None
    here = {k: v for k, v in base.items() if k != "sort"}         # (the folder: ticks count for it, whatever its order and page)
    if people and not path and not got["begin"]:          # the shared folders stand beside the people
        shared = [(r["label"], to(root=r["root"], path=[])) for r in b["roots"] if r["label"]]
    else:
        shared = []
    for e in got["entries"]:
        when = got["sort"] == "changed" and e["type"] != "dir" and e.get("month")
        if when and when != month:
            month = when
            rows.append({"month": "%s · %s" % (month_words(month), util.count(got["months"][month], "file"))})
        # (what a tick and the arrow take: the entry by its name; a shared folder, which has a place of its own, by its number)
        inside = path + [e["name"]] + (["files"] if people and not path else [])
        folder = e["type"] == "dir"
        rows.append({"icon": "folder" if folder else "link" if e["type"] == "link" else KIND_OF.get(e["name"].rsplit(".", 1)[-1].lower(), "doc"),
                     "name": e["name"], "changed": backup_day(e["mtime"], clock=not folder) if e["mtime"] else "",
                     "size": size_short(e["size"]) if e["type"] == "file" else "", "q": to(path=inside) if folder and e["opens"] else None,
                     "pick": e["name"] if e["download"] else None, "bytes": e["size"] if e["type"] == "file" else None,
                     "get": dict(here, names=[e["name"]], **{"as": e["download"]}) if e["download"] else None})
    rows += [{"icon": "folder", "name": said, "changed": "", "size": "Shared folder", "q": q, "pick": q["root"], "bytes": None,
              "get": dict(here, names=[q["root"]], **{"as": "zip"})} for said, q in shared]
    n, years = got["count"], got["years"]
    first = next((e["month"][:4] for e in got["entries"] if e.get("month")), "") if got["begin"] else years[0][0] if years else ""
    jump = [{"label": y, "q": to(cursor=c), "on": y == first} for y, c in years[:5]]
    if len(years) > 5:
        jump.append({"label": "Older", "q": to(cursor=years[5][1]), "on": first in [y for y, _c in years[5:]]})
    many = got.get("many") or len({x["source"] for x in got["backups"]}) > 1

    said = [(x["source"], backup_day(x["time"])) for x in got["backups"]]

    def day(x):
        """Its time; to the second where two of one server are of one minute."""
        d = backup_day(x["time"])
        return d + util.at(timeline._ts(x["time"]), ":%S") if said.count((x["source"], d)) > 1 else d

    def then(x):
        """The same folder in another backup; from the top where that one does not have the shared folder."""
        at = next((r["root"] for r in x["roots"] if r["label"] == label.get(got["root"])), None)
        return to(source=x["source"], id=x["id"], root=at, path=path if at is not None else [])
    part = {"kind": "files", "do": "backup-ls:%s" % name, "get": "backup-get:%s" % name, "here": here,
            "day": backup_day(b["time"]),
            "days": [{"label": day(x), "sub": "On %s" % x["source"] if many else "",
                      "q": then(x), "on": (x["id"], x["source"]) == (b["id"], b["source"])} for x in got["backups"]],
            "crumbs": [{"label": said, "q": q if i < len(crumbs) - 1 else None} for i, (said, q) in enumerate(crumbs)],
            "count": " · ".join([format(n["files"], ",") + (" file" if n["files"] == 1 else " files"), size_short(n["size"])]) if n["files"] else "",
            "jump": jump if len(jump) > 1 else [], "sort": got["sort"], "sorts": {k: to(sort=k) for k in ("name", "changed")}, "rows": rows,
            "before": to(cursor=got["before"]) if got["before"] is not None else None, "next": to(cursor=got["next"]) if got["next"] else None}
    if got.get("after"):
        part["days"].insert(0, {"label": "Newest backups", "sub": "", "q": to(cursor=got["cursor"]), "on": False})
    if got.get("more"):
        part["days"].append({"label": "Older backups", "sub": "", "q": to(cursor=got["cursor"], after=got["more"]), "on": False})
    place["parts"] = [part] + ([group("Not read", [failed(x["source"], x["error"]) for x in got["missed"]], key="missed")] if got.get("missed") else [])
    return place


def size_of(part, whole):
    """Two sizes in bytes in the unit of the larger: "34.0 of 61.2 GiB"."""
    units, n, k = ("KiB", "MiB", "GiB", "TiB"), 0, 1024
    while n < 3 and whole >= k * 1024:
        k, n = k * 1024, n + 1
    return ("%.0f of %.0f %s" if n == 0 else "%.1f of %.1f %s") % (part / k, whole / k, units[n])


OFFSITE_LATE = 36 * 3600     # a complete copy older than this is said in the row (not last night's)
OFFSITE_HOLDS = "All backups and the newest network backups. Only login and recovery key together open them: keep both outside your home."


def offsite_row(m, title="Offsite copy", now=None):
    """A backup server's copy of all its repositories at another place, and the way to its settings (the owner, 19 Dec
    2026: "where can I set the remote URL?"). Its line: how the last run ended, apart from how full the offsite host is
    (backlog 472): "Copied 34.0 of 61.2 GiB · rest next night", "Up to date · Offsite host: 41.0 of 50.0 GiB used"."""
    o = m.get("offsite") or {}
    if not o.get("place"):
        return row(title, "None yet: it takes a WebDAV or SFTP account", mark=("offsite", m["name"]),
                   buttons=[button("Set up…", "/hosts/%s?tab=settings&section=mod:backup-server" % m["name"])])
    run = ((((m.get("facts") or {}).get("backup_store") or {}).get("offsite") or {}).get("run")) or {}
    when = "%s–%s" % (o.get("time") or "05:30", o["until"]) if o.get("until") else "at %s" % (o.get("time") or "05:30")
    used, size = run.get("used"), run.get("size")
    host = ("Offsite host: %s used" % size_of(used, size) if used is not None and size else
            "Offsite host: %s used" % size_kib(used // 1024) if used is not None else "")
    full = bool(used and size and used >= facts.OFFSITE_FULL * size)
    since = run.get("complete") or run.get("begun")
    late = int(now if now is not None else time.time()) - since if since and run.get("result") != "done" else 0
    days = "%d day%s ago" % (late // 86400, "" if late // 86400 == 1 else "s")
    last = ("Last complete: " + days if run.get("complete") else "Not complete yet") if late > OFFSITE_LATE else ""
    behind = late > facts.OFFSITE_BEHIND and run.get("result") != "full"
    copied = "Copied %s" % size_of(run.get("copied") or 0, run.get("total") or 0) if run.get("total") else ""
    ended = " · ".join(x for x in (copied, last or "rest next night") if x)
    said, dot = {"done": ("Up to date", "warn" if full else "ok"),
                 "clock": (ended[:1].upper() + ended[1:], "warn" if full else "ok"),
                 "full": ("Offsite host full: copy stopped", "bad"),
                 "failed": ("Last copy failed", "bad")}.get(run.get("result"), ("Nightly %s to %s" % (when, o["place"]), ""))
    if run.get("network") == "missing" and run.get("result") in ("done", "failed"):
        said, dot = "Network backup not copied", "warn"      # (the offsite host alone does not bring the network back)
    shown = run.get("result") in ("done", "failed") and run.get("network") != "missing"      # (else too long: in the ⓘ)
    sub = " · ".join(x for x in (said, host if shown else "") if x)
    nets = run.get("networks")
    info = info_of(OFFSITE_HOLDS if nets != 0 else "All backups. The newest network backups go there at its next copy.",
                   host + "." if host and not shown else "",
                   last + "." if last and run.get("result") in ("full", "failed") else "",
                   "Nightly %s." % when)
    dot = "warn" if behind and dot == "ok" else dot
    return row(title, sub, info=info, mark=("offsite", m["name"]), **({"dot": dot} if dot else {}),
               buttons=[button("Change…", "/hosts/%s?tab=settings&section=mod:backup-server" % m["name"])])


def _client(r, net):
    """A repository's machine by its name in the network (the repository has its host name): (name, is it one)."""
    client = str(r.get("client") or "?")
    name = next((x["name"] for x in (net or {}).get("machines") or [] if x["hostname"] == client and not x["standby_of"]), "")
    return name or client, bool(name)


def _prune(name):
    ask = ASKS["prune"]
    return button("Prune now", "prune:%s" % name, "", [x.format(host=name) for x in ask])


def server_rows(m, net):
    """A backup server on Backups: whose backups it keeps with the space left, and its offsite copy."""
    name, store, rows = m["name"], m["facts"].get("backup_store") or {}, []
    if store:
        free = "%s free" % size_kib(store.get("free_kib") or 0)
        clients = [_client(r, net)[0] for r in store.get("repos") or []]
        who = "Backups of %s" % (facts.listed(clients, 38 - len(free)) or "no machine yet")
        rows.append(row(name, who + "\n" + free, info=info_of(", ".join(clients)) if " more" in who else "", dot="ok", buttons=[_prune(name)], go="/hosts/%s?tab=backups" % name,
                        mark=("server", name)))
    return rows + ([offsite_row(m, "Offsite copy of %s" % name)] if m.get("offsite") is not None else [])


def stored_rows(m, net):
    """What a backup server keeps, on its own Backups tab: a row per machine, the space left, its offsite copy."""
    store, rows = m["facts"].get("backup_store") or {}, []
    for r in store.get("repos") or []:
        name, known = _client(r, net)
        size = [size_kib(r["kib"])] if r.get("kib") else []
        rows.append(row(name, " · ".join(size + ([util.count(r["snapshots"], "backup")] if r.get("snapshots") is not None else [])),
                        go="/hosts/%s?tab=backups" % name if known else None, mark=("stored", name)))
    if store:
        rows = rows or [row("No machine yet", "Name it as a machine's backup server", go="/backups")]      # (Back up to, in ⋮ there)
        rows.append(row("Free space", "%s · %s" % (size_kib(store.get("free_kib") or 0), facts.disk_word(store.get("mount") or "")), buttons=[_prune(m["name"])]))
    return rows + ([offsite_row(m)] if m.get("offsite") is not None else [])


# ---- a machine's Services and Backups tabs ----
def container_rows(m):
    """The containers of the machine's stack as the last look saw them (dot, state, ⋮ Restart, Stop… or Start, Log), and
    the kiwi-server units folded below them."""
    f, name, rows = m["facts"], m["name"], []
    for s in f.get("services") or []:
        kind = "ok" if s.get("asleep") else "bad" if not s["running"] else {"unhealthy": "warn", "starting": "warn"}.get(s.get("health"), "ok")
        said = "off" if s.get("state") == "switched-off" else "asleep" if s.get("asleep") else "stopped" if not s["running"] else s.get("health") or "running"
        menu = []
        if s.get("stack"):
            menu = [{"label": "Restart", "line": "", "do": "container:restart:%s:%s" % (s["name"], name)},
                    {"label": "Stop…", "line": "It stays stopped until you start it", "do": "container:stop:%s:%s" % (s["name"], name),
                     "ask": ["Stop %s?" % s["name"], "It stays stopped on %s until you start it or the machine reboots." % name, "Stop"]}
                    if s["running"] else {"label": "Start", "line": "", "do": "container:start:%s:%s" % (s["name"], name)},
                    {"label": "Log", "line": "Its last lines", "do": "container:logs:%s:%s" % (s["name"], name)}]
        rows.append(row(s["name"], (s.get("status") or s.get("state") or "") + ("" if s.get("stack") else " · not of its Compose project"),
                        dot=kind, pills=[(said, kind if kind != "ok" else "dim")], tip=s.get("image") or "", menu=menu, gap=True,
                        mark=("container", s["name"])))
    units = f.get("kiwi_units") or []
    if units:               # kiwi-server's own: the update, the runbook, the role (Start runs a oneshot once more)
        bad = [u for u in units if u["active"] == "failed"]
        inside = []
        for u in units:
            level = "bad" if u["active"] == "failed" else "ok" if u["active"] == "active" else "dim"
            on = u["active"] == "active"
            inside.append(row(u["name"], u.get("sub") or u["active"], dot=level if level != "dim" else "ok", gap=True,
                              pills=[(u["active"], level if level != "ok" else "dim")],
                              menu=[{"label": "Restart" if on else "Start", "line": "",
                                     "do": "container:%s:%s:%s" % ("restart" if on else "start", u["name"], name)},
                                    {"label": "Log", "line": "Its last lines", "do": "container:logs:%s:%s" % (u["name"], name)}]))
        rows.append(row("kiwi-server units", "%d failed: %s" % (len(bad), ", ".join(u["name"] for u in bad)) if bad
                        else "%d, none failed" % len(units), dot="bad" if bad else "ok", expand=inside, mark=("units", name)))
    return rows


def runbook_rest(book):
    """Whether there are cases left to sum up. Without a control node every case already says who is told."""
    from . import runbook
    return not any(r.get("error") for r in book) and bool(runbook.CASES.keys() - {r.get("case") for r in book})


def runbook_rows(name, listed):
    """What a machine's stop takes with it, each of its apps, and what is done in which case (policy.py, runbook.py), from
    its row of `list --porcelain`."""
    need = {"must": "The network needs it.", "wait": "It can wait."}
    book, rows = listed.get("runbook") or [], []
    if listed.get("stops"):
        rows += [row("If %s stops" % name, listed.get("stops_line") or ""),
                 row("Each app", "How much the network needs it", expand=[
                     row(r["part"], r.get("line") or "", info=need.get(r.get("need"), "")) for r in listed.get("parts_table") or []])]
    rows += [row(r["title"], r["line"], info=r.get("error") or "") for r in book]
    if runbook_rest(book):
        rows.append(row("Every other case" if book else "Every case", "You are told, nothing is done"))
    return rows


def machine_services(m, net, now=None):
    """A machine's Services tab as Kiwi Server has it: its services to open (and its Logins), then its containers; the
    page adds its runbook."""
    known, onion = net.get("health"), net.get("onion") or {}
    domain = "." + str((net.get("info") or {}).get("domain") or "home")
    parts = []
    rows = service_rows(m, known, onion, None, domain, now)
    if rows:
        parts.append(group("Open a service", rows, desc="From a device that is on your network"))
    parts += ai_model_parts(m)
    f = m["facts"]
    if f.get("services") is not None or f.get("kiwi_units"):
        parts.append(group("Containers", container_rows(m), key="containers",
                           desc="%d of %d running, on %s" % (f.get("running") or 0, f["expected"], f.get("runtime") or "podman")
                           if f.get("expected") else "No Compose project on this machine",
                           info="From the last status check. Stopped containers stay stopped until started or rebooted."))
    if m.get("page") and (m["page"].get("stops") or m["page"].get("runbook")):
        parts.append(group("Runbook", runbook_rows(m["name"], m["page"]),
                           info="How much the network needs each app, and what happens in which case. Set in the network's file.",
                           link="docs/control-reference.md#the-runbook", key="when", where="page"))
    if not parts:
        parts.append({"kind": "status", "icon": "view-app-grid-symbolic", "title": "No services",
                      "desc": "Not installed yet." if m["new"] else "The machine is unreachable, and none of its apps has a "
                                                                    "service to open."})
    return parts


AI_INFO = "%s loads it after every start. Load loads it now and keeps it."
AI_KEY_INFO = "Make one on Studio's page (Settings, API) and enter it in its settings as Studio's API key."


def ai_choices(m):
    """The models its local AI has, as a choice's (value, label): Studio's from its report (each quant of a model, as
    user/model:QUANT, "· loaded" on the loaded one), llama.cpp's from ai.models. And the one shown chosen: the loaded
    one, else ai.model, else (llama.cpp) the first. ([(value, label)], chosen, loaded name or "")."""
    a = m.get("ai") or {}
    if a.get("engine") == "llama":
        names = list(a.get("models") or [])
        return [(x, x.split("/")[-1]) for x in names], a.get("model") or (names[0] if names else ""), ""
    out, loaded = [], ""
    for e in ((m["facts"] or {}).get("ai") or {}).get("models") or []:
        for q in e["quants"] or [""]:
            value = e["id"] + (":" + q if q else "")
            on = e["loaded"] and (not q or q == e["quant"])
            if on:
                loaded = value
            out.append((value, "%s%s%s" % (e["id"].split("/")[-1], " " + q if q else "", " · loaded" if on else "")))
    return out, loaded or a.get("model") or "", loaded


def ai_model_parts(m):
    """A machine's local AI on its Services tab: its Model, a choice of the models it has and Load, which loads it now
    and keeps it as ai.model (the job ai-load); its machine loads that after every start (kn-ai-model.service, Studio;
    llama.cpp's models.ini). What the load after its last start did, when it did not work (backlog 41, 18 Dec 2026)."""
    a, name = m.get("ai"), m["name"]
    if not a or "ai" not in (m["modules"] or []) or m["new"]:
        return []
    kept = a.get("model") or ""
    shown = (kept.split("/")[-1].replace(":", " ") if kept else "None")
    if not a.get("key"):            # Studio without its API key: nothing listed, nothing loaded after a start
        return [group("Local AI", [row("Model", shown, pills=[("no API key", "warn")], info=AI_KEY_INFO,
                                       go="/hosts/%s?tab=settings&section=mod:ai" % name)], key="ai-model")]
    options, chosen, loaded = ai_choices(m)
    said = ((m["facts"] or {}).get("ai") or {}).get("said")
    parts = []
    if m["ok"] and options:
        parts.append({"kind": "form", "title": "Local AI", "key": "ai-model", "do": "ai-load:%s" % name, "info": AI_INFO % name,
                      "submit": button("Load", "ai-load:%s" % name),
                      "fields": [{"name": "at", "label": "Model", "kind": "choice", "options": options, "value": chosen}]})
    else:                           # off, or Studio not answering yet: what it loads after its start
        parts.append(group("Local AI", [row("Model", shown, pills=[("not running", "dim")] if not m["ok"] else
                                            [("not answering", "dim")], info=AI_INFO % name)], key="ai-model"))
    if said and said["what"] == "refused":
        parts.append({"kind": "note", "text": "Studio refused its API key. Make a new one on its page."})
    elif said and not said["ok"]:           # (the machine's words: MODEL did not load (CODE: WHY))
        why = re.search(r"\(([^()]*)\)$", said["text"])
        parts.append(group("", [row("Not loaded", "After its last start", info=info_of(why.group(1) if why else ""), dot="warn")]))
    return parts


STANDBY_DESC = "Replica every minute. You switch over, or start it there when this machine is silent. No automatic failover."


MOVE_DESC = "To another machine, with its data, passwords and address."


def lost(m):
    """Does this machine look lost: set up once, and the last look got no answer? Not one that waits for unlock, is switched
    off or restarts, and not one nobody looked at yet."""
    return bool(not m["new"] and m["answered"] and not m["ok"] and m["state"] == "down" and not m["locked"])


def machine_backups(m, net):
    """A machine's Backups tab, the same on every side. Each group says what it does and for which machine (the owner, 19
    Dec 2026: he took Move app's two lists for backup targets, could not tell whose backups the page is about, and found
    no way to the offsite copy): this machine's own backups (Back up now, Restore…); on a backup server the machines whose
    backups it keeps, and its offsite copy; Move app; Warm standby: Switch over for each app another machine keeps ready, or
    Start on NAME while this one does not answer."""
    name, parts = m["name"], []
    rows = backup_rows(m)
    if not rows and (m.get("standby") or {}).get("backup"):     # (it does not answer: what the network remembers)
        rows = [row("Backup from %s" % partstandby.clock_words(m["standby"]["backup"]), "The last one known")]
    if not rows:
        rows = [row("Not backed up", "Needs the app Backup client",
                    go="/hosts/%s?tab=settings&section=parts" % name, dot="warn" if m["answered"] else None)]
    parts.append(group("Backups of %s" % name, rows, info=BACKUP_INFO, link="modules/backup/module.yaml", key="backups"))
    if m["facts"].get("backup_store") or m.get("offsite") is not None:
        parts.append(group("Stored on %s" % name, stored_rows(m, net), desc="Backups it keeps, by machine",
                           info=STORED_INFO, link="modules/backup-server/module.yaml", key="stored"))
    if not m["new"] and m["phase"] not in machtable.FRESH:
        # one that does not answer too: lost, its apps go to another machine from their last backup (the plan asks the
        # machine itself, and refuses that while it answers)
        gone = lost(m)
        said = "%s is unreachable: from its last backup" % name if gone else MOVE_DESC
        parts.append(group("Move app", [row("App and destination", "Preview first, then the move",
                                            buttons=[button("Move…", ("move-gone:" if gone else "move:") + name, "flat")])],
                           desc=said, key="move", where="app"))
        targets = (net.get("move_to") or {}).get(name)
        if targets:
            titles = net.get("titles") or {}
            parts.append({"kind": "form", "title": "Move app", "desc": said, "key": "move", "do": "move-plan:" + name, "where": "page",
                          "submit": button("Preview move", "move-plan:" + name),
                          "fields": [{"name": "part", "label": "App", "kind": "choice",
                                      "options": [(x, titles.get(x) or x) for x in m["modules"]]},
                                     {"name": "to", "label": "Destination", "kind": "choice", "options": [(x, x) for x in targets]},
                                     {"name": "gone", "label": "Use last backup", "kind": "check", "value": "1" if gone else "",
                                      "hint": "Only if %s is lost: later changes are gone" % name}]})
    if not m["new"] and m["phase"] not in machtable.FRESH:
        rows = standby_app_rows(m, move=False)          # (Move app is right above)
        for x in ((net.get("standby") or {}).get(name) or []) if m["ok"] else []:
            age = x.get("age")
            # (its setting Warm standby, under LAN: a link, never a switch; taking it away drops the replica: 514)
            rows.append(row("%s standby: %s" % (x["part"], x["ready_on"]),
                            "Switch over moves it there with all its data" if age is None and "age" not in x else
                            "No replica there yet" if age is None else "Its replica is current" if age < 90 else
                            "Its replica is %s old" % short(age),
                            menu=[{"label": "Warm standby settings", "line": "Its setting under LAN",
                                   "do": settings_at(name, "base:LAN")}],
                            buttons=[button("Switch over", "switch:%s:%s" % (x["part"], name), "flat", [
                                "Switch %s over to %s?" % (x["part"], x["ready_on"]), "It stops on %s, %s fetches the last of its "
                                "data and starts it. %s has to answer for that." % (name, x["ready_on"], name), "Switch over"])]))
        if rows:
            parts.append(group("Warm standby", rows, desc="Apps another machine keeps ready", info=STANDBY_DESC, key="standby"))
    parts.append({"kind": "note", "text": "Every machine's backups and the network backup:", "links": [("Backups", "/backups")]})
    return parts


# ---- Recovery ----
# a readiness check's icon, by its answer: ready, a gap, cannot be told from here (Kiwi Server's)
CHECK_ICONS = {True: ("emblem-ok-symbolic", "ok"), False: ("dialog-warning-symbolic", "warn"), None: ("dialog-question-symbolic", "dim")}
# a scenario's step (the report's `app`): what each side does for it, and its button's words
RECOVERY_STEPS = {"snapshots": ("snapshots", "Restore…"), "rebuild": ("rebuild", "Steps…"), "move": ("move-gone", "Move…"),
                  "unlock": ("run:unlock", "Unlock disk"), "copy": ("backup-file", "Backup to file…"),
                  "restore-copy": ("restore", "Restore network…"), "rotate": ("lost", "Rotate…"), "device": ("/devices", "Devices…")}


def no_answer(key, title, error):
    return {"key": key, "title": title, "sub": "", "parts": [{"kind": "status", "icon": "dialog-warning-symbolic",
                                                              "title": "No answer", "desc": error or ""}]}


ROLE_WORDS = {"admin": "an admin", "operator": "an operator", "viewer": "a viewer"}


def refused_place(needs, role=""):
    """What the role of who asks may not do, said in place of the page asked for (may.py: the gate's 403)."""
    return {"key": "refused", "title": "Not allowed", "sub": "", "parts": [
        {"kind": "status", "icon": "dialog-warning-symbolic", "title": "Needs %s" % ROLE_WORDS.get(needs, needs),
         "desc": "Your role is %s." % role if role else "You have no role."}]}


def recovery(rep, error="", now=None):
    """Recovery as Kiwi Server has it (`recovery --porcelain`, recovery.report): the readiness checks with their icon,
    the gaps first, each with what to do; then each scenario to open: what happens by itself, your steps, and a button
    for each step where the side has a way for it."""
    if rep is None:
        return no_answer("recovery", "Recovery plan", error)
    now = now or time.time()
    gaps = sum(1 for c in rep["checks"] if c["ok"] is False)
    rows = []
    for c in rep["checks"]:
        name, level = CHECK_ICONS.get(c["ok"], CHECK_ICONS[None])
        # (what helps as its buttons, recovery's `do`: the UX review of 8 Dec 2026, a gap names no place to walk to)
        rows.append(row(c["title"], c["line"], icon=[name, level, ""], lines=0, info=info_of(c.get("info"), c["fix"] if c["ok"] is not True else ""),
                        buttons=[button(d["label"], d["do"]) for d in c.get("do") or []] if c["ok"] is not True else []))
    desc = ("1 gap, with what to do" if gaps == 1 else "%d gaps, each with what to do" % gaps if gaps else "No gaps found") \
        + (" · checked %s ago" % short(now - rep["looked"]) if rep.get("looked") else "")
    parts = [group("Readiness", rows, desc=desc, link="docs/recovery.md", few=STEP,     # (two or three a machine; the gaps are first)
                   info="Could this network be restored? A triangle is a gap. A question mark is your choice, or cannot be told from here.")]
    cases = []
    for k in rep["cases"]:
        inner = [row("Automatic", k["auto"], info=info_of(k.get("more")), property=True, lines=0)]
        for h in k["how"]:
            kind, _c, host = (h.get("app") or "").partition(":")
            if kind in RECOVERY_STEPS:
                do, label = RECOVERY_STEPS[kind]
                do += (":" + host) if host else ""
            elif (h.get("page") or "").startswith("/") and not h["page"].startswith("//"):
                do, label = h["page"], "Open…"
            else:                       # (a step of the person's own: no way to it from here)
                inner.append(row(h["label"], h.get("line") or "", info=info_of(h.get("info")), lines=0))
                continue
            if do == "restore":         # (a network is restored on a controller, or on a new control node's first page)
                inner.append(row(h["label"], h.get("line") or "", info=info_of(h.get("info")), buttons=[button(label, do)], lines=0, where="app"))
                inner.append(row(h["label"], "In Kiwi Server or on a new control node", info=info_of(h.get("info")), lines=0, where="page"))
            else:
                inner.append(row(h["label"], h.get("line") or "", info=info_of(h.get("info")), buttons=[button(label, do)], lines=0))
        cases.append(row(k["title"], expand=inner, mark=("case", k["id"])))
    parts.append(group("Scenarios", cases, desc="What happens automatically, and what you do", few=STEP))
    if rep.get("ways"):
        parts.append(group("Ways in", [row(w["title"], w["line"], info=w.get("info") or "") for w in rep["ways"]],
                           desc="Each key and password, and what it opens", key="ways"))
    return {"key": "recovery", "title": "Recovery plan", "sub": "", "parts": parts}


def recovery_try(error="", good=False):
    """The Recovery plan's Try…: the recovery key typed in once, and whether it is this network's. Nothing typed comes back."""
    back = {"to": "/recovery", "label": "Recovery plan"}
    if good:
        parts = [{"kind": "status", "icon": "emblem-ok-symbolic", "title": "This is your recovery key", "desc": "Nothing was changed. Put it back in its place."}]
    else:
        parts = ([{"kind": "banner", "title": error, "level": "bad"}] if error else []) + [
            {"kind": "form", "title": "", "do": "recovery-try-go", "key": "try", "submit": button("Try", "recovery-try-go", "suggested"),
             "info": "It is only compared: nothing is opened or changed. After five wrong tries, wait ten minutes.",
             "fields": [{"name": "recovery", "label": "Recovery key", "kind": "password", "required": True, "autocomplete": "off"}]}]
    return {"key": "recovery-try", "title": "Try recovery key", "sub": "", "back": back, "parts": parts}


# ---- Disk unlock: the place. Network unlock (NBDE: Network-bound disk encryption, Clevis and Tang) is the automatic
# method, a machine's At boot says Automatic or Manual (the outside review of 20 Dec 2026) ----
NBDE = "Network unlock (NBDE)"
NBDE_INFO = ("Network-bound disk encryption: Clevis unlocks LUKS at boot via Tang. At boot says when it may without a person.")


def new_address_ask(name, x):
    """The question before an address is allowed (`x`: an ask of bootrelay.dials): [heading, body, verb]."""
    from . import bootrelay
    return ["Allow %s for %s?" % (x["address"], name), " ".join(bootrelay.dial_words(x) + [
        bootrelay.COMPARE, "A stolen machine dials from a new address too. It counts for its unlock tunnel only, 30 minutes at most."]), "Allow once"]


NEW_ADDRESS_OTHER = "Read at its site (a page that shows your IP address) and not listed here. Allowed only if %s dials from there now."


def unlock_reply(text, addresses=False):
    """The live answer to Boot key or New address. Only the complete answer can say there is nothing to do."""
    import json
    from . import bootrelay

    def words(values):
        return isinstance(values, list) and all(isinstance(v, str) and v.strip() for v in values)

    def place(x):
        return isinstance(x["machine"], str) and x["machine"] and bootrelay._an_address(x["address"])

    def until(x):
        return place(x) and type(x["until"]) is int and 0 <= x["until"] < 10**10

    def ask(x):
        return (place(x) and all(words(x[k]) for k in ("masters", "was", "let", "beside", "others"))
                and all(type(x[k]) is bool for k in ("copied", "changes", "here"))
                and all(type(x[k]) is int for k in ("first", "last", "more")) and x["near"] in ("", "same", "range")
                and isinstance(x["site"], list) and all(place(y) for y in x["site"]) and (x["wait"] is None or until(x["wait"])))

    try:
        got = json.loads(text)
        if addresses:
            if (words(got["silent"]) and isinstance(got["asks"], list) and all(ask(x) for x in got["asks"])
                    and isinstance(got["allowed"], list) and all(until(x) and words(x["masters"]) for x in got["allowed"])):
                return got
        elif got == {} or (words([got["address"], got["key"]]) and type(got["port"]) is int and 0 < got["port"] <= 65535
                           and re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", got["fingerprint"])):
            return got
    except (ValueError, KeyError, TypeError):
        pass
    return {"error": "The masters' answer could not be read. Try again." if addresses else "The answer about its boot key could not be read. Try again."}


def new_address_place(name, got, now=None):
    """A machine that waits at boot and dials its masters from an address they do not know (backlog 395): each of its
    addresses beside the one before, what speaks against it, and Allow once; and a field for one that is not listed. `got`:
    `unlock NAME --addresses --porcelain`, or {error}. No dot says that one is fine: whether it is, somebody at its site says."""
    from . import bootrelay
    now, parts, asks = now or time.time(), [], got.get("asks") or []
    if got.get("error"):
        parts.append({"kind": "banner", "title": got["error"], "level": "bad"})
    if any(x["copied"] for x in asks):
        parts.append({"kind": "banner", "title": "Several addresses at once: its disk may have been copied", "level": "bad"})
    if got.get("silent"):
        parts.append({"kind": "banner", "title": "%s could not be asked" % facts.listed(got["silent"]), "level": "warn"})
    for x in asks:
        rows = [row(x["address"], "It dials from here", copy=True), row(", ".join(x["was"]) or "Not known", "Address before"),
                row("%s ago" % short(max(0, now - x["last"])), "Last try, on %s" % ", ".join(x["masters"]))]
        if x["changes"]:
            rows.append(row("Changes its address", "Within its provider's range, as behind a carrier NAT"))
        if x["near"]:
            rows.append(row("Same address as before" if x["near"] == "same" else "Same range as before", "Often the same provider"))
        if x["here"]:
            rows.append(row("On the VPN from here", "Another machine of its site"))      # (from this address, or this LAN)
        if x["beside"]:
            rows.append(row(facts.listed(x["beside"]), "Of its site, dials from here too"))
        if x["let"]:
            rows.append(row("Let in on %s already" % facts.listed(x["let"]), "Allowed, it answers through %s too" % (facts.listed(x["masters"]) or "the others")))
        for y in x["site"]:
            rows.append(row("%s is on the VPN" % y["machine"], "From %s, and stands at the same place" % y["address"], dot="bad", lines=0,
                            info="No other address is allowed then. Is %s elsewhere? Set its site. Both here (carrier NAT)? Unlock over the LAN." % y["machine"],
                            buttons=[button("Site…", "/hosts/%s?tab=settings" % y["machine"])] if y["machine"] != name else []))
        if x["wait"]:
            own = x["wait"]["machine"] == name
            rows.append(row("Allow from %s on" % clock_at(x["wait"]["until"], now), "Its connection from %s may have just ended" % x["wait"]["address"]
                            if own else "%s was on the VPN from %s a moment ago" % (x["wait"]["machine"], x["wait"]["address"]), lines=0))
        elif not x["site"]:
            rows.append(row("Allow once", "Its unlock tunnel only, 30 minutes at most", buttons=[
                button("Allow…", "address-allow:%s:%s" % (x["address"], name), "", new_address_ask(name, x))]))
        parts.append(group("", rows, info=bootrelay.COMPARE))
    more = max([x["more"] for x in asks] or [0])
    if more:
        parts.append(group("", [row("%d more address%s" % (more, "" if more == 1 else "es"), "Only three are listed")]))
    if got.get("allowed"):
        parts.append(group("Allowed", [row(x["address"], "Until %s" % clock_at(x["until"], now)) for x in got["allowed"]]))
    if not asks and not got.get("allowed") and got.get("silent"):
        parts.append({"kind": "status", "icon": "dialog-question-symbolic", "title": "Not known",
                      "desc": "Whether it dials from an unknown address, %s did not say." % facts.listed(got["silent"])})
    if not parts:
        parts.append({"kind": "status", "icon": "emblem-ok-symbolic", "title": "Nothing to allow",
                      "desc": "It dials no master from an unknown address now."})
    if asks:
        parts.append({"kind": "form", "title": "Another address", "do": "address-typed:%s" % name, "key": "address", "where": "page",
                      "info": NEW_ADDRESS_OTHER % name, "submit": button("Allow once", "address-typed:%s" % name),
                      "fields": [{"name": "at", "label": "IP address", "hint": "203.0.113.20", "required": True, "value": "",
                                  "pattern": r"[0-9]{1,3}(\.[0-9]{1,3}){3}"}]})
    return {"key": "new-address", "title": "New address", "sub": name, "back": {"to": "/hosts/%s" % name, "label": name}, "parts": parts}


def boot_key_place(name, seen):
    """A boot system that shows an SSH key not on record (installed anew, or another machine there): its fingerprint,
    and "It is my machine" to put it on record (the research of 13 Dec 2026). A wrong yes sends its disk's key to
    whoever answers there: the question says so."""
    parts = []
    if seen.get("error"):
        parts.append({"kind": "banner", "title": seen["error"], "level": "bad"})
    elif not seen.get("fingerprint"):
        parts.append({"kind": "status", "icon": "emblem-ok-symbolic", "title": "Nothing to accept",
                      "desc": "Its boot system shows no key that is not on record now."})
    else:
        parts.append(group("", [row("Address", "%s, port %s" % (seen["address"], seen["port"])),
                                row(seen["fingerprint"], "The key it shows", copy=True, lines=0),
                                row("It is my machine", "Installed anew by you: its key goes on record",
                                    buttons=[button("Accept…", "boot-key-accept:%s:%s" % (seen["fingerprint"], name), "suggested")])],
                           info="Accept only a machine you installed anew. Unlock disk then sends its disk's key to whoever "
                                "answers there with this key."))
    return {"key": "boot-key", "title": "Boot key", "sub": name, "back": {"to": "/hosts/%s" % name, "label": name},
            "parts": parts}



def server_place(name, server, shown=None):
    """A rented machine at its hosting provider (its ⋮, Server snapshots…): its server snapshots, Take, Go back… per
    snapshot (asked first), its provider's rescue system on and off, off and on there, its root password shown once on asking. `server`:
    control.vps_server; `shown`: the rescue password, the page's after its Show (Kiwi asks the group's `secret`)."""
    parts = []
    if server.get("error"):
        parts.append({"kind": "banner", "title": server["error"], "level": "bad"})
    elif server.get("waiting"):
        parts.append({"kind": "note", "text": "Waiting for the hosting provider."})
    rows = [row("New server snapshot", "A copy of its disk now, while it runs", buttons=[button("Take", "run:vps-snapshot:%s" % name)])]
    for s in server.get("snapshots") or []:
        when = timeline.said_at(s.get("creationTime"))
        rows.append(row(str(s.get("name") or ""), " · ".join(x for x in (when, str(s.get("description") or "")) if x),
                        buttons=[button("Go back…", "vps-revert:%s:%s" % (s.get("name"), name))]))
    at = server.get("provider", providers.DEFAULT)
    if providers.allows(at, "snapshots"):
        parts.append(group("", rows))
    on = bool(server.get("rescue_password"))
    rescue = [row("On" if on else "Off", "It runs its provider's rescue system; its disk is untouched" if on else
                  "Its provider's system instead of its own, for a machine that no longer starts",
                  buttons=[button("Leave" if on else "Start…", "vps-rescue:%s:%s" % ("off" if on else "on", name))])]
    if providers.allows(at, "rescue"):
        parts.append(group("Rescue system", rescue))
    if providers.allows(at, "restart"):
        parts.append(group("", [row("Restart at provider", "Off and on at its hosting provider", buttons=[button("Restart…", "machine:vps-restart:%s" % name)])]))
    if on and providers.allows(at, "rescue"):      # (a group of its own: a group with a secret gives Kiwi only that address)
        parts.append(group("Root password", [row(shown, "Each time in the audit log", copy=True, lines=0, password=True) if shown else
                                             row("Show", "Each time in the audit log", buttons=[button("Show", "rescue:%s" % name)])],
                           secret="/api/hosts/%s/rescue-password" % name))
    return {"key": "server", "confirmed": server.get("confirmed"), "title": server_title(at), "sub": name, "back": {"to": "/hosts/%s" % name, "label": name},
            "parts": parts}


# ---- what is made of a machine's settings: its ⋮, Install media and Inspect (areas.MACHINE_SUBMENUS) ----
def submenu(key):
    """(name, line, {entry: its words}) of one of Kiwi Server's two submenus under a machine's ⋮."""
    _k, name, line, _sec, entries = next(e for e in areas.MACHINE_SUBMENUS if e[0] == key)
    return name, line, dict(entries)


board_image_parts = systems.for_add("board").actions.board_image_parts


def media_ready_row(name, media, again, buttons):
    """The file, the warning about old keys and the actions available before removal."""
    return row(media.get("file") or name, "Outdated: made before its keys were rotated" if media.get("outdated") else
               "%d MB · it holds its secrets" % max(1, (media.get("size") or 0) >> 20),
               icon=["dialog-warning-symbolic", "warn", again] if media.get("outdated") else None,
               buttons=buttons + [button("Remove", "media-drop:%s" % name, "flat")])


# Write card… beside a board's Download (backlog 542): its SD card written in this computer (Kiwi Server) or in a machine of the
# network that has it in a reader (the page, Kiwi Server, Kiwi); card.py says what is offered and why
WRITE_CARD = "Write card…"
CARD_NONE = "No card found"
CARD_NONE_LINE = "Put it into a card reader of a machine."
CARD_ASK_DESC = "%s. Everything on it is erased."
CARD_ASK_INFO = "A drive with something on it, or that is not plainly an SD card, is written only with its name typed."
CARD_INFO = "Read back after the write. A write that is cut off leaves no partition table."


def card_refused(d):
    """Why a drive is not written, as a line says it, and the place it is mounted at for its tooltip (a line names no file)."""
    why = d["refused"]
    return ("Mounted, in use", why) if why.startswith("Mounted at ") else (why, "")


def card_rows(board, on, drives):
    """A source's drives as rows: what each is, and why it is not written; one that may be opens its own place."""
    out = []
    for d in drives:
        what = "%s %s" % (d["size_said"], "SD card" if d["kind"] == "card" else "USB drive")
        parts = d.get("parts") or []
        why, where = card_refused(d) if d["refused"] else ("", "")
        line = why or "%s · %s" % (d["model"], "%d partition%s" % (len(parts), "" if len(parts) == 1 else "s") if parts else "empty")
        out.append(row(what, line[:60], mark=("drive", d["name"]),              # (where it is mounted: the icon's tooltip)
                       icon=["process-stop-symbolic", "dim", where or why] if why else None,
                       go=None if d["refused"] else "card-drive:%s:%s:%s" % (board, on, d["id"])))
    return out


def card_place(board, image, here=False, machines=None):
    """Write card…: where the board's SD card can be written. `image`: {file, total} (its bytes unpacked); `here`: the drives of
    this computer (Kiwi Server's alone: None where lsblk did not answer, False on the page); `machines`: {machine: its drives}
    as they last reported (card.drives, judged). A drive that may be written opens card_drive_place."""
    parts = [{"kind": "note", "text": "%s needs %s on the card." % (image.get("file") or board, card.size_said(image.get("total"))),
              "links": []}]
    if here is not False:
        parts.append(dict(group("This computer", card_rows(board, "", here or []) or [
            row("No card here", "Put it into a card reader of this computer") if here is not None else
            row("Not listed", "lsblk did not answer")]), where="app"))
    listed = sorted(m for m, drives in (machines or {}).items() if drives)
    parts += [group(m, card_rows(board, m, machines[m])) for m in listed]
    if not listed:
        parts.append(dict(group("", [row(CARD_NONE, CARD_NONE_LINE)]), where="page"))
    parts.append({"kind": "note", "text": CARD_INFO, "links": []})
    return {"key": "card", "title": "Write SD card", "sub": board, "back": {"to": "/hosts/%s/install-media" % board, "label": addflow.IMAGE_READY},
            "parts": parts}


def card_drive_place(board, on, d, image):
    """One drive before it is written: what it is and what is on it, then Write (asked first), or for one that is not empty or
    not plainly an SD card its name typed (card.allowed). `on`: the machine whose reader holds it ("": this computer)."""
    what = "SD card" if d["kind"] == "card" else "USB drive"
    where = on or "this computer"
    do = "card:%s:%s:%s:%s" % (board, on, d["seen"], d["id"])
    parts = [group("Drive", [row("Model", d["model"], property=True), row("Size", d["size_said"], property=True),
                             row("Serial", d["serial"] or "None", property=True),
                             row("Name", "%s · %s" % (d["name"], d["id"].rsplit("/", 1)[-1]), property=True, lines=0)]),
             group("On it", [row(a, b) for a, b in card.on_it(d)] or [row("Nothing", "No partitions")])]
    if d["refused"]:
        why = card_refused(d)[0]
        parts.append({"kind": "note", "text": why if why == card.NO_PYTHON else "Not written: %s." % why, "links": []})
    elif d["ask"]:
        parts.append({"kind": "form", "title": "Write", "do": do, "key": "card", "complete": True, "desc": CARD_ASK_DESC % d["ask"],
                      "info": CARD_ASK_INFO,
                      "fields": [{"name": "typed", "label": "Type %s" % d["name"], "required": True, "pattern": re.escape(d["name"])}],
                      "submit": button("Write", do, "destructive")})
    else:
        parts.append(group("", [row("Write %s's image" % board, "Everything on it is erased",
                                    buttons=[button("Write", do, "destructive",
                                                    ask=["Write the SD card?", "%s's image onto the %s %s in %s (%s). Everything on it "
                                                         "is erased." % (board, d["size_said"], what, where, d["model"]), "Write"])])],
                                info=CARD_INFO))
    return {"key": "card", "title": what, "sub": where, "back": {"to": "/hosts/%s/card" % board, "label": "Write SD card"},
            "parts": parts}


def media_place(name, media, *, provider="", disk="", target="", job="", builder="", kernel_build=False):
    """A machine's install media (its ⋮, Install media): made on the control node, kept in its memory, fetched from
    here. `media`: control.media_state ({state: none, building or ready, size, file, outdated}); `disk`, `target`: its
    settings' (without a disk no installer can be made, a board's or a RAM machine's needs none); `job`: the build
    that makes them now; `builder`: a board's (board_image_parts). Kiwi Server makes them on the computer and opens their
    folder instead."""
    title, _line, words = submenu("media")
    system = systems.get(target)
    parts = system.actions.parts(name, media, system=system, provider=provider, disk=disk, job=job, builder=builder,
                                 kernel_build=kernel_build, words=words)
    if media.get("deletion"):
        parts.append({"kind": "note", "text": media["deletion"]})
    return {"key": "media", "title": title, "sub": name, "back": {"to": "/hosts/%s" % name, "label": name},
            "parts": parts + [{"kind": "note", "text": "Kept in the control node's memory: gone after its restart."}]}


INSPECT_VIEWS = ("status", "stack", "script")       # the page's order: how it is now, then what it is made of


def status_text(o):
    """A machine's last answer as `kiwi-server status` prints it: its report, then its problems and notes."""
    head = "== %s (%s)%s" % (o.get("host") or "?", o.get("target") or "?", "" if o.get("ok") else
                             " — waiting for unlock" if o.get("locked") else " — unreachable")
    lines = [head, "   " + str(o.get("output") or "").rstrip().replace("\n", "\n   ")]
    if not o.get("ok") and o.get("story"):
        lines.append("   ! %s" % o["story"])
    lines += ["   ! %s" % p["text"] for p in o.get("problems") or [] if p.get("text")]
    lines += ["   - %s" % n for n in o.get("notes") or [] if n]
    return "\n".join(lines) + "\n"


def inspect_place(name, show, said, now=None):
    """What kiwi-server makes of a machine's settings (its ⋮, Inspect), as Kiwi Server's submenu has it: Full status
    (its last answer as this node knows it, control.full_status), its Compose file and its role script (rendered now,
    every secret as •••• and its setting's name: masking.py). `said`: {status (the row), code (the file), error,
    locked (the secret store is closed: nothing is shown)}."""
    title, _line, words = submenu("inspect")
    show = show if show in INSPECT_VIEWS else "status"
    now = now or time.time()
    parts = [{"kind": "filters", "items": [{"label": words[k], "do": "/hosts/%s/inspect?show=%s" % (name, k), "on": k == show}
                                           for k in INSPECT_VIEWS]}]
    if said.get("locked"):          # (never shown by patterns alone: without the store no secret is known)
        parts.append({"kind": "status", "icon": "changes-prevent-symbolic", "title": "Unlock the page first",
                      "desc": "Its secret store is closed: log in to open it."})
    elif said.get("error"):
        parts.append({"kind": "status", "icon": "dialog-warning-symbolic", "title": "Not rendered", "desc": "Its settings are not complete."})
        parts.append({"kind": "code", "title": "", "code": said["error"]})
    elif show == "status":
        o = said.get("status")
        if not o:
            parts.append({"kind": "status", "icon": "view-refresh-symbolic", "title": "Nothing heard yet",
                          "desc": "Check now asks it.", "buttons": [button("Check now", "check:%s" % name, "suggested")]})
        else:
            parts.append({"kind": "code", "title": words["status"], "code": status_text(o),
                          "desc": "Last look %s ago" % short(now - o["seen"]) if o.get("seen") else ""})
            if o.get("facts"):
                parts.append({"kind": "fold", "title": "Facts", "parts": [{"kind": "code", "title": "", "code": o["facts"]}]})
    else:
        parts.append({"kind": "code", "title": "docker-compose.yml" if show == "stack" else "%s.role.sh" % name,
                      "desc": "Rendered now from its settings", "code": said.get("code") or ""})
        parts.append({"kind": "note", "text": "Each secret shows as •••• and its setting's name."})
    return {"key": "inspect", "title": title, "sub": name, "back": {"to": "/hosts/%s" % name, "label": name}, "parts": parts}


AWAY_INFO = ("Its Tang server at home unlocks it through a master's public port. On demand: only after Unlock disk.")
TANG_PUBLIC_INFO = "A master passes a public port on to it. Only the laptops you choose have a key there, never a machine. Choose a PC on its page."


def away_row(p, title="Away from home"):
    """Away from home of a PC or laptop (away.py), a menu that acts at once: Off, On demand, Automatic, or Automatic for some hours. On its page
    and under the Tang server that is publicly available (`title`: its name there). None while the network has none."""
    from . import away, tangkeys
    a = p.get("away")
    if not a:
        return None
    if a["why"]:
        return row(title, a["why"], lines=0, off=True)
    options = ([("until", "Automatic until %s" % clock_at(a["until"]))] if a["until"] else []) + list(away.VALUES) + [
        (str(h), "Automatic for %d h" % h) for h in tangkeys.HOURS]
    line = "LUKS header full: LUKS password away from home" if a["set"] != "off" and a.get("full") else \
        "From its next contact with the network" if a["set"] != "off" and a.get("bound") is False else \
        "From its next start" if a["set"] != "off" and a.get("start") else \
        "Paused: waits for Unlock disk" if a["set"] == "automatic" and a["acts"] == "on-demand" else \
        "Opens at home too" if a["acts"] == "automatic" and p.get("acts") not in (None, "automatic") else ""
    return row(title, line, lines=0, info=AWAY_INFO if title == "Away from home" else "",
               choice={"value": "until" if a["until"] else a["set"], "options": options, "do": "away:%%s:%s" % p["name"]})


def public_rows(m, s, pcs):
    """Publicly available, inside a Tang server's row: the switch, and while it is on every laptop with its Away from home, and the PCs that
    have one. [] in a network without a PC or laptop."""
    p = s.get("public")
    if not p or not pcs and not p["on"]:
        return []
    if not p["on"] and p["why"]:
        return [row("Publicly available", p["why"], lines=0, off=True, info=TANG_PUBLIC_INFO)]
    mine = [x for x in pcs if (x.get("away") or {}).get("part") == s["ring"] + "-public"]
    chosen = [x["name"] for x in mine if x["away"]["set"] != "off" and not x["away"]["why"]]
    from .unlock import _either
    through = _either(p["masters"], "and")
    r = row("Publicly available", "For laptops away from home, through %s" % through if p["on"] and through else "For laptops away from home", lines=0, info=TANG_PUBLIC_INFO,
            switch={"on": p["on"], "do": "ring:%s:%s" % ("private" if p["on"] else "public", s["ring"]), "tip": "Publicly available",
                    "ask": ["Turn off Publicly available?", "Its public port closes now.%s" % (
                        " %s then need%s the LUKS password away from home." % (_either(chosen, "and"), "" if len(chosen) > 1 else "s") if chosen else ""), "Turn off"] if p["on"] else
                    ["Tang on %s publicly available?" % m["name"], "%s and %s are applied, and VPN connections drop for a moment. Then choose the laptops." % (
                        m["name"], through), "Turn on"]})
    shown = [away_row(x, x["name"]) for x in sorted(mine, key=lambda x: (x["kind"] != "laptop", x["name"])) if x["kind"] == "laptop" or x["away"]["set"] != "off"]
    return [r] + (shown if p["on"] else [])


def tang_rows(machines, pcs=()):
    """The network's Tang servers, one row per machine that runs one, with its switch, the main one (the owner, 20 Dec 2026:
    "just disable the Tang server"): whom it unlocks, and who waits while it is off. One on a disk that is not encrypted says
    so: its Tang keys are readable there. `pcs`: every PC and laptop (unlock.pcs_now), one by its name, several by their number."""
    from .unlock import _either
    rows = []
    for m in machines:
        for s in m.get("serves") or []:
            who = s.get("unlocks") or []
            alone = [n for n in who if n in (s.get("alone") or [])]
            theirs = [p for p in pcs if s["ring"] in [x["ring"] for x in p["rings"]]]
            wait = [p["name"] for p in theirs if sum(1 for x in p["rings"] if x["on"] and x["ring"] != s["ring"]) < p["threshold"]]
            theirs = [p["name"] for p in theirs]
            who, alone = [a + (b if len(b) == 1 else ["%d PCs" % len(b)] if b else []) for a, b in ((who, theirs), (alone, wait))]
            many = len(alone) + len(wait) > 2 or len(alone) > 1
            if not who:
                sub = "Unlocks no machine now"
            elif s["on"]:
                sub = "Unlocks %s" % _either(who, "and")
            else:
                sub = ("Off: %s wait%s for you" % (_either(alone, "and"), "" if many else "s") if alone
                       else "Off: the others unlock %s" % _either(who, "and"))
            r = row(m["name"], sub, lines=0, mark=("tang", s["ring"]),
                    switch={"on": bool(s["on"]), "do": "ring:%s:%s" % ("off" if s["on"] else "on", s["ring"]),
                            "tip": "Tang on %s" % m["name"]})
            if s["on"]:
                r["switch"]["ask"] = ["Turn off Tang on %s?" % m["name"],
                                      "%s then wait%s for Unlock disk after a restart. The machines go on running." % (
                                          capital(_either(alone, "and")), "" if many else "s") if alone
                                      else "No machine waits for it.", "Turn off"]
            if s.get("plain"):
                r["icon"] = ["dialog-warning-symbolic", "warn", "Not encrypted: its Tang keys are readable"]
                r["info"] = "Not encrypted: its Tang keys are readable. Whoever has its disk can unlock what it unlocks."
            elif s.get("rented"):
                r["info"] = "Rented server: its provider reads its disk, and with it these Tang keys."
            if s.get("heard") is False:
                r["sub"] = "Not heard yet: a restart goes by its old list"       # (50 characters; the row is its machine's)
            inside = public_rows(m, s, pcs)
            if inside:
                r["expand"] = inside
            rows.append(r)
    return rows


def self_unlock_rows(m):
    """Self-unlock (selfunlock.py) inside a machine's row of Disk unlock: one row, opening to the two switches the owner knows,
    Self-unlock once and Self-unlock for updates (25 Dec 2026), with the hours and that its TPM is not safe if it is stolen."""
    from . import unlock, unlockset
    s, name = m.get("self_unlock") or {}, m["name"]
    if not s or m["way"] in ("in RAM", "not encrypted"):
        return []
    on = bool(s.get("until") or s.get("stuck"))
    updates = bool(s.get("updates"))
    sw = {"on": updates, "do": unlockset.do("self", "off" if updates else "updates", name), "tip": "Self-unlock for updates"}
    if not updates:
        sw["ask"] = ["Self-unlock for updates on %s?" % name, selfunlock.THEFT, "Turn on"]
    for_updates = row("Self-unlock for updates", "Each time an update reboots it", switch=sw)
    if not s.get("can") and not on:     # (what is on can be turned off, whatever changed meanwhile)
        why = s.get("why") or ""
        # (a line under a title ends without a period: docs/design/look.md; the sentence stays for the command line)
        return [row(unlock.SELF, why.rstrip("."), lines=0, off=True,
                    **({"expand": [for_updates]} if why == selfunlock.WHY_NOT["firmware"] else {}))]
    sub = "Still on: its key slot was not removed" if s.get("stuck") else \
        "On for %s, until %s" % ("its update" if s.get("for") == selfunlock.UPDATE else "the next reboot", clock_at(s["until"])) if on else \
        "By TPM: once, or for updates"
    value = "On" if on else "For updates" if s.get("updates") else "Off"
    once = row("Self-unlock once", "Within %d h" % (s.get("hours") or selfunlock.HOURS), lines=0, info=info_of(selfunlock.INFO),
               switch=dict({"on": on, "do": "run:self-unlock-%s:%s" % ("off" if on else "on", name), "tip": "Self-unlock once"},
                           **({} if on else {"ask": selfunlock.ask(name, s)})))
    return [row(unlock.SELF, sub, value=value, lines=0, info="TPM. Not safe if the machine is stolen.", expand=[once, for_updates])]


def at_boot_row(m):
    """At boot of a machine, with its three values and one line each (unlock.AT_BOOT): a menu, acting at once."""
    from . import unlock
    name, now = m["name"], m.get("at_boot") or "automatic"
    label = next(lab for v, lab, _l in unlock.AT_BOOT if v == now)
    sub = next(ln for v, _lab, ln in unlock.AT_BOOT if v == now)
    if now == "automatic" and m.get("paused"):
        sub = "Paused: after planned restarts"     # (the same words as the pause's row and the machine's line)
    return row("At boot", sub, lines=0, choice={"value": now, "options": [(v, lab) for v, lab, _l in unlock.AT_BOOT],
                                               "do": "at-boot:%%s:%s" % name})


def boot_ssh_can(m):
    """Is Boot SSH a setting of this machine (a system with a boot system of its own: unlock.takes_password)? A row of
    unlock.picture from before has no `target`: then only what it said."""
    return bool(systems.get(m.get("target")).boot.SERVER) and m.get("way") not in ("in RAM", "not encrypted")


def tang_controls(machines, m):
    """Inside its Tang row: each of the network's Tang servers with a switch, Required responses and Reboot on Tang loss, the
    Settings tab's fields (unlockset.py; the owner, 25 Dec 2026: "where do I set it?"). Its own Tang server is no choice."""
    from . import unlockset
    name = m["name"]
    if m.get("way") in ("in RAM", "not encrypted") or "target" not in m:
        return []
    mine = [x["ring"] for x in m.get("rings") or []]
    held = [(s["ring"], x["name"]) for x in machines for s in x.get("serves") or []]
    rows = []
    for ring, by in held:
        if by == name:
            rows.append(row(by, "This machine: it cannot unlock itself", lines=0, off=True))
            continue
        on = ring in mine
        sw = {"on": on, "do": unlockset.do("tang-%s" % ("off" if on else "on"), ring, name), "tip": "Tang on %s" % by}
        if on and len(mine) == 1:
            sw["ask"] = ["No Tang for %s?" % name, "After Apply its disk unlocks only by Unlock disk or its LUKS password."
                         if m.get("over_ssh", True) or m.get("ssh_reason") == "" and boot_ssh_can(m)
                         else "After Apply only its LUKS password at its screen unlocks it.", "Turn off"]
        stopped = on and any(x["ring"] == ring and x.get("on") is False for x in m.get("rings") or [])
        rows.append(row(by, ("Off: %s waits for you" % name if stopped else "Unlocks %s" % name) if on else "Not used", lines=0, switch=sw))
    if not rows:
        return []
    n = int(m.get("threshold") or 1)
    if len(mine) > 1:
        options = [(str(i), "%d of %d" % (i, len(mine)) if 1 < i < len(mine) else "Any one" if i == 1 else
                    "Both" if len(mine) == 2 else "All") for i in range(1, len(mine) + 1)]
        rows.append(row("Required responses", "Any one answer unlocks it" if n == 1 else "No Boot SSH fallback then",
                        lines=0, info="More than one: Boot SSH is no fallback, and a stolen machine needs them all.",
                        choice={"value": str(n), "options": options, "do": unlockset.do("need", "%s", name)}))
    if mine:
        now = int(m.get("leash_min") or 0)
        minutes = sorted(set(unlockset.LEASH) | {now})
        rows.append(row("Reboot on Tang loss", "Stays unlocked when Tang is gone" if not now else "Restarts locked when Tang is gone", lines=0,
                        info="Its Tang servers on its LAN silent this long: it restarts and waits locked. Carried off, it locks.",
                        choice={"value": str(now), "options": [(str(x), "%d min" % x if x else "Off") for x in minutes],
                                "do": unlockset.do("leash", "%s", name)}))
    return rows


def boot_ssh_controls(m, tang, n):
    """Its Boot SSH row's switch, with what stops working said before it goes off, and Allowed networks inside (CoreOS and
    uCore: Dropbear on Debian has no such limit), each network with a switch; any other is typed on its Settings tab."""
    from . import unlockset
    name, on = m["name"], bool(m.get("ssh", m.get("over_ssh", True)))
    sw = {"on": on, "do": unlockset.do("ssh", "off" if on else "on", name), "tip": "Boot SSH"}
    if on:
        sw["ask"] = ["Turn off Boot SSH?", (
            # (a machine whose Tang servers come by tunnel: its openers bring them over Boot SSH, unlock._initramfs_ssh)
            "Its Tang servers reach %s over Boot SSH: it then waits at its screen." % name if m.get("tunnel") else
            "Unlock disk can no longer send %s its LUKS password: it waits for it at its screen." % name if not tang else
            "If Tang is silent, %s can no longer send its LUKS password." % (m.get("refill") or "Unlock disk") if n == 1 else
            "Its LUKS password can no longer be sent over the network.") + " Apply makes it so.", "Turn off"]
    out = {"switch": sw}
    nets = [list(x) for x in m.get("ssh_nets") or []]
    if not on or not nets:
        return out
    picked = [str(x) for x in m.get("ssh_from") or []]
    known = [x[0] for x in nets]
    rows = [row("Allowed networks", "From any address" if not picked else "Only from those on", lines=0,
                go="/hosts/%s?tab=settings&section=%s" % (name, urllib.parse.quote("base:Disk unlock")))]
    for net, word in nets + [[x, "Set in Settings"] for x in picked if x not in known]:
        here = net in picked
        sw = {"on": here, "do": unlockset.do("from-%s" % ("off" if here else "on"), net, name), "tip": "Boot SSH from %s" % net}
        if here and len(picked) == 1:       # (no network left: from any address, said before it is so)
            sw["ask"] = ["Boot SSH from anywhere?", "After Apply its Boot SSH takes connections from any address.", "Turn off"]
        rows.append(row(net, word, lines=0, switch=sw))
    out["expand"] = rows
    return out


def _tang_problem(rings, need):
    """Each entry is (Tang server name, whether someone runs it, whether it lacks a boot address)."""
    for name, served, _gap in rings:
        if not served:
            text = "No machine runs the Tang server %s." % name
            return text if len(text) <= 50 else "A selected Tang server has no host."
    if rings and need > len(rings):
        text = "Tang needs %d replies from only %d %s." % (need, len(rings), "server" if len(rings) == 1 else "servers")
        return text if len(text) <= 50 else "Tang needs more servers than are listed."
    if any(gap for _name, _served, gap in rings):
        return "Tang needs a fixed IP address or unlock.via."
    return ""


def ways_to_unlock(machines, m, waiting=(), pending=False):
    """Inside a machine's row of Disk unlock: At boot, then the ways in the order they are tried, at most four (the owner, 25
    Dec 2026): Tang, Boot SSH, Self-unlock, its LUKS password. Each states how it is set and is where it is set (unlockset.py);
    `pending`: a change waits for Apply."""
    from . import unlock
    out, name = [at_boot_row(m)], m["name"]
    if pending:                 # (what was set here or on its Settings tab waits for Apply, as on its own page)
        # (an apply, not its agent: the agent binds anew only to keys its Tang servers made already, and while they answer for
        # it; Boot SSH, Allowed networks and Reboot on Tang loss come only with an apply: unlock.bind, web.APPLY_ONLY)
        out.insert(0, row("Not applied", "Apply binds its disk anew", lines=0, buttons=[button("Apply", "apply:%s" % name, "suggested")],
                          info="Apply binds it with its LUKS password, makes its key on a new Tang server and sets Boot SSH."))
    who = list(dict.fromkeys("this controller" if x["server"] == "operator" else x["server"] for x in m.get("rings") or [] if x["server"]))
    n = int(m.get("threshold") or 1)
    tang = tang_controls(machines, m)
    problem = _tang_problem([(x.get("ring"), x["server"], x.get("no_address")) for x in m.get("rings") or []], n)
    if who:
        off = [x["server"] for x in m["rings"] if x.get("on") is False]
        text = "%s, %s needed" % (unlock._either(who, "and" if n > 1 else "or"), "both" if n > 1 and len(who) == 2 else
                                  "all" if n >= len(who) > 1 else n)
        out.append(row(unlock.TANG, problem or (text if not off else "%s: off" % unlock._either(off, "and")), lines=0,
                       info=info_of(m.get("more")), **({"expand": tang} if tang else {})))
    elif tang or problem:
        out.append(row(unlock.TANG, problem or "None: pick a Tang server", lines=0, **({"expand": tang} if tang else {})))
    on = m.get("ssh", m.get("over_ssh", True))
    if on or boot_ssh_can(m):
        if not on and m.get("ssh_reason") == "" and m.get("rings"):
            sub = "Off: Tang unlocks it"
        elif not on:
            sub = "Off: no LUKS password if Tang is silent" if who else "Off: its LUKS password only at its screen"
        elif who and n > 1:
            sub = "Not used: %s Tang servers are required" % ("both" if len(who) == 2 else "all" if n >= len(who) else "%d of %d" % (n, len(who)))
        elif m.get("by_control"):
            sub = "If Tang is silent: LUKS password from %s" % m["refill"] if who else "%s sends its LUKS password at boot" % m["refill"]
        elif who:
            sub = "If Tang is silent: LUKS password by Unlock disk"
        else:
            sub = "Unlock disk sends the LUKS password"
        if name in waiting and on:
            sub = "It waits now: Unlock disk sends its LUKS password"
        if m.get("internet") and name not in waiting and on:
            sub = "%s sends it over the Internet" % m["refill"]
        r = row(unlock.SSH, sub, lines=0, info="Only to its Boot SSH host key on record. Tang servers would keep the LUKS password off the Internet."
                if m.get("internet") else BOOT_SSH_HELP)
        if boot_ssh_can(m):
            r.update(boot_ssh_controls(m, bool(who), n))
        out.append(r)
    out += self_unlock_rows(m)
    out.append(row(unlock.PASSWORD, "Always works at its screen", lines=0,
                   **({"buttons": [button("Show…", "luks:%s" % name, "flat")]} if m.get("luks_kept") else {})))
    return out


def _either_and(names):
    from .unlock import _either
    return _either(names, "and")


UNLOCK_GROUP_INFO = "Its computers are Automatic until the time is over. Their own setting stays On demand."


def unlock_group_until(g):
    """"Automatic until 17:12", "Automatic" (until somebody stops it), or "": no time runs."""
    if g.get("until") is None:
        return ""
    return "Automatic until %s" % clock_at(g["until"]) if g["until"] else "Automatic"


def unlock_group_line(g):
    """The line of a VPN group's row, the same on the command line: its computers, how they unlock, and who started its time. 50
    characters: a long name is cut."""
    from . import unlock
    many = [(sum(1 for m in g["members"] if m["kind"] == k), k) for k in ("PC", "laptop")]
    line = " · ".join(x for x in (", ".join(util.count(n, k) for n, k in many if n), unlock_group_until(g) or unlock.group_acts(g)) if x)
    if g.get("until") is None or not g.get("by"):
        return line
    left = 50 - len(line) - 3
    return line + " · " + (g["by"] if len(g["by"]) <= left else g["by"][:max(1, left - 1)] + "…")


def unlock_pc_line(p):
    """The line of a PC or laptop on Disk unlock (unlock.pcs_now), the same on the command line; 50 characters."""
    until = unlock_group_until(p)
    return (" · ".join(x for x in (until, p["line"]) if x))[:50]


def unlock_pc(p):
    """A PC or laptop on Disk unlock: how it unlocks at boot, in a machine's words, with Unlock disk where a person has to press it."""
    r = row(p["name"], unlock_pc_line(p), lines=0, mark=("desktop", p["name"]), go="/desktops/%s" % p["name"],
            pills=[(p["chip"], "acc" if p["chip"] == "Tang" else "dim")] if p["chip"] else [])
    if p["waits"]:
        from . import unlock
        r["pills"] = r["pills"] + [(unlock.WAITING, "warn")]
    ssh_only = not p.get("rings") and p.get("boot_ssh") in ("installed", "on")
    if p["waits"] or p["can"] and (ssh_only or p["until"] is None and p["acts"] == "on-demand"):
        r["buttons"] = [button("Unlock disk", "run:unlock:%s" % p["name"], "suggested" if p["waits"] else "flat")]
    return r


def unlock_group(g):
    """A VPN group on Disk unlock (backlog 460; unlock.groups_now): its PCs and laptops unlock by themselves for some hours, or until
    Stop. Inside, each by name and one chip."""
    inside = [row(m["name"], "", lines=0, pills=[(m["chip"], "acc" if m["chip"] == "Tang" else "dim")]) for m in g["members"]]
    more = dict(lines=0, expand=inside, mark=("group", g["name"]))
    if g.get("until") is not None:
        return row(g["name"], unlock_group_line(g), buttons=[button("Stop", "unlock-group:off:%s" % g["name"], "flat")], **more)
    menu = [{"label": label, "do": "unlock-group:%d:%s" % (h, g["name"])} for h, label in
            ((1, "1 hour"), (4, "4 hours"), (24, "24 hours"), (0, "Until I switch it off"))] if g.get("can") else []
    if any(m["acts"] not in ("", "on-demand") for m in g["members"]):       # (else there is nothing its hours would change)
        menu.append({"label": "On demand", "do": "at-boot-group:on-demand:%s" % g["name"]})
    return row(g["name"], unlock_group_line(g), menu=menu,
               buttons=[button("Automatic for 8 h", "unlock-group:8:%s" % g["name"])] if g.get("can") else [], **more)


def nbde(machines, said, error="", waiting=(), pending=(), groups=(), pcs=()):
    """Disk unlock as page and apps have it (`unlock --porcelain`, unlock.picture; docs/design/unlock.md): on top the machines
    that wait now with Unlock disk (Unlock all for several), else what a restart does; Pause automatic unlock; each machine
    with its line and chip (unlock.by) and every way inside it; the Tang servers with their switches; Rotate keys.
    `waiting`: {machine: when it restarted, or 0} (or a list of names), the machines that wait for unlock now; `pending`: the
    machines whose settings wait for Apply (the machine model's `pending`); `pcs`: every PC and laptop (unlock.pcs_now)."""
    if machines is None:
        return no_answer("unlock", "Disk unlock", error)
    if not machines and not pcs:
        return {"key": "unlock", "title": "Disk unlock", "sub": "", "parts": [{
            "kind": "status", "icon": "changes-prevent-symbolic", "title": "No machines yet",
            "desc": "How each machine's disk is unlocked at boot shows here."}]}
    from . import unlock
    waiting = waiting if isinstance(waiting, dict) else {n: 0 for n in waiting or ()}
    byname = {m["name"]: m for m in machines}
    waits = [n for n in sorted(waiting) if n in byname]
    top = []
    for n in waits:
        top.append(row("%s waits for unlock" % n, waiting_line(byname[n], waiting.get(n) or 0), lines=0,
                       mark=("machine", n), buttons=[button("Unlock disk", "run:unlock:%s" % n, "suggested")]))
    if len(waits) > 1:
        top.insert(0, row("%d machines wait for unlock" % len(waits), "In the order they need each other", lines=0,
                          buttons=[button("Unlock all", "unlock-all:%s" % ",".join(unlock_order_hint(machines, waits)), "suggested")]))
    top += [row("%s waits for unlock" % p["name"], "Away from home" if p.get("waits_away") else p["line"], lines=0, mark=("desktop", p["name"]),
                buttons=[button("Unlock disk", "run:unlock:%s" % p["name"], "suggested")]) for p in pcs if p["waits"]]
    if not top:
        words, then = unlock.restart_words(machines)
        state = (said or ("ok",))[0]
        top.append(row("After a restart", words, lines=0, info=info_of(then),
                       icon=["dialog-warning-symbolic", "warn", ""] if state in ("bad", "warn") else None))
    paused = any(m.get("paused") for m in machines)
    top.append(row("Pause automatic unlock", "Planned restarts only" if paused else "", lines=0,
                   info="For when you are away: no machine's setting changes. Unlock disk still works.",
                   switch={"on": paused, "do": "unlock-pause:%s" % ("off" if paused else "on"), "tip": "Pause automatic unlock"}))
    parts = [group("", top)]
    could = {m["name"]: m["could"] for m in machines if m.get("could")}
    if could:
        from .unlock import _either
        listed = lambda names: _either(names, "and")        # noqa: E731
        #               the Tang servers at home, as a new network has them from its start (rings.plan)
        parts[0]["rows"].append(row(
            "Tang", "%s can unlock %s" % (listed(sorted({b for by in could.values() for b in by})), listed(could)),
            lines=0, buttons=[button("Set up", "run:nbde-tang:", "suggested")],
            info="A Tang server runs on each of them, and the disks are bound to it once it answers. Their LUKS passwords stay."))
    if groups:
        parts.append(group("VPN groups", [unlock_group(g) for g in groups], info=UNLOCK_GROUP_INFO))
    rows, none = [], []
    for m in machines:
        if m.get("new"):            # (what its disk will do is seen once it is installed)
            rows.append(row(m["name"], m["line"], lines=0, mark=("machine", m["name"]), go="/hosts/%s" % m["name"]))
            continue
        if not m.get("chip"):
            none.append("%s (%s)" % (m["name"], m["line"][0].lower() + m["line"][1:]))
            continue
        r = row(m["name"], m["line"], lines=0, mark=("machine", m["name"]), info=info_of(m.get("more")),
                expand=ways_to_unlock(machines, m, waiting, m["name"] in pending), pills=[(m["chip"], "acc")],
                icon=["dialog-warning-symbolic", "warn", "After a restart it waits for a machine that is not up"] if m.get("attention") else None)
        if m["name"] in pending:
            r["pills"] = r["pills"] + [("Not applied", "warn")]
        if m["name"] in waiting:            # (it waits now: its one next step, as its banner says)
            r["pills"] = r["pills"] + [(unlock.WAITING, "warn")]
            r["buttons"] = [button("Unlock disk", "run:unlock:%s" % m["name"], "suggested")]
        elif m.get("at_boot") == "on-demand":
            r["buttons"] = [button("Unlock disk", "run:unlock:%s" % m["name"], "flat")]
        if (m.get("self_unlock") or {}).get("until"):
            r["tag"] = "Self-unlock until %s" % clock_at(m["self_unlock"]["until"])
        rows.append(r)
    if rows:
        parts.append(group("Machines", rows, info=NBDE_INFO, link="docs/design/unlock.md"))
    if pcs:
        parts.append(group("PCs and laptops", [unlock_pc(p) for p in pcs]))
    if none:
        # (a machine in RAM: who sets it up again, as the summary says it; nothing does: said, and a warning)
        by = {}
        for n, who in unlock.in_ram(machines):
            by.setdefault(who, []).append(n)
        alone = by.pop("", [])
        parts.append(dict({"kind": "note", "text": "Nothing to unlock: %s." % ", ".join(none) + "".join(
            " %s sets %s up again." % (who, _either_and(ns)) for who, ns in by.items()) + (
            " Nothing sets %s up again." % _either_and(alone) if alone else "")}, **({"warn": True} if alone else {})))
    tangs = tang_rows(machines, pcs)
    if tangs:
        parts.append(group("Tang servers", tangs, info="Off: it answers nobody. Who it unlocks waits for Unlock disk."))
    parts.append({"kind": "note", "text": "Machine stolen? Rotate the Tang keys.", "links": [("Rotate keys", "lost")]})
    return {"key": "unlock", "title": "Disk unlock", "sub": "", "parts": parts}


def unlock_order_hint(machines, names):
    """The waiting machines in the order they need each other, from the rows: one whose Tang server runs on another waiting
    one comes after it (cli.unlock_order works it out again from the fleet)."""
    runs = {s["ring"]: m["name"] for m in machines for s in m.get("serves") or []}
    need = {m["name"]: {runs.get(x["ring"]) for x in m.get("rings") or []} for m in machines}
    left, out = list(names), []
    while left:
        pick = next((n for n in left if not (need.get(n, set()) & set(left)) - {n}), left[0])
        out.append(pick)
        left.remove(pick)
    return out


# ---- Devices ----
DEVICE_COLS = (("name", "DEVICE", ""), ("group", "GROUPS", "Its VPN groups: what it may reach (Access rules)"),
               ("address", "VPN ADDRESS", ""), ("traffic", "TRAFFIC", "VPN traffic"), ("menu", "", ""))
DESKTOP_COLS = (("name", "DESKTOP", ""), ("state", "STATE", ""), ("box", "VM HOST", ""), ("os", "OPERATING SYSTEM", ""),
                ("vpn", "VPN", ""), ("disk", "DISK", ""), ("updates", "OS UPDATES", ""), ("menu", "", ""))
DEVICES_INFO = ("WireGuard peers. Remove revokes a peer at once.")
DESKTOP_REMOVE = ("The network refuses its reports and takes it off the VPN. Network logins and admin rights stay on the desktop. "
                  "To remove them, cancel and choose Unenrol in Kiwi Agent on the desktop first.")
DESKTOPS_INFO = ("Enrolled via Kiwi Agent: CA, VPN, updates; reports every minute.")
DESKTOP_STATES = {"on": ("Reporting", "ok"), "away": ("Away", "dim"), "never": ("Not enrolled", "dim")}


def cell(text, pill=None, tip="", mono=False, dim=False):
    """A table's cell: words, or a pill of a level; its tooltip."""
    empty = text in (None, "")
    return {"text": "–" if empty else str(text), "pill": pill, "tip": tip, "mono": mono and not empty, "dim": dim or empty}


VPN_GROUP_INFO = "Several add up; what one of them blocks stays blocked. Without a group it reaches nothing. Its VPN address stays."
NO_GROUP = {"nothing": "No group: nothing", "everything": "No group: everything", "unknown": "Config not readable", "": ""}


def groups_words(d):
    """A device's VPN groups in a cell or a line; without one, what it reaches (machtable.device_rows)."""
    return ", ".join(machtable.device_groups(d or {})) or NO_GROUP.get((d or {}).get("reaches") or "", "")


def groups_wait(d):
    """What waits for an Apply at a device: its groups were changed, and these machines keep the rules from before. "" for nothing."""
    w = (d or {}).get("waits")
    if not w:
        return ""
    lines = []
    if w.get("less"):
        old = ", ".join(w["less"])
        lines.append("It still reaches everything." if old == "everything" else "It still has the access of %s." % old)
    if w.get("previous"):
        lines.append("Some machines still use the old rules for %s." % ", ".join(w["previous"]))
    if w.get("still"):
        lines.append("It may still reach %s." % w["still"])
    if w.get("blocked"):
        lines.append("The old rules still block %s." % w["blocked"])
    return " ".join(lines) or "The new groups take effect after Apply."


def vpn_group_form(name, d, choices, exits=None):
    """The VPN groups of a device or a desktop with a place on the VPN (control.set_device_groups, `device groups`): a tick for
    each, all that are ticked count. `d`: its row (machtable.device_rows); `choices`: addone.groups ([{name, says}]), the
    phones' one-time group never among them; `exits`: {group: where its Internet leaves}: with two ticked that name different ones, which
    counts. None without a group to choose."""
    from . import access
    groups = [c for c in choices or [] if c["name"] != access.JOIN_GROUP]
    if not groups:
        return None
    mine = machtable.device_groups(d or {})
    fields = [{"name": "in:" + c["name"], "label": c["name"], "kind": "check", "value": "1" if c["name"] in mine else "", "hint": c.get("says") or ""}
              for c in groups]
    ways = [g for g in mine if (exits or {}).get(g)]
    if len({exits[g] for g in ways}) > 1:
        fields.append({"name": "exit", "label": "Exit through", "kind": "choice", "value": ways[0],
                       "options": [(g, "%s (%s)" % (exits[g], g)) for g in ways]})
    # (from before, in no group: Save takes away what it reaches now, ticked or not)
    ask = ["Save the VPN groups of %s?" % name, "It reaches everything now. After Save it reaches what its groups give, without a group nothing.",
           "Save"] if (d or {}).get("reaches") == "everything" else None
    return {"kind": "form", "title": "VPN groups", "key": "vpn-group", "do": "vpn-group:" + name, "info": VPN_GROUP_INFO,
            "fields": fields, "submit": button("Save", "vpn-group:" + name, "suggested", ask=ask)}


def vpn_groups_typed(typed, d):
    """The form's fields as sent, back into the device's groups: the ones it has keep their place, the new ones come after them, and the
    one whose exit was chosen comes first."""
    want = {k[3:] for k, v in typed.items() if k.startswith("in:") and v}
    out = [g for g in machtable.device_groups(d or {}) if g in want]
    out += sorted(want - set(out))
    first = str(typed.get("exit") or "")
    return sorted(out, key=lambda g: g != first) if first in out else out


def vpn_group_waits(d):
    """A group of the place with what waits for an Apply, and the button for it; [] when nothing does."""
    if not (d or {}).get("waits"):
        return []
    todo = d["waits"]["machines"]
    go = [button("Apply" if len(todo) == 1 else "Apply %s" % m, "apply:" + m, "suggested") for m in todo] if len(todo) < 4 \
        else [button("Update network", "update-all", "suggested")]
    return [group("", [row("Waits for Apply", "%s Apply on %s." % (groups_wait(d), ", ".join(todo)),
                           dot="warn", lines=0, buttons=go)], key="groups-wait")]


def vpn_group_place(name, d, choices, exits=None):
    """A device's VPN groups, a page of its own (its ⋮ in the Devices table: VPN groups…; docs/design/look.md, a form is a
    page): its VPN address and groups now, what waits for an Apply, the groups."""
    form = vpn_group_form(name, d, choices, exits)
    d = d or {}
    rows = [row("After Apply" if d.get("waits") else "Now", " · ".join(x for x in (d.get("address"), groups_words(d) or "no group") if x), property=True, lines=0)]
    if d.get("exit_from"):
        rows.append(row("Exit", "%s, by the group %s" % (exits.get(d["exit_from"]) if exits else d.get("internet") or "", d["exit_from"]),
                        property=True, info="Its groups name different exits: the first one counts."))
    return {"key": "vpn-group", "title": name, "sub": "VPN groups", "back": {"to": "/devices", "label": "Devices"},
            "parts": [group("", rows)] + vpn_group_waits(d) + ([form] if form else [
                {"kind": "status", "icon": "network-vpn-symbolic", "title": "No VPN groups",
                 "desc": "Access rules makes them.", "buttons": [button("Access rules", "/access", "suggested")]}])}


def device_person_menu(d):
    """Person… under a device's or a desktop's ⋮."""
    return [] if d["name"].endswith("-join") or "person" not in d else [
        {"label": "Person…", "line": "Whose it is: %s" % d["person"] if d.get("person") else "Say whose it is", "do": "device-person:%s" % d["name"]}]


def device_row(d, groups=False):
    """A device's row of the Devices table (machtable.device_rows): its group, its VPN address and the masters it is on, its traffic;
    under ⋮ its QR code again, the other traffic, its VPN group (`groups`: the network has VPN groups), and Remove."""
    from . import addone
    places = d.get("places") or []
    address = ", ".join("%s %s" % (a or "–", " ".join(on)) for a, on in machtable.places_by(places)) if places else d.get("address")
    change = "full" if d.get("split") else "split"
    again = "" if d.get("own_key") else " It needs its new QR code or WireGuard config afterwards."
    said = groups_words(d) or d.get("group")
    if d.get("waits"):
        said = "%s · %s" % (said, groups_wait(d))
    return {"name": d["name"], "sub": "Waits for Apply" if d.get("waits") else d.get("person") or "", "tags": [], "go": None, "mark": ("device", d["name"]),
            "cells": {"group": cell(said, tip=groups_wait(d), dim=not machtable.device_groups(d)), "address": cell(address, mono=True),
                      "traffic": cell(("Split tunnel" if d.get("split") else "Full tunnel")
                                      + (" · exit %s" % d["internet"] if d.get("internet") else ""),
                                      tip=("Exit through %s: " % d["internet"] + ("by its group %s" % d["exit_from"] if d.get("exit_from")
                                                                                   else "the first master in its WireGuard config"))
                                      if d.get("internet") else "")},
            "menu": [{"label": "Show QR code", "line": "Its WireGuard config again, to scan or save", "do": "device-qr:%s" % d["name"]}]
            + device_person_menu(d) + [
                     {"label": "%s tunnel…" % change.capitalize(),
                      "line": "Everything, the Internet too, goes through the VPN" if change == "full" else "Only the network goes through the VPN",
                      "do": "device-tunnel:%s" % d["name"],
                      "ask": ["VPN traffic of %s: %s tunnel?" % (d["name"], change.capitalize()),
                              ("Everything, the Internet too, goes through the VPN." if change == "full"
                               else "Only the network goes through the VPN; its own Internet stays as it is."
                               + (" " + addone.TUNNEL_LOCK if d.get("own_key") else "")) + again, "Change"]}]
            # (its exit, two masters in use, is its VPN group's: Exit through in Access rules, at that group; 514)
            + ([{"label": "Exit through…", "line": "Set for its group under Access rules", "do": "/access#who-%s" % (d.get("exit_from") or machtable.device_groups(d)[0])}]
               if d.get("internet") and machtable.device_groups(d) else [])
            + ([{"label": "VPN groups…", "line": "Access rights; its VPN address stays", "do": "device-group:%s" % d["name"]}]
               if groups and not d["name"].endswith("-join") else [])
            + ([{"label": "Lock tunnel" if d["tunnel_choice"] else "Allow tunnel change",
                 "line": "Only an admin changes it then" if d["tunnel_choice"] else "The person may choose full or split then",
                 "do": "device-choice:%s:%s" % ("off" if d["tunnel_choice"] else "on", d["name"])}] if d.get("tunnel_choice") is not None else [])
            + [{"label": "Remove…", "line": "Off the VPN: its connection stops at once", "do": "device-remove:%s" % d["name"], "apart": True,
                "ask": ["Take %s off the VPN?" % d["name"], "Its connection stops working at once.", "Remove"]}]}


UNLOCK_PC = "Its Tang servers answer for a few minutes"


def desktop_row(d, masters=(), now=None):
    """A desktop's row from Kiwi Agent's reports (`client list --porcelain`): {name, kind, report, why}; under ⋮ what to do."""
    from . import machtable
    now = now or time.time()
    rep, kind = d.get("report"), d.get("kind") or ""
    f = (rep or {}).get("facts") or {}
    host = f.get("hostname") if f.get("hostname") and f.get("hostname") != d["name"] else ""
    if rep is None:
        state = cell(d.get("why") or "asking the control node…", dim=True)
    else:
        words, level = DESKTOP_STATES.get(rep.get("state"), (rep.get("state") or "?", "dim"))
        state = cell(words, pill=level, tip="Last report %s ago" % duration(now - rep["seen"]) if rep.get("seen") else "")
        from . import clientagent
        clock, ks = clientagent.clock_words(rep), clientagent.killswitch_words(rep)
        enrol = clientagent.enrol_words(rep)
        if enrol:
            state = cell(enrol[0], pill=enrol[1], tip=enrol[2])
        elif clock:
            state = cell(clock[0], pill=clock[1], tip="Set its date and time to automatic" + (
                ": its reports are refused while its clock is off." if rep.get("clock_off") else "."))
        elif ks:        # (its kill switch: missing on a managed desktop, a file it refused, too old)
            state = cell(ks[0], pill=ks[1], tip=ks[2])
        if rep.get("waits"):
            state = cell(machtable.DESKTOP_WORDS["unlock"], pill="warn", tip="Its Tang servers do not answer for it")
    exit_ = machtable.desk_exit(f, masters)
    vpn = ", ".join(v.get("link") or "?" for v in f.get("vpn") or [])
    if f.get("crypt"):
        disk = cell("encrypted, network unlock" if f.get("clevis") else "encrypted")
    elif f.get("crypt") == 0:
        disk = cell("not encrypted", pill="bad")
    else:
        disk = cell("")
    u = f.get("updates")
    cells = {"state": state, "box": cell(rep.get("box_of") if rep and rep.get("box_of") else "bare metal" if f.get("box") else ""),
             "os": cell(f.get("os"), tip="profile %s: the network's CA, its VPN" % f["profile"][:7] if f.get("profile") else ""),
             "vpn": cell((vpn or ("none" if rep else "")) + (" · exit %s" % exit_ if exit_ else ""), dim=not vpn), "disk": disk,
             "updates": cell("" if not u else "one staged, applied at the next reboot" if u == "staged"
                             else "none waiting" if u in ("none-staged", "0") else "%s waiting" % u)}
    agent = str(f.get("agent") or "0")
    menu = ([{"label": "Update OS", "line": "Its OS update, now: rpm-ostree or apt", "do": "desk-order:update:%s" % d["name"]},
             {"label": "Apply profile", "line": "Reapply CA and VPN",
              "do": "desk-order:profile:%s" % d["name"]}] if agent.isdigit() and int(agent) >= 2 else [])     # (an older agent takes no orders)
    again = desk_restart(d["name"], f, kind == "managed")
    if again:
        menu.insert(1, {"label": "Restart", "line": again["line"], "do": "desk-order:restart:%s" % d["name"], "ask": again["ask"]})
    enforce = desk_enforce(d["name"], f, kind == "managed")
    if enforce:
        menu.insert(0, {"label": "Enforce again", "line": enforce["line"], "do": "desk-order:enforce:%s" % d["name"], "ask": enforce["ask"]})
    if (rep or {}).get("waits"):
        menu.insert(0, {"label": "Unlock disk", "line": UNLOCK_PC, "do": "run:unlock:%s" % d["name"]})
    menu += device_person_menu(d) + [{"label": "Enrolment code…", "line": "A new one-time code for Kiwi Agent on it", "do": "desk-code:%s" % d["name"]},
             {"label": "Remove…", "line": "Its reports are refused, and it goes off the VPN", "do": "desk-remove:%s" % d["name"], "apart": True,
              "ask": ["Remove %s?" % d["name"], DESKTOP_REMOVE, "Remove"]}]
    return {"name": d["name"], "sub": " · ".join(x for x in ("managed desktop" if kind == "managed" else "", d.get("person") or "", host) if x), "tags": [],
            "go": "/desktops/%s" % d["name"], "mark": ("desktop", d["name"]), "cells": cells, "menu": menu}


def devices(net, q="", now=None):
    """Devices as Kiwi Server has them, in tables: Add smartphone or PC, the devices on the VPN (group, VPN address,
    traffic; under ⋮ the QR code again and a way off the VPN; a filter and a count per group when there are many, a fold
    per site when they connect to masters at several sites), the desktops with Kiwi Agent (how each reports, under ⋮ what
    to do), and on a controller Connect this controller. `net["devices"]`: machtable.device_rows; `net["desktops_seen"]`:
    [{name, kind, report, why}]."""
    from . import machtable
    now = now or time.time()
    machines = (net.get("info") or {}).get("hosts") or []
    alone = bool(machines) and not any(h.get("role") == "master" for h in machines)     # (no VPN: docs/design/no-master.md)
    t = machtable.device_table(net.get("devices") or [], q)
    words = t["q"].lower().split()

    def filtered(text):
        return "/devices" + ("?q=" + urllib.parse.quote_plus(text) if text else "")
    counts = []
    if len(t["groups"]) > 1:
        counts = [{"label": "%d device%s" % (t["all"], "" if t["all"] == 1 else "s"), "level": "plain", "on": not t["q"],
                   "go": "/devices", "tip": "Show all"}]
        counts += [{"label": "%d %s" % (g["n"], g["group"]), "level": "plain", "on": "group:" + g["group"].lower() in words,
                    "go": filtered(machtable.toggled(t["q"], "group", g["group"])), "tip": "Show only this group"} for g in t["groups"]]
    by_site = len(t["site_names"]) > 1
    groups = [{"title": (g["site"] or "Master not known") if by_site else "", "slug": g["slug"], "n": len(g["devices"]),
               "rows": [device_row(d, bool((net.get("info") or {}).get("groups"))) for d in g["devices"]]}
              for g in (t["sites"] if by_site else [{"site": "", "slug": "", "devices": t["devices"]}])]
    if net.get("locked"):
        empty, groups = "The secret store is closed: open it and the devices show.", []
    elif not t["all"] and alone:
        empty, groups = "No VPN without a master. %s makes a phone a controller." % areas.add_label("device"), []
    elif not t["all"]:
        empty, groups = "No device yet: %s puts a phone or a PC on the VPN." % areas.add_label("device"), []
    elif not t["shown"]:
        empty, groups = "No device matches.", []
    else:
        empty = ""
    table = {"kind": "table", "title": "On your VPN", "info": DEVICES_INFO, "counts": counts, "groups": groups, "empty": empty,
             "cols": DEVICE_COLS, "hide": {"medium": (), "narrow": ("group",)}, "mark": "devices",
             "widths": ("minmax(120px,1fr)", "110px", "minmax(0,230px)", "150px", "34px"),
             "filter": {"q": t["q"], "go": "/devices", "label": "Filter the devices",
                        "placeholder": "Filter: a piece of a name, a VPN address, group:NAME, site:NAME"}
             if t["all"] > 8 or t["q"] else None,
             "buttons": [button(areas.add_label("device"), "add:device", "suggested")], "menu": [], "bar": None}
    parts = [{"kind": "slot", "name": "said", "where": "page"}, table]
    if t["filtered"] and t["shown"]:
        parts.append({"kind": "note", "text": "%d of %d shown." % (t["shown"], t["all"])})
    masters = machtable.masters_in_use(net.get("info") or {})
    drows = [desktop_row(d, masters, now) for d in net.get("desktops_seen") or []]
    parts.append({"kind": "table", "title": "Desktops", "info": DESKTOPS_INFO, "link": "docs/machines-reference.md#peoples-computers",
                  "counts": [], "filter": None, "menu": [], "bar": None, "mark": "desktops",
                  "buttons": [button(areas.add_label("desktop"), "add:desktop", "flat", icon="list-add-symbolic")],
                  "cols": DESKTOP_COLS, "hide": {"medium": ("box", "updates"), "narrow": ("box", "updates", "os", "vpn", "disk")},
                  "widths": ("minmax(130px,1fr)", "110px", "minmax(0,100px)", "minmax(0,180px)", "minmax(0,110px)", "110px",
                             "minmax(0,130px)", "34px"),
                  "groups": [{"title": "", "slug": "", "n": len(drows), "rows": drows}] if drows else [],
                  "empty": "" if drows else "No desktop yet: Add desktop… enrols one with Kiwi Agent."})
    # the network's CA, for a phone or PC that has only the VPN (plain WireGuard): its sites' certificates check out
    # (the research of 13 Dec 2026: offered only while a CA rotation ran)
    parts.append(group("", [go_row("Use this network", "QR code for a person who only uses its services", "Show…", "/devices/use", "flat")]))
    parts.append(group("", [row("CA certificate", "For devices without a Kiwi app" if alone else "For a device with only the VPN",
                                buttons=[button("Download", "/api/client/ca?download=1", "flat")])]))
    parts.append(group("This controller", [go_row("Connect this controller", "Split tunnel: network only",
                                                  "Connect…", "connect")], where="app"))
    return {"key": "devices", "title": "Devices", "sub": "", "parts": parts}


# ---- a desktop ----
DESK_TABS = (("overview", "Overview", "computer-symbolic"), ("settings", "Settings", "emblem-system-symbolic"),
             ("history", "Jobs", "document-open-recent-symbolic"))
TUNNEL_WORDS = {"full": "Full tunnel", "split": "Split tunnel", "off": "Off"}
# (the classic drawings of the page and of Kiwi Server say the same)
TUNNEL_INFO = ("Full tunnel: its Internet leaves through a master. On the LAN of a gateway node the gateway carries it, with that "
               "site's address.")
TUNNEL_CHOICE_INFO = "Full or split tunnel, and Auto-connect. Allowed again later, the desktop returns to what the person had chosen last."
TUNNEL_OWN_INFO = "Full or split is only the default its config was made with. Its person sets the tunnel on the desktop."
ORDER_WORDS = {"update": "OS update", "profile": "Apply profile", "restart": "Restart", "enforce": "Enforce again"}


def desk_restart(name, facts, managed):
    """A managed desktop's Restart, or None where its machine agent does not take one: {line, ask}. Whoever is logged in
    is told on the screen and has five minutes (clientagent.py)."""
    from . import clientagent
    agent = str((facts or {}).get("agent") or "0")
    if not managed or not agent.isdigit() or int(agent) < clientagent.RESTARTS:
        return None
    return {"line": "Its new system image starts with it" if facts.get("updates") == "staged" else "Whoever is logged in has 5 minutes to save",
            "ask": ["Restart %s?" % name, "Whoever is logged in sees a notice and has 5 minutes to save. With nobody logged in it restarts "
                    "within a minute.", "Restart"]}


def desk_enforce(name, facts, managed):
    """Enforce again, for a managed desktop whose kill switch was set aside by root's `kiwi-killswitch panic`, or is stopped (its
    machine agent starts it only while its firewall table is loaded); None where there is nothing to end, or where its machine agent does not take it (clientagent.py): {line, ask}."""
    from . import clientagent
    agent = str((facts or {}).get("agent") or "0")
    if not managed or not clientagent.killswitch_off({"facts": facts}) or not agent.isdigit() or int(agent) < clientagent.ENFORCES:
        return None
    return {"line": "Its kill switch applies the network's settings",
            "ask": ["Enforce the kill switch on %s?" % name, "It was %s there as root, maybe because the network's settings locked the "
                    "desktop out. They apply again within a minute." % (
                        "stopped" if clientagent.killswitch_aside({"facts": facts}) is None else "set aside"), "Enforce again"]}


ORDER_STATES = {"ok": "done", "failed": "failed", "gone": "not taken", "waiting": "waiting", "sent": "sent, not answered yet"}
DESK_EXIT_INFO = ("Full tunnel: everything of it goes through the VPN, through the master its group uses as exit (the first "
                  "master, unless the group names another), and through the other while that one is unreachable. Its "
                  "machine agent moves it.")
LUKS_NEW_INFO = "The old one opens its disk no longer. It goes on running, and its Tang servers go on unlocking it."
LUKS_FIRST_INFO = "Its first apply gives it to the disk. Until then the one-time password of its install media opens it."
LUKS_KEYS_INFO = "Typed at its boot screen, whose keyboard may be a US one: y, z and symbols can be elsewhere there."
LUKS_WAITS = "One of your own is set: its disk gets it at its next apply."


def luks_new_fields():
    """New LUKS password's two fields, on the page, in Kiwi Server and in Kiwi: empty, and one is generated."""
    return [{"kind": "password", "name": "new", "label": "LUKS password", "hint": "empty: generated", "minlength": luksmod.OWN_LENGTH,
             "autocomplete": "new-password"},
            {"kind": "password", "name": "again", "label": "LUKS password again", "minlength": luksmod.OWN_LENGTH,
             "autocomplete": "new-password"}]


def luks_new_place(m):
    """New LUKS password for a machine's disk: one of a person's own, or a generated one (the owner, 23 Dec 2026). A machine
    that is not set up yet gets its own one at its first apply."""
    name, first = m["name"], bool(m.get("new"))
    title = "LUKS password" if first else "New LUKS password"
    parts = [{"kind": "form", "title": "", "do": "luks-new-save:" + name, "key": "luks-new", "info": LUKS_FIRST_INFO if first else LUKS_NEW_INFO,
              "submit": button("Save" if first else "New LUKS password", "luks-new-save:" + name, "suggested"), "fields": luks_new_fields()},
             {"kind": "note", "text": LUKS_KEYS_INFO, "links": []}]
    if m.get("luks_waits"):
        parts.insert(0, {"kind": "note", "text": LUKS_WAITS, "links": []})
    return {"key": "luks-new", "title": title, "sub": name, "back": {"to": "/hosts/" + name, "label": name}, "parts": parts}


REMOVE_INFO = "Off the VPN and out of the settings. Its disk keeps its data and its secrets."
REMOVE_BOOT_COPY = "Its boot partition keeps a network backup (%s): Remove alone leaves it there, Remove and erase deletes it."
ERASE_INFO = "Permanent: its disks lose their LUKS keys, and it is told to power off. No LUKS password opens them again."
ERASE_RENTED_INFO = "Permanent: its disks are formatted at its hosting provider, and its server snapshots are deleted."
ERASE_ASKING = "Asking it for its disks, and its backup servers for their copies…"
ERASE_DONE = "Its disks are erased already. Remove takes it out of the network."
ERASE_KEPT = "Erased already, except the data disks below: they may still open with its LUKS key. Remove takes it out of the network."
ERASE_PART = "Its disks are erased. Its server snapshots at the provider can still hold them: erase it again."
ERASE_PART_KEPT = "Erased, except the data disks below. Its server at the provider is not: erase it again."
ERASE_LOST = "The data below is only on this machine now. Back it up first, or give it up."


def lost_label(what, q=None):
    """What is only on a machine (wipe.only_here), as its row: an app by its name, else in words. `q`: the question it is in, for the
    machine's name and its server's at the provider."""
    if what == "server" and q:
        return "%s (%s)" % (q["host"], q["server"]) if q.get("server") else q["host"]
    words = {"network-backup": "Network backup", "backups-before-move": "Old backups", "server": "Server"}
    return "Backups of " + what[len("backups-of-"):] if what.startswith("backups-of-") else words.get(what) or ("Data disk" if what.startswith("disk-") else what)


def disk_rows(q):
    """[(which, what becomes of it)] of every disk of a machine that is to be erased (wipe.fates), for the page, the app and the
    command line."""
    words = {"system": "System: its LUKS keys go, nothing opens it", "data": "Data disk: its LUKS keys go, nothing opens it",
             "other": "LUKS, not set up by Kiwi: stays as it is", "plain": "Not encrypted: stays readable",
             "missing": "Not attached: stays as it is", "twice": "Two devices have its LUKS id: stays as it is", "copy": "A copy of the data disk: stays as it is", "boot": "Boot partition: stays readable, no data on it"}
    out = [("Server", q["server"])] if q.get("server") else []
    for d in q["disks"]:
        sub = (("Not known: %s does not answer" if not q.get("answers") else ERASE_UNREAD) % q.get("host") if d["what"] == "unknown" else
               "Not encrypted: cannot be made unreadable" if d["what"] == "system" and d["fate"] == "readable" else
               "Formatted at its hosting provider" if q["rented"] and d["fate"] == "goes" else
               "Former data disk: stays as it is" if d.get("former") else words[d["what"]])
        out.append((", ".join(x for x in (d["dev"], d["at"] if d["what"] != "system" else "", d["size"] if d["size"] != "-" else "") if x), sub))
    for x in q.get("provider") or [] if not q.get("can") else []:
        out.append(("Disk " + ", ".join(w for w in (x["name"], x["size"]) if w), "At its hosting provider: formatted") if x["what"] == "disk" else
                   ("Server snapshot " + x["name"], "At its hosting provider: deleted" + (", of " + x["at"] if x["at"] else "")))
    return out


# (a machine that answers whose disks could not be listed: wipe.fates "unknown" with an answer)
ERASE_UNREAD = "Not known: %s's disks could not be listed"


def kept_rows(kept, host=""):
    """The data disks that an erase did not take (wipe.kept), as rows (disk_row); `host`: the machine's name before each one."""
    return [disk_row(("%s: " % host if host else "") + d["disk"], d["why"][:1].upper() + d["why"][1:]) for d in kept]


def erase_fields(q):
    """Remove and erase's fields, on the page and in Kiwi Server: what is lost for good, each ticked, and its name typed."""
    return [{"kind": "check", "name": "lose:" + x["what"], "label": "Lose " + lost_label(x["what"], q), "hint": x["why"], "value": "",
             "required": True} for x in q["lost"]] + [{"name": "typed", "label": "Type %s" % q["host"], "required": True, "pattern": re.escape(q["host"])}]


def remove_place(q):
    """Remove…: a machine out of the network, and beside it the same with its disks erased first (wipe.question; {"host", "asking"}
    while the machines are asked). Before the name is typed: every disk and what becomes of it, who counts on the machine, what is
    nowhere else."""
    name = q["host"]
    parts = [{"kind": "form", "title": "Remove", "do": "run:remove:" + name, "key": "remove", "info": REMOVE_INFO, "fields": [],
              "submit": dict(button("Remove", "run:remove:" + name, "destructive"),
                             ask=["Remove %s?" % name, "It leaves the network for good. Its disk stays as it is." + (
                                 " %s then %s at %s screen until an Apply." % (facts.listed(q["dark"], 60), "waits" if len(q["dark"]) == 1 else "wait",
                                                                              "its" if len(q["dark"]) == 1 else "their") if q.get("dark") else ""), "Remove"])}]
    place = {"key": "remove", "title": "Remove", "sub": name, "back": {"to": "/hosts/" + name, "label": name}, "parts": parts}
    if q.get("boot_copy"):
        parts.append({"kind": "note", "text": REMOVE_BOOT_COPY % q["boot_copy"], "links": []})
    if q.get("asking"):
        parts.append({"kind": "note", "text": ERASE_ASKING, "links": []})
        return place
    if q["can"]:
        parts += [{"kind": "note", "text": t, "links": []} for t in ["Cannot be erased: %s." % q["can"]] + q["instead"]]
    if q["erased"]:
        parts.append({"kind": "note", "text": ERASE_KEPT if q.get("kept") else ERASE_DONE, "links": []})
    if q.get("part") and not q["can"]:
        parts.append({"kind": "note", "text": ERASE_PART_KEPT if q.get("kept") else ERASE_PART, "links": []})
    if q.get("kept"):
        parts.append(group("Not erased", kept_rows(q["kept"])))
    if disk_rows(q):
        parts.append(group("Disks", [disk_row(a, b) for a, b in disk_rows(q)]))
    if q["others"]:
        parts.append(group("Counts on it", [row(x["who"], x["what"]) for x in q["others"]]))
    if q["can"] and not q["answers"]:
        parts.append(group("On its disk", [row("Data", facts.listed(q["apps"], 50) if q["apps"] else "No app's"),
                                           row("Secrets", "Its apps' passwords, its WireGuard key"),
                                           row("Encryption", "None" if q["opens"] == "not encrypted" else "Tang servers or LUKS password"
                                               if q["opens"] == "by itself" else "LUKS password")]))
    if not q["can"] and not q["erased"]:
        if q["lost"]:
            parts.append({"kind": "note", "text": ERASE_LOST, "links": []})
        do = "remove-erase:%s:%s" % (name, q["seen"])       # (what is shown here goes along with the typed name: wipe.shown_as)
        parts.append({"kind": "form", "title": "Remove and erase", "do": do, "key": "erase", "complete": True,
                      "info": ERASE_RENTED_INFO if q["rented"] else ERASE_INFO, "fields": erase_fields(q),
                      "submit": button("Remove and erase", do, "destructive")})
    parts.append({"kind": "note", "text": REMOVE_NETWORK, "links": [], "where": "page"})
    return place


REMOVE_NETWORK = "The whole network: Kiwi Server, menu, Delete network."        # (the control node goes with it: no button here)
DELETE_INFO = "Permanent: every machine loses its LUKS keys, the control node last. No LUKS password opens their disks again."
DELETE_ASKING = "Asking every machine for its disks and backups. This takes a few minutes."
DELETE_OWN = "The backups on this network's own machines go with it."
DELETE_KEPT = "Signed, encrypted for the recovery key, read back and compared. Not checked with the recovery key: this computer does not have it."
DELETE_OPENED = "Signed, encrypted for the recovery key, read back and compared. Checked with the recovery key before the first machine went."
# (the step after Keep a file: why a delete asks for the recovery key. The owner, 25 Dec 2026: "Why is it called delete network if we
# are recovering it?")
DELETE_KEY_TITLE = "Check recovery key"
DELETE_KEY_LINE = "Proves it opens the network backup first"
DELETE_KEY_INFO = "The network backup is the only way back once the network is deleted, and only the recovery key opens it. This computer cannot."
DELETE_KEY_SKIP = "Without it, the network backup stays unchecked."
# (the brief's "Not this network's recovery key. Nothing was erased." is 52 characters: a row's line has 50 (tests/test_short_texts.py),
# its title three words)
DELETE_KEY_WRONG, DELETE_KEY_WRONG_TITLE = "Not this network's key. Nothing was erased.", "Wrong recovery key"
DELETE_KEY_CHECKED, DELETE_KEY_NOT = "Checked: it opens the network backup", "Not checked"
DELETE_OUTSIDE = "Backups outside the network need its secrets: keep a network backup."
DELETE_STATES = {"waits": "Waiting", "begins": "Being erased…", "done": "Erased", "left": "Not erased", "unsure": "Not confirmed", "stays": "Left as it is, with its data",
                 "kept": "Erased, except a data disk"}


def _stays_rows(q, leave=(), kept=None):
    """What is still readable or in one piece somewhere when the network is gone: (machine and disk, why). `kept`: {machine: the data
    disks its erase did not take} (wipe.kept, the deletion's record); they stand in for what the look said of that machine's data disks."""
    kept = dict({r["host"]: r["kept"] for r in q["rows"] if r.get("kept")}, **(kept or {}))
    rows = [row(r["host"], DELETE_STATES["unsure" if r.get("unsure") else "stays"]) for r in q["rows"] if r["host"] in leave]
    rows += [disk_row("%s: %s" % (r["host"], a), b) for r in q["rows"] if not r["erased"] and r["host"] not in leave
             for (a, b), d in zip(disk_rows(dict(r, server="", provider=[])), r["disks"]) if d["fate"] != "goes" and d["what"] != "boot"
             and not (r["host"] in kept and (d["what"] in ("missing", "twice", "copy", "unknown") or d["what"] == "other" and d["dev"] in [x["disk"] for x in kept[r["host"]]]))]
    return rows + [x for n, disks in kept.items() if n not in leave for x in kept_rows(disks, n)]


def _left_of(q, what):
    """{machine: what} of the machines erased already, from the erase's record (netdelete.look's rows): `what` "copy", "stays" or "unknown"
    of its network backup on the boot partition; "isos", the ones its hosting provider still has."""
    return {r["host"]: r[what] for r in q["rows"] if r["erased"] and r.get(what)}


def delete_place(q):
    """Delete network, Kiwi Server's window (netdelete.look; {"name", "asking"} while the machines are asked): what goes, which machines
    stop it, what is nowhere else, what stays; then a network backup or none, and the network's name. `began`: an earlier run was cut off."""
    parts, began = [], q.get("began") or {}
    place = {"key": "delete-network", "title": "Delete network", "sub": q["name"], "parts": parts}
    if began.get("done"):
        parts.append({"kind": "note", "text": "This network is deleted. Its folder is still on this controller.", "links": []})
        if began.get("kept"):
            parts.append(group("Not erased", [x for n, disks in sorted(began["kept"].items()) for x in kept_rows(disks, n)]))
        if copy_rows(began.get("copies")) + iso_rows(began.get("isos")):
            parts.append(group("Left", copy_rows(began.get("copies")) + iso_rows(began.get("isos"))))
        return place
    if began:
        parts.append({"kind": "banner", "title": "Deletion not finished", "level": "warn", "button": button("Keep the rest", "keep-rest:", ask=[
            "Keep the rest?", "No other machine is erased. The ones that are left stay a network.", "Keep the rest"])})
    if q.get("asking"):
        parts.append({"kind": "note", "text": DELETE_ASKING, "links": []})
        return place
    if q.get("error"):
        parts.append({"kind": "note", "text": "Not now: %s" % q["error"], "links": []})
        return place

    def line(r):
        if r["erased"]:
            return DELETE_STATES["kept" if r.get("kept") else "done"]
        if r["why"]:
            return r["why"]
        if r.get("answers") is False:
            return "%s does not answer." % r["host"]
        n = sum(1 for d in r["disks"] if d["fate"] == "goes")
        return "Formatted at its hosting provider" if r["rented"] else "%s LUKS keys" % (
            "Its disk loses its" if n == 1 else "%d disks lose their" % n)
    machines, folded = [], len(q["rows"]) > 10
    for r in q["rows"]:
        disks = kept_rows(r.get("kept") or []) + [disk_row(a, b) for a, b in disk_rows(r)]
        machines.append(row(r["host"], line(r), expand=disks, open=not folded))
    parts.append(group("Machines", machines))
    lost = {}
    for r in q["rows"]:
        for x in r["lost"]:
            lost.setdefault((r["host"], x["why"]), []).append(lost_label(x["what"], r))
    if lost:
        parts.append(group("Lost for good", [row("%s: %s" % (host, ", ".join(whats)), why) for (host, why), whats in lost.items()]))
    parts.append({"kind": "note", "text": DELETE_OWN, "links": []})
    if q["outside"]:
        parts.append({"kind": "note", "text": DELETE_OUTSIDE, "links": []})
    # (with the ones that went before a cut)
    # Keep the disks inside their folds. Those of machines removed before a cut still need their own rows.
    stays = _stays_rows({"rows": []} if folded else q, kept=began.get("kept"))
    stays += copy_rows(dict(_left_of(q, "copy"), **(began.get("copies") or {}))) + iso_rows(
        dict(_left_of(q, "isos"), **(began.get("isos") or {})))
    if stays:
        parts.append(group("Not erased", stays))
    if q["desktops"]:
        parts.append(group("Desktops", [row(n, "Opens with its LUKS password alone: note it first") for n in q["desktops"]]))
    stops = [r for r in q["rows"] if r["why"]]
    fields = [{"name": "leave:" + r["host"], "kind": "check", "label": "Leave " + r["host"], "required": True,
               "hint": "Its erase is not confirmed" if r.get("unsure") else "As it is, with its data"} for r in stops]
    fields.append({"name": "backup", "kind": "choice", "label": "Network backup", "required": True, "pattern": "keep|none",
                   "options": [("", "Choose…"), ("keep", "Keep a file"), ("none", "Keep none")]})
    fields.append({"name": "typed", "label": "Type " + q["name"], "required": True, "pattern": re.escape(q["name"])})
    parts.append({"kind": "form", "title": "Delete network", "do": "delete-network:", "key": "delete", "complete": True, "info": DELETE_INFO, "fields": fields,
                  "submit": button("Delete network", "delete-network:", "destructive")})
    return place


def delete_key_place(q, said=""):
    """Delete network's step after Keep a file, in Kiwi Server's window: the recovery key, which the network backup is checked with
    once it is written, before the first machine goes (netdelete.keep_backup); or Skip. `said`: why the last one was not taken
    (DELETE_KEY_WRONG, or what `recovery --try` said), as an error where it happened (docs/design/look.md). The key is compared and
    passed on stdin, never shown again (the owner, 25 Dec 2026)."""
    parts = [group("", [row(DELETE_KEY_WRONG_TITLE, said, icon=["dialog-warning-symbolic", "bad", ""], lines=0) if said == DELETE_KEY_WRONG
                        else failed("Not checked", said)])] if said else []
    parts.append({"kind": "form", "title": DELETE_KEY_TITLE, "desc": DELETE_KEY_LINE, "do": "delete-key:", "key": "delete-key", "complete": True,
                  "info": DELETE_KEY_INFO, "fields": [{"name": "recovery", "label": "Recovery key", "kind": "password", "required": True,
                                                       "autocomplete": "off"}],
                  "submit": button("Check", "delete-key:", "suggested")})
    parts.append({"kind": "note", "text": DELETE_KEY_SKIP, "links": [("Skip", "delete-key-skip:")]})
    return {"key": "delete-network", "title": "Delete network", "sub": q["name"], "parts": parts}


DELETE_COPIES = {"stays": "Network backup stays on its boot partition", "unknown": "Network backup: not known whether deleted"}
DELETE_COPIES_INFO = {   # (wipe.COPY_STAYS and COPY_UNKNOWN, in an ⓘ's length; backup.BOOT, BOOT_FOLDER)
    "stays": "Not deleted: /boot/kiwi-network-backup. Encrypted for the secret store's keys. Delete it yourself.",
    "unknown": "Not known whether deleted: /boot/kiwi-network-backup. Encrypted for the secret store's keys. Delete it yourself where it is there."}


def copy_rows(copies):
    """The network backups that stay, or may stay, on a machine's boot partition after its erase (the deletion's record, wipe.copy_left:
    {machine: "stays" or "unknown"}), a row each: the machine's own row still says Erased, its disks were."""
    return [row(n, DELETE_COPIES[c], info=DELETE_COPIES_INFO[c]) for n, c in sorted((copies or {}).items()) if c in DELETE_COPIES]


DELETE_ISO = "ISO stays at its hosting provider"


def iso_rows(isos):
    """The ISOs that a machine's hosting provider still has after its erase (the deletion's record, wipe.isos_gone: {machine: [names]})."""
    return [row(n, DELETE_ISO, info="Not deleted: %s. Delete it there." % k) for n, ks in sorted((isos or {}).items()) for k in ks]


def disk_row(title, sub):
    """A row of disk_rows. A disk named by its whole LUKS UUID is longer than a row's title: there it is named by the UUID's first
    part, as such ids are shortened, and the whole of it is behind the ⓘ."""
    if len(title) <= TEXT_LIMITS["title"]:
        return row(title, sub)
    short = re.sub(r"\b([0-9a-fA-F]{8})-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b", r"\1", title)
    return row(short, sub, info=title) if short != title else row(title, sub)


def delete_progress(q, states, leave=(), ended="", kept="", said="", opened=False, stayed=None, copies=None, isos=None):
    """The same window while it runs and when it has ended. `states`: {machine: begins, done, kept, left}; `ended`: "" (it runs), "done", "stopped"
    (`said`: why); `kept`: the file of the network backup, `opened`: whether the recovery key opened it; `stayed`: {machine: the data disks
    its erase did not take} (the deletion's record, wipe.kept); `copies`: {machine: what stays of its network backup on the boot partition}
    (the deletion's record, copy_rows); `isos`: {machine: [its ISOs that its hosting provider still has]} (the same, iso_rows)."""
    stayed = stayed or {}
    beside = copy_rows(dict(_left_of(q, "copy"), **(copies or {}))) + iso_rows(dict(_left_of(q, "isos"), **(isos or {})))
    left = {r["host"]: ("unsure" if r.get("unsure") else "stays") if r["host"] in leave else ("kept" if r.get("kept") else "done") if r["erased"] else "waits"
            for r in q["rows"]}
    now = {n: states.get(n, s) for n, s in left.items()}
    if ended == "stopped":
        now = {n: {"waits": "left", "begins": "unsure"}.get(s, s) for n, s in now.items()}
    now = {n: "kept" if s == "done" and stayed.get(n) else s for n, s in now.items()}
    parts = [group("Machines", [row(n, DELETE_STATES[s], dot={"done": "ok", "left": "bad", "unsure": "bad", "begins": "warn", "kept": "warn"}.get(s, "dim"))
                                for n, s in now.items()])]
    place = {"key": "delete-network", "title": "Delete network", "sub": q["name"], "parts": parts}
    if not ended:
        parts.append({"kind": "note", "text": "This window can be closed. Delete network goes on where it stopped.", "links": []})
        return place
    if ended == "stopped":
        parts.insert(0, {"kind": "note", "text": "Stopped: %s" % said if said else "Stopped.", "links": []})
        if stayed:
            parts.append(group("Not erased", [x for n, disks in sorted(stayed.items()) for x in kept_rows(disks, n)]))
        if beside:
            parts.append(group("Left", beside))
        parts.append({"kind": "note", "text": "The machines that are left still work. Delete network goes on from here.", "links": []})
        return place
    parts.insert(0, {"kind": "note", "text": "%s is deleted." % q["name"], "links": []})
    key = row("Recovery key", DELETE_KEY_CHECKED if opened else DELETE_KEY_NOT, dot="ok" if opened else "warn")
    parts.append(group("Left", ([row("Network backup", kept, info=DELETE_OPENED if opened else DELETE_KEPT), key] if kept else []) +
                       [row("Network folder", q["folder"])] +
                       ([row("Synced folder", q["synced"])] if q.get("synced") else []) + _stays_rows(q, leave, stayed) + beside +
                       [row(n, "Rented: cancel it at its hosting provider") for n in q["rented"]]))
    return place


MACHINE_LUKS_INFO = ("What opens its disk when nothing else can: typed at its screen, or sent by Unlock disk. "
                     "Keep it apart from the machine.")
DESK_LUKS_INFO = "Fallback when no Tang server answers at boot."
DESK_LUKS_WAITS = "A new one waits: its disk takes it at its next report. Until then this one opens it."


def desk_luks_new_ask(name):
    """What New LUKS password asks first for a desktop, on the page and in Kiwi Server."""
    return ("Give %s a new LUKS password? Its disk takes it at its next report; the old one opens it no longer then. "
            "Its Tang servers go on unlocking it." % name)


def desk_line(f, report):
    """A desktop's last report, as words: its disk, its OS updates, its machine agent."""
    agent = str(f.get("agent") or "0")
    takes = agent.isdigit() and int(agent) >= 2
    u = f.get("updates")
    return {"disk": ("encrypted" + (", bound to the network's Tang servers" if f.get("clevis") else ", LUKS password only"))
            if f.get("crypt") else "not encrypted" if f.get("crypt") == 0 else "",
            "updates": "one staged, applied at the next reboot" if u == "staged" else "none waiting" if u in ("none-staged", "0")
            else "%s waiting" % u if u else "",
            "agent": ("version %s" % agent + ("" if takes else " (takes no jobs: a new enrolment code renews it)")) if report else "",
            "takes": takes}


def desktop_place(v, tab="overview", now=None):
    """A desktop as both sides show it (the page's /desktops/NAME, Kiwi Server's desktop page): who it is and how it is on
    top, its ⋮ (Enrolment code…, Make install media…, Install settings; Remove… last), and its tabs: Overview (its last
    report; Update OS and Apply profile), Settings (one form: managed, its kill switch, its Tang servers, how it is
    installed; desktop_changes() reads it back for both sides) and Jobs (its orders of the last hours).
    `v`: {name, row (machtable.desktops' row, its site worked out), report, block (the fleet file's), rings (the
    network's Tang servers), ring_gaps (machtable.ring_gaps), on_vpn, vpn (its row as machtable.device_rows reads its config:
    address, group, split), groups (addone.groups: the VPN groups it may be moved to), links (the tunnels its report shows), added (its kill switch as it was added),
    install (machtable.install_of), exit (the master it exits through now), locked, orders ([{what, at, state, said}] or
    None: not asked), why (why not), luks (its LUKS password, where the network keeps it: the page's; luks_kept: there is one, on every tab), media (its install
    media, made on the control node: bytes; the page's)}."""
    from . import clientagent
    now = now or time.time()
    name, row_, rep, block = v["name"], v.get("row") or {}, v.get("report"), v.get("block") or {}
    f = (rep or {}).get("facts") or {}
    locked = v.get("locked")
    said = desk_line(f, rep)
    managed = block.get("kind") == "managed"
    from . import pcboot
    tangs = isinstance(block.get("unlock"), dict) and block["unlock"].get("rings")
    ssh = pcboot.setting(block) and f.get("boot_ssh") in ("installed", "on") and f.get("crypt") != 0 and clientagent.disk_by_network(block)
    unlock_line = "The control node sends the LUKS password over SSH at home." if ssh and not tangs else UNLOCK_PC
    level = row_.get("level") or "dim"
    hero = {"dot": {"ok": "ok", "warn": "warn", "bad": "bad"}.get(level, "unknown"), "title": name,
            "pill": ("secret store closed", "dim") if locked else (machtable.DESKTOP_WORDS.get(row_.get("state"), row_.get("state") or "–"), level),
            "line": as_line((row_.get("kind"), f.get("os"), "away from home" if (rep or {}).get("waits_away") else "at " + str(row_.get("site") or machtable.ELSEWHERE), row_.get("line"))),
            "story": "", "pending": "", "chips": []}
    place = {"key": "desktop", "title": name, "sub": (row_.get("kind") or "desktop").lower(), "back": {"to": "/machines", "label": "Machines"},
             "hero": hero, "tab": tab,
             "menu": ([{"label": "Unlock disk", "line": unlock_line, "do": "run:unlock:" + name}] if tangs or ssh else [])
             + [{"label": "Enrolment code…", "line": "A new one-time code for Kiwi Agent on it", "do": "desk-code:" + name},
                      {"label": "Make install media…", "line": "An encrypted install that enrols it, about 1.3 GB", "do": "desk-media:" + name},
                      {"label": "Install settings", "line": "What its install media install", "do": "/desktops/%s?tab=settings#install" % name}]
             + ([{"label": "Show LUKS password…", "line": "For its screen; each time in the audit log", "do": "machine:luks:" + name}]
                if v.get("luks") or v.get("luks_kept") else [])
             + ([{"label": "New LUKS password…", "line": "The old one stops at its next report", "do": "desk-luks-new:" + name,
                  "ask": ["New LUKS password", desk_luks_new_ask(name), "New LUKS password"]}]
                if clientagent.disk_by_network(block) else [])
             + [{"label": "Remove…", "line": "Its reports are refused, and it goes off the VPN", "do": "desk-remove:" + name, "apart": True,
                       "ask": ["Remove %s?" % name, DESKTOP_REMOVE, "Remove"]}],
             "tabs": [{"key": k, "title": t, "icon": i, "to": "/desktops/%s?tab=%s" % (name, k)} for k, t, i in DESK_TABS]}
    # (the page's own line on top of each tab: what was just done, an enrolment code made)
    waits = [] if locked or not (rep or {}).get("waits") else [{
        "kind": "banner", "title": machtable.DESKTOP_WORDS["unlock"] + (", away from home" if rep.get("waits_away") else ""), "level": "warn",
        "button": button("Unlock disk", "run:unlock:" + name, "suggested")}]
    place["parts"] = waits + [{"kind": "slot", "name": "said", "where": "page"}] + (
        desktop_settings(v) if tab == "settings" else desktop_jobs(v) if tab == "history" else desktop_overview(v, said, now))
    return place


def _desktop_tang_problem(v):
    from . import config
    u, known = (v.get("block") or {}).get("unlock"), v.get("rings")
    if known is None or not isinstance(u, dict) or not isinstance(u.get("rings"), list):
        return ""
    via = u.get("via", {})
    if not isinstance(via, dict) or not all(isinstance(r, str) and r and isinstance(via.get(r, ""), str) for r in u["rings"]):
        return ""
    if type(u.get("threshold", 1)) not in (int, str):
        return ""
    u = config.disk_unlock(u)
    rings, gaps = u["rings"], v.get("ring_gaps") or {}
    try:
        need = int(u.get("threshold", len(rings)))
    except ValueError:
        return ""
    return _tang_problem([(r, r in known, r in gaps and not via.get(r)) for r in rings], need)


def desktop_overview(v, said, now):
    name, rep, row_ = v["name"], v.get("report"), v.get("row") or {}
    f = (rep or {}).get("facts") or {}
    parts = []
    # the control node's (the page: a download), and the ones this controller made itself (Kiwi Server: `media_here`)
    for size, old, where, first in ((v.get("media"), v.get("media_old"), "page", button("Download", "/desktops/%s/media" % name, "suggested")),
                                    (v.get("media_here"), v.get("media_here_old"), "app", button("Write stick…", "desk-stick:" + name, "suggested"))):
        if size:
            parts.append(group("Install media", [
                row("Its install media, %d MB" % round(size / 1048576), "Outdated: made before its keys were rotated" if old else
                    "For a USB stick to start %s from" % name, lines=0, icon=["dialog-warning-symbolic", "warn", "Make it again"] if old else None,
                    info="It installs its OS on an encrypted disk and is enrolled at its first start, within 14 days.",
                    buttons=[first, button("Delete", "desk-media-drop:" + name, ask=["Delete its install media here?", "Make install media… makes "
                                                                                     "them again.", "Delete"])])], where=where,
                desc=v.get("media_deletion" if where == "page" else "media_here_deletion") or ""))
    if said["takes"]:
        acts = [row("Update OS", "Its OS update, now: rpm-ostree or apt", go="desk-order:update:" + name, act=True),
                row("Apply profile", "Reapply CA and VPN", go="desk-order:profile:" + name, act=True)]
        again = desk_restart(name, f, (v.get("block") or {}).get("kind") == "managed")
        if again:
            acts.insert(1, row("Restart", again["line"], go="desk-order:restart:" + name, act=True, ask=again["ask"]))
    else:
        why = "Its machine agent is too old: a new enrolment code renews it" if rep else "When it reports to the control node"
        acts = [row("Update OS", why, off=True), row("Apply profile", why, off=True)]
    parts.append(group("Actions", acts))
    from . import clientagent
    enrol, clock = clientagent.enrol_words(rep), clientagent.clock_words(rep)
    if v.get("luks"):
        # (high up: on the road it is looked up here and typed at the laptop's screen; the owner, 29 Dec 2026)
        # (secret: a controller gets it only on asking, shown once, never in a place it keeps)
        # (True: kept, and not asked for yet; each time it is shown is in the audit log)
        shown = row("Show", go="/desktops/%s?show=luks" % name, mark=("luks", name)) if v["luks"] is True \
            else row(v["luks"], copy=True, lines=0, password=True, mark=("luks", name))
        parts.append(group("LUKS password", [shown],
                           desc=enrol[2] if enrol else DESK_LUKS_WAITS if v.get("luks_waits") else "",
                           info=DESK_LUKS_INFO, where="page", secret="/api/hosts/%s/luks-password" % name))
    rows = [row("State", (machtable.DESKTOP_WORDS.get(row_.get("state"), row_.get("state") or "–")) + (
                " · last report %s ago" % short(now - rep["seen"]) if rep and rep.get("seen") else ""), property=True, lines=0),
            row("Site", "Away from home" if (rep or {}).get("waits_away") else row_.get("site") or "–", property=True, lines=0),
            row("Operating system", f.get("os") or "–", property=True, lines=0),
            row("VM host", (rep or {}).get("box_of") or ("bare metal" if f.get("box") else "–"), property=True, lines=0),
            row("VPN", ", ".join("%s %s" % (x.get("link"), x.get("address") or "") for x in f.get("vpn") or []).strip()
                or ("none" if rep else "–"), property=True, lines=0)]
    if (rep or {}).get("disk_wait"):
        rows.append(row("Disk password", rep["disk_wait"], property=True, lines=0))
    if (rep or {}).get("tang_wait"):
        rows.append(row("Tang key", rep["tang_wait"], property=True, lines=0))
    if v.get("exit"):
        rows.append(row("Exit", "through %s" % v["exit"], property=True, lines=0, info=DESK_EXIT_INFO))
    if enrol:
        rows.append(row("Enrolment", enrol[0], lines=0, dot=enrol[1], info=enrol[2], buttons=[button("Enrolment code…", "desk-code:" + name)]))
    if clock:
        rows.append(row("Clock", clock[0] + ". Set its date and time to automatic.", property=True, lines=0, dot=clock[1]))
    tunnel = clientagent.tunnel_words(rep, v.get("block"))
    if tunnel:
        rows.append(row("Tunnel", tunnel, property=True, lines=0, info=TUNNEL_INFO, go="/desktops/%s?tab=settings" % name))
    ks = clientagent.killswitch_words(dict(rep or {}, kind=(v.get("block") or {}).get("kind")))   # (none on a managed desktop, a file it refused, one too old)
    if ks:
        what = ks[0].replace("Kill switch ", "", 1)
        since = clientagent.killswitch_aside(rep)
        enforce = desk_enforce(name, f, (v.get("block") or {}).get("kind") == "managed")
        rows.append(row("Kill switch", what[0].upper() + what[1:] + (" %s ago" % short(now - since) if since else ""), property=True, lines=0,
                        dot=ks[1], info=ks[2], **({"buttons": [button("Enforce again", "desk-order:enforce:" + name, "suggested", ask=enforce["ask"])]}
                                                  if enforce else {})))
    if f.get("trust") == "none":
        rows.append(row("Network's CA", "Not trusted: its system has no folder for CAs", property=True, lines=0, dot="warn",
                        info="The network's services open with a warning there. Import the CA certificate by hand: Devices on the control page."))
    problem = _desktop_tang_problem(v)
    rows += [row("Disk", problem or said["disk"] or "–", property=True, lines=0)] + (
        [away_row(dict(rep, name=name))] if (rep or {}).get("away") and not v.get("locked") else []) + [row("OS updates", said["updates"] or "–", property=True, lines=0),
             row("Machine agent", said["agent"] or "–", property=True, lines=0), row("Profile", f.get("profile") or "–", property=True, lines=0)]
    parts.append(group("Status", rows, desc="From its last report to the control node" if rep else (row_.get("line") or "No report of it yet")))
    return parts


# (the classic drawing of Kiwi Server says the same)
AUTO_CONNECT_INFO = ("At home over the LAN, elsewhere through the master that answers. Off: no LAN connection at home and no "
                     "automatic change of master.")


def desk_apps(block):
    apps = (block or {}).get("apps") or []
    return [a for a in re.split(r"[\s,]+", apps) if a] if isinstance(apps, str) else list(apps)


def pc_ssh_line(state, why):
    if state == "failed":
        if why in ("image", "boot-system"):
            return "Not with its boot system: LUKS password there"
        return {"no-disk": "Its disk is not encrypted", "other-ssh": "Another SSH server is in its boot system",
                "room": "Not enough space on /boot"}.get(why, "The boot image could not be built")
    return {"waiting": "Waiting for the PC", "installed": "Counts from the next restart", "removing": "Being removed"}.get(state, "")


def desktop_settings(v):
    """A desktop's Settings, one form: This desktop (managed, its VPN), Tunnel, Disk (its Tang servers), Installation;
    with a place on the VPN and VPN groups to choose, its VPN groups above it (vpn_group_form: a step of its own)."""
    name, block, inst = v["name"], v.get("block") or {}, v.get("install") or {}
    managed = block.get("kind") == "managed"
    place = v.get("vpn") if v.get("on_vpn") else None       # (its row as the Devices table reads it: address, group, split)
    rows = [field("Managed desktop", "managed", "switch", managed,
                  sub="Network accounts, no local admin"),
            row("On the VPN", " · ".join(x for x in (place.get("address"), groups_words(place)) if x) if place and place.get("address")
                else ("yes, as %s" % name) if v.get("on_vpn") else ("its report shows the tunnel %s" % v["links"])
                if v.get("links") else "none", property=True, lines=0)]
    # Auto-connect (backlog 196, 18 Dec 2026): with a place on the VPN, or while it is off (to be turned on again)
    auto = block.get("auto_connect", True) is not False
    if v.get("on_vpn") or not auto:
        rows += [field("Auto-connect", "auto_connect", "switch", auto, sub="Its VPN follows where it is", info=AUTO_CONNECT_INFO),
                 field("", "auto_shown", "hidden", "1")]
    inner = [group("This desktop", rows, desc="Save, then Apply profile brings it to the desktop.")]
    from . import clientagent
    if managed:
        tunnel, choice = clientagent.tunnel_shown(block)
        inner.append(group("Tunnel", [
            field("Traffic", "tunnel", "choice", tunnel, options=[(k, TUNNEL_WORDS[k]) for k in machtable.TUNNELS], info=TUNNEL_INFO),
            field("User choice", "tunnel_choice", "switch", choice, sub="The person may change it", info=TUNNEL_CHOICE_INFO)],
            desc="The kill switch keeps to it"))
        have, known = [str(a) for a in desk_apps(block)], [a for a, _n, _l in clientagent.APPS]
        inner.append(group("Apps", [field(label, "app." + a, "switch", a in have, sub=line) for a, label, line in clientagent.APPS] + [
            field("More apps", "apps_more", "entry", ", ".join(a for a in have if a not in known), hint="app IDs from Flathub, like org.inkscape.Inkscape"),
            field("", "apps_shown", "hidden", "1")], desc="From Flathub, for everyone on it. Taken off, an app is uninstalled.", key="apps"))
    else:
        added = TUNNEL_WORDS[v.get("added") or "split"].lower()
        # (on the VPN it is a row of Devices too, whose ⋮ changes its tunnel: 514)
        inner.append(group("Tunnel", [row("User choice", "On the desktop; it started with %s" % added, lines=0, info=TUNNEL_OWN_INFO,
                                          go="/devices?q=%s" % name if v.get("on_vpn") else None)]))
    un = block.get("unlock") if isinstance(block.get("unlock"), dict) else {}
    bound = [str(r) for r in un.get("rings") or []]
    rings = list(v.get("rings") or [])
    gaps = v.get("ring_gaps") or {}
    disk = [field("Tang server %s" % r, "ring." + r, "switch", r in bound, sub=gaps.get(r) or "") for r in rings] + ([field("", "rings_shown", "hidden", "1")] if rings else [])
    from . import pcboot, unlock
    report = v.get("report") or {}
    facts = report.get("facts") or {}
    if unlock.pc_ssh_offered(block, facts):
        enabled = pcboot.setting(block)
        state = unlock.pc_ssh_state(enabled, facts, report.get("boot_ssh_pending"))
        disk += [field("Boot SSH", "boot_ssh", "switch", enabled, sub=pc_ssh_line(state, facts.get("boot_ssh_why")),
                       info="At home only, by cable, when Tang does not open the disk. Its SSH host key lies on the boot partition, which is not encrypted."),
                 field("", "boot_ssh_shown", "hidden", "1")]
    inner.append(group("Disk", disk or [row("LUKS password only", "This network runs no Tang server", lines=0, go="/unlock")],
                       desc="Network unlock (NBDE): its Clevis binding to these Tang servers" if rings else "",
                       info="Its LUKS password opens it at its console too." if rings else ""))
    from . import clientiso
    net = inst.get("network") if isinstance(inst.get("network"), dict) else {}
    wifi = inst.get("wifi") or {}
    inner.append(group("Installation", [
        field("Operating system", "system", "choice", inst.get("system") or "",
              options=[(k, label.split(" (")[0]) for k, label in clientiso.LABELS],
              info="Phoenix Desktop is Bluefin whose encrypted disk the network's Tang servers unlock from the first start. DX: with developer tools."),
        field("Keyboard layout", "keymap", "entry", inst.get("keymap") or "", hint="us, de, fr…",
              info="At the install and at the LUKS password prompt."),
        field("Time zone", "timezone", "entry", inst.get("timezone") or ""),
        field("Language", "lang", "entry", inst.get("lang") or ""),
        field("Install disk", "disk", "entry", inst.get("disk") or "all", hint="all (wipes every disk) or /dev/nvme0n1"),
        field("Network-managed LUKS password", "disk_key", "switch", inst.get("disk_key") == "network",
              sub="The Tang servers unlock the disk",
              info="Off: its person sets the LUKS password at the install."),
        field("Install over VPN", "over_vpn", "switch", bool(inst.get("over_vpn")), sub="For a place without a machine of yours",
              info="Media carry a one-time VPN key (the desktop's group), revoked after enrolment or 14 days."),
        field("Static IP address", "address", "entry", net.get("address", ""), hint="empty: from DHCP"),
        field("Default gateway", "gateway", "entry", net.get("gateway", "")),
        field("DNS servers", "dns", "entry", ", ".join(net.get("dns") or []), hint="empty: from DHCP"),
        field("Wi-Fi SSID", "ssid", "entry", wifi.get("ssid", ""), hint="empty: a cable"),
        field("Wi-Fi password", "wifi_pw", "password", "", hint="kept: type to change it" if wifi.get("password") else ""),
        field("Admin SSH key", "admin_key", "entry", inst.get("admin_key") or "", hint="logs in as kiwi",
              info="An SSH public key that may log in as the local admin user kiwi. Empty: none.")],
        desc="Its next install media are made with these.", key="install"))
    # its VPN groups: a step of its own beside the form, as a device's VPN groups page has it
    moved = vpn_group_form(name, place, v.get("groups"), v.get("exits")) if place else None
    return vpn_group_waits(place) + ([moved] if moved else []) + [sheet(inner, "desk-save:" + name,
                                               note="Only what you change is saved. Apply profile brings it to the desktop.")]


def desktop_changes(block, inst, typed, network_rings=()):
    """A desktop's Settings as sent (`typed`: {name: value}, a switch there only when on), back into what changed:
    ({managed, tunnel, choice, apps, rings, auto} for machtable.desk_settings, {…} for machtable.desk_install); what did not change is not in them."""
    block, inst = block or {}, inst or {}
    managed = "managed" in typed
    settings = {}
    if managed != (block.get("kind") == "managed"):
        settings["managed"] = managed
    if "auto_shown" in typed and ("auto_connect" in typed) != (block.get("auto_connect", True) is not False):
        settings["auto"] = "auto_connect" in typed
    from . import clientagent
    if managed and "tunnel" in typed:       # (the tunnel's form was shown: a switch off is not in it)
        try:
            tunnel, choice = clientagent.tunnel_of(dict(block, kind="managed"))
        except util.KiwiError:                   # (a value nobody knows, by hand: whatever is sent replaces it)
            tunnel, choice = None, None
        if str(typed["tunnel"]) != tunnel:
            settings["tunnel"] = str(typed["tunnel"])
        if ("tunnel_choice" in typed) != choice:
            settings["choice"] = "tunnel_choice" in typed
    if managed and "apps_shown" in typed:
        apps = [a for a, _n, _l in clientagent.APPS if "app." + a in typed] + [a for a in re.split(r"[\s,]+", str(typed.get("apps_more") or "")) if a]
        if sorted(apps) != sorted(str(a) for a in desk_apps(block)):
            settings["apps"] = apps
    if "boot_ssh_shown" in typed:
        from . import pcboot
        if ("boot_ssh" in typed) != pcboot.setting(block):
            settings["boot_ssh"] = "boot_ssh" in typed
    if "rings_shown" in typed:
        un = block.get("unlock") if isinstance(block.get("unlock"), dict) else {}
        rings = [r for r in network_rings if "ring." + r in typed]
        if sorted(rings) != sorted(str(r) for r in un.get("rings") or []):
            settings["rings"] = rings
    install = {}
    for key in ("system", "keymap", "timezone", "lang", "disk", "admin_key"):
        if key in typed and str(typed[key]).strip() != str(inst.get(key) or ("all" if key == "disk" else "")):
            install[key] = str(typed[key]).strip()
    if "system" in typed:               # (the form was sent whole: a switch off is not in it)
        key = "network" if "disk_key" in typed else "own"
        if key != inst.get("disk_key"):
            install["disk_key"] = key
        if ("over_vpn" in typed) != bool(inst.get("over_vpn")):
            install["over_vpn"] = "over_vpn" in typed
        net = inst.get("network") if isinstance(inst.get("network"), dict) else {}
        address, gateway, dns = (str(typed.get(k) or "").strip() for k in ("address", "gateway", "dns"))
        if (address, gateway, dns) != (net.get("address", ""), net.get("gateway", ""), ", ".join(net.get("dns") or [])):
            install["network"] = {"address": address, "gateway": gateway, "dns": dns} if address else "dhcp"
        wifi = inst.get("wifi") or {}
        ssid, pw = str(typed.get("ssid") or "").strip(), str(typed.get("wifi_pw") or "")
        if ssid != wifi.get("ssid", "") or pw:
            install["wifi"] = {"ssid": ssid, "password": pw or (wifi.get("password", "") if ssid == wifi.get("ssid") else "")} if ssid else {}
    return settings, install


def desktop_jobs(v):
    """A desktop's orders of the last hours, newest first: what, when, what came of it."""
    orders = v.get("orders")
    if orders is None:
        return [{"kind": "status", "icon": "document-open-recent-symbolic", "title": "Not known",
                 "desc": v.get("why") or "The control node did not answer."}]
    rows = [row(ORDER_WORDS.get(o.get("what"), o.get("what") or "?"),
                " · ".join(x for x in (util.at(int(o.get("at") or 0), "%d %b %H:%M"),
                                       ORDER_STATES.get(o.get("state"), o.get("state") or ""), o.get("said") or "") if x),
                lines=0, pills=[("failed", "bad")] if o.get("state") == "failed" else [])
            for o in orders]
    if not rows:
        return [{"kind": "status", "icon": "document-open-recent-symbolic", "title": "No jobs yet",
                 "desc": "Update OS and Apply profile send it one; each shows here."}]
    return [group("Jobs", rows, desc="Its OS updates and profiles of the last hours, newest first")]


# ---- Help ----
# (each page under the title the documentation's menu gives it, docs/kiwi-docs.yml: tests/test_place_names.py holds them equal)
DOCS = (("Your first network", "from what to buy to the first backup", "docs/first-network.md"),
        ("Using your network", "services, logins, updates", "docs/using.md"),
        ("Machines", "install, apply, update, rebuild", "docs/machines.md"),
        ("The network", "the VPN, names, devices, linked networks", "docs/network.md"),
        ("Backups", "network backup, app data, restore", "docs/backups.md"),
        ("Recovery", "a machine, a disk, the master, a controller", "docs/recovery.md"),
        ("Security", "the secret store, disk unlock, SSH", "docs/security.md"),
        ("The control page", "the network in a browser", "docs/control.md"),
        ("Kiwi Server", "the desktop app for controllers", "docs/gui.md"))
# (term, what it is in a line, more behind its ⓘ)
GLOSSARY = (
    ("Network", "Masters, nodes, desktops, devices and controllers", "Everything the control node manages."),
    ("Machine", "A server of your network: a master or a node", ""),
    ("Master", "VPN server, reachable from the Internet",
     "Usually a rented server. Every machine and device connects to its VPN server; services may run on it too."),
    ("Standby master", "A second master that takes over (failover)", ""),
    ("Node", "A machine behind a master, at any site",
     "Server at a site (office, branch, home); runs the apps."),
    ("Control node", "Network data, control page", ""),
    ("Site", "Where machines stand: the LAN behind one router", "Worked out from where each machine reports from."),
    ("App", "Nextcloud, Immich, Pi-hole and others", "Each comes from a module."),
    ("Desktop", "A person's computer with Kiwi Agent",
     "The network looks after its VPN, the network's CA and its OS updates. A managed desktop has its settings locked "
     "by the network."),
    ("Device", "WireGuard peer: phone, laptop, router",
     "On the VPN by its WireGuard config only. A laptop with Kiwi Agent is a desktop."),
    ("Controller", "A computer or phone that may manage the network",
     "A computer with the Kiwi Server app, or a phone with the Kiwi app, with its own controller key."),
    ("Group", "VPN subnet with access rules", "Set under Access rules. A LAN group is a subnet or VLAN at a site."),
    ("VPN", "The private network of your machines and devices",
     "The master is in the middle. On it, your services open from anywhere."),
    ("Apply", "Set a machine up the way the settings say",
     "Needed after a change (Overview lists what waits) or a repair, never by habit. Safe to repeat."),
    ("Secret store", "The network's secrets, stored encrypted",
     "Encrypted (age) on the control node and each controller. Opened into RAM, closed at reboot."),
    ("Network unlock (NBDE)", "Network-bound disk encryption: Clevis and Tang",
     "Clevis on each machine unlocks its LUKS disk at boot while its Tang servers answer. Disk unlock shows and switches it."))


def help_place(version="", auto=None):
    """Help: the documentation to read, How do I… (each question a row that opens to its answer, in a few words with
    the rest behind its ⓘ, and where to go), the build tools, the glossary. Kiwi Server had the documentation and the
    tools; the control page How do I… and the glossary: both have all of it now. `auto`: the control node's own
    unlocking ({ring, server}), the page's."""
    read = [row(title, about, go="https://github.com/derlocke-ng/kiwi-server/blob/main/" + page, link=True) for title, about, page in DOCS]
    how = [("Remote access", "Add device, Smartphone",
            "With the Kiwi app, or without it the WireGuard app; then switch the VPN on.", "Add device", "add:device"),
           ("Critical machine", "Machine → its fix",
            "Overview lists it with what helps. Unreachable: check that it is on.", "Overview", "/"),
           ("Service passwords", "Its machine's Logins",
            "They list each service's user name and show the password when you ask.", "Services", "/services"),
           ("Change a setting", "Machine → Settings",
            "What all machines share is under Network settings. Save and apply brings it to the machines.",
            "Network settings", "/settings"),
           ("Restore", "See Recovery plan",
            "Scenarios: app data, lost machine, master, lost device or controller. Includes a readiness check.", "Recovery plan", "/recovery"),
           ("Audit documents", "Documents for audits",
            "Drafts: TOM, record of processing, crypto and backup concepts. For the DPO to review.", "Network settings", "/settings?section=base:Documents"),
           ("Add a machine", "Machines → Add machine", "It asks its kind, install method, preset and name.",
            "Add machine", "add:machine"),
           ("Unreachable machine", "Check power, link",
            "VPS: ⋮ → Restart at provider. Automatic: Runbook in Network settings, after 15 min down, max 3×/day.",
            "Runbook", "/settings?section=base:Runbook")]
    rows = [row(q, expand=[row(a, lines=0, info=more, buttons=[button(label, do, "flat")])], mark=("question", str(i)))
            for i, (q, a, more, label, do) in enumerate(how)]
    if auto and auto.get("disk"):
        back = row("Nothing to do", "The secret store opens at boot", lines=0,
                   info="The control node's disk is encrypted, and the secret store opens with its key there.")
    elif auto:
        back = row("Nothing to do", "A Tang server on %s opens it" % auto["server"], lines=0, info="If that machine is off, log in here once.")
    else:
        back = row("Log in here once", "That opens the secret store again", lines=0,
                   info="Automatic from then on if the control node's disk is encrypted, or with a Tang server on another "
                        "machine (its settings, Disk unlock).")
    rows.append(row("Login after restart", where="page", mark=("question", "power"), expand=[back]))
    parts = [group("Read", read, desc="The documentation; a page opens in your browser."),
             group("How to", rows),
             group("Build tools", [go_row("Check tools", "Media build tools; !! = missing",
                                          "Check tools", "doctor")]),
             group("Glossary", [row(term, words, info=more, property=True, lines=0) for term, words, more in GLOSSARY]),
             group("About", [row("Kiwi Server", "its version, and where it comes from", buttons=[button("About", "about")],
                                 where="app"),
                             row("Version", value=version or "?", where="page", anchor="about")],
                   info="Status checks every 10 min, jobs, updates, the control page.")]
    return {"key": "help", "title": "Help", "sub": "", "parts": parts}


# ---- Audit log ----
def named(words, names, most=TEXT_LIMITS["title"]):
    """`words` and the names after them, as many as fit in `most`, then "and N more": (title, whether all are named)."""
    for n in range(len(names), 0, -1):
        title = "%s %s" % (words, ", ".join(names[:n])) + (" and %d more" % (len(names) - n) if n < len(names) else "")
        if len(title) <= most:
            return title, n == len(names)
    return "%s %d machine%s" % (words, len(names), "" if len(names) == 1 else "s"), False


def waiting_words(job):
    """The queue's short reasons as sentences, also for the terminal."""
    waits = (job.get("waits") or "").rstrip(".")
    if waits.endswith(" before it"):
        return "After %s" % waits.removesuffix(" before it")
    return capital(waits)


def waiting_jobs(queue):
    """In the order the node gave, including jobs older than the newest ones in Activity."""
    rows = []
    for j in queue:
        name = j.get("person") or timeline.person(j.get("user"))
        words = timeline.DOING.get(j["action"], capital(j["action"]))
        title, whole = named(words, j["hosts"]) if j["hosts"] else (words, True)
        stop = button("Stop", "stop-job:" + j["id"],
                      ask=["Stop this job?", "If it has already begun, the changes it made will stay.", "Stop"])
        rows.append(row(title, " · ".join(x for x in (name, waiting_words(j)) if x), lines=0,
                        info="" if whole else ", ".join(j["hosts"]), go="/jobs/" + j["id"],
                        buttons=[stop] if j.get("can_stop", True) else []))
    return group("Waiting jobs", rows)


def outside_queue(items, queue):
    ids = {j["id"] for j in queue}
    return [i for i in items if i.get("job") not in ids]


def audit_log(items, show="all", missing=(), host=None, queue=()):
    """The audit log as Kiwi Server has it (kiwiserver.timeline: the control node's tasks and its log, and a machine's own
    journal when it is a machine's): the filters as linked toggle buttons, then a group per day, newest first, each
    thing a row with when and who, and its state where it did not just work. `items`: timeline.merge's."""
    shown = timeline.keep(outside_queue(items, queue), show)
    parts = [{"kind": "filters", "items": [{"label": label, "on": key == show, "do": "show:%s" % key} for key, label in timeline.FILTERS],
              "info": "What was done here, by whom, newest first." + ("" if host else " A machine's own audit log is on its page.")}]
    if missing:
        parts.append(group("", [row(m, dot="warn", lines=0) for m in missing]))
    if queue:
        parts.append(waiting_jobs(queue))
    for day, entries in timeline.by_day(shown):
        rows = []
        for i in entries[:150]:
            word = timeline.badge(i)
            hosts = [] if host else list(i.get("hosts") or [])
            title, whole, line = i["what"], True, i.get("line") or ""
            if hosts and not i.get("named"):        # the machine right after the words: "Loaded a model on guava", then the model
                words, _, rest = title.partition(" · ")
                title, whole = named(words, hosts)
                if rest and len(title) + 3 + len(rest) <= TEXT_LIMITS["title"]:
                    title += " · " + rest
                elif rest:
                    line = " · ".join(x for x in (rest, line) if x)
            said = " · ".join(x for x in (timeline.clock(i), i.get("who")) if x)
            both = "\n".join(x for x in (said, line) if x)
            fits = len(both) <= TEXT_LIMITS["sub"]
            # A complete audit sentence can start with a login name. Keep its spelling.
            info = i.get("info")
            if not info or info != (i.get("action") or "") + ".":
                info = info_of("" if whole else ", ".join(hosts), "" if fits else line, info, "With %s" % i["device"] if i.get("device") else "")
            rows.append(row(title, both if fits else said, info=info,
                            lines=3, go="/jobs/%s" % i["job"] if i.get("job") else None, needs=False,      # (by time, whatever failed)
                            pills=[(word, "bad" if i.get("state") == "failed" else "dim")] if word else []))
        parts.append(group(day, rows, list="activity", few=STEP))
    if not shown and not queue:
        parts.append({"kind": "status", "icon": "document-open-recent-symbolic", "title": "Nothing here",
                      "desc": "Nothing of this kind in the last 30 days." if host
                      else "Nothing of this kind since the control node's secret store was last opened."})
    if not host:
        parts.append(group("", [go_row("Close store", "Automation stops until the next login.", "Close…", "lock")], where="page"))
    return {"key": "activity", "title": "Audit log of %s" % host if host else "Activity", "sub": "" if host else "Audit log", "parts": parts}


# ---- Module sources ----
def module_sources(sources, checked=False, said="", bad=False, error=""):
    """Module sources as Kiwi Server has them (`sources FLEET list --porcelain`): each source a row with its version and
    its modules, what a check found, Update, and under ⋮ its repository and Remove; Check for updates in the heading;
    then a form to add one. `sources`: [{name, url, tag, commit, modules, error, newest: {tag, commit, error}}]."""
    parts = []
    if said or error:           # what the last change said: its first line, the rest under it
        lines = [x for x in str(error or said).splitlines() if x.strip()] or [""]
        parts.append(group("", [row(lines[0], "\n".join(lines[1:]), lines=0,
                                    icon=["dialog-warning-symbolic", "bad", ""] if bad or error else ["emblem-ok-symbolic", "ok", ""])]))
    if sources is None:
        parts.append({"kind": "status", "icon": "dialog-warning-symbolic", "title": "The module sources could not be read",
                      "desc": error or ""})
        return {"key": "modules", "title": "Module sources", "sub": "", "parts": parts}
    rows = []
    for x in sources:
        version = x.get("tag") or ("commit " + x["commit"][:12] if x.get("commit") else "a local folder")
        new = x.get("newest") or {}
        newer = bool(new.get("tag")) and new.get("commit") != x.get("commit")
        pills = ([("could not ask", "dim")] if new.get("error") else [("%s is out" % new["tag"], "warn")] if newer
                 else [("the newest", "dim")] if checked and x.get("url") else [])
        menu = ([{"label": "Repository", "line": x["url"].split("//", 1)[-1], "do": x["url"]}] if x.get("url") else [])
        menu.append({"label": "Remove…", "line": "Its modules can then no longer be used", "do": "source-remove:%s" % x["name"], "apart": True,
                     "ask": ["Remove %s?" % x["name"], "Its modules can then no longer be used. A machine that uses them needs "
                                                      "them taken off first.", "Remove"]})
        has = facts.listed(x.get("modules") or [], TEXT_LIMITS["sub"] - len(version) - 3)
        rows.append(row(x["name"], "%s · %s" % (version, has or ("not read" if x.get("error") else "no modules")),
                        info=info_of("" if has.endswith((x.get("modules") or [""])[-1]) else ", ".join(x["modules"]), x.get("error")),
                        pills=pills, tip=new.get("error") or "", mark=("source", x["name"]), menu=menu,
                        buttons=[button("Update to %s" % new["tag"] if newer else "Update", "source-update:%s" % x["name"],
                                        "suggested" if newer else "")] if x.get("url") else []))
    if not rows:
        rows.append(row("None yet: only the built-in modules."))
    parts.append(group("Module sources", rows, info="Extra modules from git repositories, pinned until updated.",
                       buttons=[button("Check for updates", "sources-check", "flat")] if sources else []))
    parts.append({"kind": "form", "title": "Add source", "do": "source-add", "submit": button("Add source", "source-add", "suggested"),
                  "info": "Templates and scripts run as root: trusted sources only.",
                  "fields": [{"name": "url", "label": "Repository URL", "hint": "https://…",
                              "pattern": r"https://[A-Za-z0-9.:-]+/[A-Za-z0-9._~/-]+", "required": True},
                             {"name": "name", "label": "Name", "hint": "empty: from the URL", "pattern": "[a-z0-9][a-z0-9-]{0,39}"},
                             {"name": "ref", "label": "Version", "hint": "empty: its newest version tag",
                              "pattern": "[A-Za-z0-9][A-Za-z0-9._/-]{0,99}"}]})
    parts.append({"kind": "note", "text": "How a source of your own is made:",
                  "links": [("An app of your own", "https://kiwi-network.eu/docs/server/kiwi-server/own-apps/")]})
    return {"key": "modules", "title": "Module sources", "sub": "", "parts": parts}


# ---- forms of setting rows: Access rules, Linked networks (Settings draws its sections in one the same way) ----
def field(title, name, kind, value="", sub="", hint="", options=(), info="", buttons=(), mark=None):
    """A setting in a form (a `sheet`): `name` is what the form sends, the name the page's own form sent ("all.family");
    kind switch (sent as "yes" when on, not at all when off), entry, choice (options: [(value, label)]), text (a text box),
    hidden (sent as it is). Kiwi Server draws it as an AdwSwitchRow, AdwEntryRow (the hint in its title), AdwComboRow;
    the page as a setting row of Settings (uihtml.setting). `info`: its ⓘ."""
    return row(title, sub, mark=mark or ("field", name), buttons=list(buttons), field={
        "name": name, "post": name, "kind": kind, "type": "str", "value": value, "hint": hint, "help": info, "doc": "",
        "options": [{"value": v, "label": label} for v, label in options], "set": False, "secret": False, "error": ""})


def tied(rows, pairs):
    """A sheet's switches, of which some go with another one (`pairs`: {its name: the other's}): on whenever that one is."""
    back = {other: name for name, other in pairs.items()}
    return [dict(r, field=dict(r["field"], **dict({"with": pairs[r["field"]["name"]]} if r["field"]["name"] in pairs else {},
                                                 **({"ties": back[r["field"]["name"]]} if r["field"]["name"] in back else {})))) for r in rows]


def sheet(parts, do, label="Save", note="Only what you change is saved.", own=False, style="suggested", ask=None):
    """Groups of setting rows saved together, with one Save at their foot (the page: Enter in a field is Save; Kiwi
    Server: the window's bar for changes and Ctrl+S, as the area is staged). A button inside does its own thing. `own`: Kiwi Server
    draws the button at its foot too (a page of its own); `ask`: its question before it."""
    return dict({"kind": "sheet", "do": do, "parts": list(parts), "buttons": [button(label, do, style, ask)], "note": note}, **({"own": True} if own else {}))


def with_typed(parts, typed):
    """A sheet's parts with what was typed and not saved yet (`typed`: {name: value}, a switch there only when on), for Kiwi
    Server, which draws them anew while a list is searched."""
    def of(r):
        f = r.get("field")
        if f and f["kind"] != "hidden":
            v = typed.get(f["name"])
            r = dict(r, field=dict(f, value=bool(v) if f["kind"] == "switch" else f["value"] if v is None else v))
        return dict(r, expand=[of(x) for x in r["expand"]]) if r.get("expand") else r
    return [dict(p, **{k: with_typed(p[k], typed) if k == "parts" else [of(r) for r in p[k]] for k in ("rows", "parts") if p.get(k)}) for p in parts]


def typed_fields(parts):
    """Every field's name in these parts (what a sheet sends)."""
    out = []
    for p in parts:
        for r in p.get("rows") or []:
            for x in [r] + list(r.get("expand") or []):
                if x.get("field"):
                    out.append(x["field"]["name"])
        out += typed_fields(p.get("parts") or [])
    return out


ACCESS_INFO = "Default deny: the master and each machine allow only these rules. Apply after changes."
ADMIN_INFO = ("Control page, Portainer, Pi-hole, backups. Not in All VPN without Admin services or a per-machine allow.")
EXIT_INFO = ("The master its devices exit through to the Internet. When that master is unreachable, a desktop switches to the "
             "other. A phone with Kiwi fetches its new WireGuard config; a WireGuard app scans its new QR code.")
ONION_DESC = ("Public via Tor; with client authorization, keyholders only. Exits at the master.")
BLOCK_INFO = "Blocked wins over what another group of the device allows."
ACCESS_CHOICES = (("yes", "Allowed"), ("no", "Not allowed"), ("block", "Blocked"))
PORT_INFO = "Put ! before a port or linked network to block it, for example !lychee:22 or !kiwi2."
KINDS = {"group": "VPN group", "lan": "LAN group", "network": "linked network"}


def reaches(w, m, o=None):
    """What a group reaches of one machine, in a line (Kiwi Server's row of the machine)."""
    o = o or w["open"]["machines"].get(m["name"]) or {"whole": False, "services": [], "ports": []}
    if w["open"].get("all") or o["whole"]:
        return "all of it" + ("" if o["whole"] else ", with Everything on the VPN")
    pages = [s for s in m["services"] if s not in m.get("admin", [])]
    apps = bool(w["open"].get("apps"))
    single = [s for s in o["services"] if not (apps and s in pages)] + [":" + p for p in o["ports"]]
    return ", ".join((["its services, with Every app"] if apps and pages else []) + single) or "nothing"


def access_extra(w, machines):
    """The entries without a choice of their own, including blocks of whole machines and ranges."""
    extra = ["%s:%s" % (x, p) for x, o in w["open"]["machines"].items() for p in o["ports"]] + list(w["open"].get("other") or [])
    shown = {"peers", "admin", "internet"} | {s + "." + m["name"] for m in machines if not m.get("master") for s in m["services"]}
    return extra + ["!" + e for e in w.get("block") or [] if e not in shown]


def access(rules, hidden=None, loose=(), error="", saved="", follow=False):
    """Access rules as Kiwi Server has them: each group of the VPN, LAN group and linked network with what it reaches now,
    opening to the choices per machine and service; the onion services; a new group; one Save for all of it. `rules`:
    `access --porcelain` ({who, machines, masters}); `hidden`: `onion --porcelain` by "service.machine" (None: not
    read, then not shown and not touched); `loose`: devices in no group. The fields are named as the page's own form
    named them: access_changes() and onion_wanted() read them back, for both sides."""
    parts = []
    if saved:           # (follow: every machine fetches a saved change itself, as after a Save in Settings: settings_saved)
        parts.append(group("", [row("Saved", "The machines take it within a minute", icon=["emblem-ok-symbolic", "ok", ""],
                                    info=info_of(saved), lines=0) if follow else
                                row("Saved", "The machines get it with the next Apply", icon=["emblem-ok-symbolic", "ok", ""],
                                    info=info_of(saved), lines=0,
                                    buttons=[button("Update network", "update-all", "suggested")])], where="page"))
    if error or not rules:
        parts.append(group("", [failed("Rules not read", error)]))
        return {"key": "access", "title": "Access rules", "sub": "", "parts": parts}
    who = rules.get("who") or []
    machines = [m for m in rules.get("machines") or [] if not m.get("master")]
    masters = list(rules.get("masters") or [])
    inner = [group("", desc="Per-group access.", info=ACCESS_INFO, link="docs/network.md")]
    for w in who:
        n, kind = w["name"], w["kind"]
        is_group = kind in ("group", "lan")
        rows = []

        def permission(title, name, word, allowed, **kw):
            if kind != "group":
                return field(title, name, "switch", allowed, **kw)
            value = "block" if word in (w.get("block") or []) else "yes" if allowed else "no"
            return field(title, name, "choice", value, options=ACCESS_CHOICES, **kw)

        if is_group:
            rows.append(field("All VPN", "all." + n, "switch", bool(w["open"].get("all"))))
            rows.append(field("Every app", "apps." + n, "switch", bool(w["open"].get("apps")),
                              sub="Every machine's services, no admin services"))
        for m in machines:
            o = w["open"]["machines"].get(m["name"]) or {"whole": False, "services": [], "ports": []}
            inside = [field("All of it", "m.%s.%s" % (n, m["name"]), "switch", bool(o["whole"]))]
            inside += [permission(s, "s.%s.%s.%s" % (n, m["name"], s), s + "." + m["name"], s in o["services"],
                                  sub="This is an admin service." if s in m.get("admin", []) else "")
                       for s in m["services"]]
            rows.append(row(m["name"], reaches(w, m, o), expand=inside, mark=("machine", "%s.%s" % (n, m["name"])), find=" ".join(m["services"])))
        rows.append(field("Ports, linked networks" if kind == "group" else "Single ports", "p." + n, "entry", " ".join(access_extra(w, machines)),
                          hint="like lychee:22 !kiwi2" if kind == "group" else "like lychee:22",
                          info=PORT_INFO if kind == "group" else ""))
        if kind == "group":
            rows.append(permission("Reach other devices", "peers." + n, "peers", bool(w.get("peers"))))
            rows.append(permission("Internet egress", "internet." + n, "internet", bool(w.get("internet"))))
            if len(masters) > 1:
                rows.append(field("Exit through", "exit." + n, "choice", w.get("exit") or masters[0],
                                  options=[(x, x) for x in masters], info=EXIT_INFO))
        if is_group:
            rows.append(permission("Admin services", "admin." + n, "admin", bool(w.get("admin")), info=ADMIN_INFO))
        else:
            rows.append(row("Allowed IPs, exit", "Under Linked networks", go="/federation"))
        devices = ", ".join(w.get("devices") or [])
        desc = " · ".join(x for x in (KINDS.get(kind, kind), w["range"]) if x)
        more = []                       # (what does not fit there is in its info)
        for said in ["Now: %s." % w["says"]] + (["Blocked: %s." % w["blocks"]] if w.get("blocks") else []):
            if more or len(desc) + len(said) + 2 > TEXT_LIMITS["desc"]:
                more.append(said)
            else:
                desc = desc + (" " if desc.endswith(".") else ". ") + said
        more = info_of(*more, ("Devices: " + devices) if devices else "", BLOCK_INFO if kind == "group" else "")
        inner.append(group(n, rows, desc=desc, info=more, key="who:" + n, fold=len(who) > 2))
    if hidden is not None:
        rows = []
        for m in rules.get("machines") or []:
            if not m["services"]:
                continue
            mine = {k[:-len(m["name"]) - 1]: v for k, v in hidden.items() if k.endswith("." + m["name"])}
            usable = set(m["tor"] if m.get("tor") is not None else m["services"]) - set(m.get("admin") or []) | set(mine)
            inside = []
            for s in sorted(usable):
                has = mine.get(s)
                what = "%s.%s" % (s, m["name"])
                inside.append(field(s, "on.%s.%s" % (m["name"], s), "switch", bool(has),
                                    sub=onion_words(has["address"]) if has else "not an onion service",
                                    # (the whole address: its Copy, as on Services; the line shows it shortened)
                                    buttons=([button("Copy", "copy:http://" + has["address"], icon="edit-copy-symbolic")] if has else [])
                                    + [button("New address", "onion-new:" + what, "flat",
                                                    ask=["A new address for %s?" % what, "The old address stops answering with the "
                                                         "machine's next apply, and whoever had it needs the new one. Its authorized "
                                                         "clients and their keys stay.", "New address"])] if has else []))
                inside.append(field("%s: authorized clients" % s, "who.%s.%s" % (m["name"], s), "entry",
                                    " ".join(has["clients"]) if has else "", hint="empty: anyone"))
                inside += [row(c, "%s: may open it with a client authorization key" % s,
                               buttons=[button("Show key", "onion-key:%s:%s" % (what, c), "flat")]) for c in (has or {}).get("clients") or []]
            inside += [field("%s: Tor unverified" % s, "anyway.%s.%s" % (m["name"], s), "switch", False,
                             sub="Needs its VPN address. Onion anyway?")
                       for s in m["services"] if s not in usable and s not in (m.get("admin") or [])]
            if inside:
                rows.append(row(m["name"], ", ".join(s for s in sorted(mine)) or "none", expand=inside, mark=("onion", m["name"])))
        if rows:
            inner.append(group("Onion services", rows + [field("", "tor", "hidden", "1")], info=ONION_DESC, key="tor",
                               desc="Addresses that open with Tor Browser, without your VPN."))
    inner.append(group("New group", [
        field("Name", "new", "entry", hint="like interns"),
        field("Subnet", "new_lan", "entry", hint="empty: a VPN group",
              info="A subnet (192.168.20.0/24: a guest Wi-Fi, a VLAN) makes a LAN group: each machine enforces it itself."),
        field("Initial access", "new_as", "choice", "nothing", options=(
            ("nothing", "Nothing"), ("apps", "Every app"), ("all", "All, incl. admin")),
            info="Nothing: set access after saving. Every app: users. All VPN and admin: admins' devices.")],
        desc="A device goes into it under Devices, Add device."))
    waits = {n: d for n, d in (rules.get("devices") or {}).items() if d.get("waits")}
    for n, d in waits.items():
        parts.append(group(n, [row("Waits for Apply", groups_wait(d), dot="warn", lines=0)]))
    parts.append(sheet(inner, "access-save"))
    said = ["Devices in no group that reach everything on the VPN" if loose else
            "New devices in no group reach nothing" if waits else "Devices in no group reach nothing"]
    for i, n in enumerate(loose or []):         # (each one's VPN group page, where it is moved into one: 514)
        said += [": " if not i else ", ", said_link(n, "device-group:%s" % n)]
    parts.append({"kind": "note", "text": said_plain(said + ["."]), "said": said + ["."]})
    return {"key": "access", "title": "Access rules", "sub": "", "parts": parts}


def access_changes(rules, typed):
    """The Access rules' fields as sent (`typed`: {name: value}, a switch there only when on) back into what each group
    and linked network may reach: {who: {reach, peers, internet, admin, exit}}, for control.save_access and Kiwi Server
    (access.change_argv makes the commands of both)."""
    from . import access as accessmod
    machines = [m for m in rules.get("machines") or [] if not m.get("master")]
    changes = {}
    for w in rules.get("who") or []:
        n = w["name"]
        vpn = w["kind"] == "group"
        if not any(key.split(".")[1:2] == [n] for key in typed):
            continue
        extra = str(typed.get("p." + n, "")).split()
        block = [e[1:].lower() for e in extra if vpn and e.startswith("!")]
        if "p." + n not in typed:
            block += [e[1:] for e in access_extra(w, machines) if e.startswith("!")]

        def allowed(key, word, had):
            value = typed.get(key)
            if vpn and (value == "block" or value is None and word in (w.get("block") or [])):
                block.append(word)
                # A pre-existing block may mask a grant. Saving an unrelated field must keep both.
                return had and word in (w.get("block") or [])
            return value in ("yes", "on", "1", True)

        reach = ["apps"] if "apps." + n in typed and w["kind"] in ("group", "lan") else []
        for m in machines:
            host = m["name"]
            whole = "m.%s.%s" % (n, host) in typed
            if whole:
                reach.append(host)
            for service in m["services"]:
                word = service + "." + host
                if allowed("s.%s.%s.%s" % (n, host, service), word, word in w["reach"]) and not whole:
                    reach.append(word)
        reach += [e for e in extra if e not in reach and not (vpn and e.startswith("!"))]
        if "all." + n in typed and w["kind"] in ("group", "lan"):
            reach = ["all"]
        changes[n] = dict(reach=accessmod.from_ticks(reach, [m["name"] for m in machines]),
                          **{k: allowed(k + "." + n, k, bool(w.get(k))) for k in accessmod.FLAGS})
        if typed.get("exit." + n):
            changes[n]["exit"] = str(typed["exit." + n])
        if vpn:
            if "b." + n in typed:   # a page opened before the update
                block = str(typed["b." + n] or "").lower().split()
            changes[n]["block"] = list(dict.fromkeys(block))
    return changes


def onion_wanted(machines, typed):
    """The onion services' fields as sent, back into what control.save_onion takes: ({"service.machine": [authorized
    clients] or None}, {made although not seen to work through Tor})."""
    wanted, anyway = {}, set()
    for m in machines:
        for s in m["services"]:
            what = "%s.%s" % (s, m["name"])
            if "anyway.%s.%s" % (m["name"], s) in typed:
                anyway.add(what)
            wanted[what] = (str(typed.get("who.%s.%s" % (m["name"], s), "")).lower().split()
                            if "on.%s.%s" % (m["name"], s) in typed else [] if what in anyway else None)
    return wanted, anyway


LINK_DESC = ("Exchange link files (public: master IP, WireGuard key, VPN subnet, domain). Nothing shared by default.")
LINKED_INFO = ("Shared targets (machine, machine:port, service) from its Allowed IPs. Exit: enable here, Allow as exit there. Apply after changes.")


def link_end_ask(n, p, theirs=None, groups=()):
    """The question before the link with the network `n` ends, on both sides alike: what stops, as this network knows it. `theirs`:
    what that one shares with this one ([]: nothing; None: it did not say); `groups`: the VPN groups whose rules name it."""
    p = p or {}
    share, ex, by_range = p.get("share") or [], p.get("exit"), {v: k for k, v in (p.get("groups") or {}).items()}
    who = [by_range.get(x, x) for x in p.get("from") or []]
    lines = ["%s%s no longer reaches %s." % (n, " (%s)" % facts.listed(who) if who else "", facts.listed(share))] if share else []
    if theirs:
        lines.append("You no longer reach %s there." % facts.listed(theirs))
    elif theirs is None:
        lines.append("What it shares with you is not known.")
    elif not share:
        lines.append("Nothing is shared.")
    if groups:
        lines.append("VPN groups that lose it: %s." % facts.listed(groups))
    if ex:
        lines.append("Your master is the exit again%s." % (" for %s" % facts.listed(ex) if isinstance(ex, list) else ""))
    if p.get("internet"):
        lines.append("%s loses its exit through your master." % n)
    return ["End the link with %s?" % n, "\n".join(lines), "End link"]


def linked_networks(partners, cas=None, error="", saved=False, said=(), signed=None, apply=(), opened=None, groups=None, ended=""):
    """Linked networks as Kiwi Server has them: how to link one (this network's link file, theirs), then each linked network
    with what is shared with it, its Allowed IPs, exit both ways and its CA certificate, one Save for all. `partners`:
    federation.yaml ({name: {share, from, exit, internet, mesh, domain, endpoint}}); `cas`: {name: {offered, why, mark}}
    where known. The fields are named as the page's own form named them (federation_changes() reads them back).
    `said`: Link network's lines (control.link_said); `apply`: the machines whose Apply brings the link to them, their
    Apply beside the last line, which says so; after a Save (`saved`) the machines whose Apply brings that
    (control.linked_apply), their Apply beside Saved.
    `opened`: {name: what that network shares with this one (None: it did not say)}; `groups`: {name: the VPN groups whose rules
    name it}, both for the question of End link… (link_end_ask); `ended`: the network whose link just ended here, `apply` the
    machines whose Apply takes it off them.
    `signed`: {file, for, text}, the certificates this network's CA just signed for a network that has its domain
    (control.take_card), shown once: Kiwi Server's `link --accept` writes them beside the link file it opened."""
    cas, parts = cas or {}, []
    if said:
        first, rest = said[0], list(said[1:-1] if apply else said[1:])      # (the last line names who applies: its row)
        rows = [row("Link file taken", first, icon=["emblem-ok-symbolic", "ok", ""], lines=0)] + [row("Note", x, lines=0) for x in rest]
        if apply:
            rows.append(row("Not applied", said[-1].rstrip("."), lines=0, buttons=[
                button("Apply" if len(apply) == 1 else "Apply %s" % m, "apply:" + m, "suggested") for m in apply]))
        parts.append(group("", rows, where="page"))
    if signed:
        them = signed["for"]
        parts.append(group("Return to %s" % them, [
            row(signed["file"], "Certificates for %s's machines" % them, lines=0,
                buttons=[button("Download", "download:%s:%s" % (signed["file"], signed["text"]), "suggested"),
                         button("Copy", "copy:" + signed["text"])])],
            desc="%s's admin takes it as their link file. Shown once." % them,
            info="Same domain as %s: its machines get other names, signed by your CA, once it applies this file." % them,
            where="page", once=True))
    if saved:           # (who takes it, with their Apply, as after Link network: nothing to type, nothing to look for)
        who = ", ".join(apply[:-1]) + " and " + apply[-1] if len(apply) > 1 else "".join(apply)
        parts.append(group("", [row("Saved", "%s: at next apply" % who if len(apply) == 1 else
                                    "%s: at next apply" % who if apply else "", icon=["emblem-ok-symbolic", "ok", ""],
                                    lines=0, buttons=[button("Apply" if len(apply) == 1 else "Apply %s" % m, "apply:" + m, "suggested")
                                                      for m in apply])], where="page"))
    if ended:           # (one Apply for all of them: the master lets the peer go, the others its CA, its way and its rules)
        parts.append(group("", [row("Link with %s ended" % ended, "%s: at next apply" % facts.listed(apply) if apply else "", lines=0,
                                    icon=["emblem-ok-symbolic", "ok", ""], info="%s's page says so if it is online then." % ended,
                                    buttons=[button("Apply", "apply-these:" + ",".join(apply), "suggested")] if apply else [])],
                           where="page"))
    if error:
        parts.append(group("", [failed("Not read", error)]))
    if not partners:
        parts.append({"kind": "status", "icon": "network-workgroup-symbolic", "title": "No linked networks",
                      "desc": "Each reaches only what you share with it; one can be the other's exit.",
                      "buttons": [button("Link a network…", "link", "suggested")]})
    parts.append(group("Link a network", [
        row("Link file", "Give it to the other network's admin", buttons=[button("Save…", "link-card")]),
        row("Their link file", "The other network's admin gives it to you", buttons=[button("Open…", "link-take")], where="app"),
        row("Own network", "Local network: links both ways",
            buttons=[button("Open…", "link-fleet")], where="app")], info=LINKED_INFO,
        link="docs/design/federation.md", key="link"))
    if not partners:                    # (the long how-to behind the ⓘ beside the empty state's own words)
        parts[-1] = dict(parts[-1], desc="Give each other your link files.", info=LINK_DESC)
    # (their link file pasted, or opened from a file into the field: file)
    parts.append({"kind": "form", "title": "", "do": "link-take", "where": "page", "submit": button("Link network", "link-take", "suggested"),
                  "fields": [{"name": "card", "label": "Their link file", "kind": "text", "hint": "federation-card: 1 …", "required": True,
                              "file": True}]})
    if not partners:
        return shown_back({"key": "federation", "title": "Linked networks", "sub": "", "parts": parts}, signed)
    inner = []
    for n, p in partners.items():
        p = p or {}
        ex = p.get("exit")
        c = cas.get(n)
        off = bool(c) and not c["offered"]
        said = "Its CA changed: take its link file again" if c and c.get("other") else \
            "Not offered: its link file brought no CA" if off and c.get("missing") else "Not offered" if off else \
            "New since %s: import it again" % _day(c["since"]) if c and c.get("since") else "%s's pages open without a warning" % n
        why = "" if not c or c.get("other") else "Take their link file again to bring it." if c.get("missing") else c["why"] if off else \
            "Where the old one is imported." if c.get("since") else ""
        # (no CA in its link file: theirs taken again brings it, under Link a network on this same place)
        ca = row("CA certificate", said, info=info_of(why, "Fingerprint %s" % c["mark"] if c and c.get("mark") else ""),
                 buttons=[button("Save…", "partner-ca:" + n)] if not c or c["offered"] and not c.get("other") else
                 [button("Their link file…", "link")] if c.get("missing") or c.get("other") else [], mark=("ca", n))
        ask = link_end_ask(n, p, (opened or {}).get(n), (groups or {}).get(n) or ())
        gone = [row("%s ended the link" % n, "On %s" % _day(p["ended"]), icon=["dialog-warning-symbolic", "warn", ""], lines=0,
                    buttons=[button("End link…", "link-end:" + n, ask=ask)], mark=("ended", n))] if p.get("ended") else []
        inner.append(group(n, gone + [
            field("Shared here", "share." + n, "entry", " ".join(p.get("share") or []), hint="e.g. cloud.papaya",
                  info="What %s may reach of this network: the same as its row under Access rules." % n),
            field("Allowed IPs", "from." + n, "entry", " ".join(p.get("from") or []), hint="empty: all of %s" % n,
                  info="VPN groups, addresses or networks of %s that may come in, like devices or 10.10.3.0/24." % n),
            field("Exit through %s" % n, "exit." + n, "switch", bool(ex),
                  sub="Egress via %s's master" % n,
                  info="%s has to allow that on its side." % n),
            field("VPN groups only", "exit_groups." + n, "entry", " ".join(ex) if isinstance(ex, list) else "",
                  hint="empty: every device", info="Like field staff's phones: only their devices exit through %s, the others through "
                                                   "your own master." % n),
            field("Allow as exit", "internet." + n, "switch", bool(p.get("internet")),
                  sub="%s egress via your master" % n,
                  info="To the Internet only, never to your machines."),
            ca], desc=".%s · VPN %s%s" % (p.get("domain") or "?", p.get("mesh") or "?",
                                                                   " · at %s" % p["endpoint"] if p.get("endpoint") else ""), key="partner:" + n,
            menu=[{"label": "End link…", "line": "What is shared stops", "do": "link-end:" + n, "ask": ask, "apart": True}]))
    parts.append(sheet(inner, "federation-save"))
    return shown_back({"key": "federation", "title": "Linked networks", "sub": "", "parts": parts}, signed)


def shown_back(place, signed):
    """Linked networks with the certificates to send back, for a controller as `shown_once` (never in the place)."""
    if signed:
        once_of(place, {"title": "Return to %s" % signed["for"], "value": signed["text"],
                        "text": "%s: %s's admin takes it as their link file." % (signed["file"], signed["for"])})
    return place


def federation_changes(partners, typed):
    """Linked networks' fields as sent, back into federation.yaml's: {name: {share, from, exit, internet}} (exit: the VPN
    groups that leave that way, True for every device, False)."""
    return {n: {"share": str(typed["share." + n]).split() if "share." + n in typed else list((p or {}).get("share") or []),
                "from": str(typed.get("from." + n, "")).split(),
                "exit": (str(typed.get("exit_groups." + n, "")).split() or True) if "exit." + n in typed else False,
                "internet": "internet." + n in typed} for n, p in partners.items()
            if any(k + "." + n in typed for k in ("share", "from", "exit", "exit_groups", "internet"))}    # linked while the form was open


# ---- Accounts ----
SSO_MODULES = ("git", "cloud", "paperless", "vault", "immich", "control", "control-page")      # what the accounts can sign people in to
PUBLIC_SSO = ("git", "cloud")       # what keeps the public accounts' people apart from the network's own (cli.PUBLIC_CALLBACKS)
SSO_MODULE = {"control-page": "control"}       # (a sign-in that is no module of its own: the module it comes with)


def factor_preview(names):
    """The consequence of switching on Require 2FA, beside that setting."""
    sentence = "%s %s one at their next login." % (_either_and(names), "adds" if len(names) == 1 else "add")
    return "If you turn this on,\n" + textwrap.fill(sentence, width=50, break_on_hyphens=False)


def account_people(raw, play_group="", missing=()):
    """`accounts FLEET list` (Kanidm's people) as both sides show them: [{name, display, jabber, games, admin, computers}]."""
    out = []
    for p in raw or []:
        name = (p.get("name") or [""])[0]
        groups = [str(g) for g in p.get("memberof") or []]
        out.append({"name": name, "display": (p.get("displayname") or [name])[0], "jabber": any(g.startswith("jabber@") for g in groups),
                    "games": bool(play_group) and any(g.startswith(play_group + "@") for g in groups),
                    "admin": any(g.startswith("admins@") for g in groups), "computers": any(g.startswith("computers@") for g in groups),
                     "tech": any(g.startswith("tech@") for g in groups), "role": may.role_of_groups(groups),
                     "off": not scim.active(p, time.time())})
        if name in missing and out[-1]["role"] and not out[-1]["off"]:
            out[-1]["missing_factor"] = True
    return sorted(out, key=lambda p: p["name"])


def accounts_host(listed, kind="accounts"):
    """The web address of an accounts app's sign-up (id.papaya.example), from the listing; kind: its module."""
    return ((listed or {}).get("accounts_at") or {}).get(kind) or ""


# the kinds beside the network's accounts, as a button's `do` names them, with the switch `kiwi-server accounts` takes
ACCOUNT_KINDS = {"xmpp": "--jabber", "public": "--public"}
INVITE_TITLES = {"": "New invite code", "xmpp": "New XMPP invite code", "public": "New public invite code"}


def account_kind(rest):
    """What follows a button's verb, `[KIND:]WHAT` -> (kind or "", what)."""
    kind, colon, what = str(rest or "").partition(":")
    return (kind, what) if colon and kind in ACCOUNT_KINDS else ("", str(rest or ""))


def request_row(r, now, **kw):
    """A sign-up request: who, their own words (what fits; the whole behind the ⓘ) and how long ago."""
    when = "%s ago" % short(now - (r.get("at") or now))
    why, more = beside(r.get("why"), TEXT_LIMITS["sub"] - len(when) - 3)
    return row(r["name"], " · ".join(x for x in (why, when) if x), lines=0, info=more, **kw)


# what Accept makes, by the kind of the sign-up page (signup.py make_account)
REQUEST_GETS = {"": ("An account in Kanidm, no groups", "Sets the password with a reset link; no email."),
                "xmpp": ("An XMPP address", "Its password is shown with the request code, once."),
                "public": ("A public account in Kanidm", "No admin rights, no VPN, no desktop.")}


def review_rows(r, kind, now):
    """What a request unfolds to under Review (backlog 521 D, the owner, 26 Dec 2026: "click on review, then it pops down
    and you click deny or accept ... better not that you accidentally accept someone"): who, their words whole, when,
    what Accept makes; Deny and Accept at its foot, the only place they are."""
    tag = kind + ":" if kind else ""
    gets, how = REQUEST_GETS[kind]
    at = r.get("at") or now
    return [row("Name", r["name"], property=True, lines=0),
            row("They wrote", " ".join(str(r.get("why") or "").split()) or "–", property=True, lines=0),
            row("Asked", "%s · %s ago" % (util.at(at, "%d %b %H:%M"), short(now - at)), property=True, lines=0),
            row("Request code", "…%s" % r["hint"], property=True, lines=0),       # (the group's ⓘ says what it is for)
            row("Invite code", "Signed up without one", property=True, lines=0),
            row("Gets", gets, property=True, lines=0, info=how),
            row("", buttons=[button("Deny", "signup-deny:%s%s" % (tag, r["hint"]),
                                    ask=["Deny %s?" % r["name"], "They are told no when they come back with their request code.", "Deny"]),
                             button("Accept", "signup-accept:%s%s" % (tag, r["hint"]), "suggested")])]


def _requests(waiting, kind, now):
    """Accounts' Waiting for you: each request with ONE button, Review, which unfolds the row (`opens`: the label of the
    button that opens an expander row, on each side; a controller without it opens the row when it is tapped)."""
    rows = [dict(request_row(r, now, mark=("request", r["name"]), pills=[({"xmpp": "XMPP", "public": "public"}[kind], "dim")] if kind else []),
                 info="", opens="Review", expand=review_rows(r, kind, now))
            for r in waiting]
    return rows or [row("Nobody is waiting", icon=["emblem-ok-symbolic", "dim", ""])]


def _invites(invites, kind, now):
    tag = kind + ":" if kind else ""
    rows = []
    for i in reversed(list(invites or [])):
        live = bool(i.get("live"))
        rows.append(row("Code …%s" % i["hint"], "%s · used %d of %d%s" % (
            i.get("note") or "for anyone", i.get("used") or 0, i.get("uses") or 1,
            " · %s more" % short((i.get("until") or now) - now) if live else ""), pills=[] if live else [("expired", "dim")], gap=True,
            buttons=[button("Revoke", "invite-revoke:%s%s" % (tag, i["hint"]),
                            ask=["Revoke the code …%s?" % i["hint"], "Nobody can sign up with it any more.", "Revoke"])] if live else []))
    return rows or [row("No invite codes yet", "New invite code, below, makes one to give a person.", lines=0)]


def _invite_form(kind):
    tag = ":" + kind if kind else ""
    return {"kind": "form", "title": INVITE_TITLES[kind], "do": "invite-make" + tag,
            "submit": button("Make invite code", "invite-make" + tag, "suggested"),
            "info": "It is shown once. Give it to the person; they enter it at /join%s." % (
                {"xmpp": " on the XMPP server's web address", "public": " of the public accounts"}.get(kind, ", with a name of their choice")),
            "fields": [{"name": "note", "label": "Note", "hint": "only for you to remember"},
                       {"name": "uses", "label": "Uses", "value": "1", "pattern": "[0-9]{1,2}", "number": True},
                       {"name": "days", "label": "Valid for (days)", "value": "14", "pattern": "[0-9]{1,2}", "number": True}]}


BACK_TO_ACCOUNTS = {"to": "/accounts", "label": "Accounts"}


# ---- Add machine, Add device: a place per step -----------------------------------------------------------
# What it is, how it gets its system (a computer: how it is managed), then its form: the choices are addflow's and
# addone's, and so are the forms' fields. The page posts a form to its ROUTES; Kiwi Server runs kiwi-server.
def add_rows(f, value=None):
    """One field of addflow.fields or addone.fields as a setting row (`field()`)."""
    kind = {"check": "switch", "password": "password", "choice": "choice"}.get(f["type"], "entry")
    value = f.get("default") if value is None else value
    r = field(f["label"], f["name"], kind, value if kind == "switch" else "" if value is None else str(value),
              sub=f.get("sub") or "", hint=f.get("placeholder") or "", info=f.get("info") or f.get("help") or "")
    r["field"].update({k: f[k] for k in ("required", "pattern", "most", "suggestions", "shut", "when") if f.get(k)})
    if kind == "choice":
        r["field"]["options"] = [dict(o) for o in f.get("choices") or []]
    return r


def add_choice(xs, where):
    return [row(t, x, go=where + k, pills=[("untested", "warn")] if more and more[0] else []) for k, t, x, *more in xs]


def add_machine_place(kind="", way=None, alone=False, master="", fields=(), catalogue=(), given=None):
    """A step of Add machine: its kinds, a kind's ways, or a way's form (`way`: addflow.way's, `fields`: its
    addflow.fields, `catalogue`: the modules its apps are picked from, `given`: {field: value} known already)."""
    title = next((t for k, t, _x in addflow.KINDS if k == kind), "")
    place = {"key": "add-machine", "title": "Add machine", "sub": title, "back": {"to": "/machines", "label": "Machines"}}
    if not title:
        return dict(place, parts=[group(addflow.ASK["kind"], add_choice(addflow.KINDS, "/machines/add?kind="))])
    here = "/machines/add?kind=" + kind
    if not way:
        return dict(place, back={"to": "/machines/add", "label": addflow.ASK["kind"]}, parts=[group(addflow.ASK["way"], add_choice(
            [(w["key"], w["title"], w["text"], w.get("untested")) for w in addflow.ways(kind, alone, master)], here + "&way="))])
    form, given = way["form"], given or {}
    preset = next((f for f in fields if f["name"] == "preset"), None)
    own = [f for f in fields if f["type"] not in ("apps", "sign-in", "server") and f is not preset]
    parts = [group("", [add_rows(f, given.get(f["name"])) for f in own if not f.get("advanced")])]
    if any(f["type"] == "sign-in" for f in fields):         # (a login in the browser, then the server picked: each side's own)
        desc = "Pick it after the login." + (" It is erased." if providers.installs(way["key"]) else "")
        if way.get("untested"):
            desc += " Untested: nobody has tried %s with an account yet." % way["title"]
        desc = " ".join(x for x in (desc, providers.iso_words(way["key"])) if x)
        parts.insert(0, {"kind": "slot", "name": "hoster", "title": "Your server", "desc": desc})
    if any(f.get("advanced") for f in own):
        parts.append(group("More settings", [add_rows(f, given.get(f["name"])) for f in own if f.get("advanced")]))
    if preset:
        if preset["choices"] and preset["default"] not in [o["value"] for o in preset["choices"]]:
            preset = dict(preset, default=preset["choices"][0]["value"])
        ticked = next((o["apps"] for o in preset["choices"] if o["value"] == preset["default"]), [])
        parts += [group("Apps", [add_rows(preset)], desc="A preset, then what else it runs"),
                  {"kind": "apps", "name": "modules", "post": "modules", "fold": True, "title": "", "desc": "", "on": ticked, "categories": [
                      {"title": g, "apps": [{"value": x["name"], "label": x["title"], "help": x["text"]} for x in xs]}
                      for g, xs in addflow.parts(catalogue)]}]
    return dict(place, sub="%s · %s" % (title, way["title"]), back={"to": here, "label": addflow.ASK["way"]}, parts=[
        sheet(parts, "add-machine:%s:%s:%s" % (form, kind, way["key"]), addflow.GO.get(form, "Add machine"),
              "" if providers.takes_no_iso(way["key"]) else addflow.NEXT.get(form, ""))])


def add_device_place(kind="", way="", groups=(), pick="", name="", missing="", alone=False, people=None):
    """A step of Add device: smartphone or PC, how a PC is managed, or the form (addone.fields). `missing`: what the network
    lacks for it (addone.missing), `alone`: it has no master yet, `people`: whose it may be (addone.person_field)."""
    title = next((t for k, t, _x in addone.KINDS if k == kind), "")
    place = {"key": "add-device", "title": "Add device", "sub": title, "back": {"to": "/devices", "label": "Devices"}}
    if title:           # (the title names the thing)
        place.update(title=addone.TITLES[kind], sub="")
    else:
        return dict(place, parts=[group(addone.ASK["kind"], add_choice(addone.KINDS_ALONE if alone else addone.KINDS, "/add?kind=")),
                                  {"kind": "note", "text": "A server, a board or a router:", "links": [("Add machine", "/machines/add")]},
                                  {"kind": "note", "text": "A PC in your network already:" if alone else "A PC on your VPN already:", "links": [("Add controller", "/controllers")]}])
    if kind == "pc" and not way:
        return dict(place, back={"to": "/add", "label": addone.ASK["kind"]}, parts=[
            group(addone.ASK["way"], add_choice([w for w in addone.PC_WAYS if w[0] != "vpn" or not alone], "/add?kind=pc&way="))])
    what, title = way or kind, next((t for k, t, _x in addone.PC_WAYS if k == way), "")
    asked = addone.fields(what, groups, pick, name, alone, people)
    parts = [group(title, [add_rows(f) for f in asked])]
    if missing:
        lacks, _dot, then = missing.partition(". ")
        parts.insert(0, group("", [row(lacks, then.rstrip("."), icon=["dialog-warning-symbolic", "warn", ""], go="/machines")]))
    after = "No master yet: it joins on your Wi-Fi." if alone and kind == "phone" else addone.NEXT.get(what, "")
    form = sheet(parts, "add-device:" + what, addone.GO.get(what, "Add device"), after, own=any(f.get("when") for f in asked))
    return dict(place, sub=title, back={"to": "/add?kind=pc", "label": addone.ASK["way"]} if way else {"to": "/add", "label": addone.ASK["kind"]},
                parts=[dict(form, controller="auto" if any(f["name"] == "manage" for f in asked) else "")])


def account_new_place(kind=""):
    """New account (or public account), a page of its own (docs/design/look.md: a form is a page, never a dialog)."""
    do = "account-new" + (":" + kind if kind else "")
    return {"key": "account-new", "title": "New public account" if kind else "New account", "sub": "", "back": BACK_TO_ACCOUNTS, "parts": [
        {"kind": "form", "title": "", "do": do, "key": "acc-name", "submit": button("Create account", do, "suggested"),
         "info": "Give the reset link to the person so they can set a password or passkey.",
         "desc": "" if kind else addone.DISPLAY_HELP,
         "fields": [{"name": "name", "label": "Name", "hint": "lowercase letters and digits", "pattern": scim.NAME.pattern,
                     "required": True}] + ([] if kind else [{"name": "display", "label": "Display name"}])}]}


LINK_UNSENT = "We could not tell the person."
LINK_NOTE = "The link works once within a day."


def link_for(name):
    return "Give it to %s." % name


def account_link_place(name, public=False, unreachable=False):
    do = "account-link-make:" + ("public:" if public else "") + name
    return {"key": "account-link", "title": "Reset link", "sub": "", "back": BACK_TO_ACCOUNTS, "parts": [
        {"kind": "form", "title": name, "do": do, "submit": button("Make link", do, "suggested"),
         "fields": [{"name": "tell", "label": "Tell the person", "kind": "check", "value": "1",
                     "hint": "We cannot reach this person." if public or unreachable else ""}]}]}


def account_display_place(name, display):
    do = "account-update:" + name
    return {"key": "account-display", "title": "Display name", "sub": name, "back": BACK_TO_ACCOUNTS, "parts": [
        {"kind": "form", "title": name, "do": do, "submit": button("Save", do, "suggested"),
         "desc": addone.DISPLAY_HELP, "fields": [{"name": "display", "label": "Display name", "value": display}]}]}


def invite_place(kind=""):
    """New invite code (for the accounts, XMPP's or the public accounts), a page of its own."""
    return {"key": "invite-new", "title": INVITE_TITLES[kind], "sub": "", "back": BACK_TO_ACCOUNTS,
            "parts": [dict(_invite_form(kind), title="")]}


IMPORT_INFO = ("Columns: name, display name, groups (computers, tech, admins …). Any wrong line: nothing is made. "
               "At most 150 per file.")


def account_import_place(text=""):
    """Import CSV: many accounts at once, a page of its own (backlog 186, B1)."""
    return {"key": "account-import", "title": "Import CSV", "sub": "", "back": BACK_TO_ACCOUNTS, "parts": [
        {"kind": "form", "title": "", "do": "account-import", "submit": button("Import", "account-import", "suggested"),
         "info": IMPORT_INFO, "link": "docs/accounts.md#from-a-csv-file",
         "fields": [{"kind": "text", "name": "csv", "label": "CSV", "file": True, "accept": ".csv,text/csv,text/plain",
                     "hint": "name,display name,groups\nanna,Anna Berg,computers tech", "value": text, "required": True}]}]}


def used_text(day):
    """A new account whose name a deleted one had until `day`: Forgejo and Immich keep its name and address for that person."""
    return "In use before, until %s. Forgejo and Immich may refuse the new person: Erase everywhere…, the earlier account's entries only." % day


def account_imported_place(people):
    """What an import made: each new account's reset link, shown this once; the ones there already; what failed."""
    ok, bad = ["emblem-ok-symbolic", "ok", ""], ["dialog-warning-symbolic", "bad", ""]
    made = [p for p in people if p.get("link")]
    rows = [row(p["name"], p["link"], copy=True, lines=0, buttons=[button("Copy", "copy:" + p["link"], icon="edit-copy-symbolic")])
            for p in made]
    there = [row(p["name"], "Groups: %s" % (", ".join(p["groups"]) or "none"), icon=ok) for p in people if p.get("exists")]
    failed = [row(p["name"], "Not made" if p.get("error") else "Groups not set: %s" % ", ".join(p["failed"]), icon=bad)
              for p in people if p.get("error") or p.get("failed")]
    used = [row(p["name"], used_text(p["used"]), icon=bad, lines=0) for p in made if p.get("used")]
    parts = []
    if rows:
        parts.append(group("Reset links", rows, desc="Shown once. One per person, valid for a day.", once=True))
    if used:
        parts.append(group("Names in use before", used))
    if failed:
        parts.append(group("Failed", failed))
    if there:
        parts.append(group("Existing", there))
    return {"key": "account-imported", "title": "Imported", "sub": "%d new, %d existing" % (len(made), len(there)),
            "back": BACK_TO_ACCOUNTS, "parts": parts}


def account_erase_place():
    """Erase someone deleted before: what is left of a person in the apps, found by their account's name."""
    return {"key": "account-erase", "title": "Erase someone deleted before", "sub": "", "back": BACK_TO_ACCOUNTS, "parts": [
        {"kind": "form", "title": "", "do": "account-erase", "submit": button("Find their data", "account-erase", "suggested"),
         "info": "Delete takes the account only: their files, documents and photos stay in the apps. This finds them by the "
                 "account's name.", "link": "docs/control-reference.md#erase-a-person-everywhere",
         "fields": [{"name": "name", "label": "Their account's name", "pattern": "[a-z][a-z0-9_-]{1,31}", "required": True}]}]}


OFFBOARD_INFO = "Jobs of the control node, one after the other; a restart does not stop them. Off: not rotated, they may still know it."
OFFBOARD_ACCESS_INFO = ("At once: no login with this account anywhere, their logins here end, their controllers and VPN devices are removed. "
                        "Their files stay.")
OFFBOARD_STATES = {"ok": ("done", "ok"), "running": ("running", "dim"), "waiting": ("waiting", "dim"), "failed": ("failed", "bad"),
                   "skipped": ("not rotated", "dim"), "begun": ("under way", "dim")}
TAKES_INFO = "Nobody: it stays with the disabled account, and colleagues lose what that account shared with them."
TAKES_INFO_ALONE = "The user of that name is disabled. Nobody: what is theirs stays there. Not theirs: the user is left as it is."
GIVES_INFO = "Their access in the apps ended first. Nothing is deleted: what is not handed over stays with the disabled user."
TAKES_NOBODY = "What nobody takes over stays with the disabled account, and its shares and public links end."
USERS_DESC = "Hand over the files, then disable the user"
USERS_INFO = "Delete API keys made with the shared login too: they work on after its password is rotated."
OFFBOARD_NONE = "None is set as theirs: Controllers, Person…"
OFFBOARD_WHOSE = "First say whose these are: one may be theirs"
OFFBOARD_LAST = "Network password is emergency only: no page login is left"
LAST_ADMIN = "The last admin: only the network password logs in then"


# (beside a new recovery key where admins have accounts. The days: Control.ADMIN_KEPT_HOURS)
KEY_ALONE = "Without an admin's device only this key opens the closed secret store, or lets you in when Accounts has not answered for 7 days."


def ways_in(admins, enrolled, own, tried, remove_admin="", remove_device="", remove_factor=""):
    """Name each remaining login, own device and confirmed key after the proposed change."""
    left = set(admins) - {remove_admin}
    ways = ["%s's account" % n for n in sorted(left.intersection(enrolled) - {remove_factor})]
    ways.extend("%s (%s's device)" % (n, p) for n, p in sorted(own.items()) if p in left and n != remove_device)
    if tried:
        ways.append("the recovery key (checked %s)" % util.at(tried, "%d %b %Y").lstrip("0"))
    return ways


def recovery_warnings(admins, own, tried, enrolled=None):
    """One warning in the existing confirmation. Password networks keep their per-person reset advice."""
    if enrolled is not None:
        def warn(**change):
            ways = ways_in(admins, enrolled, own, tried, **change)
            if not ways:
                return " No known way back in remains."
            # (an account logs in only while the store is open, and these devices open it)
            left = {n: p for n, p in own.items() if n != change.get("remove_device") and p != change.get("remove_admin")}
            if own and not left and not (tried and len(ways) == 1):
                return " No admin's device is left then: only the recovery key opens the secret store."
            return " The only known way back in is %s." % ways[0] if len(ways) == 1 else ""
        return {"remove_admin": {name: warn(remove_admin=name) for name in admins},
                "remove_device": {name: warn(remove_device=name) for name in own}}

    def left(name, others, devices):
        ways = [way for way, have in (("another admin", others), ("their own phone or computer", devices),
                                      ("the recovery key", tried)) if have]
        if not ways:
            return " %s has no known way back in." % name
        if len(ways) == 1:
            return " %s can get back in only with %s." % (name, ways[0])
        return ""

    people, devices = {}, {}
    counts = Counter(own.values())
    for name in admins:
        people[name] = " %s can no longer send reset links." % name
        if len(admins) == 2:
            other = next(iter(admins - {name}))
            people[name] += left(other, False, counts[other])
    for device, name in own.items():
        devices[device] = " %s can no longer make a reset link on this device." % name
        devices[device] += left(name, len(admins) > 1, counts[name] > 1)
    return {"remove_admin": people, "remove_device": devices}


def offboard_whose(v):
    """May a controller nobody was asked about be theirs? Then nothing says yet what they knew (offboard.UNKNOWN)."""
    from . import offboard
    return bool(v.get("unset")) and any(s["why"] == offboard.UNKNOWN for s in v.get("steps") or [])


def offboard_named(c):
    """A controller the audit log names them at, and that is somebody else's now ({name, person, day})."""
    return "%s's now. They used it on %s" % (c["person"], c["day"])


def last_admin(v):
    return OFFBOARD_LAST if v.get("emergency_only") else LAST_ADMIN


def only_admin(people, leaving=()):
    """The one account of `people` (account_people) that is an admin and can log in; "" with another one, or none."""
    names = [p["name"] for p in people if p["admin"] and not p.get("off") and p["name"] not in leaving]
    return names[0] if len(names) == 1 else ""


SIGN_ON_USERS = ("cloud", "git", "paperless", "immich")
SIGN_ON_INFO = "Nobody: the user stays with its own password, and that person's account starts empty."


def joined_words(got, host):
    """What `accounts join` answered (its JSON), in one line: a job of the control node, done, or noted until the next apply."""
    if got.get("users") and not any(u["account"] for u in got["users"]):
        return "The control node is saving your choice." if got.get("job") else "Nobody will take over."
    if got.get("job"):
        return "The control node hands over on %s now: Activity shows it" % host
    waits = [u["user"] for u in got.get("users") or [] if u["account"] and not u["done"]]
    return "%s: handed over with the next apply of %s" % (facts.listed(waits, 40), host) if waits else "Handed over on %s" % host


def sign_on_pairs(v, join):
    """Keep a choice of Nobody even after connection if it cancels a pending or suggested account."""
    offered = {u["user"] for u in v.get("users", []) if (u.get("noted") or u.get("account")) not in (None, "", "-")}
    return ["%s=%s" % (user, account) for user, account in sorted(join.items())
            if account and (account != "-" or not v["connected"] or user in offered)]


def sign_on_place(v):
    """Enable single sign-on for an app that people use already (`v`: handover.users with the machine, and the network's admins): who has a
    user of its own there, and which account takes it over; afterwards the same for the ones that are left (Own users)."""
    rows, asks = [], False
    app, foot = v["title"].partition(" (")[2].rstrip(")") or v["title"], v.get("connected")
    for u in v["users"]:
        has = u["has"] or "nothing yet"
        if u["how"] == "join":
            asks = True
            rows.append(field(u["user"], "join:" + u["user"], "choice", u.get("noted") or u["account"] or "-", sub=beside(has)[0],
                              options=[("-", "Nobody")] + [(a, a) for a in v["accounts"]]))
        elif u["how"] == "email":
            email = u.get("email")
            address = "%s uses %s." % (u["account"], email) if email else ""
            rows.append(row(u["user"], has, value=address if len(address) <= 140 else email, lines=0))
        else:
            rows.append(row(u["user"], beside("%s. Forgejo asks to link at the first login" % has)[0] or has, lines=0))
    if v.get("more"):
        rows.append(row("%d more" % v["more"], "Not listed", info=info_of("One by its name: kiwi-server accounts NETWORK join %s@%s USER=ACCOUNT" % (v["app"], v["host"]))))
    admins = ([row(facts.listed(v["admins"], TEXT_LIMITS["title"]), "The network's admin%s" % ("" if len(v["admins"]) == 1 else "s"))] if v.get("admins") else []) + (
        [row(v["admin"], "%s's own admin" % app, pills=[(LOGIN_CHIPS["emergency"], "dim")])] if v.get("admin") else [])
    desc = "Which account takes over?" if asks else ""
    if v["app"] == "immich":
        desc = "Immich links an account only if it uses the same email address."
    parts = [group("Users there now", rows or [row("None", "Everybody there has an account", lines=0)], desc=desc,
                   info=SIGN_ON_INFO if asks else ""), group("Admins", admins)]
    parts = [p for p in parts if p["rows"]]
    head = {"key": "account-sign-on", "back": BACK_TO_ACCOUNTS, "title": "Own users" if foot else "Enable single sign-on",
            "sub": "%s · %s" % (v["title"], v["host"])}
    if foot and not asks:
        return dict(head, parts=parts)
    return dict(head, parts=[sheet(parts, "sso-go:%s:%s" % (v["app"], v["host"]), "Hand over" if foot else "Enable single sign-on",
                                   "" if foot else "Then apply %s." % v["host"], own=True, style="suggested",
                                   ask=["Hand these users over?", "What is theirs goes to the account. Then they log in with it.", "Hand over"] if foot else None)])


def take_words(x):
    """What of a person an app has, as its line in Who takes over? says it (`x`: handover.look)."""
    if x.get("error"):
        return "No answer: look there first"
    has = x["has"] or "nothing yet"
    return has if x.get("account", True) else "User %s: %s" % (x["user"], has)


def take_field(x, name, alone):
    """The choice who takes over in one app (`x`: its row, with who has a user there). A list that is cut says so."""
    people = [tuple(p) for p in x["people"]]
    more = "The first %d of %d people with a user there. Another one: kiwi-server accounts NETWORK handover" % (len(people), len(people) + x["more"]) if x.get("more") else ""
    return dict(field(x["title"], name, "choice", "-", sub=beside(take_words(dict(x, account=not alone)))[0] or x["has"],
                      options=people + [("-", "Nobody"), ("", "Not theirs")] if alone else [("-", "Nobody")] + people), **({"info": info_of(more)} if more else {}))


def takes_over(v):
    """Who takes over? (backlog 742): a row for each app with something of theirs and a choice of who has a user there; one without
    such a way has its line By hand in this group. Without accounts it goes by the user's name, and that user is off then: "Not theirs" leaves it."""
    alone, rows = not v.get("account", True), []
    for x in v.get("take") or []:
        if x["error"]:
            rows.append(row(x["title"], take_words(x), info=info_of(x["error"]), buttons=[button("Open", "https://" + x["at"])] if x.get("at") else []))
        elif x["user"] and x["app"] in ("cloud", "git", "paperless") and (x["has"] or alone):
            rows.append(take_field(x, "take:" + x["key"], alone))
    rows += [hand_row(h) for h in v.get("hand") or [] if h.get("group") == "take"]
    if v.get("take_error") and not v.get("take"):
        rows.append(row("Apps", "They could not be asked now", info=info_of(v["take_error"])))
    return [group("Who takes over?", rows, info=TAKES_INFO_ALONE if alone else TAKES_INFO)] if rows else []


def hand_row(h):
    """A line only a person can do, before the offboarding begins."""
    return row(h["title"], h["why"], lines=0, info=info_of(h.get("info")), buttons=[button(h.get("open") or "Open", h["do"])] if h.get("do") else [])


def offboard_place(v):
    """Offboard NAME (offboard.py, backlog 184): what ends and what is made new, with one button; once it is under way the
    same lists with how far each is. `v`: Offboarding.view."""
    name, rec = v["name"], v.get("record")
    alone = not v.get("account", True)      # (nobody's account: the name that stands at a controller or a device)
    head = {"key": "account-offboard", "back": {"to": "/controllers", "label": "Controllers"} if alone else BACK_TO_ACCOUNTS,
            "sub": "No account" if alone else v["display"] if v.get("display") not in (None, "", name) else ""}
    if rec:
        return dict(head, title="Offboarding %s" % name, parts=_offboard_state(name, rec))
    access = [] if alone else [row("Account", "Disabled, no admin any more" if v.get("admin") else "Disabled: no login anywhere")]
    if v.get("last_admin") and v.get("mode") != "accounts":
        gone = v.get("emergency_only")
        access.insert(0, row("Last admin", last_admin(v), lines=0, dot="bad" if gone else "warn", go="/controllers"))
    if not alone:
        access.append(row("Apps", "Sessions, API keys and SSH keys end", info=LOSES))
    access += [row(c["name"], "Controller: removed") for c in v["controllers"]]
    access += [row(d, "VPN device: removed") for d in v["devices"]]
    whose = offboard_whose(v)
    if not v["controllers"] and not whose:
        access.append(row("No controllers", OFFBOARD_NONE, lines=0, go="/controllers"))
    # (a controller nobody was asked about may be theirs: it stays, unless a person says whose it is first)
    if whose:
        access.append(row("Whose controllers?", OFFBOARD_WHOSE, dot="warn", go="/controllers"))
    access += [row(c, "Controller without a person: it stays", lines=0, go="/controllers") for c in v.get("unset") or []]
    access += [row(c["name"], offboard_named(c), lines=0, go="/controllers") for c in v.get("named") or []]
    users = [hand_row(h) for h in v["hand"] if h.get("group") == "users"]
    hands = [hand_row(h) for h in v["hand"] if not h.get("group")]
    takes = takes_over(v)
    parts = [group("Access", access, info="" if alone else OFFBOARD_ACCESS_INFO)] + takes
    if users:
        parts.append(group("Users in the apps", users, desc=USERS_DESC, info=USERS_INFO))
    if v["steps"]:
        parts.append(group("Rotate", tied([field(s["title"], "rotate:" + s["key"], "switch", s["on"], sub=s["why"]) for s in v["steps"]],
                                          {"rotate:" + s["key"]: "rotate:" + s["with"] for s in v["steps"] if s.get("with")}), info=OFFBOARD_INFO))
    if hands:
        parts.append(group("By hand", hands, desc="What only you can change. Listed until done."))
    return dict(head, title="Offboard %s" % name, parts=[sheet(parts, "account-offboard-go:" + name, "Offboard %s" % name, "", own=True, style="destructive", ask=[
        "Offboard %s?" % name, "Their access ends now%s Then the control node rotates what is switched on.%s" % (
            "." if alone else ", in the apps too. " + (TAKES_NOBODY if any(r.get("field") for p in takes for r in p["rows"]) else LOSES), v.get("warning", "")), "Offboard"])])


def _offboard_state(name, rec):
    def checking_account(s):
        return s["key"] == "account" and s["state"] in ("begun", "failed")

    def line(s):
        said, kind = OFFBOARD_STATES[s["state"]]
        kindof, tag, rest, buttons, menu = s["key"].partition(":")[0], "%s:%s" % (name, s["key"]), "", [], []
        sub = {"account": "Disabled", "controller": "Controller: removed", "device": "VPN device: removed"}.get(kindof) or s.get("why") or ""
        if kindof == "device" and s["state"] == "skipped":
            sub = "It stays on the VPN" if s.get("back") is not False else "Still off the VPN: a master did not answer"
        elif kindof == "device" and s["state"] != "ok" and "cut" in s:     # (what the last look found on the masters)
            sub = "Off the VPN. Removed after the job that runs" if s["cut"] else "Still on the VPN: a master did not answer"
        elif kindof == "over" and s["state"] == "ok":     # (what was found there afterwards, not what was to go there)
            sub = "Nothing of theirs is there" if not s["to"] else "Nothing was left to hand over" if s.get("came") == "" else beside(
                "%s has it%s" % (s["to"], ": " + s["came"] if s.get("came") else ""))[0] or "%s has it" % s["to"]
        elif kindof == "controller" and s["state"] == "waiting":
            sub = "Refused. Removed after the job that runs"
        waits, error = s.get("waits") or [], str(s.get("error") or "")
        if checking_account(s):
            sub, rest = beside(error or s.get("why"), 50)
        elif s["state"] == "failed":
            sub, rest = beside(error)       # (whole in the line, or behind the ⓘ; where it is about names, the line has some of them)
            if rest and s.get("pins") and error.startswith("Still"):
                sub = "Still the old value: %s" % facts.listed(s["pins"], TEXT_LIMITS["sub"] - 21)
            elif rest and waits:
                sub = "No report: %s" % facts.listed(waits, TEXT_LIMITS["sub"] - 11)
        elif s["state"] == "begun" and s.get("disk_waits") and (kindof == "luks" or not waits):
            sub = "Waiting for the old disk password to be removed."
        elif s["state"] == "begun" and (kindof == "luks" or waits):   # its job is over; what has to follow says so in its next report
            sub = "Waits for a report of: %s" % facts.listed(waits, TEXT_LIMITS["sub"] - 23)
            rest = "" if sub.endswith(": " + ", ".join(waits)) else info_of("%s that wait: %s" % ("Desktops" if kindof == "luks" else "Machines",
                                                                                             ", ".join(waits)))
        elif s["state"] == "begun":         # its job is over, the rotation is not: Rotate keys says who it waits for
            sub = "A rotation from before ends first, then a new one" if s.get("older") else "Done once every machine has the new one"
            buttons.append(button("Rotate keys", "lost", "flat"))
        if s["state"] == "failed" and s.get("people") is not None:      # (it answers now: its choice stands below)
            said, kind, sub = "not handed over yet", "warn", s["why"]
        elif s["state"] == "failed":
            buttons.append(button("Retry", "offboard-retry:" + tag))
        elif s["state"] == "skipped":
            buttons.append(button("Retry" if kindof in ("device", "controller", "off") else "Hand over" if kindof == "over" else "Rotate", "offboard-retry:" + tag))
            said = "not handed over" if kindof == "over" else said
        if s.get("job") and s["state"] in ("running", "failed"):
            buttons.append(button("Job", "offboard-job:" + s["job"], "flat"))
        if s["state"] in ("failed", "waiting", "begun") and kindof != "account" and (s.get("with") not in going or s.get("pins") or waits):
            menu.append({"label": "Skip", "line": {"over": "It stays with the disabled user", "off": "The user stays on"}.get(kindof, "Left as before the offboarding"), "do": "offboard-skip:" + tag})
        return row(s["title"], sub, pills=[(said, kind)], buttons=buttons, menu=menu, info=rest)

    def hand(h):
        if h["done"]:
            return []
        if h["key"].startswith("added:"):       # a VPN device they added: Devices' own Remove…, with its question
            d = h["key"][len("added:"):]
            first = [button("Remove…", "device-remove:" + d, "flat", ["Take %s off the VPN?" % d, "Its connection stops working at once.", "Remove"])]
        else:
            first = [button(h.get("open") or "Open", h["do"], "flat")] if h.get("do") else []
        return first + [button("Done", "offboard-done:%s:%s" % (name, h["key"]))]
    going = {s["key"] for s in rec["steps"] if s["state"] != "skipped"}
    ends = [s for s in rec["steps"] if s["key"].partition(":")[0] in ("account", "off", "controller", "device")]
    alone = not any(s["key"] == "account" for s in rec["steps"])
    gives = [s for s in rec["steps"] if s["key"].startswith("over:")]
    rotations = []
    for step in rec["steps"]:
        if step not in ends and step not in gives:
            rotations.append(line(step))
            rotations.extend(row(desk, why, lines=0) for desk, why in (step.get("disk_waits") or {}).items())
    access = []
    for s in ends:
        main = line(s)
        access.append(main)
        if not checking_account(s):
            continue
        actions = s.get("actions") or {}
        if s.get("disabled") is not None and s.get("waits") and (actions or not main["sub"]):
            from . import offboard, people
            if (s.get("error") or s.get("why")) == offboard.signout_words(s["waits"]):
                main.update(sub="", info="")  # Only the retry list itself is replaced by the rows.
            if not main["sub"]:
                main["sub"] = "Kiwi will retry the sign-outs below."
            for key in s["waits"]:
                host, _, app = key.partition("/")
                retry = "Kiwi will retry on %s." % host
                sub, info = (actions[key], retry) if key in actions else beside(retry, 50)
                access.append(row(people.TITLES.get(app, app), sub, info=info))
        # A long reply from the accounts can lose whole sentences in an info bubble.
        if main["info"] and len(s.get("error") or "") > TEXT_LIMITS["info"]:
            main.update(value=s["error"], info="")
    parts = [group("Access", access), group("Rotate", rotations, info=OFFBOARD_INFO)]
    for title, which, more in (("Users in the apps", "users", {"desc": USERS_DESC, "info": USERS_INFO}), ("Who takes over?", "take", {"info": GIVES_INFO}), ("By hand", None, {})):
        rows = [line(s) for s in gives if which == "take"] + [row(h["title"], h["why"], lines=0, pills=[("done", "ok")] if h["done"] else [], buttons=hand(h), info=info_of(h.get("info")))
                for h in rec["hand"] if h.get("group") == which]
        if rows:
            parts.insert(1 if which else len(parts), group(title, rows, **more))
        if which == "take":         # (an app that did not answer before: who takes over there is said now)
            open_ = [s for s in gives if s["state"] == "failed" and s.get("people") is not None]
            parts[2:2] = [sheet([group("Hand over now" if s is open_[0] else "", [
                take_field({"title": s["title"], "app": s["key"][5:].partition("@")[0], "user": s["user"], "has": s["has"], "people": s["people"]}, "to", alone)])], "offboard-give:%s:%s" % (name, s["key"]), "Hand over", "", own=True)
                          for s in open_]
    return [p for p in parts if p.get("rows") or p["kind"] == "sheet"]


def offboard_rows(recs):
    """Accounts' group while somebody is being offboarded: who, and what is left."""
    from . import offboard
    rows = []
    for r in recs or []:
        steps = [s for s in r["steps"] if s["state"] != "skipped"]
        done, bad = sum(s["state"] == "ok" for s in steps), sum(s["state"] == "failed" for s in steps)
        hand = sum(not h["done"] for h in r["hand"])
        # (left out while nobody could say what they knew: the rest that is done is not all of it)
        out = sum(s["state"] == "skipped" and s.get("why") == offboard.UNKNOWN for s in r["steps"])
        said = ["%d of %d done" % (done, len(steps))] + (["%d failed" % bad] if bad else []) + (["%d not rotated" % out] if out else []) + (
            ["%d by hand" % hand] if hand else [])
        rows.append(row(r["name"], " · ".join(said), dot="bad" if bad else "", buttons=[button("Open", "account-offboard:" + r["name"])],
                        go="account-offboard:" + r["name"]))
    return rows


SCIM_INFO = ("SCIM 2.0 for Entra ID and Okta via their on-premises provisioning agent: accounts created, changed, "
             "disabled, deleted; group members.")


def scim_place(v, shown=None):
    """SCIM token… (Accounts ⋮), a place of its own: the tenant URL to copy, the token there (when it was made, by whom)
    with New token (it replaces it) and Withdraw…, a new token shown once. `v`: {url, made: {made, by} or None, error}."""
    url, made, ok = v.get("url") or "", v.get("made"), ["emblem-ok-symbolic", "ok", ""]
    parts = []
    if shown and shown.get("value"):
        parts.append(group("", [row(shown["title"], shown.get("text") or "", icon=ok, lines=0),
                                row(shown["value"], shown.get("note") or "", copy=True, lines=0,
                                    buttons=[button("Copy", "copy:" + shown["value"], icon="edit-copy-symbolic")])],
                           where="page", once=True))
    if v.get("error"):
        parts.append(group("", [row(v["error"], icon=["dialog-warning-symbolic", "bad", ""], lines=0)]))
    rows = [row("Tenant URL", url, copy=True, lines=0, gap=bool(made),
                buttons=[button("Copy", "copy:" + url, icon="edit-copy-symbolic")] if url else [])]
    if made:
        rows.append(row("Token", "Made %s by %s" % (util.at(made.get("made") or 0, "%d %b %Y"), made.get("by") or "?"),
                        buttons=[button("New token", "scim-make", "", ["Replace the SCIM token?", "The current token stops working.",
                                                                       "Replace"])],
                        menu=[{"label": "Withdraw…", "line": "Provisioning stops", "do": "scim-drop", "apart": True,
                               "ask": ["Withdraw the SCIM token?", "Provisioning stops until a new token is set.", "Withdraw"]}]))
    else:
        rows.append(row("Token", "None yet", gap=True, buttons=[button("Make token", "scim-make", "suggested")]))
    parts.append(group("Provisioning", rows, info=SCIM_INFO, link="docs/accounts.md#from-entra-id-or-okta-scim"))
    return once_of({"key": "scim", "title": "SCIM token", "sub": "", "back": BACK_TO_ACCOUNTS, "parts": parts}, shown)


def in_fours(mark):
    """A CA's mark as two people compare it, one reading it out: 7F3A 91C4 …"""
    mark = str(mark or "").upper()
    return " ".join(mark[i:i + 4] for i in range(0, len(mark), 4))


NO_CA = "No CA yet"


def use_link(domain, sites, fallback, mark):
    """Only the network's own status page, else the control page's name."""
    ending = "." + str(domain or "home").strip(".").lower()
    site = next((s for s in sites if s.startswith("status.") and s.lower().endswith(ending)), fallback)
    return "https://%s/#use=%s" % (site, mark) if site else ""


def use_network(v):
    """Use this network (Devices): the QR code a phone scans in Kiwi to use the network's services, and under it the mark of the
    network's CA, for a phone without a camera at hand. Nothing in it is secret; that it is shown here and not on the status page
    is what makes it worth comparing (whoever forges that page forges what stands on it). `v`: {link, mark}; no mark: no CA yet."""
    parts = []
    if not v.get("mark"):
        parts.append({"kind": "status", "icon": "dialog-information-symbolic", "title": NO_CA,
                      "desc": "The network's first apply makes it."})
    else:
        parts.append({"kind": "slot", "name": "use-code"})
        parts.append(group("", [
            row("Scan it in Kiwi", "Use a network, on a phone that is on this network's VPN or LAN", lines=0),
            row(in_fours(v["mark"]), "CA fingerprint. Without the QR code, Kiwi shows one too: both have to be the same", copy=True, lines=0,
                buttons=[button("Copy", "copy:" + in_fours(v["mark"]), icon="edit-copy-symbolic")]),
            row("Link", v["link"], copy=True, lines=0, buttons=[button("Copy", "copy:" + v["link"], icon="edit-copy-symbolic")])],
            desc="For people who only use its services. It holds no secret and needs no account.",
            info="It names the network's status page and its CA. After a CA rotation it is another one."))
    return {"key": "use", "title": "Use this network", "sub": "", "back": {"to": "/devices", "label": "Devices"}, "parts": parts}


def once_of(place, shown):
    """A place that shows a code once (an invite code, a reset link): `shown_once` for a controller, which shows it in
    its own dialog and keeps it nowhere (the page draws the part marked `once`)."""
    if shown and shown.get("value"):
        place["shown_once"] = [{"title": shown["title"], "text": shown.get("text") or "", "code": shown["value"],
                                "note": shown.get("note") or "", **({"warning": shown["warning"]} if shown.get("warning") else {})}]
    return place


ROLE_MENU = (("admin", "Make admin…", "Does everything on the control page"),
              ("operator", "Make operator", "Starts jobs and updates"),
              ("viewer", "Make viewer", "Sees the network, changes nothing"),
              ("none", "Take role away", "No login to the control page"))


def role_menu(p, last="", warning=""):
    """An account's role on the control page (may.GROUPS), under its ⋮: the ones it does not have. Asked first where
    somebody becomes an admin, or is none any more (`last`: what to know before the last admin is none)."""
    has, out = p.get("role") or "none", []
    for role, label, line in ROLE_MENU:
        if role == has:
            continue
        e = {"label": label, "line": line, "do": "account-role:%s:%s" % (role, p["name"])}
        if role == "admin":
            e["ask"] = ["Make %s an admin?" % p["name"], "Here at once; in Forgejo, Nextcloud, Immich and Paperless from the next login there.", "Make admin"]
        elif has == "admin":
            e["ask"] = ["Remove the last admin?", last, label] if last else [
                "Is %s no admin any more?" % p["name"], "%s At once, in Forgejo, Nextcloud, Immich and Paperless too." % (
                    {"operator": "An operator from now on.", "viewer": "A viewer from now on."}.get(role, "No role from now on.")), label]
            e["ask"][1] += warning
            e["label"] = label + "…"
        out.append(e)
    return out


LOSES = "Their public links close, and what they shared in Nextcloud stops for colleagues too: hand it over first."
OPEN_INFO = "What an app keeps apart from the account stays until you end it there. Asked once a day, without an answer every 5 minutes."


def access_rows(a):
    """Accounts' group App access (people.status): the apps that were not told yet, what of a former account is still
    open there, and an account that is active again although it was ended."""
    rows = [row("%s: %s" % (w["title"], w["machine"]), beside(w["why"] or "No answer")[0], pills=[("waiting", "warn")], lines=0,
                info=beside(w["why"])[1] if w["why"] else "") for w in (a or {}).get("waiting") or []]
    u = (a or {}).get("unread")
    if u:
        rows.insert(0, row("Public accounts" if u.get("public") else "Accounts", beside(u["why"])[0], pills=[("waiting", "warn")], lines=0, info=beside(u["why"])[1]))
    for x in (a or {}).get("open") or []:
        said = {"links": "%d public link%s: end %s there" % (x["n"], "" if x["n"] == 1 else "s", "it" if x["n"] == 1 else "them"),
                "shared": "another account signs in as the same user"}.get(
            x["what"], "Master password still works: disable the user there" if x["app"] == "vault" else "Not ended: remove the user there")
        rows.append(row(x["name"], "%s: %s" % (x["title"], said), pills=[("still open", "bad")], lines=0))
    rows += [row(x["name"], "Active in the accounts, ended in the apps on %s" % x["day"], pills=[("check", "warn")], lines=0,
                 buttons=[button("Enable", "account-enable:" + ("public:" if x.get("public") else "") + x["name"])],
                 info="A restored older copy of the accounts app can say so. Enable opens the apps again; Disable… ends the login too.")
             for x in (a or {}).get("again") or []]
    return rows


PUBLIC_INFO = ("The accounts-public app: people from outside. No admin rights, no VPN, no desktop. In Forgejo and Nextcloud they "
               "are users apart from the network's own.")


def public_accounts(p, waiting, now):
    """Accounts' sections for people from outside (the module accounts-public, docs/design/two-accounts.md): their accounts,
    with no rights to give, and their invite codes. `p`: {people, invites, waiting, id_host, connectable, error}."""
    parts = []
    if p.get("error"):
        parts.append(group("", [row(p["error"], icon=["dialog-warning-symbolic", "bad", ""], lines=0)]))
    rows = [row(x["name"], x["display"] if x["display"] != x["name"] else "", mark=("public account", x["name"]),
                pills=[("disabled", "warn")] if x.get("off") else [],
                buttons=[button("Enable", "account-enable:public:" + x["name"]) if x.get("off") else
                         button("Reset link", "account-link:public:" + x["name"])],
                menu=([] if x.get("off") else [
                      {"label": "Disable…", "line": "No login, in the apps too. Enable undoes it", "do": "account-disable:public:" + x["name"],
                       "ask": ["Disable the public account %s?" % x["name"], "Its person is logged out everywhere. Their files stay. " + LOSES,
                               "Disable"]}]) + [{"label": "Delete…", "line": "The account only: their files stay in the apps", "do": "account-delete:public:" + x["name"],
                       "apart": True, "ask": ["Delete the public account %s?" % x["name"], "Its person can no longer log in. Their "
                                              "files in Nextcloud or Forgejo stay. " + LOSES, "Delete"]}]) for x in p.get("people") or []]
    parts.append(group("Public accounts", rows or [row("No public accounts yet", "People sign up themselves, or New public account…", lines=0)],
                       desc="Sign-up at %s/join." % p["id_host"] if p.get("id_host") else "", info=PUBLIC_INFO,
                       link="docs/accounts.md#public-accounts",
                       buttons=[button("Invite code…", "accounts:invite-public", "flat"),
                                button("New public account…", "accounts:new-public", "flat")]))
    live = [i for i in p.get("invites") or [] if i.get("live")]
    if live:
        parts.append(group("Public invite codes", _invites(live, "public", now)))
    return parts


def accounts(v, now=None):
    """Accounts as both sides show them (docs/design/look.md; the owner, 12 Dec 2026: "the webui is dogshit … like
    accounts"): who waits for an answer (sign-up requests, XMPP's among them) when someone does, the accounts with New
    account… and Invite code… (pages of their own), each opening to its rights (Admin, Desktop login, the game page;
    Reset link; Erase everywhere and Delete under ⋮), the invite codes that still work, single sign-on folded at the
    foot, and what is rare under the area's ⋮. `v`: {available, people (account_people), invites, waiting, jabber:
    {waiting, invites} or None, public (public_accounts) or None, error, id_host, play (the game page's group is there),
    connectable: [{host, module, label, connected}], export (the control page can hand out the zip),
    shown: what the page shows once (a code, a link, a zip password)}."""
    now = now or time.time()
    parts, ok = [], ["emblem-ok-symbolic", "ok", ""]
    shown = v.get("shown")
    if shown:
        rows = [row(shown["title"], shown.get("text") or "", icon=ok, lines=0)]
        if shown.get("warning"):
            rows.append(row("Warning", shown["warning"], icon=["dialog-warning-symbolic", "warn", ""], lines=0))
        if shown.get("value"):
            rows.append(row(shown["value"], shown.get("note") or "", copy=True, lines=0,
                            buttons=[button("Copy", "copy:" + shown["value"], icon="edit-copy-symbolic")]))
        if shown.get("job"):
            rows.append(row("Download the zip", "Open the job when you have the password", buttons=[button("Open job", "/jobs/" + shown["job"])]))
        parts.append(group("", rows, where="page", once=True))     # (a controller gets it as shown_once, never in the place)
    if v.get("error"):
        parts.append(group("", [failed("No answer", v["error"])]))
    pub = v.get("public")
    pwaiting = list((pub or {}).get("waiting") or [])
    if v.get("waits"):
        parts.append({"kind": "status", "icon": "system-users-symbolic", "title": "Not installed yet",
                      "desc": "The accounts run on %s." % v["waits"], "buttons": [button(v["waits"], "/hosts/%s" % v["waits"], "suggested")]})
        if pub is None:
            return once_of({"key": "accounts", "title": "Accounts", "sub": "", "parts": parts}, shown)
    elif not v.get("available") and pub is None:
        parts.append({"kind": "status", "icon": "system-users-symbolic", "title": "No accounts yet",
                      "desc": "No accounts app. Add it in a machine's Settings.",
                      "buttons": [button("Machines", "/machines", "suggested")]})
        return once_of({"key": "accounts", "title": "Accounts", "sub": "", "parts": parts}, shown)
    people = v.get("people") or []
    j = v.get("jabber")
    site = v.get("id_host") or ""
    waiting = list(v.get("waiting") or [])
    jwaiting = list((j or {}).get("waiting") or [])
    at = [h for h, some in ((site, waiting or jwaiting), ((pub or {}).get("id_host"), pwaiting)) if h and some]
    if waiting or jwaiting or pwaiting:     # (only when someone waits: no "Nobody is waiting" section)
        parts.append(group("Waiting for you", [r for kind, some in (("", waiting), ("xmpp", jwaiting), ("public", pwaiting)) if some
                                               for r in _requests(some, kind, now)],
                           desc="They signed up%s and wait for your answer." % (" at %s/join" % at[0] if len(at) == 1 else "") if at else "",
                           info="Accept creates the account; the user sets a password via the reset link shown with their request code. No email.", link="docs/roles-reference.md#accounts"))
    leaving = {r["name"] for r in v.get("offboarding") or []}
    if leaving:
        parts.append(group("Offboarding", offboard_rows(v["offboarding"])))
    left = access_rows(v.get("access"))
    if left:
        parts.append(group("App access", left, info=OPEN_INFO))
    rows = []
    ruling = [p["name"] for p in people if p["admin"] and not p.get("off")]
    for p in people:
        # (nobody else could log in at the page with an account then)
        last = (OFFBOARD_LAST if v.get("emergency_only") else LAST_ADMIN) + "." if v.get("mode") != "accounts" and ruling == [p["name"]] else ""
        warning = v.get("remove_admin", {}).get(p["name"], "")
        ask = ["Remove the last admin?", last + warning, "Remove"] if last else [
            "Remove %s from admins?" % p["name"], "The account stays." + warning, "Remove"] if warning else None
        rights = [x for x, on in ((p.get("role") or "admin", p.get("role") or p["admin"]), ("tech", p.get("tech")), ("desktop login", p["computers"]), ("game page", p.get("games"))) if on]
        inside = [row("Admin", "Forgejo, Nextcloud, Immich, Paperless, desktops",
                      info="From the next login there; sudo on the managed desktops. Off: at once. In the other apps admins use the shared login.",
                      switch=dict({"on": p["admin"], "do": "account-group:admins:%s:%s" % ("off" if p["admin"] else "on", p["name"])},
                                  **({"ask": ask} if ask else {}))),
                  row("Desktop login", "Logs in to the managed desktops with this account",
                      switch={"on": p["computers"], "do": "account-group:computers:%s:%s" % ("off" if p["computers"] else "on", p["name"])}),
                  row("Tech", "Terminal and KVM on managed desktops",
                      info="No sudo. Without Tech or Admin: no terminal, no programs or scripts of their own (fapolicyd).",
                      switch={"on": bool(p.get("tech")), "do": "account-group:tech:%s:%s" % ("off" if p.get("tech") else "on", p["name"])})]
        if v.get("play"):
            inside.append(row("Game page", "Starts and stops the game servers at the game page",
                              switch={"on": bool(p.get("games")), "do": "account-group:games:%s:%s" % ("off" if p.get("games") else "on", p["name"])}))
        sub = " · ".join(x for x in (p["display"] if p["display"] != p["name"] else "", "XMPP" if p["jabber"] else "") if x)
        missing = p.get("missing_factor")
        if missing:
            sub = "\n".join(filter(None, (sub, "No second factor")))
        rows.append(row(p["name"], sub, **({"dot": "warn"} if missing else {}),
                        pills=([("disabled", "warn")] if p.get("off") else []) + [(x, "dim") for x in rights],
                        expand=inside, mark=("account", p["name"]), needs=bool(missing),
                        buttons=[button("Enable", "account-enable:" + p["name"]) if p.get("off") else
                                 button("Reset link", "account-link:" + p["name"])] + (
                                 [button("Download their data", "account-export:" + p["name"])] if v.get("export") else []),
                        menu=[{"label": "Display name…", "do": "account-display:" + p["name"]}] +
                             ([] if p["name"] in leaving else role_menu(p, last, warning)) + ([] if p.get("off") else [
                              {"label": "Disable…", "line": "No login, in the apps too. Enable undoes it", "do": "account-disable:" + p["name"],
                               "ask": ["Disable the account %s?" % p["name"], " ".join(filter(None, (
                                   last, "Its person is logged out everywhere. Their files stay.", LOSES))) + warning, "Disable"]}]) + ([] if p["name"] in leaving or not v.get("offboards", True) else [
                              {"label": "Offboard…", "line": "Ends access, rotates what they knew", "do": "account-offboard:" + p["name"]}]) + [
                              {"label": "Erase everywhere…", "line": "All app data, then the account",
                               "do": "account-erase:" + p["name"], "apart": True},
                              {"label": "Delete…", "line": "The account only: their files stay in the apps", "do": "account-delete:" + p["name"], "apart": True,
                               "ask": ["Delete the account %s?" % p["name"], " ".join(filter(None, (
                                   last, "Its person can no longer log in anywhere. Their files in Nextcloud or Forgejo stay.", LOSES))) + warning, "Delete"]}]))
    if v.get("available") and not v.get("waits"):
        none = [] if v.get("error") else [row("No accounts yet", "New account…, or an invite code for a person to sign up", lines=0)]
        parts.append(group("Accounts", rows or none,        # (no answer: nobody knows that there are none)
                           # (one blue button: Accept where someone waits, else New account)
                           buttons=[button("Invite code…", "accounts:invite", "flat"),
                                    button("New account…", "accounts:new", "flat" if waiting or jwaiting or pwaiting else "suggested")]))
    live = [i for i in v.get("invites") or [] if i.get("live")]
    if live:                                # (the ones that still work; spent and expired ones are gone)
        parts.append(group("Invite codes", _invites(live, "", now),
                           desc="Given to people to sign up at %s/join." % site if site else ""))
    if j is not None:
        jlive = [i for i in j.get("invites") or [] if i.get("live")]
        parts.append(group("XMPP invite codes", _invites(jlive, "xmpp", now) if jlive else
                           [row("None that works now", "XMPP addresses are kept apart from these accounts.", lines=0)],
                           buttons=[button("XMPP invite code…", "accounts:invite-xmpp", "flat")]))
    if pub is not None:
        parts += public_accounts(pub, pwaiting, now)
    services = [(c, "sso", "") for c in v.get("connectable") or []] + [(c, "sso-public", "public accounts") for c in (pub or {}).get("connectable") or []]
    sso = [row(c["label"], " · ".join(x for x in (c["host"], whose) if x), pills=[("single sign-on on", "ok")] if c["connected"] else [],
               gap=True, menu=[{"label": "Own users…", "line": "Users of this app with a password of its own", "do": "sso-users:%s:%s" % (c["module"], c["host"])}]
               if c["connected"] and do == "sso" and c["module"] in SIGN_ON_USERS else [], buttons=[] if c["connected"] else [button("Enable single sign-on", "%s:%s:%s" % (do, c["module"], c["host"]))])
           for c, do, whose in services]
    on = sum(1 for c, _do, _whose in services if c["connected"])
    parts.append({"kind": "fold", "title": "Single sign-on: %d of %d services" % (on, len(sso)) if sso else "Single sign-on",
                  "parts": [group("", sso or [row("No service that can do so yet", "Forgejo and Nextcloud can")],
                                  desc="Enable, then apply its machine." if sso else "",
                                  info="OpenID Connect: the service logs people in with these accounts; a person's first login "
                                       "makes their user there.")]})
    menu = [{"label": "Import CSV…", "line": "Many accounts at once, with groups", "do": "accounts:import"},
            {"label": "SCIM token…", "line": "Entra ID or Okta provisioning", "do": "accounts:scim"},
            {"label": "Erase deleted user…", "line": "Leftover app data by account name",
             "do": "accounts:erase"}] if v.get("available") else []
    if (pub or {}).get("id_host"):
        menu.insert(0, {"label": "Public sign-up page", "line": "%s/join, for people from outside" % pub["id_host"],
                        "do": "https://%s/join" % pub["id_host"]})
    if site:
        menu.insert(0, {"label": "Sign-up page", "line": "%s/join, where people sign up" % site, "do": "https://%s/join" % site})
    return once_of({"key": "accounts", "title": "Accounts", "sub": "", "parts": parts, "menu": menu}, shown)



# ---- Controllers ----
CONTROLLERS_INFO = ("Kiwi Server and Kiwi app instances, each with its own key. Add controller creates a one-time invite.")
SSHCA_INFO = ("Host certificates for every machine; signed user keys valid for a set time.")


PERSON_INFO = "The audit log names this person, and which controller it was. Older entries stay as they are."
ADMIN_HERE_INFO = "A shared controller says who is logged in; nothing proves it. On: that account's own role counts, admin too."
ADMINS_INFO = "Kanidm group admins: own account and second factor, named in the audit log."
ROLES_INFO = "On: a controller may do what its person's group allows (admins, operators, viewers). Without a person: nothing."
PASSWORD_INFO = "On: the network password logs in only while the store is closed or the accounts are down."


def admins_group(a):
    """Controllers' Admins (backlog 184, step 1): the people who manage the network, each with their own account; the
    network password as the emergency login. `a`: {state: on|off|none|waits (host)|locked|down, people: [{name, display, last}],
    emergency_only, roles (do roles count for the controllers?), why}."""
    a = a or {}
    st, rows = a.get("state"), []
    accounts = a.get("mode") == "accounts"
    add = [button("Add admin…", "add-admin", "flat", icon="list-add-symbolic")] if st in ("on", "off") else []
    if st == "locked":
        rows.append(row("Store closed", "Admins are listed once it is open", lines=0))
    elif st == "none":
        rows.append(row("Account login", "Needs the Accounts app", buttons=[button("Add app…", "add:app", "flat")]))
    elif st == "waits":
        rows.append(row("Account login", "%s is not installed yet" % a["host"], go="/hosts/%s" % a["host"]))
    elif st == "down":
        rows.append(dict(failed("Accounts unreachable", a.get("why")), dot="warn", icon=None))
    else:
        if st == "off":
            rows.append(row("Account login", "Off", buttons=[button("Turn on…", "admins-login:on", "", [
                "Turn on account login?", "Admins log in with their account and second factor.", "Turn on"])]))
        active = [p["name"] for p in a.get("people") or [] if not p.get("off")]
        for p in a.get("people") or []:
            when = "last login %s" % p["last"] if p.get("last") else "no login yet"
            rows.append(row(p["name"], " · ".join(x for x in (p.get("display") if p.get("display") != p["name"] else "", when) if x),
                            mark=("admin", p["name"]), gap=True,
                            buttons=[button("Set password", p["link"], "suggested")] if p.get("link") else [],
                            menu=[{"label": "Remove…", "line": "The account stays", "apart": True, "do": "account-group:admins:off:%s" % p["name"],
                                   "ask": ["Remove %s from admins?" % p["name"], "The account stays." + (
                                       " %s." % (OFFBOARD_LAST if a.get("emergency_only") else LAST_ADMIN) if not accounts and active == [p["name"]] else "")
                                       + a.get("remove_admin", {}).get(p["name"], ""), "Remove"]}]))
        if st == "on" and not a.get("people"):
            rows.append(row("No admins yet", "Add admin… makes one", lines=0))
    if accounts:
        rows.append(row("Admins log in with accounts", go="/controllers/accounts", stays=True))
    else:
        use = [button("Use accounts…", "/controllers/accounts")] if st in ("on", "off", "down", "waits") else []
        rows.append(row("Network password", "Emergency only" if a.get("emergency_only") else "Daily login", info=PASSWORD_INFO, stays=True,
                        buttons=use, switch={"on": bool(a.get("emergency_only")),
                                             "do": "password-emergency:%s" % ("off" if a.get("emergency_only") else "on")}
                        if st == "on" else None))
    if st in ("on", "off", "down") or (a.get("roles") and st != "locked"):
        on = bool(a.get("roles"))
        rows.append(row("Controller roles", "By each controller's person" if on else "Off: every controller is an admin", info=ROLES_INFO, stays=True,
                        mark=("for", "controller-roles"),
                        switch=None if accounts else {"on": on, "do": "controller-roles:%s" % ("off" if on else "on"), "ask": [
                            "Turn off controller roles?", "Every controller then manages the network as an admin.", "Turn off"] if on else [
                            "Turn on controller roles?", "A controller without a person then has no access.", "Turn on"]}))
    return group("Admins", rows, info=ADMINS_INFO, buttons=add)


def login_checks(checks):
    rows = []
    for r in checks:
        dot = {"missing": "warn", "checking": "dim"}.get(r["state"], r["state"])
        if r["key"] == "recovery":
            rows.append(dict(row(r["title"], r["line"]), kind="slot-row", name="recovery", dot=dot))
        elif r.get("devices"):
            for name in r["devices"]:
                rows.append(row(r["title"], "%s has no person" % name, dot=dot,
                                buttons=[button("Set person…", "controller-person:" + name)]))
        else:
            does = [button("Log in", "/login/account?unlock=1&back=/controllers/accounts")] if r.get("login") else \
                [button("Require 2FA…", "/hosts/%s?tab=settings&section=mod:accounts" % r["host"])] if r.get("host") else []
            rows.append(row(r["title"], r["line"], dot=dot, buttons=does))
            for name in r.get("reset", []):
                rows.append(row(name, "No second factor", dot="warn", buttons=[button("Reset link", "account-link:" + name)]))
    return group("", rows, key="login-checks")


def admin_login_job(job):
    stage, state = job["stage"], job["state"]
    titles = {"check": "Check access", "save": "Save keys", "tell": "Notify everyone"}
    rows = []
    for key, title in titles.items():
        here = stage == key
        done = stage == "done" or list(titles).index(key) < list(titles).index(stage)
        if here and state in ("failed", "stopped", "restarted"):
            rows.append(row(title, job.get("error") or "Interrupted before the change", dot="bad", lines=0))
        else:
            line = "Done" if done else "Under way" if here and state == "running" else "Waiting"
            rows.append(row(title, line, dot="ok" if done else "dim"))
    parts = [group("", rows)]
    if state in ("waiting", "running") or stage == "tell":
        parts.append({"kind": "slot", "name": "progress"})
    if state == "ok":
        line = "Admins log in with accounts now" if job["mode"] == "accounts" else "Admins can use a password now"
        parts.append(group("", [row("Admin login", line, go="/controllers/accounts")]))
    elif state not in ("waiting", "running"):
        parts.append(group("", [row("Try again", go="/controllers/accounts")]))
    return {"key": "admin-login-job", "title": "Admin login", "sub": "",
            "back": {"to": "/controllers", "label": "Controllers"}, "parts": parts}


def password_place(account, change, minimum):
    parts = [login_checks([account])]
    if account["state"] == "ok":
        if change:
            parts.append({"kind": "form", "title": "Network password", "do": "use-password",
                          "desc": "It opens the control page and the secret store.",
                          "fields": [dict(kind="password", label=label, name=name, required=True, minlength=minimum)
                                     for name, label in (("password", "New password"), ("again", "Repeat password"))],
                          "submit": button("Use a password", "use-password", "suggested")})
        else:
            parts.append(group("", [go_row("Account login", "Admins log in with accounts", "Use a password…",
                                           "/controllers/accounts?change=1")]))
    return {"key": "use-password", "title": "Admin login", "sub": "",
            "back": {"to": "/controllers", "label": "Controllers"}, "parts": parts}


def admin_login_place(checks):
    parts = [login_checks(checks)]
    if any(r["key"] == "recovery" for r in checks):
        parts.insert(0, {"kind": "slot", "name": "sentence"})
        parts.append({"kind": "slot", "name": "switch"})
    return {"key": "use-accounts", "title": "Use accounts for admins", "sub": "",
            "back": {"to": "/controllers", "label": "Controllers"}, "parts": parts}


def admins_add_place(people):
    """Add admin: the accounts that are no admin yet, each with Make admin; New account… for someone without one."""
    rows = [row(p["name"], p["display"] if p.get("display") != p["name"] else "", mark=("account", p["name"]),
                buttons=[button("Make admin", "account-group:admins:on:%s" % p["name"], "", [
                    "Make %s an admin?" % p["name"], "Manages the network; admin in Forgejo, Nextcloud, Immich and Paperless.", "Make admin"])])
            for p in people or [] if p.get("admin") is False]
    return {"key": "admins-add", "title": "Add admin", "sub": "", "back": {"to": "/controllers", "label": "Controllers"},
            "parts": [group("Accounts", rows or [row("No other accounts", "New account… makes one", lines=0)],
                            buttons=[button("New account…", "/accounts/new", "flat", icon="list-add-symbolic")])]}


def of_person(person):
    """What a controller's row says of whose it is."""
    return {"": "", "-": "", "*": "shared"}.get(person or "", person)


def admin_here_row(name, on, mine=False):
    """A shared controller's "Admin here": the account it names is an operator at most until an admin turns this on.
    `mine`: the controller that draws this is the one it is for, which may not say so of itself."""
    r = row("Admin here", "Accounts here keep their role" if on else "Accounts here: operator at most", info=ADMIN_HERE_INFO,
            mark=("for", "admin-here"))
    if mine:
        return dict(r, sub="%s. Set on another controller" % ("On" if on else "Off"))
    return dict(r, switch={"on": bool(on), "do": "controller-admin:%s:%s" % ("off" if on else "on", name),
                           "ask": None if on else ["Allow admin work on %s?" % name,
                                                   "An admin logged in there then acts as admin.", "Allow"]})


def add_controller_place(people):
    """Add controller, asked whose it is (`people`: addone.person_field): then its invite."""
    return {"key": "add-controller", "title": "Add controller", "sub": "", "back": {"to": "/controllers", "label": "Controllers"}, "parts": [
        sheet([group("Controller invite", [add_rows(f) for f in addone.person_field(people, controller=True)])], "add-controller-make", "Make invite",
              "Works once, for 15 minutes.", own=True)]}


def persons_things(name, things, account=False):
    """What belongs to a person, under Person…, with the way to Offboard… for somebody who has no account to do it at.
    `things`: persons.Persons.theirs."""
    rows = [row(n, "Controller", gap=True) for n in things.get("controllers") or []] + \
        [row(n, "Device", gap=True) for n in things.get("devices") or [] if n not in (things.get("controllers") or [])]
    return [group(name, rows, buttons=[button("Offboard %s…" % name, "account-offboard:" + name, "flat")])] if name and rows else []


def device_person_place(name, now, people, things=None):
    """Whose a device or a desktop is, a page of its own (its ⋮): an account, or a name typed here; empty for nobody."""
    fields = addone.person_field(people or {"accounts": False, "names": []}, there=True)
    if people and people["accounts"] and now and now not in [c["value"] for c in fields[0]["choices"]]:
        fields[0]["choices"].append({"value": now, "label": now})
    return {"key": "device-person", "title": name, "sub": "Person", "back": {"to": "/devices", "label": "Devices"},
            "parts": [sheet([group("Person", [add_rows(dict(fields[0], label="Used by"), now)])], "device-person-set:%s" % name, "Save", "", own=True)]
            + persons_things(now, things or {})}


def controller_person_place(name, now, people, phone=False, admin_here=None, mine=False, names=None, things=None):
    """Whose a controller is, a page of its own (its ⋮, or Set person… while nobody was asked): the network's accounts, for a
    computer also "shared" (who is logged in there), or nobody. The audit log and what others see then name the person.
    A shared one has its "Admin here" under it (`admin_here`: on or off; None: not known here). `names`: the ones in use in a network
    without accounts, where a name is typed (None: it has accounts); `things`: what else is this person's (persons_things)."""
    back = {"to": "/controllers", "label": "Controllers"}
    person = "" if now in ("*", "-") else now
    if names is not None:
        f = dict(addone.person_field({"accounts": False, "names": [(n, n) for n in names]})[0], label="Used by")
        rows = [add_rows(dict(f, help=""), person)]
    else:
        opts = [(p["name"], "%s (%s)" % (p["name"], p["display"]) if p.get("display") not in (None, "", p["name"]) else p["name"])
                for p in people or []]
        if person and person not in [v for v, _l in opts]:
            opts.append((person, person))
        opts = [("", "Choose…")] * (not now) + opts + ([] if phone else [("*", "Shared: whoever is logged in")]) + [("-", "Nobody: its own name")]
        rows = [field("Used by", "person", "choice", now or "", options=opts)]
    return {"key": "controller-person", "title": name, "sub": "Person", "back": back,
            "parts": [sheet([group("Person", rows, info=PERSON_INFO)], "controller-person-set:%s" % name, "Save", "", own=True)]
            + persons_things(person, things or {})
            + ([group("", [admin_here_row(name, admin_here, mine)])] if now == "*" and admin_here is not None else [])}


SPARE_INFO = "A second machine that can become the control node. It gets the network data, encrypted, and does nothing with it."


GONE_ASK = ("Is the other machine off?", "Automatic jobs then start here. Only when it is off or gone: two control nodes must not act at once.",
            "It is off")
TAKE_INFO = "The spare becomes the control node. The control node before becomes the spare when it is back."
TAKE_BY_ACCOUNTS = "The spare becomes the control node. An admin's own computer needs no recovery key."


FORMER_INFO = "The control page had this name before. It is served until every desktop and controller asks at the present one."


def former_parts(rows):
    """Controllers' Former address: the names the control page had, while desktops or controllers know no other (names.former)."""
    return [group("Former address", [row(x["name"], "Still used by " + ", ".join(x["desktops"] + x["controllers"])
                                         if x["desktops"] or x["controllers"] else "Not used any more", lines=0,
                                         mark=("former", x["name"]), buttons=[button("End…", "former-end:" + x["name"], "", ask=[
                                             "End %s?" % x["name"], "A desktop that still uses it then needs a new enrolment code. A controller joins again.", "End"])])
                                     for x in rows], info=FORMER_INFO)] if rows else []


def spare_parts(s):
    """Controllers' Spare control node (docs/design/control-twice.md): which machine, and how old its network data is.
    `s`: Control.spare_state(); None where there is no control node to ask. `silent`: the control node does not answer and
    its spare does (cli.control_spare): Take over."""
    if not s or not (s.get("machine") or s.get("choices")):
        return former_parts((s or {}).get("former") or [])
    was = former_parts(s.get("former") or [])
    held = was + ([group("Automatic jobs", [row("Paused", s["holds"], lines=0, dot="warn", mark=("spare", "paused"),
                                         buttons=[button("Other is off…", "spare-gone", "", GONE_ASK)])])] if s.get("holds") else [])
    if s.get("silent"):
        fields = [{"kind": "password", "name": "password", "label": "Recovery key", "autocomplete": "off"} if s.get("accounts") else
                  {"kind": "password", "name": "password", "label": "Network password", "required": True, "autocomplete": "current-password"}]
        return was + [group("Spare control node", [row(s["machine"], s.get("words") or "", lines=0, dot=s.get("level") or "", mark=("spare", s["machine"]),
                                                 buttons=[button("Open its page", s["url"])] if s.get("url") else [])], info=SPARE_INFO)] + (
            [{"kind": "form", "title": "Take over", "key": "take-over", "do": "spare-take",
              "info": TAKE_BY_ACCOUNTS if s.get("accounts") else TAKE_INFO,
              "submit": button("Take over", "spare-take", "suggested"), "fields": fields}] if s.get("ready") else [])
    now, options = s.get("machine") or "", [(x, x) for x in s.get("choices") or []]
    if now and now not in dict(options):
        options.append((now, now))
    rows = [row(now, s.get("words") or "", lines=0, dot=s.get("level") or "", mark=("spare", now),
                buttons=([button("Apply", "apply:" + now, "suggested")] if s.get("behind") else [])
                + ([button("Open its page", s["url"])] if s.get("url") else []))] if now else []
    return held + ([group("Spare control node", rows, info=SPARE_INFO)] if rows else []) + [
        {"kind": "form", "title": "" if rows else "Spare control node", "key": "spare", "do": "spare-set", "info": "" if rows else SPARE_INFO,
         "submit": button("Save", "spare-set"),
         "fields": [{"name": "machine", "label": "Machine", "kind": "choice", "options": [("", "None")] + options, "value": now}]}]


FORGOTTEN = "Forgotten: a new one with the recovery key"


def reset_rows(net):
    """This controller's row for both lost: asked with its own key, so the page itself only says where. A Kiwi that has the
    screen for it (`viewer_own`: `reset`) gets the button, to /credential-reset."""
    r = net.get("reset") or {}
    if r.get("state") in ("waiting", "ready") or r.get("why") == "no-password":
        return []
    if "ask" in (r.get("can") or ()) and net.get("side") != "page":
        ask = ["Ask for a credential reset?", "Every controller and admin is told and can stop it for 24 hours. Then this controller sets both anew.", "Ask"]
        return [row("Credential reset", "Password and recovery key both lost", info=RESET_INFO, buttons=[button("Ask…", "reset-ask", ask=ask)])]
    if "ask" in (r.get("can") or ()) and "reset" in (net.get("viewer_own") or ()):
        return [row("Credential reset", "Password and recovery key both lost", info=RESET_INFO, buttons=[button("Ask…", "/credential-reset")],
                    go="/credential-reset")]
    return [row("Credential reset", "Both lost: ask in Kiwi Server", info=RESET_INFO)] if net.get("side") == "page" else []


def controllers(net):
    """The controllers and what to do about them, as the owner approved them (8 Dec 2026, PR 576): a group's heading has
    its title, its ⓘ and small flat buttons; every row is a name and what it is. The same groups in the same order on
    both sides (the owner: "still Controllers are very much different"): Controllers, Controller invites (while one is
    open), Network data, This controller, Rotate keys (while one waits), SSH CA, Sign SSH key. Where one side cannot act,
    its row says how it is there."""
    side_page = net.get("side") == "page"
    c = net.get("controllers")
    rows = []
    if c is None:
        rows.append(row("Asking the control node…"))
    elif isinstance(c, str):
        rows.append(row("The control node did not answer", c))
    elif not c:
        rows.append(row("No list of controllers here", "The control node keeps it, and this network has none yet."))
    admins = net.get("admins") or {}
    accounts = "accounts" in (net.get("mode"), admins.get("mode"))
    people = admins.get("state") in ("on", "off") or bool(admins.get("all"))
    named = people or admins.get("state") == "none"      # (without accounts a name is typed, and nobody is asked for one)
    alone = sum("person" in x for x in c) == 1 if isinstance(c, list) else False
    for x in c if isinstance(c, list) else []:
        # (not for the controller asking: nobody sets whose their own controller is, but for the only one: Control.set_person)
        whose = [{"label": "Person…", "line": "Who the audit log names", "do": "controller-person:%s" % x["name"]}] \
            if named and "person" in x and (not x.get("me") or alone and not x["person"]) else []
        words = "Control node" if accounts and x["name"] == "control" else x.get("words") or areas.controller_words(x["name"], x.get("kind"))
        waits = "Waits for the accounts." if x["name"] in net.get("waiting_accounts", ()) else ""
        rows.append(row(x["name"], " · ".join(w for w in (words, of_person(x.get("person")), "admin here" if x.get("admin_here") else "", waits) if w),
                        tag="this controller" if x.get("me") else "", mark=("controller", x["name"]), gap=True,
                        buttons=[button("Set person…", "controller-person:%s" % x["name"])] if whose and people and not x["person"] else [],
                        menu=whose + ([{"label": "Lost or stolen…", "line": "Rotate keys: what it knew; Remove… takes it off", "do": "lost"},
                              {"label": "Remove…", "line": "It can no longer open the secret store", "apart": True,
                               "do": "remove-controller:%s" % x["name"],
                               "ask": ["Remove %s?" % x["name"], "It can no longer open the secret store."
                                       + (net.get("admins") or {}).get("remove_device", {}).get(x["name"], ""), "Remove"]}]
                        if x.get("removable") else [])))
    keys = net.get("keys")
    if keys:
        rows.append(row("Controller keys", "Hybrid: classical and post-quantum combined" if keys == "hybrid" else "Classical (X25519)", stays=True,
                        buttons=[button("Rekey to hybrid…", "rekey")] if keys == "classic" and not net.get("rekey_pending") else [],
                        gap=True))
    if net.get("old_store"):
        rows.append(row("Pre-rekey store", "Kept beside it; the old keys open it", stays=True,
                        buttons=[button("Delete…", "delete-old-store", "", ["Delete the secret store as it was before the rekey?",
                                                                            "The old keys open it.", "Delete"])], gap=True))
    parts = []
    if not accounts and (net.get("reset") or {}).get("state") in ("waiting", "ready"):
        parts.append(reset_part(net["reset"], net.get("side"), net.get("viewer_own")))
    parts += waiting_devices(net.get("joining"))        # (what waits for a person first)
    if net.get("leaving"):                              # (somebody without an account: they stand in no list of Accounts)
        parts.append(group("Offboarding", offboard_rows(net["leaving"])))
    if "admins" in net:
        parts.append(admins_group(net["admins"] or {}))
    parts.append(group("Controllers", rows, info=CONTROLLERS_INFO,
                       buttons=[button("Add controller…", "add-controller", "flat", icon="list-add-symbolic")]))
    parts += new_devices(net.get("joining"))
    inv = net.get("invites")
    if inv:
        parts.append(group("Controller invites", [
            row(i.get("for") or "a controller",
                " · ".join(x for x in ("until %s" % util.at(int(i.get("expires") or 0)),
                                       "made by %s" % (i.get("by") or "?"), "a phone's QR code" if i.get("phone") else "") if x),
                mark=("invite", i["id"]),
                menu=[{"label": "Revoke…", "line": "Invalidated" + (", with its one-time VPN" if i.get("phone") else ""),
                       "do": "revoke-invite:%s" % i["id"],
                       "ask": ["Revoke the controller invite for %s?" % (i.get("for") or "a controller"),
                               "It stops working" + (", with its one-time VPN." if i.get("phone") else "."), "Revoke"]}])
            for i in inv], info="Single use, valid 15 min. Revoke also drops a phone's one-time VPN."))
    # the network data: where it is kept and how the copies stay in step
    if side_page:
        rows = [row("Kept on", "This control node", gap=True),
                row("Sync", "Controllers sync automatically", gap=True)]
    else:
        rows = [row("Kept on", net.get("kept_on") or "only here", buttons=[button("Change…", "kept-on")], gap=True),
                row("Sync", net.get("synced") or "not synced yet", buttons=[button("Sync now", "sync")],
                    menu=[{"label": "Compare…", "line": "What differs, and who changed it", "do": "diff"}], mark=("for", "sync"))]
    parts.append(group("Network data", rows, info="Network settings and keys, synced automatically. Compare shows diffs and authors."))
    parts += spare_parts(net.get("spare"))
    if side_page:
        me = net.get("viewer")          # (a controller that shows this place itself, Kiwi: no login of the page to end)
        if me:
            rows = [row(me, "logged in with its controller key")]
        else:
            session = net.get("session") or ""
            if session.startswith("account:"):
                line = "Logged in as %s" % session.partition(":")[2]
            elif session.startswith("emergency ("):
                line = "Logged in: %s" % session
            else:
                line = "Account" if accounts else "Network password"
            rows = [row("This page", line, buttons=[button("Log out", "logout")])]
        rows.append(go_row("Recovery key", "Opens the store if all controllers are lost", "New…", "/controllers/recovery"))
        if accounts:
            info = "Log in with your account and second factor."
        else:
            if not me or "recover" in (net.get("viewer_own") or ()):
                rows.append(go_row("Network password", FORGOTTEN, "New…", "/recover"))
            rows.extend(reset_rows(net))
            info = ("Its key opens the secret store. The control page has none of its own: there the network password does."
                    if me else "No controller key here: the network password opens the store.")
        parts.append(group("This controller", rows, info=info))
    else:
        # (a network password is a control node's: without one there is none to forget)
        parts.append(group("This controller", [go_row("Secret store", "Timeout, key password, recovery key",
                                                      "Open…", "store-dialog")] + (
                                              [go_row("Network password", FORGOTTEN, "New…", "network-password")]
                                              if net.get("joined") and not accounts else []) + ([] if accounts else reset_rows(net)),
                           info="The secret store opens with this controller's key, in its keyring."))
    # a lost controller is rare: its steps are behind a controller's ⋮, under Recovery and in Find, not a group of their
    # own here (the owner, 9 Dec 2026: it "looks like it will crash by itself"); here only while a rotation waits
    waits, going = net.get("rotation_waits") or [], net.get("rotation_under_way") or []
    if waits or going:              # (going: the CA certificate, a master's WireGuard key; waits: machines on old keys)
        old = "%s still on the old keys" % facts.listed(waits, 32) if waits else ""
        said = " · ".join([x for x in list(going) + [old] if x])
        fits = len(said) <= TEXT_LIMITS["sub"]
        going = dict(go_row("Under way", said if fits else "%d rotations" % (len(going) + bool(waits)), "Continue…", "lost"),
                     info="" if fits else info_of(*[x for x in list(going) + [old] if x]))
        parts.append(group("Rotate keys", [going],
                           info="Finished when every machine has the new keys. One that was off gets them when you continue; one "
                                "that is gone can be skipped."))
    ca, link = net.get("sshca"), "docs/security-reference.md#ssh"
    if net.get("locked"):
        parts.append(group("SSH CA", [row("Open store", button_row=True, go="store")], info=SSHCA_INFO, link=link,
                           desc="In the secret store, which is closed."))
    elif ca is None:
        parts.append(group("SSH CA", [], info=SSHCA_INFO, link=link, desc="Asking…"))
    else:
        parts.append(group("SSH CA", [row("SSH CA", "Fingerprint %s" % (ca.get("fingerprint") or ""), gap=True),
                                      row("Trust SSH CA", button_row=True, go="sshca-trust", where="app"),
                                      row("Trust SSH CA", "In Kiwi Server on a controller", where="page",
                                          info="Its SSH then knows the machines' certificates.")],
                           info=SSHCA_INFO, link=link))
        parts.append({"kind": "slot", "name": "sshca-sign", "title": "Sign SSH key"})
    return {"key": "controllers", "title": "Controllers", "sub": "", "parts": parts}



# ---- Rotate keys: a lost or stolen controller, and the CA or a master's WireGuard key made new ----
# (reached from a controller's ⋮ Lost or stolen…, Recovery and Find; Controllers shows a row only while one is under way:
# the owner, 9 Dec 2026, wanted none of it standing on Controllers)
CA_KINDS = (("rsa4096", "RSA-4096", "The default: every browser and phone takes it"),
            ("ecdsa-p384", "ECDSA P-384", "Smaller and faster; browsers and Android take it"),
            ("ecdsa-p256", "ECDSA P-256", "As P-384, shorter"),
            ("ed25519", "Ed25519", "No browser support; curl and tools"))


def rotate_job(rest):
    """A `rotate:…` do of Rotate keys as each side runs it: {fields} for the page's /run, {argv} after `kiwi-server
    rotate NETWORK` for Kiwi Server, {busy} its words while it runs. None for what it is not."""
    bits = rest.split(":")
    what, arg = bits[0], bits[1:]
    if what in ("ssh", "seed"):
        action = "rotate" if what == "ssh" else "rotate-seed"
        if what == "seed" and arg == ["again"]:     # those that kept their value: no new seed
            return {"fields": {"action": action, "at": "again"}, "argv": ["seed", "--again"], "busy": "Rotating what is left…"}
        if arg[:1] == ["skip"] and len(arg) == 2:
            return {"fields": {"action": action, "host": arg[1]}, "argv": [what, "--waive", arg[1]],
                    "busy": "Skipping %s…" % arg[1]}
        return {"fields": {"action": action}, "argv": [what],
                "busy": "Rotating SSH keys…" if what == "ssh" else "Rotating service secrets…"} if not arg else None
    if what == "machine-key":
        if arg[:1] == ["skip"] and len(arg) == 2:
            return {"fields": {"action": "rotate-machine-key", "host": arg[1], "at": "skip"},
                    "argv": ["machine-key", "--waive", arg[1]], "busy": "Skipping %s…" % arg[1]}
        return {"fields": {"action": "rotate-machine-key"}, "argv": ["machine-key"],
                "busy": "Rotating WireGuard keys…"} if not arg else None
    if what == "ring" and arg:
        if arg[1:2] == ["skip"] and len(arg) == 3:
            return {"fields": {"action": "rotate-ring", "module": arg[0], "host": arg[2]},
                    "argv": ["ring", arg[0], "--waive", arg[2]], "busy": "Skipping %s…" % arg[2]}
        return {"fields": {"action": "rotate-ring", "module": arg[0]}, "argv": ["ring", arg[0]],
                "busy": "Rotating Tang keys…"} if len(arg) == 1 else None
    if what == "ca":
        step = arg[0] if arg else ""
        if step == "skip" and len(arg) == 2:        # a linked network its finish does not wait for
            return {"fields": {"action": "rotate-ca", "at": "skip:" + arg[1]}, "argv": ["ca", "--skip=" + arg[1]],
                    "busy": "Skipping %s…" % arg[1]}
        if step in ("finish", "undo"):
            return {"fields": {"action": "rotate-ca", "at": step}, "argv": ["ca", "--" + step],
                    "busy": "Finishing the CA's rotation…" if step == "finish" else "Back to the old CA…"}
        if step and step not in dict((k, n) for k, n, _l in CA_KINDS):
            return None
        return {"fields": dict({"action": "rotate-ca"}, **({"module": step} if step else {})),
                "argv": ["ca"] + (["--key-type", step] if step else []), "busy": "Rotating the CA…"}
    if what == "wireguard" and arg:
        step = arg[1] if len(arg) > 1 else ""
        if step not in ("", "switch", "switch-anyway", "cancel", "finish", "back"):
            return None
        # (switch-anyway:NAME,NAME: whom its question named; somebody else who is behind by then is named again)
        named = arg[2] if step == "switch-anyway" and len(arg) > 2 else ""
        return {"fields": dict({"action": "rotate-wireguard", "module": arg[0]}, **({"at": ":".join(arg[1:])} if step else {})),
                "argv": ["wireguard", arg[0]] + (["--switch"] + (["--named=" + named] if named else ["--anyway"]) if step == "switch-anyway"
                                                 else ["--" + step] if step else []),
                "busy": {"": "Announcing a new WireGuard key…", "switch": "Switching to the new WireGuard key…",
                         "switch-anyway": "Switching to the new WireGuard key…",
                         "cancel": "Forgetting the new WireGuard key…", "finish": "Finishing the WireGuard key's rotation…",
                         "back": "Back to the old WireGuard key…"}[step]}
    return None


def switch_names(w):
    """Whom a switch now would cut off, by a master's row of `rotation`."""
    return [str(x.get("name")) for x in w.get("switch_waits") or []]


def not_fetched_words(names):
    """The question of a switch while these have not fetched the new key: each is named, for each the answer counts."""
    return "Not fetched yet: %s. They are cut off from the VPN until they have it." % ", ".join(names)


def no_vpn_words(names, most=0):
    """The phones that Kiwi had not fetched a master's new WireGuard key on before it switched."""
    return "No VPN until Kiwi is opened there: %s." % (facts.listed(names, most) if most else ", ".join(names))


def _day(t):
    return timeline.said_at(t, "%Y-%m-%d")


def _names(xs, n=4):
    xs = list(xs)
    return ", ".join(xs[:n]) + (" and %d more" % (len(xs) - n) if len(xs) > n else "")


def _waiting(waits):
    """Whom a rotation waits for, in a line; why each stands behind the ⓘ (_who_why)."""
    return facts.listed([w.get("name") for w in waits], 28)


def _who_why(waits):
    return "; ".join("%s (%s)" % (w.get("name"), w.get("why")) if w.get("why") else str(w.get("name")) for w in waits)


def _rotation_row(title, what, pending, last, idle, ask, skip_body):
    """SSH keys, service secrets, a Tang server's keys: what waits (each machine skippable in ⋮), or when it was last done."""
    if pending:
        r = row(title, "Under way: %s still on the old ones" % _names(pending),
                buttons=[button("Continue…", what, "suggested", [ask[0].replace("Rotate the ", "Continue rotating the ", 1),
                                                                  "The machines that wait get the new ones now; "
                                                                         "one that is off waits for the next time.", "Continue"])],
                menu=[{"label": "Skip %s…" % n, "line": "Gone or reinstalled machines only",
                       "do": "%s:skip:%s" % (what, n), "ask": ["Skip %s?" % n, skip_body, "Skip"]} for n in pending])
    else:
        r = row(title, ("Last rotated %s" % _day(last)) if last else idle, buttons=[button("Rotate…", what, "", ask)])
    return r


def rotate_keys(net, rot):
    """Rotate keys: what a lost controller knew made new, one after the other, and the network's CA and its masters'
    WireGuard keys (docs/design/rotate-ca-vpn.md). `rot`: the control node's rotation (GET /api/controllers) or,
    without one, what the network's folder says (rotate.overview). Each step's words are said once here; the page
    and Kiwi Server run it by its `rotate:` do (rotate_job)."""
    side_page = net.get("side") == "page"
    if rot is None:
        return {"key": "rotate", "title": "Rotate keys", "sub": "", "parts": [
            {"kind": "status", "icon": "content-loading-symbolic", "title": "Asking…", "desc": ""}]}
    if isinstance(rot, str):
        return no_answer("rotate", "Rotate keys", rot)
    parts = [{"kind": "note", "text": "A lost or stolen controller knows the keys and secrets it saw: rotate them."}]
    parts.append(group("SSH keys", [_rotation_row(
        "SSH keys", "rotate:ssh", rot.get("pending") or [], rot.get("last"), "Every machine gets a new one; nothing restarts",
        ["Rotate the SSH keys?", "Every machine gets a new SSH key; the old one stops working when the last machine "
                                "has changed. Nothing restarts.", "Rotate"],
        "Its old SSH key stops working when the others are done.")]
        + ([row("Boot SSH", "Key from before: %s" % facts.listed(rot["boot_pcs"], 36), lines=0)] if rot.get("boot_pcs") else []),
        info="New SSH key and CA on every machine; old ones valid until all changed. Manual copies need the new key."))
    parts.append(group("Service secrets", [_rotation_row(
        "Service secrets", "rotate:seed", rot.get("seed_pending") or [], rot.get("seed_last"),
        "Inter-app passwords; some apps restart",
        ["Rotate the service secrets?", "The passwords the apps use among themselves change, and every machine is "
                                        "updated. Some apps restart for a moment. Desktop enrolment codes that are out "
                                        "stop working.", "Rotate"],
        "It takes the new secrets at its next update.")]
        + ([row("Desktops", "Keys from before: %s" % facts.listed(rot["seed_desktops"], 36),
                lines=0)] if rot.get("seed_desktops") else [])
        + [row(name, why, lines=0) for name, why in (rot.get("disk_waits") or {}).items()]
        + ([row("Old secrets", facts.listed(rot["seed_left"], TEXT_LIMITS["sub"]), buttons=[button("Retry", "rotate:seed:again")],
                info="They kept their value when the service secrets were rotated: an app did not answer, or its machine was off.")]
           if rot.get("seed_left") else [])
        + ([row("Not reached", facts.listed(rot["seed_off"], TEXT_LIMITS["sub"]),
                info="Switch the app on and press Retry.")]
           if rot.get("seed_off") else []),
        info="Inter-app passwords, Pi-hole's admin password. Some apps restart. A password you gave an app admin stays."))
    parts.append(group("Machine WireGuard keys", [_rotation_row(
        "WireGuard keys", "rotate:machine-key", rot.get("machine_pending") or [], rot.get("machine_last"),
        "Each machine makes a new one",
        ["Rotate the WireGuard keys?", "Each machine makes a new key and updates. Its VPN client restarts, in its maintenance "
                                       "window if it has one.", "Rotate"],
        "Its master keeps accepting the key it has.")],
        info="Private keys stay on the machines. Both keys work until the master hears the new one; then the old one goes."))
    rings = rot.get("rings") or []
    if rings:
        parts.append(group("Tang keys", [_rotation_row(
            r["name"], "rotate:ring:%s" % r["name"], r.get("pending") or [], r.get("last"),
            "New Tang keys; disks rebound",
            ["Rotate the Tang keys of %s?" % r["name"], "Its Tang server makes new keys, and every disk bound to it is "
                                                         "bound to them again. Nothing restarts.", "Rotate"],
            "It unlocks with the old Tang keys until they go, then only with its LUKS password.")
            for r in rings], info=NBDE_INFO))
    ca = rot.get("ca")
    if ca:
        kinds = dict((k, n) for k, n, _l in CA_KINDS)
        kind = kinds.get(ca.get("kind") or "", ca.get("kind") or "")
        if ca.get("finishing"):
            rows = [row("CA certificate", "Finish was interrupted", buttons=[button("Finish now", "rotate:ca:finish", "suggested")])]
        elif ca.get("under_way"):
            rows = [row("CA certificate", "Under way since %s: old and new CA trusted" % _day(ca.get("begun")),
                        info=info_of("Finish waits for %s" % _who_why(ca["waits"])) if ca.get("waits") else "",
                        menu=[{"label": "Undo…", "line": "The old CA signs again", "do": "rotate:ca:undo",
                               "ask": ["Undo the CA's rotation?", "The old CA signs again, and the new one is no longer "
                                                                  "trusted.", "Undo"]}] + [
                             {"label": "Skip %s…" % n, "line": "The finish does not wait for it", "do": "rotate:ca:skip:%s" % n,
                              "ask": ["Skip %s?" % n, "It knows only the old CA until it takes your new link file.", "Skip"]}
                             for n in ca.get("linked") or []])]
            if ca.get("waits"):
                rows.append(row("Finish", "Waits for %s" % _waiting(ca["waits"]), off=True))
            else:
                rows.append(row("Finish", ("Finishes by itself on %s" % ca["finishes_words"]) if ca.get("finishes_words")
                                else "Only the new CA is trusted from then on",
                                buttons=[button("Finish now…", "rotate:ca:finish", "suggested",
                                                ["Finish the CA's rotation now?", "From now on only the new CA is trusted; a "
                                                 "device with only the old CA certificate no longer reaches the machines.",
                                                 "Finish"])]))
            rows.append(row("kiwiCA.pem", "Both CA certificates", buttons=[button("Download", "/api/client/ca", "flat")],
                            info="For phones and computers where it was imported by hand. Linked networks learn it over the link."))
        else:
            rows = [row("CA certificate", " · ".join(x for x in (kind, ("last rotated %s" % _day(ca.get("last"))) if ca.get("last") else "") if x),
                        buttons=[button("Rotate…", "rotate:ca", "", ["Rotate the CA?", "Every machine gets a certificate from a "
                                                                    "new CA; the old one stays trusted until the rotation "
                                                                    "finishes.", "Rotate"])],
                        menu=[{"label": "Rotate to %s…" % n, "line": line, "do": "rotate:ca:%s" % k,
                               "ask": ["Rotate the CA to %s?" % n, "Every machine gets a certificate from a new %s CA; the old "
                                                                   "one stays trusted until the rotation finishes." % n, "Rotate"]}
                              for k, n, line in CA_KINDS])]
        parts.append(group("CA certificate", rows,
                           info="New CA alongside the old; both trusted until machines and apps renewed, then the old one is dropped."))
    masters = rot.get("wireguard") or []
    if masters:
        rows = []
        for w in masters:
            m, do = w["name"], "rotate:wireguard:%s" % w["name"]
            old = {"label": "Use old key…", "line": "Machines and desktops revert automatically",
                   "do": do + ":back", "ask": ["Put the old WireGuard key on %s again?" % m, "Machines and desktops go back by themselves.",
                                               "Use old key"]}
            if not w.get("begun"):
                rows.append(row(m, ("Last rotated %s" % _day(w.get("last"))) if w.get("last") else "Its VPN server's key",
                                buttons=[button("Announce new key…", do, "", [
                                    "Announce a new WireGuard key for %s?" % m, "Every machine and desktop learns it; "
                                    "nothing changes until it switches.", "Announce"])]))
            elif not w.get("switched") or w.get("cut_off"):
                behind = switch_names(w)
                said = "The last change did not end" if w.get("cut_off") else ("The switch waits for %s" % _waiting(w["switch_waits"])) if w.get("switch_waits") else \
                    ("Switch: %s%s" % ("window, " if w.get("window") else "", w["switches_words"])
                     if w.get("switches_words") else "Announced %s" % _day(w.get("begun")))
                rows.append(row(m, said, info=info_of(_who_why(w.get("switch_waits") or [])), buttons=[button(
                    "Switch now…", do + (":switch-anyway:" + ",".join(behind) if behind else ":switch"), "suggested", [
                        "Switch %s to its new WireGuard key now?" % m, not_fetched_words(behind) if behind else "Machines and desktops lose "
                        "their tunnel to it for a few minutes and follow by themselves.", "Switch"])],
                    menu=[old] if w.get("cut_off") else [{"label": "Cancel…", "line": "The new key is forgotten", "do": do + ":cancel",
                           "ask": ["Forget the new WireGuard key of %s?" % m, "Nothing has switched yet.", "Forget"]}]))
            else:
                back = [old]
                if w.get("waits"):
                    rows.append(row(m, "Switched; finish waits for %s" % _waiting(w["waits"]), info=info_of(_who_why(w["waits"])), menu=back))
                else:
                    rows.append(row(m, ("Switched; finishes %s" % w["finishes_words"]) if w.get("finishes_words")
                                    else "Switched %s" % _day(w.get("switched")),
                                    buttons=[button("Finish now…", do + ":finish", "suggested", [
                                        "Finish the rotation of %s's WireGuard key?" % m, no_vpn_words(w["phones"]) if w.get("phones") else
                                        "The announcement goes; every machine and desktop keeps the new key.", "Finish"])], menu=back))
            phones, plain = w.get("phones") or [], [d for d in w.get("devices") or [] if d not in (w.get("phones") or [])]
            if (phones or plain) and w.get("begun"):
                rows.append(row("%s: devices to update" % m, " ".join(
                    ([no_vpn_words(phones, 34)] if phones else []) + (["New WireGuard config: %s" % facts.listed(plain, 34)] if plain else [])),
                    info=info_of(", ".join(phones + plain)), buttons=[button("Devices", "/devices", "flat")]))
        parts.append(group("Master WireGuard keys", rows,
                           info="Announce, switch (maintenance window), finish a day later. WireGuard-only devices need a new config."))
    if side_page and net.get("mode") != "accounts":
        parts.append({"kind": "form", "title": "Network password", "do": "page-password", "where": "page", "key": "network-password",
                      "info": "The new one has 12 characters or more.",
                      "submit": button("Change password", "page-password"),
                      "fields": [{"kind": "password", "name": "old", "label": "Current password", "required": True,
                                  "autocomplete": "current-password"},
                                 {"kind": "password", "name": "new", "label": "New password",
                                  "required": True, "minlength": 12},
                                 {"kind": "password", "name": "again", "label": "New password again", "required": True,
                                  "minlength": 12}]})
    return {"key": "rotate", "title": "Rotate keys", "sub": "", "parts": parts,
            "back": {"to": "/controllers", "label": "Controllers"}}


# ---- around every place: the sidebar, the main menu, Find ----
ROLE_NAMES = {"admin": "Admin", "operator": "Operator", "viewer": "Viewer"}


def logged_in(me, side):
    """Whose login this is, at the foot of the sidebar: {name, role, menu: [(title, line, do)]}, None without one. `me`: {name; role: an
    account's, or words; by: "account", "password", or "" where nothing could end a lock (no menu then); switch}. `side`: "app" (a
    computer's own copy of the network), "shared" (Kiwi Server with somebody's login) or "page"."""
    if not me:
        return None
    name, by = me["name"], me.get("by")
    window = "This browser" if side == "page" else "This window"
    menu = [("Lock now", "%s, until %s" % (window, "the network password" if by == "password" else "%s logs in again" % name), "lock-page"),
            ("Switch user", "Ends %s's login %s" % (name, "in this browser" if side == "page" else "on this computer"), "switch-user"),
            ("Log out", {"page": "Every tab of this browser", "shared": "Nothing stays on this computer"}.get(side) or
             "Locks, and closes this computer's store", "logout")] if by else []
    return {"name": name, "role": ROLE_NAMES.get(me.get("role")) or me.get("role") or "",
            "menu": [e for e in menu if e[2] != "switch-user" or me.get("switch", by == "account")]}


def sidebar(net, me=None, side="page"):
    """The areas (areas.NAV without Help: Help is in the main menu, as in Kiwi Server), the machines by their state at
    the foot (a line leads to them), the secret store's line with its one button, and under it who is logged in (`me`)."""
    ms, locked = net["machines"], net.get("locked")
    c = counts(net)                     # (the same numbers as Overview's and Machines')
    states, total = c["list"], c["all"]
    s = net.get("store") or {}
    if not s:
        store = None
    elif s.get("kind") == "plain":
        store = {"icon": "warn", "words": "Secret store not protected", "button": button("Protect", "protect", "flat")}
    elif locked:
        store = {"icon": "closed", "words": "Secret store closed", "button": button("Open", "store", "flat")}
    else:
        store = {"icon": "open", "words": "Secret store open", "tip": s.get("detail") or "",
                 "button": button("Close", "store", "flat")}
    # (machines, as the first line counts them: one that waits for unlock waits for a person too: 521 (1))
    attention = 0 if locked else sum(c["by"].get(k, 0) for k in ("bad", "down", "unlock", "warn"))
    return {"areas": [(k, t, pic, g) for k, t, pic, g in areas.keys() if k != "help"],
            # beside Overview the warnings as a pill, beside Machines how many there are (Kiwi Server's)
            "counts": {"home": ("pill", attention) if attention else None,
                       "machines": ("n", total) if total else None},
            "states": [{"dot": {"unlock": "warn", "installing": "new"}.get(c["key"], c["key"]), "words": c["words"],
                        "n": c["n"], "go": "/machines?q=state:%s" % c["key"]} for c in states],
            "store": store, "person": logged_in(me, side)}


def main_menu(side):
    """The ☰ menu, Kiwi Server's: what each side has, in one order. Lock now and Log out are the person's (logged_in)."""
    app = side == "app"
    out = []
    for x in (
        ("Open fleet file…", "open", app), ("Start a new network…", "new", app), ("Join as controller…", "join", app),
        ("Restore network…", "restore", app), None, ("Sync now", "sync", app), None,
        ("Status page", "/status", True), None,
        ("Preferences", "preferences", True), ("Help", "/help", True), ("About Kiwi Server" if app else "About", "about", True)):
        if x is None:
            if out and out[-1] is not None:     # (a line between two groups, never two in a row or at the top)
                out.append(None)
        elif x[2]:
            out.append(x)
    return out[:-1] if out and out[-1] is None else out


def find_index(net, settings=()):
    """Everything Find leads to: [(what it is, its name, where, do)]. `settings`: [(label, where, do)] of the settings
    forms each side has loaded."""
    out = []
    for key, title, _pic, group_ in areas.keys():
        out.append(("area", title, group_, "/" if key == "home" else "/" + key))
    for title, where, do in (
            ("Update network…", "every machine", "update-all"), ("Add machine…", "kind, install method", "add:machine"),
            ("Adopt a machine…", "", "adopt"), (areas.add_label("device"), "Devices: a smartphone or a PC", "add:device"),
            (areas.add_label("desktop"), "Devices: a desktop or a managed desktop", "add:desktop"),
            ("Connect this controller…", "puts it on the VPN", "connect"), ("Sync now", "with the other controllers", "sync"),
            ("Network backup", "To the network's machines", "backup-now"),
            ("Back up the network to a file…", "", "backup-file"), ("Check now", "status check of every machine", "check"),
            ("Open or close the secret store", "", "store"), ("Preferences", "Kiwi Server's own", "preferences"),
            ("Start a new network…", "", "new"), ("Open fleet file…", "", "open"), ("Join as controller…", "", "join")):
        out.append(("action", title, where, do))
    titles = net.get("titles") or {}
    order = {"master": 0, "node": 1, "bare": 2}         # (masters, nodes, bare machines; each in the fleet file's order)
    for m in sorted([m for m in net["machines"] if not m["standby_of"]], key=lambda m: order.get(m["role"], 3)):
        h = m["name"]
        out.append(("machine", h, machtable.kind(m["role"], m["standby_of"]), "/hosts/" + h))
        for tab, words in (("services", "Services"), ("settings", "Settings"), ("backups", "Backups"), ("history", "Audit log")):
            out.append(("machine", "%s: %s" % (h, words), "", "/hosts/%s?tab=%s" % (h, tab)))
        out.append(("action", "Preview %s" % h, "what Apply would change", "preview:" + h))
        if m.get("sites") or m.get("logins"):
            out.append(("action", "Logins of %s…" % h, "user names and passwords", "logins:" + h))
        if not m["new"]:
            out.append(("action", "Apply %s" % h, "asks first", "apply:" + h))
            if lost(m) and m["phase"] not in machtable.FRESH:
                out.append(("action", "Move app from %s…" % h, "from its last backup", "move-gone:" + h))
            if m["ok"]:
                out.append(("action", "Move app from %s…" % h, "to another machine", "move:" + h))
                out.append(("action", "Reboot %s" % h, "asks first", "machine:reboot:" + h))
                out.append(("action", "Power off %s" % h, "asks first", "machine:poweroff:" + h))
                if m["facts"].get("backup"):
                    # (found by "back up" and by "save")
                    out.append(("action", "Back up %s now" % h, "backs up its data now", "backup-now:" + h))
                    out.append(("action", "Restore %s…" % h, "its backups", "snapshots:" + h))
        for site, label in (m.get("sites") or {}).items():
            out.append(("service", label or site, "%s · %s" % (h, site), "https://" + site))
        for mod in m["modules"]:
            out.append(("app", titles.get(mod) or mod, "%s on %s" % (mod, h), "/hosts/%s?tab=settings&section=mod:%s" % (h, mod)))
    out += [("setting", label, where, do) for label, where, do in settings]
    return out


def settings_index(base_groups, schemas, net, here="defaults"):
    """Find's settings: each app's on each machine (its module's schema), then the base fields (form.BASE_GROUPS) of
    the machine one looks at, or of every machine. A machine's own (its Host name) is found from everywhere: with no
    machine in sight, once per machine. [(label, where, do)]."""
    titles, out = net.get("titles") or {}, []
    order = {"master": 0, "node": 1, "bare": 2}
    machines = sorted([m for m in net["machines"] if not m["standby_of"]], key=lambda m: order.get(m["role"], 3))
    for m in machines:
        for mod in m["modules"]:
            for stg in (schemas.get(mod) or {}).get("settings") or []:
                if stg.get("group") != "Generated" and stg.get("label"):
                    out.append((stg["label"], "%s on %s" % (titles.get(mod) or mod, m["name"]),
                                "/hosts/%s?tab=settings&section=mod:%s" % (m["name"], mod)))
    own = []
    for title, fields in base_groups:
        key = fields[0]["path"][0] if fields else ""
        section = "base:Advanced" if key in ADVANCED_SECTIONS else "base:" + title
        for f in fields:
            kind = f.get("scope", "all")
            words = f.get("group") or SECTION_LABELS.get(key, title)
            if kind == "host" and here == "defaults":       # (the review of 20 Dec 2026: "host name" found nothing here)
                own += [(f["label"], "%s, of %s" % (words, m["name"]), "/hosts/%s?tab=settings&section=%s" % (m["name"], section))
                        for m in machines]
                continue
            where = "defaults" if kind == "defaults" else here
            out.append((f["label"], "%s, %s" % (words, "of %s" % where if where != "defaults" else "in Network settings"),
                        ("/settings?section=%s" % section) if where == "defaults" else "/hosts/%s?tab=settings&section=%s" % (where, section)))
    return out + own


def _plain(text):
    """Text as Find compares it: lower case, every sign a space (Host-name, host_name and "Host  name" are one)."""
    return " ".join(re.sub(r"[^a-z0-9]+", " ", str(text).lower()).split())


_ALSO = [(_plain(name), tuple(_plain(a) for a in also), kind) for (kind, name), also in areas.ALSO.items()]


def find(index, text, most=40):
    """What Find shows for `text`, best first: a name that starts with it, then one that holds every word, then one
    whose place holds them. A name is found by the words it had before and by the ones people type for it (areas.ALSO:
    "nbde" and "tang" for Disk unlock, "defaults" for Network settings), written in one word or in two ("hostname"),
    and so is what stands under such a place. [(kind, title, where, do)]."""
    text = _plain(text)
    if not text:
        return []
    words, order = text.split(), ("machine", "area", "action", "app", "service", "setting")
    joined = text.replace(" ", "")
    hits = []
    for kind, title, where, do in index:
        name, place = _plain(title), _plain(where)
        mine = [a for n, also, k in _ALSO if k == kind and n == name for a in also]
        # (a place's other words count for what stands under it: "At boot · Disk unlock, of quince" by "nbde")
        under = [a for n, also, _k in _ALSO if n and (" %s " % n) in (" %s " % place) for a in also]
        if name.startswith(text) or any(a.startswith(text) for a in mine):
            rank = 0
        elif all(w in name for w in words) or all(any(w in a for a in mine) for w in words) or (
                len(joined) > 3 and joined in name.replace(" ", "")):
            rank = 1
        elif all(w in name or w in place or w == kind or any(w in a for a in mine + under) for w in words):
            rank = 2
        else:
            continue
        hits.append(((rank, order.index(kind) if kind in order else 9, name), kind, title, where, do))
    hits.sort(key=lambda h: h[0])
    return [h[1:] for h in hits[:most]]


# ---- Settings: a machine's, and those for every machine (form.groups) ----
# Kiwi Server's settings: a list of sections beside the section one looks at (GtkListBox and GtkStack): the machine
# itself (Machine, Role, LAN, OS updates, … Advanced), then its apps (Add or remove…, one section per app it runs).
INSTALL_PATHS = (["target"], ["disk"], ["encryption"], ["mounts"], ["install", "on_done"], ["locale"], ["keyboard"])
APP_CATEGORIES = (("productivity", "Productivity"), ("storage", "Storage"), ("network", "Network"),
                  ("security", "Security"), ("gaming", "Gaming"), ("core", "Core"), ("system", "System"))
EXPOSURE_DESC = "Always on the VPN; over Tor and the Internet as set here."
EXPOSURE_INFO = ("Over Tor: an onion service. From the Internet: a public name whose DNS record points at the master; Apply "
                 "the master, then this machine.")


def setting(f, host=None, typed=None, wrong=None):
    """A field of form.groups as a row of Settings: `field` says what is typed or chosen in it, and what counts when
    nothing is (the inherited value, as a hint)."""
    from . import form as formmod
    typed, wrong, t = typed or {}, wrong or {}, f["type"]
    here = host is not None
    inh = formmod.to_text(t, f.get("inherited")) if not f.get("secret") else ""
    if f.get("open") == "tor":                                  # (an onion service: on or off, nothing inherited)
        kind, value = "switch", bool(f["value"]) if f["name"] not in typed else typed[f["name"]] == "yes"
    elif f.get("secret"):
        kind, value = "password", ""
    elif f["name"] == "unlock.ssh":
        kind = "choice"
        value = typed.get(f["name"], "" if f["value"] is None else "yes" if f["value"] else "no")
    elif t == "bool" and not here:
        kind = "switch"
        value = (typed[f["name"]] == "yes") if f["name"] in typed else bool(f["value"] if f["value"] is not None else f.get("inherited"))
    elif t in ("bool", "enum"):
        kind = "choice"
        value = typed.get(f["name"], ("yes" if f["value"] else "no") if t == "bool" and f["value"] is not None
                          else "" if f["value"] is None and here else str(f["value"] if f["value"] is not None else f.get("inherited") or ""))
    elif f.get("picks") is not None:                           # (the network's Tang servers: a switch each, in sight)
        kind, value = "multi", str(typed.get(f["name"], formmod.to_text(t, f["value"]))).split()
    elif t in ("text", "lines", "map", "object"):
        kind, value = "text", typed.get(f["name"], formmod.to_text(t, f["value"]))
    else:
        kind, value = "entry", typed.get(f["name"], formmod.to_text(t, f["value"]))
    options = [{"value": o["value"], "label": o["label"]} for o in f.get("options") or []]
    if kind == "multi":                 # (one it names that no machine runs stays, so nothing is dropped unseen)
        options = [{"value": o["value"], "label": o["label"], "sub": "on %s" % o["on"]} for o in f["picks"]] + [
            {"value": v, "label": v, "sub": "no machine runs it"} for v in value if v not in [o["value"] for o in f["picks"]]]
    if t == "bool" and kind == "choice":
        options = [{"value": "yes", "label": "On"}, {"value": "no", "label": "Off"}]
    if f["name"] == "unlock.ssh" and (not here or not f.get("inherited_set")):
        # (not said where the file cannot be read well enough to work it out)
        label = "Automatic (%s)" % ("on" if f["inherited"] else "off") if here and f.get("inherited") is not None else "Automatic"
        options = [{"value": "", "label": label}] + options
    elif kind == "choice" and not here and value == "":     # (nothing set and nothing built in: sent back as it is)
        options = [{"value": "", "label": "Not set"}] + options
    elif kind == "choice" and here:       # (Kiwi Server's ComboRow: the first choice is what every machine has)
        usual = ("on" if f.get("inherited") else "off") if t == "bool" else next(
            (o["label"] for o in f.get("options") or [] if o["value"] == inh), inh)       # (At boot: Automatic, not by-itself)
        options = [{"value": "", "label": "Every machine: %s" % usual if usual else "Every machine"}] + options
    hint = ""
    if f.get("secret"):
        hint = "set; empty keeps it" if f.get("set") else "set in Network settings; empty keeps it" if f.get("inherited_set") else ""
    elif kind in ("entry", "text", "multi") and here and inh:
        hint = "every machine: %s" % inh.replace("\n", " · ")
    elif kind in ("entry", "text") and f.get("placeholder"):
        hint = "e.g. %s" % f["placeholder"]
    elif kind in ("entry", "text") and inh:
        hint = inh.replace("\n", " · ")
    more = [button("Disks it has…", "disks:" + host, "flat")] if host and f["name"] == "mounts" else []
    return row(f["label"], f.get("preview", ""), mark=("setting", f["name"]), buttons=more, field={
        "name": f["name"], "kind": kind, "type": t, "value": value, "hint": hint, "help": f.get("help") or "",
        "options": options, "choices": [o["value"] for o in f.get("options") or []], "set": bool(f.get("set")), "secret": bool(f.get("secret")), "error": wrong.get(f["name"], ""),
        "path": list(f["path"]), "default": f.get("default"), "placeholder": f.get("placeholder") or "",
        "doc": f.get("doc") or "", "open": f.get("open") or "",
        # a switch turned off sends "no"; one that is off because nothing sets it sends nothing, and stays so
        "off": "no" if kind == "switch" and (value or f.get("value") is not None) else ""})


def _sets(r):
    return r.get("field", {}).get("set") or any(_sets(x) for x in r.get("expand") or [])


def about(g):
    """A settings group's ⓘ: what the app or role is, in whole sentences that fit; its one line where its description starts
    with a longer one (the whole of it is behind the group's link)."""
    said = info_of(" ".join(str(g.get("help") or "").split()))
    return said if len(said) <= TEXT_LIMITS["info"] else str(g.get("line") or "")


def settings(found, host=None, only=False, typed=None, wrong=None, extras=None):
    """Settings of one machine (`host`) or for every machine (None), from form.groups: Kiwi Server's sections, each with
    its groups of setting rows. `only`: only what the machine sets itself (the others hidden, as Kiwi Server's tick at
    the list's foot). `extras`: {"status": address of the status page, "games": of the game page} for Notifications."""
    from . import machtable as mt
    extras, here = extras or {}, host is not None
    by_id = {g["id"]: g for g in found}
    fields = {f["name"]: f for g in found for f in g["fields"]}
    role_f = fields.get("role") or {}
    role_name = str(role_f.get("value") or role_f.get("inherited") or "bare")
    rows_of = lambda fs: [setting(f, host, typed, wrong) for f in fs]       # noqa: E731
    items, advanced = [{"heading": "This machine" if here else "Every machine"}], []

    def base(g):
        title = g["title"]
        key = g["fields"][0]["path"][0] if g["fields"] else ""
        if title == "Machine":
            later = [f for f in g["fields"] if list(f["path"]) in INSTALL_PATHS]
            rows = rows_of([f for f in g["fields"] if f not in later])
            if later:
                rows.append(row("Next install", "Operating system, disks, keyboard and language", expand=rows_of(later)))
        else:
            rows = rows_of([f for f in g["fields"] if not f.get("group")])
        if key == "notify" and not here:
            rows.append(row("Send test notification", button_row=True, go="tell-test", icon=["mail-send-symbolic", "", ""]))
            for label, k in (("Status page", "status"), ("Game page", "games")):
                if extras.get(k):
                    rows.append(row(label, button_row=True, go=extras[k], link=True))
        inside = {}                 # (a heading of its own inside the section, form.BASE_GROUPS' `group`: Secret store)
        for f in g["fields"]:
            if f.get("group") and title != "Machine":
                inside.setdefault(f["group"], []).append(f)
        return key, [group(SECTION_LABELS.get(key, title) if key in ADVANCED_SECTIONS else title, rows)] + [
            group(name, rows_of(fs)) for name, fs in inside.items()]

    role_groups = [g for g in found if g["kind"] == "role" and g["id"] != "role"]
    what = by_id.get("role") or {"fields": []}
    preset = [f for f in what["fields"] if f["name"].endswith(".preset")]
    modules = next((f for f in what["fields"] if f["type"] == "modules"), None)
    for g in found:
        if g["kind"] != "base":
            continue
        key, made = base(g)
        if key in ADVANCED_SECTIONS:
            advanced += made
            continue
        items.append({"key": g["id"], "title": g["title"], "parts": made})
        if g["title"] == "Machine" and (role_groups or preset):     # the role right after Machine, as in Kiwi Server
            parts = []
            for i, rg in enumerate(role_groups or [{"title": "", "help": "", "fields": []}]):
                rows = rows_of((preset if i == 0 else []) + [f for f in rg["fields"] if not f["name"].endswith(".preset")])
                if i == 0:
                    parts.append(group(mt.kind(role_name) if role_name in mt.KIND else rg["title"], rows, info=about(rg),
                                       link="roles/%s/role.yaml" % role_name))
                else:
                    parts.append(group(rg["title"], rows))
            items.append({"key": "role", "title": "Role", "parts": parts})
    if advanced:
        items.append({"key": "base:Advanced", "title": "Advanced", "parts": advanced})
    if not here:                    # what the control page's Network settings have under them
        items.append({"key": "base:Documents", "title": "Documents for audits", "parts": [{"kind": "slot", "name": "documents",
                                                                                         "title": "Documents for audits"}]})
    if modules:
        items.append({"heading": "Apps"})
        kinds, by = dict(APP_CATEGORIES), {}
        for o in sorted(modules["options"], key=lambda o: (o["label"] or o["value"]).lower()):
            by.setdefault(o.get("category") if o.get("category") in kinds else "", []).append(o)
        cats = [{"title": kinds.get(k, "Others"), "apps": by[k]} for k in [k for k, _w in APP_CATEGORIES] + [""] if by.get(k)]
        picked = typed.get(modules["name"]) if typed and modules["name"] in typed else None
        items.append({"key": "parts", "title": "Add or remove", "parts": [{
            "kind": "apps", "name": modules["name"], "set": bool(modules.get("set")), "categories": cats,
            "on": picked if picked is not None else [o["value"] for o in modules["options"] if o["on"]],
            "title": "Apps", "desc": "What runs on %s. Save, then Apply." % (
                "it" if here else "every machine that does not choose its own")}]})
        for g in found:
            if g.get("kind") != "module":
                continue
            m = g["module"]
            opened = [f for f in g["fields"] if f.get("open")]
            shown = [f for f in g["fields"] if not f.get("open")]
            usual, named = [f for f in shown if not f.get("more")], {}
            for f in usual:             # a module's own headings (Offsite copy, DHCP, Limits): a group each, in its order
                named.setdefault(f["group"] if f.get("group") not in (None, "", "Settings") else "", []).append(f)
            more = [f for f in shown if f.get("more")]
            rows = rows_of(named.pop("", []))
            more = [row("More", "Images, versions, rare settings", expand=rows_of(more))] if more else []
            if not shown:
                rows.append(row("No settings", "On or off, nothing else."))
            parts = [group(g["title"], rows + ([] if named else more), info=about(g), link="modules/%s/module.yaml" % m)]
            parts += [group(title, rows_of(fs)) for title, fs in named.items()]
            if named and more:
                parts.append(group("", more))
            if opened:
                parts.append(group("Exposure", rows_of(opened), desc=EXPOSURE_DESC, info=EXPOSURE_INFO, key="open:" + m))
            product = mt.product_name(m, g["title"])
            items.append({"key": "mod:" + m, "title": product, "tip": g["title"] if product != g["title"] else "",
                          "module": m, "off": bool(g.get("off")), "parts": parts})
    said = ""
    if only:                        # only what it sets itself: the rest, and what is then empty, hidden
        kept = []
        for it in items:
            if it.get("heading") or it.get("key") == "parts":
                kept.append(it if it.get("heading") or (it["parts"][0]["set"]) else None)
                continue
            parts = []
            for p in it["parts"]:
                if p["kind"] == "group":
                    rows = [dict(r, expand=[x for x in r["expand"] if _sets(x)]) if r.get("expand") else r
                            for r in p["rows"] if _sets(r)]
                    if rows:
                        parts.append(dict(p, rows=rows))
            if parts and not it.get("off"):
                kept.append(dict(it, parts=parts))
        kept = [it for it in kept if it is not None]
        out = []
        for i, it in enumerate(kept):       # a heading with nothing left under it goes too
            if it.get("heading") and (i + 1 == len(kept) or kept[i + 1].get("heading")):
                continue
            out.append(it)
        if any(not it.get("heading") for it in out):
            items = out
        else:
            only, said = False, "%s sets nothing itself: all of it comes from Network settings." % host
    at = ""
    for it in items if wrong else ():      # what was wrong is shown: its section open
        if any((r.get("field") or {}).get("name") in wrong or any((x.get("field") or {}).get("name") in wrong for x in r.get("expand") or [])
               for p in it.get("parts") or [] for r in p.get("rows") or []):
            at = it["key"]
            break
    pages = {"kind": "pages", "items": items, "said": said, "at": at,
             "only": {"label": "Overrides only", "on": bool(only),
                      "do": "/hosts/%s?tab=settings%s" % (host, "" if only else "&only=set")} if here else None,
             "buttons": [button("Save", "settings-save:" + (host or ""), "suggested"),
                         button("Save and apply", "settings-apply:" + (host or ""))]}
    return {"key": "settings", "title": "Settings of %s" % host if here else "Network settings", "sub": "", "parts": [pages]}


def page_warning(listed, installed=True):
    """A machine's first problem in its settings as the page says it (Kiwi Server's banner over its Settings): an
    error, else a warning. Not a step still to take (not enrolled yet: its next step says so), not "no disk" on a
    machine that is installed (no install media are made for it), and never a command to type (the owner, 7 Dec
    2026: codes and buttons): a message's command part is left out, and the setting's key it ends with. `listed`: its row
    of `list --porcelain`."""
    said = [e for e in listed.get("errors") or [] if "not enrolled yet" not in str(e)] or \
        [w for w in listed.get("warnings") or [] if not (installed and str(w).startswith("no disk:"))]
    return re.sub(r" ?\((?:[a-z][a-z_-]*\.)+[a-z_]+[^()]*\)", "", util.without_command(said[0])).strip() if said else ""


# settings that may need an apply beyond the pieces a machine fetches itself: its first Clevis binding to Tang servers,
# a warm standby's link, the runbook, the SSH port
# (docs/design/engine.md, "The steps that needed SSH"). Save and apply is the next step for them, Save for the rest.
APPLY_ONLY = (("unlock",), ("keep_ready",), ("admin", "ssh_port"), ("runbook",), ("tang",),
              ("network", "address"), ("network", "gateway"), ("network", "dns"), ("network", "dhcp"))       # (address.settle: an apply sets them)


def apply_only(name):
    """Does a setting (its dotted name, or its path) take effect only with an apply?"""
    path = tuple(name.split(".")) if isinstance(name, str) else tuple(name)
    return any(path[:len(k)] == k for k in APPLY_ONLY)


def settings_saved(host, saved, running, warning="", follow=False):
    """What the page says after Save: saved, and what brings it to the machines; Apply is the call to action only then,
    and only where a machine is set up (owner, 8 Dec 2026: Apply only when something waits). `follow`: the machine (for
    Network settings: every machine set up) fetches a saved change itself, so nothing waits, unless `saved` is "apply":
    a setting only an apply carries out (APPLY_ONLY; 521: "Saved. Update network brings it." stood after every
    Save). Else the machine's first warning, as Kiwi Server's banner over its Settings says it (its maintenance window
    where a Tang server's machine restarts, say)."""
    if warning and saved not in ("1", "apply"):
        return [group("", [dict(failed("Check its settings", warning), icon=["dialog-warning-symbolic", "warn", ""])], where="page")]
    if saved not in ("1", "apply"):
        return []
    ok = ["emblem-ok-symbolic", "ok", ""]
    if running and follow and saved != "apply":
        r = row("Saved", "%s takes it within a minute" % host if host else "The machines take it within a minute", icon=ok)
    elif host and running:
        r = row("Saved. Apply brings it to %s." % host, icon=ok, buttons=[button("Apply", "apply:" + host, "suggested")])
    elif host:
        r = row("Saved. The machine gets it at setup.", icon=ok)
    elif running:
        r = row("Saved. Update network brings it.", icon=ok,
                buttons=[button("Update network", "update-all", "suggested")])
    else:
        r = row("Saved. Every machine gets it at setup.", icon=ok)
    return [group("", [r], where="page")]


def saved_said(host, saved, running, follow=False):
    """The sentence the page shows after Save (settings_saved), for a controller's answer (POST /api/settings `said`): "The
    machines take it within a minute", or what brings it (Apply, Update network, its setup); "" when nothing was saved."""
    shown = settings_saved(host, saved, running, follow=follow)
    if not shown:
        return ""
    r = shown[0]["rows"][0]
    return r["sub"] if r["title"] == "Saved" else r["title"]


# ---- Compliance (conformity.py): each measure the rules ask for, checked against the network ----
CONFORMITY_STATE = {"ok": ("met", "ok"), "partly": ("partly", "warn"), "open": ("open", "bad"), "unknown": ("no evidence", "dim")}


def conformity(v, only=""):
    """Compliance at a glance (the owner, 12 Dec 2026: "a huge selling point in germany … all what is necessary"): per
    rule family how many measures hold, then what is open, then what holds. Facts about this network, never a seal.
    `v`: {checks, score} of `kiwi-server compliance --checks` (compliance.checked), or {error}. `only`: one rule family, its
    measures alone, each with the article it serves; its number is the button, and once more shows all (the owner, 16 Dec
    2026: "click the huge x/y buttons and then only show the affected by that compliance law")."""
    parts = []
    if v.get("error"):
        parts.append(group("", [row(v["error"], icon=["dialog-warning-symbolic", "bad", ""], lines=0)]))
        return {"key": "compliance", "title": "Compliance", "sub": "", "parts": parts}
    score = v.get("score") or {}
    parts.append({"kind": "tiles", "most": 7, "tiles": [
        {"value": "%d/%d" % (met, of), "label": fam, "level": "" if met == of else "warn", "on": fam == only,
         "go": "/compliance" if fam == only else "/compliance?rule=%s" % fam.replace(" ", "%20"),
         "tip": "Show all" if fam == only else "%s only" % fam}
        for fam, (met, of) in score.items()]})
    only = only if only in score else ""
    asked = [c for c in v.get("checks") or [] if not only or any(f == only for f, _w in c["rules"])]

    def rows(cs):
        out = []
        for c in cs:
            word, level = CONFORMITY_STATE.get(c["state"], ("?", "dim"))
            rules = " · ".join(("%s %s" % (f, w)).strip() for f, w in c["rules"])
            where = ", ".join(w for f, w in c["rules"] if only and f == only and w)
            out.append(row(c["title"], "%s · %s" % (c["line"], where) if where else c["line"], pills=[(word, level)], lines=0, mark=("measure", c["key"]),
                           info=((c.get("info") + " " if c.get("info") else "") + rules),
                           go=c.get("go") or None))
        return out
    todo = sorted((c for c in asked if c["state"] in ("open", "partly")), key=lambda c: c["state"] != "open")
    unknown = [c for c in asked if c["state"] == "unknown"]
    done = [c for c in asked if c["state"] == "ok"]
    of = only and ": " + only
    if todo:
        parts.append(group("To do" + of, rows(todo), desc="Open first, then partly met"))
    if unknown:
        parts.append(group("No evidence yet" + of, rows(unknown), desc="Not counted as met"))
    if done:
        parts.append(group("In place" + of, rows(done)))
    from . import conformity as rules, cyberrisiko
    if only == rules.CRC:               # (27 points, more than half about people: said as what they are)
        left = [p for p in cyberrisiko.answers(v.get("checks") or []) if not p["state"]]
        parts.append(group("For a person to answer", [row(p["text"], "Nr. %d" % p["no"], lines=0, gap=True) for p in left],
                           desc="%d of the %d points are about people and rooms" % (len(left), len(cyberrisiko.POINTS)),
                           info="For companies of up to 50 people: a conversation, no certificate. Documents for audits has a sheet "
                                "with all points."))
    parts.append({"kind": "note", "text": "Facts about this network, not a certificate. Your DPO or tax advisor confirms."})
    return {"key": "compliance", "title": "Compliance", "sub": "", "parts": parts,
            "menu": [{"label": "Documents for audits", "line": "TOM, Art. 30 record, procedure", "do": "/settings?section=base:Documents"},
                     {"label": "Incident report…", "line": "For the 24 h and 72 h reports", "do": "/compliance/incident"}]}


def incident_place():
    """Incident report: a period, a language, and the file (incident.py)."""
    return {"key": "incident", "title": "Incident report", "sub": "", "back": {"to": "/compliance", "label": "Compliance"},
            "parts": [{"kind": "form", "title": "", "do": "incident-make", "submit": button("Make report", "incident-make", "suggested"),
                       "info": "What the network recorded, with the fields of the 24 h and 72 h reports. A draft: a responsible "
                               "person completes and sends it.",
                       "fields": [{"name": "since", "label": "From", "hint": "2026-12-12 20:00", "required": True},
                                  {"name": "until", "label": "Until", "hint": "now"},
                                  {"name": "lang", "label": "Language", "kind": "choice", "value": "de",
                                   "options": [("de", "Deutsch"), ("en", "English")]}]}]}
