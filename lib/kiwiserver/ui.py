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
    row    {title, sub, dot, pills, value, copy, buttons, menu, go, where, lines, button_row, mark}  (button_row:
           AdwButtonRow, the whole row one button that does `go`; mark: (kind, name), what tests find the row by)
    button {label, do, style ("", "suggested", "destructive", "flat"), ask: [heading, body, verb]}
    menu   [{label, line, do, ask}]
    tile   {value, label, level, go, tip}

`do` and `go` say what happens, never how: a place ("/machines", "/hosts/quince?tab=settings") or something to do
("run:apply:quince", "sync"); each side looks it up in its own table. `where` keeps a row to one side: "app" for what
is about this computer (its VPN, its copy of the network), "page" for what only the control node has. A side that
has no way for a `do` leaves the button out.

The data is one dict, `net`, made by each side from what it has (Kiwi Server from `list`/`status --porcelain`, the
page from the control node's state): see `machine()` for a machine's fields.
"""
import time

from . import areas, machtable

WORDS = {"ok": "OK", "warn": "Warning", "bad": "Critical", "down": "Unreachable",
         "unknown": "Checking…", "new": "Not installed", "asleep": "Suspended"}
FRESH = ("enroll", "build", "install", "bare")          # `list --porcelain`'s phases before a first apply
QUIETABLE = ("disk-plain", "data-disk-plain", "clock", "memory", "failed-units", "unhealthy", "not-applied")


def word(state):
    return WORDS.get(state) or str(state).capitalize()


def duration(seconds):
    s = int(seconds)
    if s < 90:
        return "%d s" % s
    if s < 3600:
        return "%d min" % (s / 60)
    if s < 86400:
        return "%d h %d min" % (s / 3600, s % 3600 / 60)
    return "%d d %d h" % (s / 86400, s % 86400 / 3600)


def short(seconds):
    return " ".join(duration(max(0, seconds)).split(" ")[:2])


# ---- the pieces ----
def row(title, sub="", **kw):
    return dict(kw, title=title, sub=sub)


def button(label, do, style="", ask=None):
    return {"label": label, "do": do, "style": style, "ask": list(ask) if ask else None}


def group(title="", rows=(), desc="", info="", link="", **kw):
    return dict(kw, kind="group", title=title, desc=desc, info=info, link=link, rows=list(rows))


def go_row(title, sub, label, do, style=""):
    """A thing to do, said in a row: what it is, what it does, and its button (Kiwi Server's go_row)."""
    return row(title, sub, buttons=[button(label, do, style)], go=do)


def for_side(parts, side):
    """The parts and rows one side draws: without what is the other's (`where`), and without a group left empty."""
    out = []
    for p in parts:
        if p.get("where") not in (None, side):
            continue
        if p["kind"] == "group":
            rows = [r for r in p["rows"] if r.get("where") in (None, side)]
            if not rows and p["rows"]:
                continue
            p = dict(p, rows=rows)
        elif p["kind"] == "fold":
            p = dict(p, parts=for_side(p["parts"], side))
        out.append(p)
    return out


# ---- a machine, as both sides know it ----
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
    new = not ok and not last_seen and not applied and phase in FRESH + ("invalid",)
    whole = any(((src.get("engine") or {}).get("whole")) for src in (listed, said))
    state = "new" if new else "bad" if phase == "invalid" else (said.get("state") or "unknown") if said else "unknown"
    problems = [] if new else ([{"level": "bad", "text": e} for e in listed.get("errors") or []] if phase == "invalid" else [])
    problems += [p for p in said.get("problems") or []] if said and not new else []
    pending = ""
    if not locked and not whole:
        if name in (changed or ()) or (saved_after and saved_after > applied):
            pending = "Changes not applied yet"
        elif phase in ("build", "install") and not new:
            pending = "Not applied yet"
    return {"name": name, "role": listed.get("role") or "bare", "standby_of": listed.get("standby_of") or "",
            "hostname": listed.get("hostname") or "", "modules": listed.get("modules") or [], "phase": phase,
            "site": listed.get("site") or "home", "vpn_ip": listed.get("vpn_ip") or "", "applied": applied,
            "address": listed.get("address") or "",
            "state": state, "ok": ok, "stage": said.get("stage") or "",
            # (as the Machines table takes it: machtable works out "new" and "unlock" itself)
            "table_state": "unknown" if locked else "bad" if phase == "invalid" and not new else said.get("state") or "unknown", "answered": bool(said), "new": new, "problems": problems,
            "notes": said.get("notes") or [], "facts": said.get("facts") or {}, "story": said.get("story") or "",
            "locked": bool(said.get("locked")), "output": said.get("output") or "", "pending": pending,
            "firmware": None, "last_seen": last_seen or 0, "wol": bool(listed.get("wol"))}


def tags(modules):
    """What a machine is for the others, from its apps."""
    return [w for part, w in (("control", "control node"), ("gateway", "gateway node"), ("backup-server", "backup server"))
            if part in (modules or [])]


def in_plain_words(text):
    """What a problem line means and what to do, before the technical words."""
    low = text.lower()
    for key, plain in (
            ("unreachable", "Unreachable. Is it powered on and online, and is this controller on your VPN?"),
            ("waiting for unlock", "Its disk is encrypted and waits to be unlocked after a reboot."),
            ("waiting for a reboot", "It installed OS updates and reboots by itself in its maintenance window. Nothing to do."),
            ("not running", "A container on it stopped. Apply usually brings it back.")):
        if key in low:
            return "%s  (%s)" % (plain, text)
    return text


def chips(m, now=None):
    """One look at a machine, app by app: set up or not, its last apply, its backup, its fullest disk. [(text, kind)]."""
    now = now or time.time()
    out, f = [], m["facts"]
    if m["phase"] and m["phase"] != "applied":
        out.append(("not installed", "warn"))
    if m["applied"]:
        out.append(("last apply: done %s ago" % duration(max(0, now - m["applied"])), "ok"))
    b = f.get("backup")
    if "backup" in m["modules"]:
        if b and b.get("last") and b.get("age") is not None:
            out.append(("backup %s ago" % duration(b["age"]), "ok" if b["age"] < 129600 else "bad"))
        else:
            out.append(("no backup seen yet", "warn"))
    disks = [d for d in f.get("disks") or [] if d.get("size")]
    if disks:
        pct = max(0, min(100, int(round(100 * max(d["used"] / d["size"] for d in disks)))))
        out.append(("disk %d %%" % pct, "bad" if pct >= 92 else "warn" if pct >= 80 else "ok"))
    return out


def problem_rows(items, with_host):
    """The problems as rows: a dot, what is wrong in plain words, what to do on a line of its own, its buttons."""
    rows = []
    for host, p in items:
        text = in_plain_words(p.get("text") or "")
        hint = p.get("hint") or ""
        buttons = []
        for a in p.get("actions") or []:            # facts.ACTIONS: one table with the page
            if a.get("run") == "firmware":
                buttons.append(button(a["label"] + "…", "firmware:%s" % host, "flat"))
            elif a.get("run"):
                ask = ("Apply to %s now?" % host, "Apps that changed restart for a moment.", "Apply") if a["run"] == "apply" else None
                buttons.append(button(a["label"], "run:%s:%s" % (a["run"], host), "flat", ask))
            elif a.get("page") or a.get("app"):
                buttons.append(button(a["label"], a.get("page") or "/" + a["app"], "flat"))
        if p.get("level") == "warn" and p.get("key") in QUIETABLE:
            buttons.append(button("Mute", "mute:%s:%s" % (host, p["key"]), "flat"))
        rows.append(row(host if with_host else text,
                        "\n".join(x for x in ((text if with_host else ""), ("→ " + hint) if hint else "") if x),
                        dot=p.get("level") or "warn", buttons=buttons, go="/hosts/%s" % host if with_host else None,
                        lines=3))
    return rows


# ---- Home ----
def numbers(ms):
    # (a standby master is no machine of its own in the fleet file, but its master's standby: not counted here)
    hosts = [m for m in ms if not m["new"] and not m["standby_of"]]
    awake = [m for m in hosts if m["state"] != "asleep"]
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
            backup = (short(age), "oldest backup: %s" % who, "bad" if age > 3 * 86400 else "warn" if age > 36 * 3600 else None)
    return {"hosts": len(awake), "asleep": len(hosts) - len(awake), "answers": len(answers), "online": len(good),
            "running": sum(m["facts"].get("running") or 0 for m in good),
            "expected": sum(m["facts"].get("expected") or 0 for m in good),
            "attention": [(m["name"], p) for m in hosts for p in m["problems"]], "backup": backup}


def store_tile(store, locked):
    if not store:
        return ("–", "secrets", None)
    if store.get("kind") == "plain":
        return ("plain files", "secrets on disk", "warn")
    return ("locked", "secrets", "warn") if locked else ("open", store.get("detail") or "secrets", None)


def home(net):
    ms, locked = net["machines"], net.get("locked")
    n = numbers(ms)
    down = n["answers"] and n["online"] < n["hosts"]
    away = [m["name"] for m in ms if not m["new"] and m["answered"] and m["state"] != "asleep" and not m["ok"]]
    states = {m["name"]: machtable.state(dict(m, state=m["table_state"])) for m in ms}

    def filtered(names):            # a tile leads to the machines its number counts, in the table
        keys = sorted({states[h] for h in names if h in states})
        return "/machines" + ("?q=" + "+".join("state:%s" % k for k in keys) if keys else "")
    store = store_tile(net.get("store"), locked)
    tiles = [
        {"value": "%d/%d" % (n["online"], n["hosts"]) if n["answers"] else "–", "label": "machines reachable",
         "level": "bad" if down else None, "go": filtered(away if down else ()),
         "tip": "The machines" + (" that are unreachable" if down else "")},
        {"value": "%d/%d" % (n["running"], n["expected"]) if n["answers"] else "–", "label": "containers running",
         "level": "bad" if n["running"] < n["expected"] else None, "go": "/services", "tip": "The services"},
        {"value": str(len(n["attention"])) if n["answers"] else "–", "label": "warnings",
         "level": "warn" if n["attention"] else "ok" if n["answers"] else None,
         "go": filtered([h for h, _p in n["attention"]]), "tip": "Machines with warnings"}]
    if n["backup"]:
        tiles.append({"value": n["backup"][0], "label": n["backup"][1], "level": n["backup"][2], "go": "/backups", "tip": "Backups"})
    tiles.append({"value": store[0], "label": store[1], "level": store[2], "go": None, "tip": ""})
    parts = [{"kind": "tiles", "tiles": tiles, "most": 5 if n["backup"] else 4}]
    two, carries = machtable.masters_now(machtable.masters_in_use(net.get("info") or {}), [] if locked else ms)
    if two:
        parts.append(group("Masters", [row(x["name"], x.get("mesh") or "", pills=[(x["words"], x["level"] if x["level"] in ("ok", "warn", "bad") else "dim")],
                                           go="/hosts/%s" % x["name"]) for x in two],
                           desc=(carries + ".") if carries else "",
                           info="Each master has a VPN subnet of its own. Every machine and device has a VPN address on "
                                "both: when one master is unreachable, the other carries the network."))
    if (net.get("store") or {}).get("kind") == "plain":
        parts.append(group("Protect the secret store", [row(
            "The secret store lies on this controller as plain files",
            "Protect encrypts it. This controller then opens it by itself when you are logged in, and you get a recovery "
            "key to write down.", buttons=[button("Protect", "protect", "suggested")], lines=4)]))
    if (net.get("here") or {}).get("on_vpn") is False:
        parts.append(group("This controller is not on your VPN yet", [row(
            "Its services do not open from here",
            "Connect puts this controller on the network's VPN. Split tunnel: only your network goes through it; "
            "everything else on this computer stays as it is.", buttons=[button("Connect", "connect", "suggested")], lines=4)],
            where="app"))
    # what waits on the control node (a machine gone, a service that does not answer, changes to apply): its own list
    parts.append({"kind": "slot", "name": "notices", "where": "page"})
    if net.get("emergencies"):
        parts.append(group("Incident", [row(e.get("text") or e.get("key") or "", "Acknowledged by %s" % e["by"] if e.get("by") else "",
                                            dot="bad", lines=4,
                                            buttons=[] if e.get("by") else [button("Acknowledge", "ack:%s" % (e.get("key") or ""))])
                                        for e in net["emergencies"]],
                           desc="Notified on every channel that is set, and again every 15 minutes until someone acknowledges it"))
    if n["attention"]:
        parts.append(group("Problems", problem_rows(n["attention"], True)))
    parts.append({"kind": "slot", "name": "next"})          # Getting started / What next: each side's own guide
    parts.append({"kind": "slot", "name": "picture", "title": "Network map",
                  "desc": "Every machine holds a link to the master. A green line: the machine answers; a grey, broken one: "
                          "it does not. Dashed: over the Internet, from another site. Violet dots: what a linked network may "
                          "reach here; in violet below it, what it opens to you. Point at one to see its lines."})
    info, rows = net.get("info") or {}, []
    if info.get("domain"):
        rows.append(row("Domain", value="." + info["domain"], copy=True))
    if info.get("mesh"):
        rows.append(row("VPN subnet", value=info["mesh"], copy=True))
    master = next((m for m in ms if m["vpn_ip"] and m["vpn_ip"] == info.get("master_ip") and not m["standby_of"]), None)
    if master:
        rows.append(row("Master", value="%s, %s" % (master["name"], info["master_ip"]), copy=True))
        standbys = [m for m in ms if m["standby_of"] == master["name"]]
        if standbys:
            rows.append(row("Standby master", value=", ".join("%s, %s" % (m["name"], m["address"].split("/")[0]) if m["address"]
                                                            else m["name"] for m in standbys)))
        peers = master["facts"].get("peers")
        if peers:
            rows.append(row("Tunnels", value="%d of %d connected" % (peers["recent"], peers["total"])))
    if rows:
        parts.append(group("Network", rows))
    return {"key": "home", "title": "Home", "sub": checked_line(net), "parts": parts}


def checked_line(net):
    if net.get("polling") and not net.get("checked"):
        return "checking the machines…"
    return "checked %s" % time.strftime("%H:%M:%S", time.localtime(net["checked"])) if net.get("checked") else ""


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


def machine_place(net, name, tab="overview"):
    m = next(x for x in net["machines"] if x["name"] == name)
    locked = net.get("locked")
    hero = {"dot": m["state"], "title": name,
            "pill": ("secret store closed", "dim") if locked else
                    (word(m["state"]), m["state"] if m["state"] in ("ok", "warn", "bad", "down", "new") else "dim"),
            "line": " · ".join(x for x in [machtable.kind(m["role"], m["standby_of"])] + tags(m["modules"])
                               + [m["hostname"], checked_line(net)] if x),
            "story": "" if locked else story(m), "pending": "" if locked else m["pending"],
            "chips": [] if locked else chips(m)}
    place = {"key": "machine", "title": name, "sub": m["hostname"], "back": {"to": "/machines", "label": "Machines"},
             "menu": [{"label": label, "line": line, "do": "machine:%s:%s" % (key, name)} for key, label, line in areas.MACHINE_MENU],
             "hero": hero, "tab": tab,
             "tabs": [{"key": k, "title": t, "icon": i, "to": "/hosts/%s?tab=%s" % (name, k)} for k, t, i in TABS],
             "parts": machine_overview(m) if tab == "overview" else [{"kind": "slot", "name": tab}]}
    return place


def machine_overview(m):
    name, f, parts = m["name"], m["facts"], []
    if m["state"] == "new":
        parts.append({"kind": "slot", "name": "next-step", "title": "Next step"})
    if m["problems"]:
        parts.append(group("Problems", problem_rows([(name, p) for p in m["problems"]], False)))
    # the control page's own: Power on for one that sleeps, Apply over an IP address it types, Install and reboot now
    parts.append({"kind": "slot", "name": "extras", "where": "page"})
    if m["answered"] and not m["ok"] and "resolve" in m["output"]:
        parts.append(group("Address", [row("Its name does not resolve from here, and no other address of it is on record",
                                           "Applied once over its IP address, Kiwi Server remembers that address.",
                                           buttons=[button("Apply over IP address…", "apply-at:%s" % name)])]))
    notes = [t for t in m["notes"] if not t.startswith(("backups here", "last backup"))]
    if notes:
        parts.append(group("Details", [row(t) for t in notes]))
    if m["locked"]:
        parts.append(group("Disk", [row("Waiting for unlock", "Waiting at boot for its LUKS password or its Tang servers",
                                        buttons=[button("Unlock disk", "run:unlock:%s" % name, "flat")])]))
    elif m["answered"] and not m["ok"] and m["wol"]:
        parts.append(group("Powered off?", [row("Wake it", "Another machine of its LAN sends it the wake-up signal (Wake-on-LAN)",
                                                buttons=[button("Wake", "run:wake:%s" % name, "flat")])]))
    if f:
        tiles = [{"value": short(f["uptime"]), "label": "uptime"}] if f.get("uptime") else []
        if f.get("load") and f.get("cpus"):
            used = min(1, f["load"][0] / f["cpus"])
            tiles.append({"value": "%d %%" % (used * 100), "label": "CPU", "level": "warn" if used > .9 else None})
        if (f.get("memory") or {}).get("total"):
            used = 1 - f["memory"]["available"] / f["memory"]["total"]
            tiles.append({"value": "%d %%" % (used * 100), "label": "memory", "level": "warn" if used > .9 else None})
        disks = [(d["used"] / d["size"], d["mount"]) for d in f.get("disks") or [] if d.get("size")]
        if disks:
            used, mount = max(disks)
            tiles.append({"value": "%d %%" % (used * 100), "label": "disk %s" % mount if len(disks) > 1 else "disk",
                          "level": "bad" if used > .95 else "warn" if used > .85 else None})
        if tiles:
            parts.append({"kind": "tiles", "tiles": tiles, "most": 4})
    rows = [go_row("Check now", "A status check of the machine. Changes nothing.", "Check", "check:%s" % name),
            go_row("Preview", "Shows what Apply would change. Changes nothing.", "Preview", "preview:%s" % name)]
    if m["pending"]:
        rows.append(dict(go_row("Apply", "%s; apps that changed restart for a moment." % m["pending"], "Apply", "apply:%s" % name,
                                "suggested")))
    rows.append(go_row("Settings", "What this machine does and how: its apps, its IP address, its OS updates.", "Settings",
                       "/hosts/%s?tab=settings" % name))
    fw = m.get("firmware")
    if m["ok"] and fw:
        rows.append(go_row("Install firmware updates", "fwupd, the firmware updater, offers %s. %s" % (fw["list"], fw["restart"]),
                           "Install…", "firmware:%s" % name))
    parts.append(group("Actions", rows))
    parts.append({"kind": "fold", "title": "Details: operating system, addresses, what is installed, runbook",
                  "parts": [{"kind": "slot", "name": "details"}]})
    return parts


# ---- Controllers ----
def rotation_state(state, names, rings):
    """What a lost controller's rotations stand at (secrets/rotation.json, in the network's folder on both sides):
    {pending, last, seed_pending, seed_last, rings: [{name, pending, under_way, last}]}."""
    state = state or {}

    def waits(what):
        done = (state.get(what) or {}).get("done")
        return [] if done is None else [n for n in names if n not in done]
    last = state.get("last") or {}
    return {"pending": waits("ssh"), "last": last.get("ssh"), "seed_pending": waits("seed"), "seed_last": last.get("seed"),
            "rings": [{"name": r, "pending": list(((state.get("rings") or {}).get(r) or {}).get("pending") or []),
                       "under_way": bool((state.get("rings") or {}).get(r)), "last": last.get("ring:" + r)} for r in rings]}


def _when(pending, last, word="rotated"):
    if pending:
        return "Under way: %s still on the old ones. Power them on, then press again." % ", ".join(pending)
    return ("Last %s %s." % (word, str(last)[:10])) if last else "Never %s." % word


def controllers(net):
    """The controllers and what to do about them: the same groups in the same order on both sides (the owner, 8 Dec
    2026: "still Controllers are very much different"). Controllers, Controller invites, Controller keys, Lost
    controller, SSH CA, Network data, This controller. Where a row makes sense on one side only, the other says
    plainly how it is there instead of leaving the group out."""
    side_page = net.get("side") == "page"
    c = net.get("controllers")
    rows = []
    if c is None:
        rows.append(row("Asking the control node…"))
    elif isinstance(c, str):
        rows.append(row("The control node did not answer", c))
    else:
        if not c:
            rows.append(row("No list of controllers here", "The control node keeps it, and this network has none yet."))
        for x in c:
            rows.append(row(x["name"], " · ".join(w for w in (x.get("words") or areas.CONTROLLER_WORDS.get(x["name"], ""),
                                                              "this controller" if x.get("me") else "") if w),
                            mark=("controller", x["name"]),
                            menu=[{"label": "Remove…", "line": "It can no longer open the secret store",
                                   "do": "remove-controller:%s" % x["name"],
                                   "ask": ["Remove %s?" % x["name"], "It can no longer open the secret store.", "Remove"]}]
                            if x.get("removable") else []))
    rows.append(go_row("Add controller", "a controller invite for a computer that should manage this network too", "Add…",
                       "add-controller"))
    parts = [group("Controllers", rows, desc="The computers and phones that manage this network with the Kiwi Server app or "
                                            "the Kiwi app. Each has its own controller key.")]
    inv = net.get("invites")
    if inv is None:
        rows = [row("Asking the control node…")]
    elif isinstance(inv, str):
        rows = [row("No controller invites here", inv)]
    elif not inv:
        rows = [row("No controller invite is open", "Add controller makes one; it works once, for fifteen minutes.")]
    else:
        rows = [row(i.get("for") or "a controller",
                    " · ".join(x for x in ("a phone's QR code, which brings the VPN along" if i.get("phone") else "",
                                            "made by %s" % (i.get("by") or "?"),
                                            "until %s" % time.strftime("%H:%M", time.localtime(int(i.get("expires") or 0)))) if x),
                    buttons=[button("Revoke", "revoke-invite:%s" % i["id"], "", ["Revoke this controller invite?",
                                                                                  "It no longer works.", "Revoke"])])
                for i in inv]
    parts.append(group("Controller invites", rows, desc="The controller invites not used yet: who each is for, until when."))
    keys = net.get("keys")
    rows = [row("Controller keys", {"hybrid": "hybrid: classical and post-quantum combined", "classic": "classic"}.get(keys, keys or "–"),
                buttons=[button("Rekey to hybrid…", "rekey", "flat")] if keys == "classic" else [])]
    if net.get("old_store"):
        rows.append(row("The secret store as it was before the rekey", "Kept beside it; the old keys open it.",
                        buttons=[button("Delete it", "delete-old-store", "destructive",
                                        ["Delete the old secret store?", "The secret store as it was before the rekey to hybrid "
                                                                         "keys; the old keys open it.", "Delete"])]))
    parts.append(group("Controller keys", rows, info="Hybrid keys combine a classical and a post-quantum key: an option, "
                                                     "never forced. A rekey gives every controller and the recovery key new ones."))
    rot = net.get("rotation") or {}
    rows = [row("1. SSH keys", _when(rot.get("pending"), rot.get("last"))
                + " Every machine gets a new SSH key; the old one stops working when the last machine has changed. Nothing restarts.",
                buttons=[button("Rotate SSH keys", "rotate:ssh", "suggested", ["Rotate the SSH keys on every machine now?", "", "Rotate"])]
                + [button("Skip %s" % n, "skip:ssh:%s" % n, "", ["Skip %s?" % n, "Its old SSH key stops working when the others are "
                                                                 "done. Only for a machine that is lost or will be rebuilt.", "Skip"])
                   for n in rot.get("pending") or []], lines=4),
            row("2. Service secrets", _when(rot.get("seed_pending"), rot.get("seed_last"))
                + " The passwords your apps use among themselves, and the ones of Pi-hole's and wg-easy's admin pages.",
                buttons=[button("Rotate service secrets", "rotate:seed", "suggested",
                                ["Rotate the service secrets on every machine now?", "Some apps restart.", "Rotate"])]
                + [button("Skip %s" % n, "skip:seed:%s" % n, "", ["Skip %s?" % n, "It takes the new service secrets at its next "
                                                                  "update.", "Skip"]) for n in rot.get("seed_pending") or []], lines=4)]
    for r in rot.get("rings") or []:
        rows.append(row("3. Tang keys of %s" % r["name"], _when(r["pending"], r["last"]),
                        buttons=[button("Rotate", "rotate:ring:%s" % r["name"], "",
                                        ["Rotate the Tang keys of %s, and bind every disk bound to it again?" % r["name"], "", "Rotate"])]
                        + [button("Skip %s" % n, "skip:ring:%s:%s" % (r["name"], n), "", ["Skip %s?" % n, "It unlocks with the old Tang keys until "
                                                                          "they go, then only with its LUKS password.", "Skip"])
                           for n in r["pending"]], lines=3))
    if side_page:
        rows.append({"kind": "slot-row", "name": "password", "title": "%d. Control page password" % (4 if rot.get("rings") else 3)})
    else:
        rows.append(row("%d. Control page password" % (4 if rot.get("rings") else 3),
                        "Changed on the control page, under Controllers." if net.get("control") else
                        "This network has no control node: no control page password.",
                        buttons=[button("Open the control page", "control-page", "flat")] if net.get("control") else []))
    parts.append(group("Lost controller", rows, desc="Removing it stops it from getting anything new. It still knows the "
                                                     "secrets it saw. Rotate them here, one after the other."))
    ca = net.get("sshca")
    info = ("With the network's SSH certificate authority every apply gives a machine a certificate for its key, and a key "
            "signed by it logs in on every machine for as long as it was signed.")
    link = "docs/security.md#ssh"
    if net.get("locked"):
        parts.append(group("SSH CA", [row("Open the secret store", button_row=True, go="store")], info=info, link=link,
                           desc="The certificate authority is kept in the secret store, and it is closed."))
    elif ca is None:
        parts.append(group("SSH CA", [], info=info, link=link, desc="Asking…"))
    elif not ca.get("made"):
        parts.append(group("SSH CA", [row("Create SSH CA", button_row=True, go="sshca-init")],
                           info=info, link=link, desc="None yet. Made once; after that it signs SSH keys for a while."))
    else:
        parts.append(group("SSH CA", [row(ca.get("fingerprint") or "", "the certificate authority's fingerprint"),
                                      row("Trust SSH CA", button_row=True, go="sshca-trust", where="app"),
                                      row("Trust SSH CA", "On a controller: Kiwi Server's Trust SSH CA lets its SSH know the "
                                                          "machines' certificates.", where="page")],
                           info=info, link=link))
        parts.append({"kind": "slot", "name": "sshca-sign", "title": "Sign SSH key"})
    # the network data: where it is kept and how the copies stay in step
    if side_page:
        rows = [row("Kept on", value="this control node"),
                row("The controllers' copies", "Each controller keeps a copy and syncs with this node by itself.")]
    else:
        kept = ("this controller and the control node %s" % net["control"]) if net.get("control") else \
            "this controller and a synced folder" if net.get("joined") else "this controller"
        rows = [row("Kept on", value=kept),
                go_row("Sync now", "fetch what is newer there, send what was saved here", "Sync", "sync"),
                go_row("Compare network data", "what differs, and who changed it", "Compare…", "diff"),
                go_row("Without a control node: a synced folder", "Nextcloud, Syncthing, a stick: the encrypted network in a folder",
                       "Open…", "folder"),
                go_row("Control node", "one of your nodes looks after the network, with the control page", "Open…", "control-setup")]
    parts.append(group("Network data", rows, desc="Each way keeps the network data in sync; Kiwi Server syncs by itself."))
    if side_page:
        rows = [row("This page", "You are logged in to the control page. It opens the control node's secret store with its "
                                 "password; the store closes when nobody uses the page.",
                    buttons=[button("Log out", "logout", "flat")])]
        desc = "The control page has no controller key of its own: its password opens the control node's."
    else:
        rows = [go_row("Secret store", "idle timeout, a password for the controller key, recovery key, hybrid keys", "Open…",
                       "store-dialog")]
        desc = "The secret store opens with this controller's key, in its keyring."
    parts.append(group("This controller", rows, desc=desc))
    return {"key": "controllers", "title": "Controllers", "sub": "", "parts": parts}


# ---- around every place: the sidebar, the main menu, Find ----
def sidebar(net):
    """The areas (areas.NAV without Help: Help is in the main menu, as in Kiwi Server), the machines by their state at
    the foot (a line leads to them), and the secret store's line with its one button."""
    ms, locked = net["machines"], net.get("locked")
    counts = [] if locked else machtable.table([dict(m, state=m["table_state"], kind=machtable.kind(m["role"], m["standby_of"]),
                                                     mesh="", facts={} if locked else m["facts"]) for m in ms
                                                if not m["standby_of"]])["counts"]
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
    own = [m for m in ms if not m["standby_of"]]
    attention = 0 if locked else len(numbers(ms)["attention"])
    return {"areas": [(k, t, pic, g) for k, t, pic, g in areas.keys() if k != "help"],
            # beside Home the warnings as a pill, beside Machines how many there are (Kiwi Server's)
            "counts": {"home": ("pill", attention) if attention else None, "machines": ("n", len(own)) if own else None},
            "states": [{"dot": {"unlock": "warn", "installing": "new"}.get(c["key"], c["key"]), "words": c["words"],
                        "n": c["n"], "go": "/machines?q=state:%s" % c["key"]} for c in counts],
            "store": store}


def main_menu(side):
    """The ☰ menu, Kiwi Server's: what each side has, in one order."""
    app = side == "app"
    out = []
    for x in (
        ("Open fleet file…", "open", app), ("Start a new network…", "new", app), ("Join as controller…", "join", app),
        ("Restore network…", "restore", app), None, ("Sync now", "sync", app), None,
        ("Status page", "/status", not app), ("Log out", "logout", not app), None,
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
            ("Adopt a machine…", "", "adopt"), ("Add a phone or computer…", "Devices: a smartphone or a PC", "add:device"),
            ("Add desktop…", "Devices: a desktop, a managed desktop, only its VPN", "add:desktop"),
            ("Connect this controller…", "puts it on the VPN", "connect"), ("Sync now", "with the other controllers", "sync"),
            ("Back up the network now", "to its backup servers", "backup-now"),
            ("Back up the network to a file…", "", "backup-file"), ("Check now", "status check of every machine", "check"),
            ("Open or close the secret store", "", "store"), ("Preferences", "Kiwi Server's own", "preferences"),
            ("Start a new network…", "", "new"), ("Open fleet file…", "", "open"), ("Join as controller…", "", "join")):
        out.append(("to do", title, where, do))
    titles = net.get("titles") or {}
    order = {"master": 0, "node": 1, "bare": 2}         # (masters, nodes, bare machines; each in the fleet file's order)
    for m in sorted([m for m in net["machines"] if not m["standby_of"]], key=lambda m: order.get(m["role"], 3)):
        h = m["name"]
        out.append(("machine", h, machtable.kind(m["role"], m["standby_of"]), "/hosts/" + h))
        for tab, words in (("services", "Services"), ("settings", "Settings"), ("backups", "Backups"), ("history", "Audit log")):
            out.append(("machine", "%s: %s" % (h, words), "", "/hosts/%s?tab=%s" % (h, tab)))
        out.append(("to do", "Preview %s" % h, "what Apply would change", "preview:" + h))
        if m.get("sites") or m.get("logins"):
            out.append(("to do", "Logins of %s…" % h, "user names and passwords", "logins:" + h))
        if not m["new"]:
            out.append(("to do", "Apply %s" % h, "asks first", "apply:" + h))
            if m["ok"]:
                out.append(("to do", "Move an app of %s…" % h, "to another machine", "move:" + h))
                out.append(("to do", "Reboot %s" % h, "asks first", "machine:reboot:" + h))
                out.append(("to do", "Power off %s" % h, "asks first", "machine:poweroff:" + h))
                if m["facts"].get("backup"):
                    # (found by "back up" and by "save")
                    out.append(("to do", "Back up %s now" % h, "backs up its data now", "backup-now:" + h))
                    out.append(("to do", "Snapshots of %s…" % h, "restore", "snapshots:" + h))
        for site, label in (m.get("sites") or {}).items():
            out.append(("service", label or site, "%s · %s" % (h, site), "https://" + site))
        for mod in m["modules"]:
            out.append(("part", titles.get(mod) or mod, "%s on %s" % (mod, h), "/hosts/%s?tab=settings&section=mod:%s" % (h, mod)))
    out += [("setting", label, where, do) for label, where, do in settings]
    return out


SECTION_LABELS = {"admin": "Local admin user", "coreos": "CoreOS", "post_script": "Post script"}
ADVANCED_SECTIONS = ("admin", "ucore", "ram", "debian", "coreos", "post_script")


def settings_index(base_groups, schemas, net, here="defaults"):
    """Find's settings: each app's on each machine (its module's schema), then the base fields (form.BASE_GROUPS) of
    the machine one looks at, or of every machine. [(label, where, do)]."""
    titles, out = net.get("titles") or {}, []
    order = {"master": 0, "node": 1, "bare": 2}
    for m in sorted([m for m in net["machines"] if not m["standby_of"]], key=lambda m: order.get(m["role"], 3)):
        for mod in m["modules"]:
            for stg in (schemas.get(mod) or {}).get("settings") or []:
                if stg.get("group") != "Generated" and stg.get("label"):
                    out.append((stg["label"], "%s on %s" % (titles.get(mod) or mod, m["name"]),
                                "/hosts/%s?tab=settings&section=mod:%s" % (m["name"], mod)))
    for title, fields in base_groups:
        key = fields[0]["path"][0] if fields else ""
        section = "base:Advanced" if key in ADVANCED_SECTIONS else "base:" + title
        for f in fields:
            kind = f.get("scope", "all")
            if kind == "host" and here == "defaults":
                continue                    # a machine's own (its hostname): found when one looks at a machine
            where = "defaults" if kind == "defaults" else here
            out.append((f["label"], "%s, %s" % (SECTION_LABELS.get(key, title), "of %s" % where if where != "defaults" else "for every machine"),
                        ("/settings?section=%s" % section) if where == "defaults" else "/hosts/%s?tab=settings&section=%s" % (where, section)))
    return out


def find(index, text, most=40):
    """What Find shows for `text`, best first: a name that starts with it, then one that holds every word, then one
    whose place holds them. [(kind, title, where, do)]."""
    text = text.strip().lower()
    if not text:
        return []
    words, order = text.split(), ("machine", "area", "to do", "part", "service", "setting")
    hits = []
    for kind, title, where, do in index:
        name = title.lower()
        if all(w in name or w in where.lower() or w == kind for w in words):
            hits.append(((0 if name.startswith(text) else 1 if all(w in name for w in words) else 2,
                          order.index(kind) if kind in order else 9, name), kind, title, where, do))
    hits.sort(key=lambda h: h[0])
    return [h[1:] for h in hits[:most]]
