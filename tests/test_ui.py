"""One definition of a place (lib/kiwiserver/ui.py), drawn by Kiwi Server and by the control page (uihtml.py): the
places from the made-up network say what Kiwi Server says, every `do` has a way on each side or is the other side's,
and the page draws them (KIWI_UI=shared) with the same groups, rows and buttons."""
import ast
import datetime
import json
import os
import re
import sys
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "lib"), os.path.join(ROOT, "tests", "drills"), os.path.join(ROOT, "tests")]

from kiwiserver import bootrelay, datadisk, form, ui, uihtml, util  # noqa: E402
import madeup  # noqa: E402


# what `masters NAME --in-use --dry-run --porcelain` says of a standby master
MASTER_USE = {"name": "crumble-b", "first": "crumble", "subnet": "10.11.0.0/16", "first_subnet": "10.10.0.0/16", "wg_host": "203.0.113.8",
              "address": "10.10.0.2", "standby_left": False, "mesh": ["papaya"], "warnings": [{"machine": "", "text": "a warning"}],
              "places": {"machines": ["papaya", "quince"], "desktops": [], "devices": ["anna-phone"]}}


def alone_net():
    """The made-up network without accounts: one admin, who has every login."""
    with mock.patch.dict(os.environ, {"KIWI_PREVIEW_ALONE": "1"}):
        return made_up_net()


def made_up_net(**more):
    listed, status = madeup.answers()
    said = {h["host"]: h for h in status["hosts"]}
    ms = [ui.machine(h["name"], h, said.get(h["name"]), changed=["papaya"], last_seen=1) for h in listed["hosts"]]
    sites = {h["name"]: h.get("sites") or [] for h in listed["hosts"]}
    logins = {h["name"]: h["logins"] for h in listed["hosts"]}
    for m in ms:
        m["sites"], m["logins"] = {x: "" for x in sites.get(m["name"]) or []}, logins[m["name"]]
    return dict({"machines": ms, "info": listed, "store": {"kind": "age", "open": True}, "locked": False, "checked": 0,
                 "here": {"on_vpn": False}, "emergencies": [{"key": "x", "text": "sorbet is gone"}],
                 "controllers": [{"name": "desktop", "words": "", "kind": "computer", "me": True, "removable": False},
                                 {"name": "office-laptop", "words": "", "kind": "computer", "me": False, "removable": True}],
                 "spare": {"machine": "quince", "choices": ["quince"], "words": "network data sent 10 s ago", "url": "https://control-spare.example"},
                 "sshca": {"made": True, "fingerprint": "SHA256:x"}, "keys": "classic"}, **more)


def every(parts):
    for p in parts:
        yield p
        if p["kind"] == "fold":
            yield from every(p["parts"])
        if p["kind"] == "pages":            # (Settings: each section's parts)
            yield from every([x for it in p["items"] for x in it.get("parts") or []])
        if p["kind"] == "sheet":            # (Access rules, Linked networks: one form of groups)
            yield from every(p["parts"])


# a role and two modules as `roles --porcelain` says them, for Settings
SCHEMA = {"roles": [{"name": "bare", "title": "Bare system", "description": "A clean machine.", "settings": []},
                    {"name": "node", "title": "Node", "description": "A machine on site.", "stack": True,
                     "presets": {"cloud": {"title": "Files and passwords", "modules": ["cloud", "vault"]}, "none": {"modules": []}},
                     "settings": [{"key": "preset", "type": "enum", "label": "Preset", "options": ["cloud", "none"]},
                                  {"key": "swap", "type": "int", "label": "Swap (GB)", "default": 0}]}],
          "modules": [{"name": "cloud", "title": "Files (Nextcloud)", "description": "Files and calendars.", "category": "productivity",
                       "node_types": ["node"], "sites": [{"key": "cloud", "tor": True, "setting": "hostname"}],
                       "settings": [{"key": "hostname", "type": "string", "label": "Host name"},
                                    {"key": "image", "type": "string", "label": "Image", "group": "Advanced"}]},
                      {"name": "vault", "title": "Passwords (Vaultwarden)", "description": "Passwords.", "category": "security",
                       "node_types": ["node"], "settings": [{"key": "signups", "type": "bool", "label": "Sign-ups"}]},
                      {"name": "games", "title": "Game servers", "description": "Games.", "category": "gaming",
                       "node_types": ["node"], "settings": []}]}
FLEET = {"defaults": {"domain": "example", "timezone": "Europe/Berlin", "notify": {"ntfy": {"topic": "x"}}},
         "hosts": {"quince": {"role": "node", "node": {"preset": "cloud", "cloud": {"image": "nextcloud:30"}},
                              "network": {"dhcp": False}}}}


def made_up_settings(host, **kw):
    import copy
    return ui.settings(form.groups(SCHEMA, ["ucore", "debian"], copy.deepcopy(FLEET), host), host, **kw)


def dos(place):
    out = []
    for p in every(place["parts"]):
        for t in p.get("tiles") or []:
            out.append(t.get("go"))
        out += [b["do"] for b in p.get("buttons") or []] + [e["do"] for e in p.get("menu") or []]
        out += [c["go"] for c in p.get("counts") or []] + [r["go"] for g in p.get("groups") or [] for r in g["rows"]]
        out += [e["do"] for g in p.get("groups") or [] for r in g["rows"] for e in r.get("menu") or []]
        out += [b["do"] for b in ((p.get("bar") or {}).get("machines") or []) + ((p.get("bar") or {}).get("desktops") or [])]
        for r in [x for r in p.get("rows") or [] for x in [r] + (r.get("expand") or [])]:
            out += [r.get("go")] + [b["do"] for b in r.get("buttons") or []] + [e["do"] for e in r.get("menu") or []]
            out += [r["switch"]["do"]] if r.get("switch") else []
        out += [go for _label, go in p.get("links") or []]
    out += [e["do"] for e in place.get("menu") or []]
    out += [p["do"] for p in every(place["parts"]) if p["kind"] == "form"]
    out += [b["do"] for p in every(place["parts"]) if p["kind"] in ("pages", "sheet") for b in p["buttons"]]
    out += [i["do"] for p in every(place["parts"]) if p["kind"] == "filters" for i in p["items"]]
    return [d for d in out if d]


def made_up_recovery(with_do=False):
    """A recovery report (recovery.report) of the shape `recovery --porcelain` gives: a gap, a check that cannot be
    told, a ready one; a scenario with a step on each side, one only Kiwi Server has, one only the page names."""
    from kiwiserver import recovery
    gaps = [recovery._check("x", False, ("A gap", ""), "a gap", "", do) for do in (
        (("Back up now", "backup-now"), ("Backup to file…", "backup-file")), (("Check now", "check:quince"), ("Apply", "apply:quince")),
        (("Protect", "protect"),), (("Add controller…", "add-controller"), ("Set up control node…", "control-setup")),
        (("Disk unlock settings", "/hosts/quince?tab=settings&section=base:Disk+unlock"), ("Unlock disk", "run:unlock:quince")))] if with_do else []
    return {"looked": 1, "checks": gaps + [
                                    {"id": "copy", "ok": False, "title": "Network backup", "line": "None made yet", "fix": "Back up the network."},
                                    {"id": "key", "ok": None, "title": "Recovery key", "line": "Never tried", "fix": "Find it.",
                                     "do": [{"label": "Try…", "do": "recovery-try"}]},
                                    {"id": "data", "ok": True, "title": "Backup of quince", "line": "5 hours ago, to lychee", "fix": ""}],
            "ways": [{"id": "recovery", "title": "Recovery key", "line": "The network data and every network backup", "info": "On paper."},
                     {"id": "logins", "title": "Logins", "line": "On each machine's Services tab", "info": ""}],
            "cases": [{"id": "network", "title": "Network data lost", "auto": "Machines keep running",
                       "how": [{"label": "Restore network", "command": "x", "page": None, "app": "restore-copy"},
                               {"label": "Backup to file", "command": "x", "page": "/backups/network.tar", "app": "copy"}]},
                      {"id": "machine", "title": "Machine lost", "auto": "The other machines keep running",
                       "how": [{"label": "Rebuild quince", "command": "x", "page": "/hosts/quince#rebuild", "app": "rebuild:quince"},
                               {"label": "quince's app elsewhere", "command": "x", "page": "/hosts/quince?tab=services#move",
                                "app": "move:quince"},
                               {"label": "Unlock quince", "command": "x", "page": "/hosts/quince", "app": "unlock:quince"},
                               {"label": "Restore on quince", "command": "x", "page": "/backups/quince", "app": "snapshots:quince"}]},
                      {"id": "computer", "title": "Controller lost", "auto": "Nothing",
                       "how": [{"label": "Controllers", "command": "x", "page": "/controllers", "app": None},
                               {"label": "Rotate keys", "command": "x", "page": "/controllers", "app": "rotate"},
                               {"label": "Devices", "command": "x", "page": "/devices", "app": "device"}]}]}


def made_up_nbde():
    from kiwiserver import unlock
    rows = madeup.nbde()
    return rows, unlock.summary(rows)


def made_up_devices(net):
    """The made-up devices as both sides read them (machtable.device_rows over their WireGuard configs) and the desktops
    as `client list --porcelain` says them."""
    import tempfile
    from kiwiserver import machtable
    with tempfile.TemporaryDirectory() as d:
        for name, text in madeup.devices():
            with open(os.path.join(d, name + ".conf"), "w") as fh:
                fh.write(text)
        rows = machtable.device_rows(d, machtable.device_names(d), dict(net["info"], groups={"family": "10.9.3.0/24",
                                                                                            "guests": "10.9.4.0/24"}))
    desks = [{"name": c["name"], "kind": c.get("kind") or "", "report": c} for c in madeup.clients()["clients"]]
    return dict(net, devices=rows, desktops_seen=desks)


SOURCES = [{"name": "community", "url": "https://example.org/kiwi-modules-community", "tag": "v0.1.0", "commit": "a" * 40,
            "modules": ["matrix", "mumble"], "newest": {"tag": "v0.2.0", "commit": "b" * 40}},
           {"name": "mine", "url": "", "tag": "", "commit": "", "modules": [], "error": "local folder"}]


def made_up_log():
    from kiwiserver import timeline
    now = time.time()
    return timeline.merge(jobs=[{"id": "j1", "action": "apply", "hosts": ["quince"], "state": "failed", "user": "admin",
                                 "started": now - 60, "ended": now - 30}],
                          log=[{"time": now - 3600, "user": "admin", "action": "saved", "hosts": ["papaya"], "detail": "the time zone"}])


def made_up_tabs(net, name):
    """What a machine's Services and Backups tabs read besides the machine: an app another machine keeps ready, where its
    apps could move."""
    return dict(net, standby={name: [{"part": "cloud", "ready_on": "lime", "age": 30}]}, move_to={name: ["lime"]}, onion={})


def made_up_access():
    """Access rules of the made-up network (`access --porcelain`, `onion --porcelain`), as both sides read them."""
    listed, _status = madeup.answers()
    return madeup.access(listed), {"%s.%s" % (x["service"], x["host"]): x for x in madeup.hidden()["services"]}


def made_up_partners():
    listed, _status = madeup.answers()
    return {x["name"]: {"share": list(x["reach"]), "mesh": x["mesh"], "domain": x["domain"], "endpoint": "203.0.113.7:51821",
                        "exit": ["family"], "internet": False, "from": ["10.10.3.0/24"]} for x in listed["linked"]}


def made_up_cas():
    """The linked networks' CAs as the page has them (Control.partner_cas): their link files brought none."""
    from kiwiserver import federation as fedmod
    _ok, why = fedmod.ca_offer({}, "example", [], side="page")
    return {n: {"offered": False, "why": why, "pem": "", "mark": "", "missing": True} for n in made_up_partners()}


def made_up_accounts(**more):
    return dict({"available": True, "people": ui.account_people(madeup.accounts("list"), "players"), "invites": madeup.accounts("invites"),
                 "waiting": madeup.accounts("requests"), "jabber": {"waiting": madeup.accounts("requests", "--jabber"),
                                                                    "invites": madeup.accounts("invites", "--jabber")},
                 "id_host": "id.papaya.example", "play": True,
                 "connectable": [{"host": "papaya", "module": "cloud", "label": "Nextcloud", "connected": True},
                                 {"host": "medlar", "module": "git", "label": "Forgejo", "connected": False}]}, **more)


def sent_by(page):
    """What a browser sends of the first form in `page`: {name: [values]} (a switch only when on)."""
    import html as htmlmod
    page = page.split("</form>")[0]
    sent = {}
    for m in re.finditer(r'<input([^>]*)>|<select[^>]*name="([^"]+)"[^>]*>(.*?)</select>|<textarea[^>]*name="([^"]+)"[^>]*>(.*?)'
                         r'</textarea>', page, re.S):
        if m.group(1) is not None:
            a = dict(re.findall(r'(\w[\w-]*)="([^"]*)"', m.group(1)))
            if "name" in a and a.get("type") != "search" and (a.get("type") != "checkbox" or " checked" in m.group(1)):
                sent.setdefault(htmlmod.unescape(a["name"]), []).append(htmlmod.unescape(a.get("value", "")))
        elif m.group(2):
            opts = re.findall(r'<option value="([^"]*)"( selected)?', m.group(3))
            sent.setdefault(htmlmod.unescape(m.group(2)), []).append(next((o for o, sel in opts if sel), opts[0][0]))
        else:
            sent.setdefault(htmlmod.unescape(m.group(4)), []).append(htmlmod.unescape(m.group(5)))
    return sent


class SheetCtx:
    """The page's ways, as far as a drawing needs them: a sheet's Save posts, a place is a link."""
    tok, open_details = "", False

    @staticmethod
    def act(do, label=""):
        return {"href": do} if do.startswith(("/", "https://")) else {"post": "/" + do.split(":")[0]}

    @staticmethod
    def slot(name, part):
        return ""


def made_up_desktop(name="annas-laptop", **more):
    """A desktop as both sides read it: its row (machtable.desktops), its report, its block in the fleet file."""
    from kiwiserver import machtable
    rep = next(c for c in madeup.clients()["clients"] if c["name"] == name)
    block = {"kind": rep["kind"]} if rep.get("kind") else {}
    row = machtable.desktops({name: block}, {name: rep} if rep.get("facts") else None, "no report of it yet")[0]
    row["site"] = "home"
    return dict({"name": name, "row": row, "report": rep if rep.get("facts") else None, "block": block,
                 "rings": ["lime-tang", "kumquat-tang"], "on_vpn": True, "links": "kiwi-home", "added": "full",
                 "install": machtable.install_of(block, "Europe/Berlin"), "exit": "", "locked": False,
                 "orders": [{"what": "update", "at": 1, "state": "ok", "said": ""}], "luks": "abcd", "media": 0}, **more)


def made_up_rotation(under_way=False):
    """Rotate keys' state as the control node says it (Control.rotation): nothing under way, or a bit of everything."""
    if not under_way:
        return {"pending": [], "last": "2026-11-20T10:00:00", "seed_pending": [], "seed_last": None,
                "rings": [{"name": "lime-tang", "pending": [], "under_way": False, "last": None}],
                "ca": {"under_way": False, "begun": None, "kind": "rsa4096", "last": None},
                "wireguard": [{"name": "crumble", "begun": None, "switched": None, "last": None, "devices": []}]}
    return {"pending": ["lime", "quince"], "last": None, "seed_pending": [], "seed_last": None,
            "rings": [{"name": "lime-tang", "pending": ["fig"], "under_way": True, "last": None}],
            "ca": {"under_way": True, "begun": "2026-12-09T03:39:00", "kind": "ecdsa-p384", "last": None,
                   "waits": [{"name": "deb2", "why": "accounts restarts in its maintenance window, Sunday from 03:30"}]},
            "wireguard": [{"name": "crumble", "begun": "2026-12-09T02:39:00", "switched": None, "last": None,
                           "switches_words": "2026-12-13 03:30", "window": True, "devices": ["annas-pixel"]},
                          {"name": "sorbet", "begun": "2026-12-08T02:39:00", "switched": "2026-12-09T03:30:00", "last": None,
                           "finishes_words": "2026-12-10 03:30", "devices": []}]}


def made_up_choices():
    """The VPN groups a device may be moved to, as both sides read them (addone.groups over `access --porcelain`)."""
    from kiwiserver import addone
    listed, _status = madeup.answers()
    rows, _onion = made_up_access()
    return addone.groups(rows.get("who") or [], sorted(listed["groups"]), listed.get("default_group") or "")


def made_up_limits():
    """The three rows of a network with more of everything than a desktop's kill switch takes, as `list` gives them."""
    import tempfile
    import types
    from kiwiserver import clientagent
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, "conf"), "w") as f:
            f.write("DNS = %s\nAllowedIPs = %s\n" % (", ".join("10.8.0.%d" % n for n in range(clientagent.KS_RESOLVERS + 1)),
                                                    ", ".join("10.9.%d.0/24" % n for n in range(clientagent.KS_RANGES + 1))))
        rows = clientagent.killswitch_over(types.SimpleNamespace(
            raw={"clients": {"desk": {}}}, defaults={}, hosts={}, resolve_path=lambda p: os.path.join(d, "conf"),
            masters=lambda: [types.SimpleNamespace(name="m%d" % n) for n in range(clientagent.KS_MASTERS + 1)], mesh_of=lambda m: "10.8.0.0/16"))
    return [{k: x[k] for k in ("title", "line", "info")} for x in rows]


def add_places():
    """Every step of Add machine and of Add device."""
    catalogue = [{"name": "git", "title": "Forgejo", "category": "productivity", "summary": "Git server"},
                 {"name": "dns", "title": "Pi-hole", "category": "network", "summary": "DNS and blocklists"}]
    presets = [("minimal", "VPN only", []), ("cloud", "Cloud", ["git"])]
    yield ui.add_machine_place()
    for kind in [k for k, _t, _x in ui.addflow.KINDS if k != "desktop"]:        # (a desktop: Add device's)
        for alone, master in ((True, ""), (False, "sorbet")):
            yield ui.add_machine_place(kind, None, alone, master)
            for w in ui.addflow.ways(kind, alone, master):
                at = ("netcup", "netcup") if w["key"] == "netcup" else None
                yield ui.add_machine_place(kind, w, alone, master, ui.addflow.fields(w["form"], "", presets, made_up_choices(), "family", at), catalogue)
    yield ui.add_device_place()
    yield ui.add_device_place("pc")
    for way in ("", "desktop", "managed", "vpn"):
        yield ui.add_device_place("pc" if way else "phone", way, made_up_choices(), "family", "", ui.addone.missing(way, []), alone=not way)


def place_ways():
    """Whether Kiwi Server's ui_action, and whether a route of the page, takes an address like "/hosts/quince?tab=log"."""
    from test_app_changes import window_part
    from kiwiserver import areas
    act = window_part("ui_action", {"CLASSIC_UI": False, "areasmod": areas, "uimod": ui, "FLEET": ":fleet"})
    with open(os.path.join(ROOT, "lib", "kiwiserver", "web.py")) as fh:
        routes = [re.compile(re.sub(r"\{\w+\}", "[^/]+", r)) for r in re.findall(r'@app\.get\("([^"]*)"', fh.read())]
    return (lambda do: callable(act(mock.Mock(ui_local=None, covered=None), re.sub(r"%s|\{host\}", "quince", do))),
            lambda do: any(r.fullmatch(re.split("[?#]", do)[0]) for r in routes))


def places():
    net = made_up_net()
    yield ui.home(dict(net, info=dict(net["info"], limits=made_up_limits()))), ("app", "page")
    yield ui.help_place("2.999.0", {"ring": "lime-tang", "server": "lime"}), ("app", "page")
    reset = {"state": "waiting", "by": "laptop", "person": "anna", "at": 1766500000, "left": 80000, "can": ["confirm", "stop"]}
    yield ui.home(dict(net, reset=reset)), ("app", "page")
    yield ui.home(dict(net, reset=dict(reset, left=0, confirmed="phone", can=["finish", "stop"]))), ("app", "page")
    yield ui.controllers(dict(net, side="app", reset={"state": "none", "can": ["ask"]})), ("app",)
    yield ui.controllers(dict(net, side="page", reset={"state": "none", "can": []})), ("page",)
    # devices that join by a login: one that waits, one that is in, an account whose joins are stopped
    phone = {"name": "pixel", "person": "anna", "kind": "phone", "from": "10.9.1.5"}
    joining = {"waiting": [dict(phone, fingerprint="Z57F-NARR-GFIG-QW7R", since=1766500000, again=False, can=["allow", "refuse"]),
                           dict(phone, name="tab", person="", kind="", fingerprint="Z57F-NARR-GFIG-QW7R", since=1766500000, again=True, can=[])],
               "joined": [dict(phone, at=1766500000, mine=True), dict(phone, name="desk", person="omar", kind="computer", at=1766500000, mine=False)],
               "stopped": [{"name": "omar", "at": 1766500000, "can": ["again"]}, {"name": "anna", "at": 1766500000, "can": []}]}
    yield ui.home(dict(net, joining=joining)), ("app", "page")
    for side in ("app", "page"):
        yield ui.controllers(dict(net, side=side, joining=joining)), (side,)
    for tab in ("overview", "settings", "history"):
        yield ui.desktop_place(made_up_desktop(), tab), ("app", "page")
        yield ui.desktop_place(made_up_desktop("office-pc"), tab), ("app", "page")
    yield ui.desktop_place(made_up_desktop(media_here=1400 << 20, media_here_old=True)), ("app",)
    # a desktop with its place on the VPN in a group, and a device's VPN group page
    yield ui.desktop_place(made_up_desktop(vpn={"address": "10.9.3.9", "group": "family", "split": True},
                                           groups=made_up_choices()), "settings"), ("app", "page")
    for shown in (None, {"key": "files-nextcloud.cloud", "password": "made-up"}):      # its logins, one of them shown
        yield ui.logins_place(net, "papaya", shown), ("app", "page")
        yield ui.logins_place(alone_net(), "papaya", shown), ("app", "page")
    yield ui.logins_place(net, "papaya", api=True), ("controller",)
    yield ui.vpn_group_place("annas-phone", {"address": "10.9.3.2", "group": "family", "split": False}, made_up_choices()), ("app", "page")
    yield ui.audit_log(made_up_log(), "all", ["quince did not answer"], "quince"), ("app", "page")
    yield ui.access(*made_up_access(), loose=["lone-phone"]), ("app", "page")
    yield ui.linked_networks(made_up_partners()), ("app", "page")
    yield ui.linked_networks({}), ("app", "page")
    yield ui.linked_networks(made_up_partners(), said=["kiwi2 linked: nothing shared. Set access.",
                                                       "sorbet: at next apply."],     # (Link network's answer)
                             signed={"file": "papaya.signed-for-kiwi2.yaml", "for": "kiwi2", "text": "federation-signed: 1\n"},
                             apply=["sorbet"]), ("page",)
    yield ui.linked_networks(made_up_partners(), made_up_cas(), saved=True, apply=["sorbet", "papaya"]), ("page",)    # (after Save)
    yield ui.accounts(made_up_accounts()), ("app", "page")
    yield ui.accounts(made_up_accounts(export=True)), ("page",)
    yield ui.accounts({"available": False}), ("app", "page")
    # Remove… of a machine (Kiwi Server draws it as its dialog, with the same fields)
    disk = {"at": "", "size": "", "fate": "goes"}
    q = {"host": "quince", "can": "", "instead": [], "stays": [], "unsure": False, "erased": False, "rented": False, "answers": True,
         "seen": "0123456789abcdef", "server": "", "part": False, "apps": ["cloud"], "opens": "by a person", "lost": [{"what": "cloud", "why": "store does not answer"}],
         "disks": [dict(disk, dev="/dev/vda4", what="system"), dict(disk, dev="/dev/sdb1", at="/mnt/data", what="data"),
                   dict(disk, dev="/dev/sdc1", size="931.5G", fate="stays", what="other"), dict(disk, dev="", at="/mnt/old", fate="stays", what="missing"),
                   dict(disk, dev="", at="/mnt/copied", fate="stays", what="twice"),
                   dict(disk, dev="/dev/sdd1", size="20G", fate="readable", what="plain"), dict(disk, dev="/dev/vda3", fate="readable", what="boot")],
         "others": [{"who": "papaya", "what": "Its disk needs its LUKS password at boot"}]}
    yield ui.remove_place(q), ("page",)
    yield ui.remove_place(dict(q, lost=[], others=[])), ("page",)
    yield ui.remove_place(dict(q, can="quince does not answer", answers=False, disks=[], instead=["Power it on and erase it then."])), ("page",)
    yield ui.remove_place(dict(q, can="quince does not answer", answers=False, instead=["Power it on and erase it then."], disks=[      # (its NAME.data)
        {"dev": "LUKS UUID 9b2c4e1a-5d3f-4a8e-b6c7-0e1f2a3b4c5d", "at": "", "size": "", "fate": "stays", "what": "unknown"}])), ("page",)
    yield ui.remove_place(dict(q, can="The system disk of quince is not encrypted (/dev/vda1)",
                               disks=[dict(disk, dev="/dev/vda1", at="/", fate="readable", what="system")])), ("page",)
    yield ui.remove_place(dict(q, erased=True, answers=False, disks=[])), ("page",)
    # a machine's Disks and Use for data… as Kiwi draws them (the page has its own templates: tests/test_place_json_gaps.py)
    import test_datadisk_surfaces as dd
    got = dict(dd.canned(), disks=[{"NAME": "sdc", "SIZE": "3.6T", "TYPE": "disk", "FSTYPE": "xfs", "LABEL": "archive", "MOUNTPOINT": "",
                                    "mounts": "/dev/disk/by-uuid/6666 /mnt/data xfs"}])
    yield ui.disks_place("quince", got, added="/dev/disk/by-uuid/6666 /mnt/data xfs", free_info=datadisk.FREE_INFO), ("page",)
    yield ui.disks_place("quince", {"drives": [], "disks": [], "mounts": []}), ("page",)
    for d in got["drives"]:
        if d.get("ways"):
            yield ui.disk_use_place("quince", d), ("page",)
    # a rented server that is silent, whose other losses are what nobody could look at
    yield ui.remove_place(dict(q, rented=True, server="v2202612", answers=False, disks=[], provider=[
        {"what": "disk", "name": "vda", "size": "256 GB"}, {"what": "snapshot", "name": "before-update", "at": "2026-12-01"}], lost=[
        {"what": "server", "why": "Last report 3 days ago, content not known"},
        {"what": "backups-before-move", "why": "Moved to fig; whether still here is not known"},
        {"what": "disk-srv-films", "why": "/srv/films goes with the system's LUKS disk"}])), ("page",)
    yield ui.remove_place(dict(q, part=True, rented=True, server="v2202612", answers=False, disks=[], can="quince is erased, its server at the provider is not",
                               instead=["The provider does not answer. Try it again later."])), ("page",)
    yield ui.remove_place({"host": "quince", "asking": True}), ("page",)
    # Write card… (backlog 542): the lab's card reader as lsblk listed it, refused and asked-for variants of it
    from kiwiserver import card
    with open(os.path.join(ROOT, "tests", "lsblk", "vm-automount.txt")) as fh:
        sd = card.drives(*card.parse_probe(fh.read()))[0]
    stick_ = dict(sd, name="sdb", kind="drive", model="QEMU HARDDISK", ask="Not an SD card: a USB drive")
    refused = dict(sd, name="sdc", refused="Mounted at /srv/x")
    image = {"file": "loquat.img.xz", "total": 3360 * 2 ** 20}
    for sides, here in ((("app",), [sd, stick_]), (("app",), None), (("app",), []), (("page",), False)):
        yield ui.card_place("loquat", image, here, {"lime": [sd, refused], "fig": []}), sides
    yield ui.card_place("loquat", image, False, {}), ("page",)
    for d in (sd, stick_, refused):
        yield ui.card_drive_place("loquat", "lime", d, image), ("app", "page")
        yield ui.card_drive_place("loquat", "", d, image), ("app",)
    # Delete network… (Kiwi Server's alone: a network is deleted from a controller), before, while and after
    net = {"name": "orchard", "outside": True, "desktops": ["office-pc"], "began": None, "shown": "fig=0123456789abcdef", "folder": "~/orchard", "rented": ["plum"],
           "rows": [dict(q, why="", lost=[{"what": "cloud", "why": "No backup outside the network"}, {"what": "chat", "why": "No backup outside the network"},
                                           {"what": "disk-mnt-data", "why": "/mnt/data: files no app keeps are in no backup"}]),
                    dict(q, host="lime", why="", rented=True, server="v2202612", lost=[{"what": "mail", "why": "In the offsite copy of fig, age not known"}]),
                    dict(q, host="fig", why="fig does not answer", disks=[], lost=[]), dict(q, host="plum", why="", erased=True, disks=[], lost=[])]}
    yield ui.delete_place(net), ("app",)
    yield ui.delete_place(dict(net, began={"at": 1, "shown": {}})), ("app",)
    yield ui.delete_place({"name": "orchard", "asking": True}), ("app",)
    yield ui.delete_place({"name": "orchard", "error": "the control node does not answer"}), ("app",)
    yield ui.delete_place({"name": "orchard", "began": {"at": 1, "done": 2}}), ("app",)
    yield ui.delete_key_place(net), ("app",)
    yield ui.delete_key_place(net, ui.DELETE_KEY_WRONG), ("app",)
    yield ui.delete_progress(net, {"quince": "done", "lime": "done"}, ["fig"], "done", "~/Documents/fleet.tar", opened=True), ("app",)
    yield ui.delete_progress(net, {"quince": "done", "lime": "begins"}, ["fig"]), ("app",)
    yield ui.delete_progress(net, {"quince": "left", "lime": "done"}, ["fig"], "stopped", "", "Not erased: quince"), ("app",)
    yield ui.delete_progress(net, {"quince": "done", "lime": "done"}, ["fig"], "done", "~/Documents/fleet.tar"), ("app",)
    yield ui.delete_progress(net, {"quince": "done", "lime": "done"}, ["fig"], "done", "~/Documents/fleet.tar",
                             copies={"quince": "stays", "lime": "unknown"}, isos={"lime": ["kiwi-lime-1766000000-0123456789abcdef.iso"]}), ("app",)
    # SCIM token… (Accounts ⋮): none yet, one made, a new one shown once
    yield ui.scim_place({"url": "https://control.papaya.example/scim/v2", "made": None}), ("app", "page")
    steps = [{"key": "ssh", "title": "SSH keys", "why": "They held the network's data", "on": True},
             {"key": "seed", "title": "Service secrets", "why": "Not known yet", "on": False}]
    hand = [{"key": "ssh-keys", "title": "Added SSH keys", "why": "Is one theirs? anna@lime", "do": "/settings"},
            {"key": "xmpp", "title": "XMPP account", "why": "Kept apart from this account", "do": ""}]
    hand.append({"key": "added:carlas-ipad", "title": "carlas-ipad", "why": "VPN device they added on 2026-12-20", "do": "device-remove:carlas-ipad"})
    yield ui.offboard_place({"name": "carla", "display": "Carla Weiss", "record": None, "admin": True, "shared": [], "devices": ["carlas-pixel"],
                             "unset": ["thinkpad"], "controllers": [{"name": "carlas-pixel", "kind": "phone"}], "steps": steps, "hand": hand}), ("app", "page")
    done = [{"key": "account", "title": "Account", "state": "ok"}, {"key": "controller:carlas-pixel", "title": "carlas-pixel", "state": "failed", "error": "x"}]
    yield ui.offboard_place({"name": "carla", "display": "Carla Weiss", "record": {"name": "carla", "steps": done + [
        dict(s, state=st, job="20261222-100000-abcdef") for s, st in zip(steps * 3, ("running", "failed", "waiting", "skipped", "begun"))],
        "hand": [dict(hand[0], done=False), dict(hand[1], done=True), dict(hand[2], done=False)]}}), ("app", "page")
    yield ui.scim_place({"url": "https://control.papaya.example/scim/v2", "made": {"made": 1766000000, "by": "kiwi-phone"}},
                        {"title": "SCIM token", "text": "Shown once. Secret Token in Entra ID or Okta", "value": "tok-xyz",
                         "note": "The one before no longer works"}), ("app", "page")
    yield ui.audit_log(made_up_log()), ("app", "page")
    yield ui.module_sources(SOURCES, checked=True), ("app", "page")
    yield ui.devices(made_up_devices(made_up_net())), ("app", "page")
    yield ui.recovery(made_up_recovery(True)), ("app", "page")
    yield ui.nbde(*made_up_nbde()), ("app", "page")
    yield ui.conformity(madeup.compliance()), ("app", "page")
    net = made_up_net(invites=madeup.open_invites(), old_store=True, control="papaya.example")
    yield ui.home(net), ("app", "page")
    for back in ({"at": 1765300000}, {"at": 1765300000, "made": 1765200000, "controllers": ["lime", "sold-pc"]}):
        yield ui.home(dict(net, restored=back)), ("app",)
    for side in ("app", "page"):            # (a place made for one side: what is in it is that side's)
        yield ui.controllers(dict(net, side=side)), (side,)
        yield ui.controllers(made_up_net(locked=True, side=side)), (side,)
        # the spare control node: the other one is not heard, and (Kiwi Server) the control node is silent
        yield ui.controllers(made_up_net(side=side, spare=dict(net["spare"], holds="quince, the other control node, does not answer"))), (side,)
        yield ui.controllers(made_up_net(side=side, spare=dict(net["spare"], silent=True, ready=True))), (side,)
    for side in ("app", "page"):
        for busy in (False, True):
            yield ui.rotate_keys(dict(net, side=side), made_up_rotation(busy)), (side,)
    for m in net["machines"]:
        yield ui.machine_place(net, m["name"]), ("app", "page")
        for tab in ("services", "backups"):
            yield ui.machine_place(made_up_tabs(net, m["name"]), m["name"], tab), ("app", "page")
    yield ui.backups(net), ("app", "page")
    for place in add_places():
        yield place, ("app", "page")
    # a machine's Install media and Inspect: the page's places (Kiwi Server has them as its submenus)
    yield ui.media_place("quince", {"state": "ready", "size": 900 << 20, "file": "quince.iso"}, disk="/dev/sda", target="ucore"), ("page",)
    yield ui.master_place("crumble-b", MASTER_USE), ("page",)
    yield ui.inspect_place("quince", "status", {"status": {"host": "quince", "target": "10.8.0.5", "ok": True, "output": "uptime: 3 days",
                                                         "problems": [], "notes": [], "facts": "os: Fedora", "seen": 1}}), ("page",)
    yield ui.inspect_place("quince", "script", {"code": "#!/usr/bin/env bash\n"}), ("page",)
    yield ui.services(dict(net, onion={"cloud.papaya": {"address": "abc.onion", "clients": []}})), ("app", "page")
    yield made_up_settings(None, extras={"status": "/status", "games": "https://games.example/play/"}), ("app", "page")
    yield made_up_settings("quince"), ("app", "page")
    yield ui.machines(dict(net, desktops=[{"name": "anna-pc", "kind": "Desktop", "state": "on", "level": "ok", "system": "Fedora",
                                           "line": "", "place": ""}])), ("app", "page")


class PlacesTest(unittest.TestCase):
    def test_logins_says_whose_each_is(self):
        """Backlog 742: everybody's own, shared, a program's or for emergencies; the passwords one at a time; nothing of it where
        one admin has no accounts."""
        def flat(place):
            return [(r["title"], r["sub"], [t for t, _k in r.get("pills") or []], r.get("value") or "", [b["label"] for b in r.get("buttons") or []])
                    for p in place["parts"] for x in p["rows"] for r in [x] + list(x.get("expand") or [])]
        got = flat(ui.logins_place(made_up_net(mode="accounts"), "papaya"))
        self.assertEqual(got[:2], [("Files (Nextcloud)", "Single sign-on", ["Yours"], "", []), ("admin", "", ["Emergency"], "admins", ["Show password"])])
        self.assertIn(("Passwords (Vaultwarden)", "Single sign-on", ["Yours"], "", []), got)
        self.assertIn(("Vaultwarden admin page", "Password only", ["Shared"], "admins", ["Show password"]), got)
        self.assertIn(("Control page", "Single sign-on", ["Yours"], "", []), got)
        self.assertIn(("Control page", "Network password", ["Shared"], "admins", []), flat(ui.logins_place(made_up_net(mode="password"), "papaya")))
        self.assertIn(("File transfer (SFTP)", "scan · sftp://papaya.example:2224", ["Program"], "scanner in the hall", ["Show password"]), got)
        self.assertEqual([x[2:4] for x in got[-2:]], [(["Emergency"], "admins")] * 2)
        # one admin: no chip, no holder but the one she wrote herself, no info mark on the group
        place = ui.logins_place(alone_net(), "papaya")
        self.assertEqual([x[2] for x in flat(place) if x[2]], [])
        self.assertEqual({x[3] for x in flat(place)}, {"", "scanner in the hall"})
        self.assertNotIn("Single sign-on", str(place))
        self.assertEqual([p["info"] for p in place["parts"]], ["", ""])
        self.assertEqual([x[:2] for x in flat(place)][:2], [("Files (Nextcloud)", "admin"), ("Passwords (Vaultwarden)", "")])
        # the one that was asked for, and no other
        place = ui.logins_place(made_up_net(), "papaya", {"key": "files-nextcloud.cloud", "password": "made-up"})
        self.assertEqual(str(place).count("'title': 'made-up'"), 1)
        self.assertTrue(place["parts"][0]["rows"][0]["open"])
        self.assertIn(("made-up", "Password", [], "", ["Copy", "Hide"]), flat(place))
        # one that somebody changed in the app: said, and the password kept here stays to be seen
        with mock.patch.dict(os.environ, {"KIWI_PREVIEW_CHANGED": "1"}):
            got = flat(ui.logins_place(made_up_net(), "papaya"))
        i = [x[0] for x in got].index("Documents (Paperless)")
        self.assertEqual((got[i][2], got[i + 1]), (["Changed in the app", "Yours"], (
            "Password kept here", "Set it in the app, then it works again", ["Emergency"], "admins", ["Show password"])))

    def test_a_standby_master_is_put_in_use_from_its_menu(self):
        """Backlog 204: its ⋮ alone has it; then the machines without a VPN address on the second master are one row there."""
        net = made_up_net(checked=1)
        a, b = net["machines"][:2]
        does = lambda m: [e["do"] for e in ui.machine_place(net, m["name"])["menu"]]     # noqa: E731
        self.assertFalse([d for m in net["machines"] for d in does(m) if d.startswith("machine:in-use:") and not m["standby_of"]])
        b.update(role="master", standby_of=a["name"])
        self.assertIn("machine:in-use:%s" % b["name"], does(b))
        # its first master away: it carries the network with that one's keys, so nothing puts it in use now
        for state, away in (("ok", ""), ("warn", ""), ("unknown", ""), ("down", a["name"]), ("locked", a["name"])):
            a.update(state=state, answered=state != "unknown")
            self.assertEqual(ui.first_away(net, b["name"]), away, state)
            does_ = [x["do"] for p in ui.master_place(b["name"], MASTER_USE, away)["parts"] for r in p["rows"] for x in r.get("buttons") or []]
            self.assertEqual(does_, [] if away else ["master-use:%s" % b["name"]], state)
        self.assertEqual(ui.first_away(net, a["name"]), "")             # (no standby master itself)
        a.update(state="ok", answered=True)
        ask = ui.master_ask(MASTER_USE)
        self.assertIn("Use as standby is the way back", ask[1])
        said = ui.master_preview_text(MASTER_USE)           # Kiwi Server's question: the page's rows as lines
        for r in sum((list(x) for x in ui.master_rows(MASTER_USE)), []):
            self.assertIn(r["title"], said)
        b.update(standby_of="", pending="")
        c = net["machines"][2]
        c["places"] = [{"master": a["name"], "address": "10.10.0.9"}, {"master": b["name"], "address": ""}]
        row = next(p for p in ui.machine_place(net, b["name"])["parts"] if p.get("key") == "places")["rows"][0]
        self.assertEqual((row["sub"], row["buttons"][0]["do"]), (c["name"], "master-places:%s" % b["name"]))
        b["pending"] = "Not applied"                        # its VPN server has no keys of its own yet
        row = next(p for p in ui.machine_place(net, b["name"])["parts"] if p.get("key") == "places")["rows"][0]
        self.assertTrue(row["off"] and "buttons" not in row)
        c["places"][1]["address"] = "10.10.0.9"
        self.assertFalse([p for m in (a, b) for p in ui.machine_place(net, m["name"])["parts"] if p.get("key") == "places"])

    def test_the_second_master_is_a_standby_again_from_its_menu(self):
        """Backlog 204, the way back: the ⋮ of the second master in use alone has it, its place says what goes with it, and has no
        button while somebody would lose the VPN."""
        net = made_up_net(checked=1)
        a, b = net["machines"][:2]
        does = lambda m: [e["do"] for e in ui.machine_place(net, m["name"])["menu"]]     # noqa: E731
        self.assertFalse([d for m in net["machines"] for d in does(m) if d.startswith("machine:standby:")])
        b.update(role="master", second_of=a["name"])
        self.assertIn("machine:standby:%s" % b["name"], does(b))
        rep = {"name": b["name"], "first": a["name"], "stage": "standby", "endpoint": "203.0.113.8", "groups": ["family"], "devices": [],
               "waiting": ["old-phone"], "configs": ["anna-phone"], "places": {"machines": ["papaya", "quince"], "desktops": [], "devices": ["anna-phone"]},
               "kept": ["vpn-client.wireguard_private_key"], "goes": ["vpn-server.wg_port"], "comments_kept": True, "blocked": []}
        for r, buttons in ((rep, 1), (dict(rep, stage="devices", devices=["anna-phone"]), 1), (dict(rep, stage="first"), 1), (dict(rep, stage="rest"), 1),
                           (dict(rep, blocked=[{"machine": "papaya", "text": "only %s hears it" % b["name"]}]), 0)):
            place = ui.standby_place(b["name"], r)
            got = [x["do"] for p in place["parts"] for w in p["rows"] for x in w.get("buttons") or []]
            self.assertEqual(got, ["standby-use:%s" % b["name"]] * buttons)
            said = ui.standby_preview_text(r)               # Kiwi Server's question: the page's rows as lines
            for w in sum((list(x) for x in ui.standby_rows(r)), []):
                self.assertIn(w["title"], said)
            self.assertLessEqual(len(ui.standby_ask(r)[1]), 140)
            self.assertIn(b["name"] if r["stage"] != "devices" else "anna-phone", ui.standby_done(r))
        # on its way there: its page says so, and what that waits for; it can stay a master in use
        self.assertNotIn("machine:in-use:%s" % b["name"], does(b))
        b.update(going_back=True, standby_waits={"stage": "standby", "devices": [], "blocked": [
            {"machine": a["name"], "text": "its apply comes first", "must": True}]}, answered=True, ok=True, state="ok", locked=False)
        self.assertLessEqual({"machine:in-use:%s" % b["name"], "machine:standby:%s" % b["name"]}, set(does(b)))
        self.assertEqual((ui.machine_banner(b)["title"], ui.machine_banner(b)["button"]["do"]),
                         ("Becomes a standby · waits for %s" % a["name"], "machine:standby:%s" % b["name"]))
        self.assertEqual(ui.machine_banner(dict(b, standby_waits=None))["title"], "Becomes a standby")
        self.assertIn("stays", ui.master_ask({"name": b["name"], "first": a["name"], "stays": True})[1])
        self.assertIn("papaya: only", ui.standby_preview_text(dict(rep, blocked=[{"machine": "papaya", "text": "only it"}])))

    def test_a_rented_server_restarts_at_its_provider(self):
        """The research of 13 Dec 2026: a rented server that hangs had no button; Help said "your provider's panel"."""
        net = made_up_net(checked=1)
        m = net["machines"][0]
        m["provider"] = ""
        self.assertNotIn("machine:vps-restart:%s" % m["name"], [e["do"] for e in ui.machine_place(net, m["name"])["menu"]])
        self.assertNotIn("machine:vps-server:%s" % m["name"], [e["do"] for e in ui.machine_place(net, m["name"])["menu"]])
        m["provider"] = "netcup"
        self.assertIn("machine:vps-restart:%s" % m["name"], [e["do"] for e in ui.machine_place(net, m["name"])["menu"]])
        self.assertIn("machine:vps-server:%s" % m["name"], [e["do"] for e in ui.machine_place(net, m["name"])["menu"]])
        down = dict(m, answered=True, ok=False, state="down", locked=False, problems=[], last_seen=0)
        self.assertEqual(ui.machine_banner(down)["button"]["do"], "machine:vps-restart:%s" % m["name"])
        self.assertEqual(ui.machine_banner(dict(down, provider=""))["button"]["do"], "check:%s" % m["name"])

    def test_a_machines_luks_password_is_shown_on_asking(self):
        """The research of 13 Dec 2026: no surface showed a machine's LUKS password, the one thing that opens its disk at
        its screen. A group with Show where one is on record; the password itself is in no place (Kiwi asks the API)."""
        net = made_up_net(checked=1)
        m = net["machines"][0]
        m["luks_kept"] = True
        # under ⋮, not in its Overview (the owner, 13 Dec 2026)
        self.assertFalse(any(p.get("title") == "LUKS password" for p in ui.machine_overview(m)))
        menu = [e["do"] for e in ui.machine_place(net, m["name"])["menu"]]
        self.assertIn("machine:luks:%s" % m["name"], menu)
        m["luks_kept"] = False
        self.assertNotIn("machine:luks:%s" % m["name"], [e["do"] for e in ui.machine_place(net, m["name"])["menu"]])

    def test_a_machine_that_is_not_installed_has_nothing_to_reboot(self):
        """Its ⋮ offered Reboot, Power off, Apply again and Update, and each ended in a failed job (a review, 22 Dec 2026)."""
        net = made_up_net(checked=1)
        runs = ["reboot", "reboot-self", "poweroff", "apply", "update", "mtu"]
        installed = net["machines"][1]
        for m, has in ((installed, True), (dict(installed, new=True, state="new", ok=False, answered=False, phase="install", pending=""), False)):
            m["role"] = "node"
            place = ui.machine_place(dict(net, machines=[m]), m["name"])
            keys = [e["do"].split(":")[1] for e in place["menu"]]
            self.assertEqual([k for k in runs if k in keys], runs if has else [])
            for k in ("media", "inspect", "netboot", "rebuild", "remove"):
                self.assertIn(k, keys)
            rows = [r for p in place["parts"] if p.get("title") == "Actions" for r in p["rows"]]
            why = [r["sub"] for r in rows if r["title"].startswith("Reboot")]
            self.assertEqual(why, [] if has else ["Not installed yet: its Next step comes first"])
            note = next(p["text"] for p in place["parts"] if p["kind"] == "note")
            self.assertEqual(note.startswith("Reboot, Power off and more"), has, note)

    def test_never_installed_is_one_that_never_answered(self):
        """A look it did not answer is no answer; a machine that waits for its LUKS password is installed."""
        for said, seen, applied, new in ((None, 0, 0, True), ({"ok": False, "state": "down"}, 0, 0, True), ({"ok": True}, 0, 0, False),
                                         ({"ok": False}, 5, 0, False), ({"ok": False}, 0, 5, False), ({"ok": False, "locked": True}, 0, 0, False),
                                         ({"ok": False, "stage": "waits"}, 0, 0, False)):
            self.assertEqual(ui.not_installed("install", said, seen, applied), new, (said, seen, applied))
        self.assertFalse(ui.not_installed("applied", None, 0, 0))

    def test_power_on_apply_over_ip_and_reboot_now_are_shared_rows(self):
        """The research of 13 Dec 2026 (D7): Power on, Apply over IP address and Install and reboot now were the page's
        own HTML; Kiwi had none of them. Shared rows now; Apply over IP address a form with its `at` on the page's side."""
        net = made_up_net(checked=1)
        m = dict(net["machines"][0], state="asleep", wol=True, notes=["suspended until 07:00"], details=[{"title": "Suspended", "line": "Until 07:00", "info": ""}])
        rows = [r for p in ui.machine_overview(m) if p["kind"] == "group" for r in p["rows"]]
        self.assertIn(("Suspended", "Until 07:00", ["run:wake:%s" % m["name"]]),
                      [(r["title"], r.get("sub"), [b["do"] for b in r.get("buttons") or []]) for r in rows])
        m = dict(net["machines"][0], answered=True, ok=False, output="ssh: could not resolve hostname x", address="192.168.1.30/24")
        parts = ui.machine_overview(m)
        form = next(p for p in ui.for_side(parts, "page") if p["kind"] == "form")
        self.assertEqual((form["do"], form["fields"][0]["name"], form["fields"][0]["value"]), ("apply-at:%s" % m["name"], "at", "192.168.1.30"))
        self.assertTrue(any(p.get("title") == "Address" for p in ui.for_side(parts, "app") if p["kind"] == "group"))
        m = dict(net["machines"][0], ok=True, firmware={"list": "BIOS 1.2", "names": ["BIOS"], "needs_restart": True, "now": "it reboots at once"})
        acts = [r.get("go") for p in ui.machine_overview(m) if p["kind"] == "group" and p.get("title") == "Actions" for r in p["rows"]]
        self.assertIn("firmware-now:%s" % m["name"], acts)

    def test_power_on_says_why_it_cannot_wake_a_machine(self):
        """Backlog 459: Power on lied (the job ended 'ok', its card said Wake-on: d). Where the machine said it cannot be
        woken, no Power on: its row says why in one line and leads to where it is set; never said: it tries, and says so.
        Page and Kiwi Server draw the same rows."""
        net = made_up_net(checked=1)
        off = {"can": False, "why": "off", "line": "Wake-on-LAN is off", "info": "Switch it on in its settings, LAN.", "go": "base:LAN"}
        m = dict(net["machines"][0], state="asleep", wol=True, wake=off, notes=["suspended until 07:00"],
                 details=[{"title": "Suspended", "line": "Until 07:00", "info": ""}])
        rows = [r for p in ui.machine_overview(m) if p["kind"] == "group" for r in p["rows"]]
        does = [b["do"] for r in rows for b in r.get("buttons") or []]
        self.assertNotIn("run:wake:%s" % m["name"], does)
        r = next(r for r in rows if r["title"] == "Power on")
        self.assertEqual((r["sub"], r["go"]), ("Wake-on-LAN is off", "/hosts/%s?tab=settings&section=base:LAN" % m["name"]))
        self.assertEqual([b["label"] for b in r["buttons"]], ["Wake-on-LAN"])
        self.assertEqual(does.count(r["go"]), 1)                    # (the link once, not on the Suspended row as well)
        # unreachable: Check now on its banner, and the same row under it
        down = dict(m, state="down", answered=True, ok=False, locked=False, provider="", problems=[], last_seen=0)
        parts = ui.machine_overview(down)
        self.assertEqual(parts[0]["button"]["do"], "check:%s" % m["name"])
        self.assertEqual(parts[1]["rows"][0]["sub"], "Wake-on-LAN is off")
        # never said: Power on tries, and its row says it is not known
        unknown = {"can": True, "why": "unknown", "line": "Not known yet if its card wakes", "info": "", "go": ""}
        parts = ui.machine_overview(dict(down, wake=unknown))
        self.assertEqual((parts[0]["button"]["do"], parts[1]["rows"][0]["sub"]), ("run:wake:%s" % m["name"], "Not known yet if its card wakes"))
        # it wakes: Power on, nothing more; a side without the word goes by network.wol, as before
        self.assertEqual(len([p for p in ui.machine_overview(dict(down, wake={"can": True, "line": ""})) if p["kind"] == "group" and not p["title"]
                              and any(r["title"] == "Power on" for r in p["rows"])]), 0)
        self.assertEqual(ui.machine_banner(dict(down, wake=None))["button"]["do"], "run:wake:%s" % m["name"])
        self.assertIn("Wake-on-LAN is off", str(uihtml.draw(ui.machine_overview(down), SheetCtx())))

    def test_power_on_ends_with_how_the_machine_came_up(self):
        """Backlog 459: is on, waits for unlock with Unlock disk next, or did not come up and why; never "done"."""
        self.assertEqual(ui.power_on_ended("fig", {"state": "ok", "said": "is on"}, True), ("fig is on.", None))
        line, nxt = ui.power_on_ended("fig", {"state": "ok", "said": "waits for unlock", "next": "unlock"}, True)
        self.assertEqual((line, nxt["label"], nxt["do"]), ("fig is on and waits for unlock.", "Unlock disk", "run:unlock:fig"))
        self.assertEqual(ui.power_on_ended("fig", {"state": "failed", "error": "did not come up within 5 minutes: no answer"}, False),
                         ("fig did not come up within 5 minutes: no answer.", None))
        self.assertEqual(ui.power_on_ended("fig", {"state": "failed", "error": "not woken: Wake-on-LAN is off"}, False)[0],
                         "fig was not woken: Wake-on-LAN is off.")
        self.assertEqual(ui.power_on_ended("fig", None, False)[0], "fig did not come up.")

    def test_what_is_kept_out_of_a_machines_log_is_in_its_details(self):
        """The owner, 18 Dec 2026: "silence both, but make that visible". A machine's Details (the page and Kiwi Server
        alike) has a row for each message kiwi-stack keeps out of its log: the program, since when, the message and that it
        is tested again at each apply behind the ⓘ. None silenced: no row, and no Details group of its own."""
        net = made_up_net(checked=1)
        sorbet = next(m for m in net["machines"] if m["name"] == "sorbet")
        details = next(p for p in ui.machine_overview(sorbet) if p["kind"] == "group" and p["title"] == "Details")
        r = next(r for r in details["rows"] if r["title"].startswith("Silenced"))
        self.assertEqual((r["title"], r["sub"]), ("Silenced: systemd-ssh-generator", "Since 2026-12-18"))
        self.assertIn("“Failed to query local AF_VSOCK CID: Cannot assign requested address”", r["info"])
        self.assertIn("Re-tested at each apply", r["info"])
        quiet = dict(sorbet, notes=[], details=[], facts=dict(sorbet["facts"], silenced=[]))
        self.assertFalse([p for p in ui.machine_overview(quiet) if p["kind"] == "group" and p["title"] == "Details"])
        # with a note of its own: one Details group, the note first
        noted = dict(sorbet, details=[{"title": "Waits for reboot", "line": "To finish an update", "info": ""}])
        rows = next(p for p in ui.machine_overview(noted) if p["kind"] == "group" and p["title"] == "Details")["rows"]
        self.assertEqual([x["title"] for x in rows], ["Waits for reboot", "Silenced: systemd-ssh-generator"])
        # drawn on the page, with its ⓘ
        html = str(uihtml.draw([details], SheetCtx()))
        self.assertIn("Silenced: systemd-ssh-generator", html)
        self.assertIn("Re-tested at each apply", html)

    def test_a_boot_key_not_on_record_has_its_own_banner(self):
        """kiwi2, 13 Dec 2026: crumble-b waited at boot with a key not on record; its page said Unreachable."""
        m = {"name": "crumble-b", "locked": False, "answered": True, "ok": False, "state": "down", "wol": False, "last_seen": 0,
             "problems": [{"key": "boot-key", "level": "bad", "text": "waiting for unlock at 192.168.2.70, with a boot key not on record"}]}
        b = ui.machine_banner(m)
        self.assertEqual((b["title"], b["button"]["do"]), ("Waits for unlock: boot key not on record", "machine:boot-key:crumble-b"))
        place = ui.boot_key_place("crumble-b", {"address": "192.168.2.70", "port": 2222, "fingerprint": "SHA256:" + "x" * 43})
        rows = place["parts"][0]["rows"]
        self.assertEqual(rows[1]["title"], "SHA256:" + "x" * 43)
        self.assertEqual(rows[2]["buttons"][0]["do"], "boot-key-accept:SHA256:%s:crumble-b" % ("x" * 43))
        self.assertEqual(ui.boot_key_place("crumble-b", {})["parts"][0]["kind"], "status")     # nothing to accept
        self.assertEqual(ui.machine_banner(dict(m, problems=[]))["title"], "Unreachable")

    def test_a_new_address_is_shown_beside_the_one_before_and_allowed_once(self):
        """After a power cut a home may have a new public address: its machines wait where no master lets them in (backlog 395)."""
        m = {"name": "damson", "locked": False, "answered": True, "ok": False, "state": "down", "wol": True, "last_seen": 0,
             "problems": [{"key": "new-address", "level": "bad", "text": "waiting for unlock at a new address: 198.51.33.20"}]}
        b = ui.machine_banner(m)
        self.assertEqual((b["title"], b["button"]["do"]), ("Waits for unlock: new address", "machine:new-address:damson"))
        x = {"machine": "damson", "address": "198.51.33.20", "was": ["198.51.100.7"], "near": "range", "site": [], "here": False, "beside": [], "let": [],
             "others": [], "more": 0, "copied": False, "changes": False, "wait": None, "first": 900, "last": 990, "masters": ["crumble"]}
        rows = ui.new_address_place("damson", {"asks": [x], "allowed": []}, now=1000)["parts"][0]["rows"]
        self.assertEqual([r["title"] for r in rows], ["198.51.33.20", "198.51.100.7", "10 s ago", "Same range as before", "Allow once"])
        self.assertFalse([r for r in rows if r.get("dot") == "ok"])            # nothing here says that it is fine: a thief may have that too
        go = rows[-1]["buttons"][0]
        self.assertEqual(go["do"], "address-allow:198.51.33.20:damson")
        self.assertIn("a page that shows your IP address shows this one too; a router behind a carrier NAT does not", go["ask"][1])
        self.assertLessEqual(len(bootrelay.COMPARE), 140)
        # its key used at two addresses at once: said first, here and above the machine
        place = ui.new_address_place("damson", {"asks": [dict(x, others=["192.0.2.66"], copied=True), dict(x, address="192.0.2.66", others=["198.51.33.20"], copied=True)],
                                                "silent": ["crumble-b"]}, now=1000)
        self.assertEqual([(p["title"], p["level"]) for p in place["parts"] if p["kind"] == "banner"],
                         [("Several addresses at once: its disk may have been copied", "bad"), ("crumble-b could not be asked", "warn")])
        self.assertIn("its disk may have been copied", place["parts"][-2]["rows"][-1]["buttons"][0]["ask"][1])
        # out of one provider's range: said, and not in red
        place = ui.new_address_place("damson", {"asks": [dict(x, others=["198.51.7.9"], changes=True, more=2)]}, now=1000)
        self.assertEqual([p for p in place["parts"] if p["kind"] == "banner"], [])
        rows = [r for p in place["parts"] for r in p.get("rows") or []]
        self.assertIn(("Changes its address", None), [(r["title"], r.get("dot")) for r in rows])
        self.assertEqual((rows[-1]["title"], rows[-1]["sub"]), ("2 more addresses", "Only three are listed"))
        # one that is not listed is typed, on the page here and in the app by a dialog of its own
        form = place["parts"][-1]
        self.assertEqual((form["kind"], form["where"], form["do"], form["fields"][0]["name"]), ("form", "page", "address-typed:damson", "at"))
        b = ui.machine_banner(dict(m, problems=[{"key": "new-addresses", "level": "bad", "text": "x"}]))
        self.assertEqual((b["title"], b["level"]), ("Waits for unlock: several addresses", "bad"))
        row = next(r for r in ui.new_address_place("damson", {"asks": [dict(x, beside=["kumquat"])]}, now=1000)["parts"][0]["rows"] if r["title"] == "kumquat")
        self.assertEqual(row["sub"], "Of its site, dials from here too")
        # a machine of its place is on the VPN from elsewhere: which one, from where, and what to do when it does not stand there
        rows = ui.new_address_place("damson", {"asks": [dict(x, near="", site=[{"machine": "web", "address": "203.0.113.99"}])]}, now=1000)["parts"][0]["rows"]
        self.assertEqual((rows[-1]["title"], rows[-1]["sub"]), ("web is on the VPN", "From 203.0.113.99, and stands at the same place"))
        self.assertIn("Is web elsewhere? Set its site. Both here (carrier NAT)? Unlock over the LAN.", rows[-1]["info"])
        self.assertLessEqual(len(rows[-1]["info"]), 140)
        # one master lets it in already: who comes over the other one needs it there
        both = ui.new_address_place("damson", {"asks": [dict(x, let=["crumble-b"])]}, now=1000)["parts"][0]["rows"]
        self.assertIn(("Let in on crumble-b already", "Allowed, it answers through crumble too"), [(r["title"], r["sub"]) for r in both])
        self.assertEqual([b["do"] for r in rows for b in r.get("buttons") or []], ["/hosts/web?tab=settings"])      # no Allow…
        # a few minutes after a power cut: from when on, nothing about another place
        rows = ui.new_address_place("damson", {"asks": [dict(x, wait={"machine": "web", "address": "198.51.100.7", "until": 1100})]}, now=1000)["parts"][0]["rows"]
        self.assertEqual((rows[-1]["title"], rows[-1].get("dot")), ("Allow from %s on" % ui.clock_at(1100, 1000), None))
        self.assertFalse([r for r in rows if r.get("buttons")])
        let = ui.new_address_place("damson", {"allowed": [{"address": "198.51.33.20", "until": 2800}]}, now=1000)["parts"][0]["rows"][0]
        self.assertEqual((let["title"], let["sub"]), ("198.51.33.20", "Until %s" % ui.clock_at(2800, 1000)))
        self.assertEqual(ui.new_address_place("damson", {})["parts"][0]["kind"], "status")
        self.assertEqual(ui.new_address_place("damson", {"error": "no"})["parts"][0]["kind"], "banner")

    def test_home_says_what_waits_for_kiwi_too(self):
        """Owner, 13 Dec 2026: the page said crumble-b waits, Kiwi said all is well: the page drew it in a slot of its
        own. Now a group of Home (page and Kiwi); Kiwi Server says it in its foot bar."""
        net = made_up_net(checked=1)
        for x in net["machines"]:
            x["pending"] = ""
        self.assertFalse(any(p.get("key") == "waiting" for p in ui.home(net)["parts"]))
        m = net["machines"][0]
        m["pending"] = "Not applied"
        place = ui.home(net)
        g = next(p for p in place["parts"] if p.get("key") == "waiting")
        self.assertEqual([(r["title"], [b["do"] for b in r["buttons"]]) for r in g["rows"]], [(m["name"], ["apply:%s" % m["name"]])])
        self.assertTrue(any(p.get("key") == "waiting" for p in ui.for_side(place["parts"], "page")))
        self.assertFalse(any(p.get("key") == "waiting" for p in ui.for_side(place["parts"], "app")))

    def test_home_names_the_controllers_of_a_restored_network_backup(self):
        """Kiwi Server's Overview while a restored network waits for Publish network; the page has its banner."""
        parts = ui.home(dict(made_up_net(), restored={"at": 1765300000, "made": 1765200000, "controllers": ["lime", "sold-pc"]}))["parts"]
        g = next(p for p in ui.for_side(parts, "app") if p.get("key") == "restored")
        self.assertEqual([(r["title"], r.get("sub"), r.get("go"), [b["do"] for b in r.get("buttons") or []]) for r in g["rows"]], [
            ("Backup of " + util.at(1765200000, "%d %b %Y %H:%M"), "Machines keep what they run until you publish it", None, ["restored-publish"]),
            ("Controllers", "lime, sold-pc", "/controllers", [])])
        self.assertFalse([p for p in ui.for_side(parts, "page") if p.get("key") == "restored"])
        self.assertFalse([p for p in ui.home(made_up_net())["parts"] if p.get("key") == "restored"])

    def test_home_says_what_kiwi_server_says(self):
        place = ui.home(made_up_net(checked=1))
        # (quince is critical: Vaultwarden not well on its new image, the made-up network's kept note; backlog 109)
        self.assertEqual(place["parts"][0]["rows"][0]["title"], "2 of 9 machines critical or unreachable")    # the banner
        # the problems first, then the counts as chips; the machines with problems on the first line, which leads to them (521 B1)
        tiles = next(p for p in place["parts"] if p["kind"] == "tiles")["tiles"]
        self.assertEqual([(t["value"], t["label"]) for t in tiles][:3],
                         [("7/9", "machines reachable"), ("49/49", "containers running"), ("3 d", "oldest backup: quince")])
        self.assertEqual(place["parts"][0]["rows"][0]["go"], "/machines?q=state:bad+state:down+state:warn")
        # one count of the machines by state for every summary (the UX review of 8 Dec 2026): the banner, the tiles, the
        # sidebar's foot and the Machines table say the same numbers
        net = made_up_net(checked=1)
        side = {x["words"]: x["n"] for x in ui.sidebar(net)["states"]}
        table = ui.machines(net)["parts"][0]["counts"]
        self.assertEqual(table[0]["label"], "%d machines" % sum(side.values()))
        self.assertEqual({c["label"].split(" ", 1)[1]: int(c["label"].split(" ")[0]) for c in table[1:]}, side)
        self.assertEqual(ui.sidebar(net)["counts"]["machines"], ("n", sum(side.values())))
        # one that restarts as planned is no "8 of 9", and there are nine machines all the same
        net["machines"][0].update(table_state="restarting", ok=False)
        self.assertEqual((ui.counts(net)["total"], ui.sidebar(net)["counts"]["machines"]), (sum(side.values()) - 1, ("n", sum(side.values()))))
        groups = [p.get("title") for p in place["parts"] if p["kind"] == "group"]
        self.assertEqual(groups, ["", "Problems", "Not on VPN", "Not applied yet", "Incident", "Network",
                                  "Shortcuts"])
        # the devices on the VPN a tile, the services that do not answer a group (the page's notices said them)
        more = ui.home(made_up_net(checked=1, device_count=3, silent=[{"host": "papaya", "site": "cloud.papaya.example",
                                                                         "label": "Nextcloud", "since": 0}]))
        self.assertIn(("3", "devices on your VPN"), [(t["value"], t["label"]) for p in more["parts"] if p["kind"] == "tiles"
                                                     for t in p["tiles"]])
        down = next(p for p in more["parts"] if p.get("title") == "Services down")
        self.assertEqual([b["do"] for b in down["rows"][0]["buttons"]], ["/hosts/papaya"])
        self.assertEqual(more["parts"][0]["rows"][0]["title"], "2 of 9 machines critical or unreachable")
        self.assertEqual(ui.home(made_up_net())["parts"][0]["rows"][0]["title"], "Checking your machines…")
        problems = next(p for p in ui.for_side(place["parts"], "app") if p.get("title") == "Problems")
        # (each machine a row per problem: quince its backup and its Vaultwarden kept on a new image, lychee and lime
        # a note of their update each, backlog 109)
        self.assertEqual([r["title"] for r in problems["rows"]], ["lychee", "quince", "quince", "medlar", "lime", "lime"])
        # (the UX review of 8 Dec 2026: "Unreachable." said once; the VPN question only on a controller, never on the
        # control page; a button for what helps, apart from the chevron that opens the machine)
        medlar = {side: next(r for g in ui.for_side(place["parts"], side) if g.get("title") == "Problems" for r in g["rows"]
                             if r["title"] == "medlar")["sub"] for side in ("app", "page")}
        self.assertEqual(medlar, {"app": "Unreachable · Check its power and your VPN", "page": "Unreachable · Check power and network"})
        self.assertTrue(all(b["style"] != "flat" for r in problems["rows"] for b in r["buttons"] if b["label"] != "Mute"))
        # a standby master is its master's, not a machine of its own: counted nowhere, named under Network
        net = next(p for p in place["parts"] if p.get("title") == "Network")
        self.assertIn(("Standby master", "sorbet-b, 192.168.1.70"), [(r["title"], r.get("value")) for r in net["rows"]])

    def test_the_spare_control_nodes_buttons(self):
        spare = {"machine": "quince", "choices": ["quince"], "words": "last heard 5 min ago", "url": "https://control-spare.example"}

        def drawn(**more):
            return [(p["title"], [b["do"] for r in p.get("rows") or [] for b in r["buttons"]] + ([p["submit"]["do"]] if p["kind"] == "form" else []))
                    for p in ui.spare_parts(dict(spare, **more))]
        page, save = "https://control-spare.example", ("", ["spare-set"])
        self.assertEqual(drawn(), [("Spare control node", [page]), save])
        self.assertEqual(drawn(holds="quince may still run"), [("Automatic jobs", ["spare-gone"]), ("Spare control node", [page]), save])
        # Take over only where the control node is silent and the spare has data it can use
        self.assertEqual(drawn(silent=True, ready=True), [("Spare control node", [page]), ("Take over", ["spare-take"])])
        self.assertEqual(drawn(silent=True, ready=False), [("Spare control node", [page])])
        self.assertEqual(ui.spare_parts({"machine": "", "choices": []}), [])
        ask = ui.spare_parts(dict(spare, holds="x"))[0]["rows"][0]["buttons"][0]["ask"]
        self.assertIn("off or gone", ask[1])        # (it is a person's word that nothing checks: asked)

    def test_each_side_draws_its_own(self):
        place = ui.home(made_up_net())
        app = [p.get("title") or p.get("name") for p in ui.for_side(place["parts"], "app")]
        page = [p.get("title") or p.get("name") for p in ui.for_side(place["parts"], "page")]
        self.assertIn("Not on VPN", app)
        self.assertNotIn("Not on VPN", page)
        self.assertIn("notices", page)
        self.assertNotIn("notices", app)
        # Controllers: the same groups in the same order on both sides (the owner, 8 Dec 2026), as he approved them
        # (PR 576): Add controller… in the heading, the controller keys a row of the list, descriptions behind the ⓘ
        # (a lost controller is rare: its steps behind a controller's ⋮, a group of their own only while a rotation waits)
        groups = ["Controllers", "Controller invites", "Network data", "Spare control node", "This controller", "SSH CA"]
        for side in ("app", "page"):
            ctl = ui.controllers(made_up_net(side=side, invites=madeup.open_invites(), joined=True))
            drawn = [p for p in ui.for_side(ctl["parts"], side) if p["kind"] == "group"]
            self.assertEqual([p["title"] for p in drawn], groups, side)
            self.assertEqual([p["title"] for p in drawn if p.get("desc")], [], side)
            self.assertEqual([b["label"] for b in drawn[0]["buttons"]], ["Add controller…"])
            first = drawn[0]["rows"]
            self.assertEqual([(r["title"], r.get("tag")) for r in first[:2]], [("desktop", "this controller"), ("office-laptop", "")])
            self.assertEqual(first[-1]["title"], "Controller keys")
            self.assertEqual([e["label"] for r in drawn[1]["rows"] for e in r["menu"]], ["Revoke…", "Revoke…"])
            # a forgotten network password has its way on both sides (the login page names Kiwi Server's)
            mine = next(p for p in drawn if p["title"] == "This controller")["rows"]
            self.assertEqual([r["go"] for r in mine if r["title"] == "Network password"], [{"app": "network-password", "page": "/recover"}[side]])
        alone = ui.controllers(made_up_net(side="app"))["parts"]       # no control node: no such password
        self.assertNotIn("Network password", [r["title"] for p in alone if p.get("title") == "This controller" for r in p["rows"]])
        self.assertNotIn("Controller invites", [p.get("title") for p in ui.controllers(made_up_net(side="app"))["parts"]])
        laptop = next(r for r in ui.controllers(made_up_net(side="app"))["parts"][0]["rows"] if r["title"] == "office-laptop")
        self.assertEqual([e and e["label"] for e in ui.menu_lines(laptop["menu"])], ["Lost or stolen…", None, "Remove…"])
        for side in ("app", "page"):
            ctl = ui.controllers(made_up_net(side=side, rotation_waits=["lime", "quince"]))
            titles = [p["title"] for p in ui.for_side(ctl["parts"], side) if p["kind"] == "group"]
            self.assertEqual(titles[titles.index("This controller") + 1], "Rotate keys", side)
            waits = next(p for p in ctl["parts"] if p.get("title") == "Rotate keys")["rows"][0]
            self.assertEqual((waits["sub"], waits["go"]), ("lime, quince still on the old keys", "lost"))

    def test_overview_has_one_row_for_backups_nobody_turned_on(self):
        def part(net):
            return next((p for p in ui.home(net)["parts"] if p.get("key") == "unbacked"), None)
        net = made_up_net()
        self.assertIsNone(part(net))
        by = {m["name"]: m for m in net["machines"]}
        by["quince"]["unbacked"] = ["cloud", "vault"]
        one = part(net)["rows"]
        self.assertEqual([(r["title"], r["sub"]) for r in one], [("Not backed up", "quince: cloud, vault")])
        self.assertEqual([b["do"] for b in one[0]["buttons"]], ["/backups"])
        self.assertEqual([e["do"] for e in one[0]["menu"]], ["mute:quince:no-backup"])
        self.assertIsNone(one[0].get("dot"))                                    # nothing is wrong now: no alarm
        by["papaya"]["unbacked"] = ["immich"]
        both = part(net)["rows"]
        self.assertEqual((len(both), len(both[0]["menu"])), (1, 2))             # one row, each machine its own no
        by["papaya"]["phase"] = "install"                                       # never set up: nothing to lose yet
        self.assertEqual([e["do"] for e in part(net)["rows"][0]["menu"]], ["mute:quince:no-backup"])
        for m in net["machines"]:
            m["role"] = "node"                                                  # no master: no backup can go anywhere
        self.assertIsNone(part(net))

    def test_a_machines_overview_in_kiwi_servers_order(self):
        place = ui.machine_place(made_up_net(), "quince")
        kinds = [p.get("title") or p.get("name") or p["kind"] for p in ui.for_side(place["parts"], "app")]
        self.assertEqual(kinds, ["Problems", "Details", "tiles", "Actions", "note", "System"])     # (Details: its setroubleshoot silenced)
        self.assertEqual(place["hero"]["pill"], ("Critical", "bad"))         # (its kept note: backlog 109)
        self.assertEqual([t["key"] for t in place["tabs"]], ["overview", "services", "settings", "backups", "history"])

    def test_machines_is_kiwi_servers_table(self):
        net = made_up_net(desktops=[{"name": "anna-pc", "kind": "Desktop", "state": "on", "level": "ok", "system": "Fedora 43",
                                     "line": "", "place": ""}])
        place = ui.machines(net)
        t = place["parts"][0]
        self.assertEqual([c[1] for c in t["cols"]], ["", "MACHINE", "STATE", "APPS", "CPU RAM SSD", "BACKUP", "APPLIED"])
        self.assertEqual(t["counts"][0]["label"], "%d machines" % len(net["machines"]))
        self.assertEqual(t["groups"][0]["title"], "Masters")          # the masters a group of their own, on top
        rows = {r["name"]: r for g in t["groups"] for r in g["rows"]}
        self.assertEqual(rows["quince"]["state"][:2], ("critical", "bad"))
        self.assertEqual(rows["lime"]["state"][:2], ("warning", "warn"))
        self.assertTrue(rows["anna-pc"]["desk"])
        self.assertEqual([b["label"] for b in t["buttons"]], ["Update network…", "Add machine"])
        self.assertIn("Network settings", [e["label"] for e in t["menu"]])
        # a count is a filter, and a second click takes it out again
        down = next(c for c in t["counts"] if "unreachable" in c["label"])
        self.assertEqual(down["go"], "/machines?q=state%3Adown")
        again = next(c for c in ui.machines(net, "state:down")["parts"][0]["counts"] if "unreachable" in c["label"])
        self.assertTrue(again["on"])
        self.assertEqual(again["go"], "/machines")
        self.assertEqual(ui.machines(net, "state:down")["parts"][-1]["where"], "page")    # "N of M shown": its address
        self.assertIn("No machine matches", ui.machines(net, "nothing-like-it")["parts"][0]["empty"])

    def test_services_by_machine_as_kiwi_server(self):
        net = made_up_net()
        place = ui.services(net)
        groups = [p for p in place["parts"] if p["kind"] == "group"]
        self.assertTrue(groups)
        names = [r for p in groups for r in p["rows"] if r["title"] == "Names"]
        self.assertEqual([b["do"] for b in names[0]["buttons"]], ["run:check:"])      # Check names, the whole network
        self.assertEqual([t["label"] for t in place["parts"][0]["tiles"]], ["on the Internet", "onion services"])
        first = next(r for g in groups for r in g["rows"] if r.get("link"))
        self.assertTrue(first["go"].startswith("https://"))
        # where the control node watches them: up or down, and the up and down tiles
        site = first["sub"].split(" ")[0]
        watched = ui.services(dict(net, health={site: {"asked": True, "down": True, "bars": [], "uptime": 99.5}}))
        row_ = next(r for g in watched["parts"] if g["kind"] == "group" for r in g["rows"] if r.get("go") == "https://" + site)
        self.assertIn(("Down", "bad"), row_["pills"])
        self.assertEqual(row_["value"], "99.50 %")
        self.assertEqual(watched["parts"][0]["tiles"][1]["value"], "1")
        self.assertEqual(ui.services(dict(net, machines=[]))["parts"][0]["kind"], "status")

    def test_home_as_data_for_kiwi(self):
        """Kiwi draws the page's Home at phone width in its own widgets (the owner, 12 Dec 2026): GET /api/home is the
        place the page draws, as data, in its words; nothing worked out a second time."""
        net = made_up_net(checked=1, device_count=3, silent=[{"host": "papaya", "site": "cloud.papaya.example",
                                                             "label": "Nextcloud", "since": 0}])
        place, out = ui.home(net), ui.home_json(net, {"w": 340, "h": 10, "boxes": [], "lines": [], "zones": []})
        json.dumps(out)
        self.assertEqual(out["banner"], {"text": place["parts"][0]["rows"][0]["title"], "level": "bad",
                                         "to": "/machines?q=state:bad+state:down+state:warn"})
        self.assertEqual([(t["value"], t["words"], t["level"]) for t in out["tiles"]][:3],
                         [("7/9", "machines reachable", "bad"), ("49/49", "containers running", "plain"),
                          ("3 d", "oldest backup: quince", "bad")])
        self.assertTrue(out["tiles"][0]["to"].startswith("/machines?q=state:"))     # a tile's way: a page path, a filter in it
        self.assertIn(("3", "devices on your VPN", "/devices"), [(t["value"], t["words"], t["to"]) for t in out["tiles"]])
        self.assertNotIn("secret store", [t["words"] for t in out["tiles"]])         # open: nothing to do, no tile
        closed = ui.home(dict(net, locked=True))["parts"]
        self.assertEqual(next(p for p in closed if p["kind"] == "tiles")["tiles"][-1]["value"], "closed")
        self.assertEqual(out["down"], [{"title": "Nextcloud", "text": "It does not answer at cloud.papaya.example.",
                                        "machine": "papaya", "url": "https://cloud.papaya.example"}])
        rows = next(p for p in ui.for_side(place["parts"], "page") if p.get("title") == "Problems")["rows"]
        self.assertEqual([(x["machine"], x["level"]) for x in out["problems"]], [(r["title"], r["dot"]) for r in rows])
        self.assertTrue(all(isinstance(x["buttons"], list) and "actions" in x for x in out["problems"]))
        self.assertEqual([f["label"] for f in out["facts"]],
                         [r["title"] for r in next(p for p in place["parts"] if p.get("title") == "Network")["rows"]])
        self.assertEqual([x["to"] for x in out["shortcuts"]][:4], ["update-all", "/machines", "/services", "add:device"])
        self.assertEqual(out["map"]["w"], 340)

    def test_services_as_data_for_kiwi(self):
        net = made_up_net()
        out = ui.services_json(net)
        json.dumps(out)
        first = out["groups"][0]["services"][0]
        self.assertTrue(first["url"].startswith("https://"))
        self.assertIsNone(first["up"])                                  # not watched: the page's Pending
        site = first["address"]
        watched = ui.services_json(dict(net, health={site: {"asked": True, "down": True, "since": 0,
                                                            "bars": [{"day": "d", "pct": 99.5, "ms": 3}], "uptime": 99.5}},
                                        onion={"cloud.papaya": {"address": "abc.onion", "clients": ["anna"]}}))
        x = next(s for g in watched["groups"] for s in g["services"] if s["address"] == site)
        self.assertEqual((x["up"], x["uptime"], x["bars"][0]["level"]), (False, "99.50 %", "dip"))
        self.assertEqual([t["words"] for t in watched["tiles"]], ["up", "down", "on the Internet", "onion services"])
        self.assertEqual(watched["foot"]["links"][0]["to"], "/access#tor")
        tor = [s for g in watched["groups"] for s in g["services"] if s["tor"]]
        for s in tor:
            self.assertEqual(s["onion"]["address"], "http://abc.onion")
            self.assertIn("only anna", s["onion"]["text"])
        # the page's rows say the same
        place = ui.services(net)
        self.assertEqual([r["title"] for p in place["parts"] if p["kind"] == "group" for r in p["rows"] if r.get("link")],
                         [s["title"] for g in out["groups"] for s in g["services"]])
        self.assertEqual(ui.services_json(dict(net, machines=[]))["empty"]["title"], "No services yet")
        none = lambda *ms: [(b["label"], b["do"]) for b in ui.services(dict(net, machines=list(ms)))["parts"][0]["buttons"]]    # noqa: E731
        papaya = dict(next(m for m in net["machines"] if m["name"] == "papaya"), phase="build")
        self.assertEqual(none(papaya), [("Apps of papaya…", "/hosts/papaya?tab=settings&section=parts")])      # where one gets them
        self.assertEqual(none(), [("Add machine…", "add:machine")])

    def test_machine_table_beyond_the_counts_for_kiwi(self):
        net = dict(made_up_net(), desktops=[{"name": "anna-pc", "kind": "Desktop", "state": "on", "level": "ok", "system": "Fedora",
                                             "line": "", "place": ""}])
        more = ui.machine_table_more(net)
        json.dumps(more)
        rows = {r["name"]: r for p in ui.machines(net)["parts"] if p.get("kind") == "table" for g in p["groups"] for r in g["rows"]}
        for name, x in more["machines"].items():
            self.assertEqual(x["tags"], rows[name]["tags"])
            self.assertEqual(x["backup"]["text"], rows[name]["backup"][0])
        self.assertEqual(more["desktops"]["anna-pc"], {"kind": "Desktop", "words": rows["anna-pc"]["state"][0], "level": "ok"})

    def test_backups_as_kiwi_server(self):
        place = ui.backups(made_up_net())
        groups = [p["title"] for p in place["parts"] if p["kind"] == "group"]
        self.assertEqual(groups[0], "Network backup")
        # every machine in one list with its ⓘ once (the UX review of 8 Dec 2026): Open… beside it, and
        # Restore… (the owner, 22 Dec 2026: "give Restore its own button"; it was behind ⋮)
        self.assertEqual(groups, ["Network backup", "Machines", "Backup servers"])
        rows = next(p for p in place["parts"] if p.get("title") == "Machines")["rows"]
        quince = next(r for r in rows if r["title"] == "quince")
        self.assertEqual([(b["label"], b["do"]) for b in quince["buttons"]], [("Open…", "backup-open:quince"), ("Restore…", "snapshots:quince")])
        # in its ⋮ Back up now (29 Dec 2026: three buttons a machine are too many), then where else it could back up to
        # (backlog 114): each with its question, or from five on one entry that opens their list (710)
        now, *more = quince["menu"]
        self.assertEqual((now["label"], now["do"], now["ask"]), ("Back up now", "backup-now:quince", None))
        self.assertEqual([(e["label"], e["do"], e["ask"]) for e in more], [("Back up to…", "/backups/quince/to", None)])
        each = [r["buttons"][0] for r in ui.backup_to_place(made_up_net(), "quince")["parts"][0]["rows"]]
        self.assertTrue(len(each) > 4 and all(b["do"].startswith("backup-to:") and b["do"].endswith(":quince") and b["ask"] for b in each), each)
        self.assertEqual(sum(1 for p in place["parts"] if p.get("info")), 3)
        # where they are kept is a list of its own: whose backups, the space left, and the way to the offsite copy
        kept = next(p for p in place["parts"] if p.get("title") == "Backup servers")["rows"]
        self.assertEqual([r["title"] for r in kept], ["papaya", "Offsite copy of papaya", "lychee", "Offsite copy of lychee"])
        self.assertEqual(kept[0]["sub"], "Backups of lychee, kumquat\n590.0 GiB free")
        self.assertEqual([(b["label"], b["do"]) for r in kept for b in r["buttons"]], [
            ("Prune now", "prune:papaya"), ("Change…", "/hosts/papaya?tab=settings&section=mod:backup-server"),
            ("Prune now", "prune:lychee"), ("Set up…", "/hosts/lychee?tab=settings&section=mod:backup-server")])
        page = [r["title"] for r in ui.for_side(place["parts"], "page")[0]["rows"]]
        self.assertEqual(page, ["Network backup", "Backup to file", "Restore network"])

    def test_recovery_as_kiwi_server(self):
        place = ui.recovery(made_up_recovery(), now=121)
        ready, cases, ways = [p for p in place["parts"] if p["kind"] == "group"]
        self.assertEqual([p["title"] for p in (ready, cases, ways)], ["Readiness", "Scenarios", "Ways in"])
        self.assertEqual([(r["title"], r["sub"]) for r in ways["rows"]][0], ("Recovery key", "The network data and every network backup"))
        self.assertEqual([b["do"] for b in ready["rows"][1]["buttons"]], ["recovery-try"])
        self.assertTrue(ready["desc"].startswith("1 gap, with what to do"))
        self.assertIn("checked 2 min ago", ready["desc"])
        self.assertEqual([r["icon"][:2] for r in ready["rows"]], [["dialog-warning-symbolic", "warn"],
                                                                  ["dialog-question-symbolic", "dim"], ["emblem-ok-symbolic", "ok"]])
        self.assertEqual((ready["rows"][2]["sub"], ready["rows"][2]["info"]), ("5 hours ago, to lychee", ""))     # (a ready check says no fix)
        self.assertEqual([r["title"] for r in cases["rows"]], ["Network data lost", "Machine lost", "Controller lost"])
        inside = cases["rows"][1]["expand"]
        self.assertEqual((inside[0]["title"], inside[0]["sub"], inside[0]["property"]), ("Automatic", "The other machines keep running", True))
        self.assertEqual([b["do"] for r in inside[1:] for b in r["buttons"]],
                         ["rebuild:quince", "move-gone:quince", "run:unlock:quince", "snapshots:quince"])
        # Restore network: a button in Kiwi Server; the page says where it is done
        app = ui.for_side(place["parts"], "app")[1]["rows"][0]["expand"]
        page = ui.for_side(place["parts"], "page")[1]["rows"][0]["expand"]
        self.assertEqual([b["label"] for b in app[1]["buttons"]], ["Restore network…"])
        self.assertFalse(page[1].get("buttons"))
        self.assertIn("Kiwi Server", page[1]["sub"])
        self.assertEqual(ui.recovery(None, "it broke")["parts"][0]["kind"], "status")

    def test_nbde_as_kiwi_server(self):
        """Disk unlock in the owner's words (docs/design/unlock.md, his part 9 of 25 Dec 2026)."""
        place = ui.nbde(*made_up_nbde())
        top, each, servers = [p for p in place["parts"] if p["kind"] == "group"]
        self.assertEqual([r["title"] for r in top["rows"]], ["After a restart", "Pause automatic unlock"])
        self.assertEqual(top["rows"][0]["sub"], "Tang unlocks 3, Boot SSH 1. quince waits for you.")
        self.assertIsNone(top["rows"][0].get("icon"))                 # On demand is his choice: no warning
        self.assertEqual((top["rows"][1]["switch"]["on"], top["rows"][1]["switch"]["do"]), (False, "unlock-pause:on"))
        rows = {r["title"]: r for r in each["rows"]}
        self.assertEqual([(r["title"], r["pills"][0][0], r["sub"]) for r in each["rows"]], [
            ("papaya", "Tang", "via lychee or lime"), ("lychee", "Tang", "via lime and medlar"),
            ("quince", "Tang", "On demand · via lychee or lime"), ("lime", "Tang", "via lychee"), ("medlar", "Boot SSH", "via papaya")])
        for r in each["rows"]:
            self.assertLessEqual(len(r["sub"]), 50, r["sub"])
        self.assertIn("Nothing to unlock: sorbet (runs in RAM). papaya sets sorbet up again.", [p.get("text") for p in place["parts"]])
        note = next(p for p in place["parts"] if p.get("text", "").startswith("Nothing to unlock"))
        self.assertFalse(note.get("warn"))                              # papaya, the control node, sets it up again
        # a master in RAM that nothing sets up again: said and a warning (dropped by 4adfe3b5, back since the review)
        from kiwiserver import unlock
        ram, _said = made_up_nbde()
        ram = [dict(r, refill="") if r["name"] == "sorbet" else r for r in ram]
        alone = ui.nbde(ram, unlock.summary(ram))
        note = next(p for p in alone["parts"] if p.get("text", "").startswith("Nothing to unlock"))
        self.assertEqual((note["text"], note.get("warn")), ("Nothing to unlock: sorbet (runs in RAM). Nothing sets sorbet up again.", True))
        self.assertEqual(alone["parts"][0]["rows"][0]["icon"][1], "warn")          # After a restart
        self.assertIn('<span class="warn-t"><svg', str(uihtml.draw([note], SheetCtx())))        # (the page; the app: its warning class)
        self.assertEqual([b["do"] for b in rows["quince"]["buttons"]], ["run:unlock:quince"])   # (On demand: its button at hand)
        # a Tang server switched off: the machine names that one, not every Tang server it has ("lime and medlar is off")
        with mock.patch.dict(os.environ, {"KIWI_PREVIEW_TANG_OFF": "1"}):
            off = ui.nbde(*made_up_nbde())
        each_off = {r["title"]: r for p in off["parts"] if p.get("title") == "Machines" for r in p["rows"]}
        self.assertEqual(each_off["lychee"]["sub"], "lime off: waits for Unlock disk")
        tang_off = {r["title"]: r for p in off["parts"] if p.get("title") == "Tang servers" for r in p["rows"]}
        self.assertEqual((tang_off["lime"]["sub"], tang_off["lime"]["switch"]["on"]), ("Off: lychee waits for you", False))
        ways = {n: [x["title"] for x in r["expand"]] for n, r in rows.items()}
        self.assertEqual(ways["quince"], ["At boot", "Tang", "Boot SSH", "Self-unlock", "LUKS password"])
        inside = {n: {x["title"]: x for x in r["expand"]} for n, r in rows.items()}
        at_boot = inside["quince"]["At boot"]
        self.assertEqual((at_boot["choice"]["value"], at_boot["sub"]), ("on-demand", "Waits until you press Unlock disk"))
        self.assertEqual(at_boot["choice"]["do"] % "planned", "at-boot:planned:quince")
        self.assertEqual([lab for _v, lab in at_boot["choice"]["options"]], ["Automatic", "Planned restarts", "On demand"])
        self.assertEqual(inside["quince"]["Tang"]["sub"], "lychee or lime, 1 needed")
        self.assertEqual(inside["lychee"]["Boot SSH"]["sub"], "Not used: both Tang servers are required")
        self.assertEqual(inside["papaya"]["Boot SSH"]["sub"], "If Tang is silent: LUKS password by Unlock disk")
        self.assertEqual((inside["quince"]["Self-unlock"]["value"], inside["quince"]["Self-unlock"]["sub"]), ("Off", "By TPM: once, or for updates"))
        self.assertEqual(inside["medlar"]["Boot SSH"]["sub"], "papaya sends its LUKS password at boot")
        # no Tang server yet: its Tang row is where one is picked (unlockset.py; the owner, 25 Dec 2026: "where do I set it?")
        self.assertEqual(inside["medlar"]["Tang"]["sub"], "None: pick a Tang server")
        self.assertEqual([x["title"] for x in inside["medlar"]["Tang"]["expand"]], ["lychee", "lime", "medlar"])
        self.assertEqual(inside["quince"]["LUKS password"]["sub"], "Always works at its screen")
        # one row per machine that runs a Tang server, with its switch: the main one
        self.assertEqual([(r["title"], r["sub"], r["switch"]["do"]) for r in servers["rows"]],
                         [("lychee", "Unlocks papaya and quince", "ring:off:lychee-tang"),
                          ("lime", "Unlocks lychee, papaya and quince", "ring:off:lime-tang"),
                          ("medlar", "Unlocks lychee", "ring:off:medlar-tang")])
        self.assertEqual(servers["rows"][1]["switch"]["ask"][:2], ["Turn off Tang on lime?",
                                                                   "Lychee then waits for Unlock disk after a restart. The machines go on running."])
        self.assertEqual(place["parts"][-1]["links"], [("Rotate keys", "lost")])
        self.assertEqual(ui.nbde([], None)["parts"][0]["kind"], "status")
        # a machine that waits now: on top with Unlock disk, its chip says so
        waits = ui.nbde(*made_up_nbde(), "", {"quince": 1766636000})
        first = waits["parts"][0]["rows"][0]
        self.assertEqual((first["title"], [b["do"] for b in first["buttons"]]), ("quince waits for unlock", ["run:unlock:quince"]))
        self.assertRegex(first["sub"], r"^Restarted (yesterday |\d+ \w+ )?\d\d:\d\d\. On demand\.$")     # (gone by: never "tomorrow")
        quince = next(r for p in waits["parts"] if p.get("title") == "Machines" for r in p["rows"] if r["title"] == "quince")
        self.assertEqual(quince["pills"], [("Tang", "acc"), ("Waiting for unlock", "warn")])
        several = ui.nbde(*made_up_nbde(), "", ["quince", "lychee"])["parts"][0]["rows"][0]
        self.assertEqual((several["title"], several["buttons"][0]["do"]), ("2 machines wait for unlock", "unlock-all:lychee,quince"))
        # a planned restart's line, and the pause
        rows, said = made_up_nbde()
        quince = dict(next(r for r in rows if r["name"] == "quince"), at_boot="planned", acts="planned")
        from kiwiserver import unlock
        self.assertEqual(unlock.by(quince), ("Tang", "Planned restarts · via lychee or lime"))
        paused = [dict(r, paused=True, acts="planned" if r["at_boot"] == "automatic" else r["at_boot"]) for r in rows]
        for r in paused:
            r["chip"], r["line"] = unlock.by(r)             # (as unlock.picture and madeup.nbde give them)
        paused = ui.nbde(paused, said)["parts"]
        self.assertEqual((paused[0]["rows"][-1]["switch"]["on"], paused[0]["rows"][-1]["switch"]["do"], paused[0]["rows"][-1]["sub"]),
                         (True, "unlock-pause:off", "Planned restarts only"))
        self.assertEqual({r["pills"][0][0] for p in paused if p.get("title") == "Machines" for r in p["rows"]}, {"Tang", "Boot SSH"})
        lines = {r["title"]: r["sub"] for p in paused if p.get("title") == "Machines" for r in p["rows"]}
        self.assertEqual((lines["papaya"], lines["medlar"], lines["quince"]),          # (what acts while paused, not what is set)
                         ("Planned restarts · via lychee or lime", "Planned restarts · via papaya", "On demand · via lychee or lime"))
        self.assertLessEqual(max(len(x) for x in lines.values()), 50, lines)
        # the same words for the same thing in the three places: the pause's row, a machine's line, its At boot
        auto = [r["name"] for r in rows if r["at_boot"] == "automatic" and r["chip"] == "Tang"]
        self.assertTrue(auto and all(lines[n].startswith("Planned restarts · ") for n in auto), lines)
        self.assertEqual(ui.at_boot_row({"name": "papaya", "at_boot": "automatic", "paused": True})["sub"], "Paused: after planned restarts")

    def test_a_waiting_machines_page_says_it_once(self):
        """Its banner with Unlock disk says it waits, not a Problems row beside it; yellow, as on Overview and in Machines."""
        said = {"host": "quince", "ok": False, "state": "down", "locked": True,
                "problems": [{"level": "bad", "text": "waiting for unlock: its boot system asks its Tang servers", "key": "locked"}]}
        m = ui.machine("quince", {"name": "quince", "role": "node"}, said, last_seen=1)
        parts = ui.machine_overview(m)
        self.assertEqual((parts[0]["kind"], parts[0]["level"], parts[0]["button"]["label"]), ("banner", "warn", "Unlock disk"))
        self.assertNotIn("Problems", [p.get("title") for p in parts])
        other = dict(said, problems=said["problems"] + [{"level": "bad", "text": "disk nearly full", "key": "disk-full"}])
        rows = [r for p in ui.machine_overview(ui.machine("quince", {"name": "quince", "role": "node"}, other, last_seen=1))
                if p.get("title") == "Problems" for r in p["rows"]]
        self.assertEqual(len(rows), 1, rows)                # (another problem stays)
        net = made_up_net()
        net["machines"] = [m if x["name"] == "quince" else x for x in net["machines"]]
        hero = ui.machine_place(net, "quince")["hero"]
        self.assertEqual((hero["dot"], hero["pill"]), ("warn", ("Waiting for unlock", "warn")))

    def test_no_tpm_is_a_line_without_a_period(self):
        from kiwiserver import selfunlock, unlock
        got = ui.self_unlock_rows({"name": "quince", "way": "tang", "self_unlock": {"can": False, "why": selfunlock.WHY_NOT["tpm"]}})
        self.assertEqual((got[0]["title"], got[0]["sub"]), (unlock.SELF, "It has no TPM 2.0"))

    def test_waiting_machines_on_the_overview(self):
        net = made_up_net()
        quince = next(m for m in net["machines"] if m["name"] == "quince")
        quince.update(locked=True, at_boot="on-demand", last_seen=0)
        got = ui.waiting_part(net)
        self.assertEqual([(r["title"], r["sub"], [b["do"] for b in r["buttons"]]) for r in got[0]["rows"]],
                         [("quince", "On demand.", ["run:unlock:quince"])])
        # with its last report: about when it went down, the same line as on Disk unlock (docs/design/unlock.md)
        now = time.mktime((2026, 12, 25, 9, 0, 0, 0, 0, -1))
        for t, said in ((now - 3600, "Restarted %s. On demand." % util.at(now - 3600)),
                        (now - 86400, "Restarted yesterday %s. On demand." % util.at(now - 86400))):
            self.assertEqual(ui.waiting_line(dict(quince, last_seen=t), now=now), said)
        self.assertEqual(ui.nbde(*made_up_nbde(), "", {"quince": now - 3600})["parts"][0]["rows"][0]["sub"],
                         ui.waiting_line({"at_boot": "on-demand"}, now - 3600))
        problems = [r["title"] for p in ui.home(net)["parts"] if p.get("key") == "problems" for r in p["rows"]]
        self.assertNotIn("quince", problems)                    # (listed once, with its button)
        self.assertEqual(ui.machine_banner(quince)["title"], "Waiting for unlock")
        self.assertEqual(ui.machine_banner(dict(quince, last_seen=now - 3600), now=now)["title"],
                         "Waiting for unlock · restarted %s" % util.at(now - 3600))

    def test_the_page_hands_on_what_a_machine_reads_of_its_listing(self):
        # the app hands ui.machine all of `list`'s fields, the page only those of web.LISTED: one missing there and the page
        # said "At boot: Automatic" for a machine set to On demand (25 Dec 2026)
        import inspect
        from test_kiwiserver import web_module
        web = web_module()
        read = {a or b for a, b in re.findall(r'listed\.get\("(\w+)"\)|listed\["(\w+)"\]', inspect.getsource(ui.machine))}
        self.assertIn("at_boot", read)
        # (the page sets these itself; the System fold's settings it takes from the listing as it is: page_net)
        fold = {"target", "disk", "updates", "timezone", "updates_why", "updates_overlap", "vpn_open"}
        self.assertEqual(read - set(web.LISTED) - {"errors", "netboot", "places"} - fold, set())
        self.assertIn('for k in ("target", "disk", "updates", "timezone", "updates_why", "updates_overlap", "vpn_open")})', inspect.getsource(web))

    def test_devices_as_tables(self):
        net = made_up_devices(made_up_net())
        place = ui.devices(net)
        tables = [p for p in place["parts"] if p["kind"] == "table"]
        self.assertEqual([t["title"] for t in tables], ["On your VPN", "Desktops"])
        ca = [r for p in ui.for_side(place["parts"], "page") if p["kind"] == "group" for r in p["rows"] if r["title"] == "CA certificate"]
        self.assertEqual([b["do"] for b in ca[0]["buttons"]], ["/api/client/ca?download=1"])     # the page's: a file to import
        devs, desks = tables
        rows = {r["name"]: r for g in devs["groups"] for r in g["rows"]}
        self.assertEqual(sorted(rows), ["annas-phone", "laptop", "tablet"])
        self.assertEqual(rows["laptop"]["cells"]["traffic"]["text"], "Split tunnel")
        self.assertEqual(rows["annas-phone"]["cells"]["group"]["text"], "family")
        self.assertEqual([e["label"] for e in rows["laptop"]["menu"]], ["Show QR code", "Person…", "Full tunnel…", "VPN groups…", "Remove…"])
        self.assertEqual(next(e["do"] for e in rows["laptop"]["menu"] if e["label"] == "VPN groups…"), "device-group:laptop")
        bare = ui.devices(dict(net, info=dict(net["info"], groups={})))           # (a network without VPN groups: none to move to)
        self.assertNotIn("VPN groups…", [e["label"] for t in bare["parts"] if t["kind"] == "table" for g in t["groups"]
                                        for r in g["rows"] for e in r["menu"]])
        self.assertEqual([c["label"] for c in devs["counts"]], ["3 devices", "2 family", "1 guests"])     # a count per group
        self.assertIsNone(devs["filter"])                       # (three devices: no filter)
        self.assertEqual([b["label"] for b in devs["buttons"]], ["Add device…"])
        drows = {r["name"]: r for g in desks["groups"] for r in g["rows"]}
        self.assertEqual(drows["annas-laptop"]["cells"]["state"]["text"], "Reporting")
        self.assertEqual(drows["annas-laptop"]["cells"]["disk"]["text"], "encrypted, network unlock")
        self.assertEqual(drows["pentest-stick"]["cells"]["box"]["text"], "annas-laptop")
        self.assertEqual(drows["office-pc"]["sub"], "managed desktop")
        self.assertNotIn("Update OS", [e["label"] for e in drows["office-pc"]["menu"]])     # (no agent: takes no orders)
        self.assertEqual([b["label"] for b in desks["buttons"]], ["Add desktop…"])
        # a filter: the devices of one group; none matches; the secret store closed
        one = ui.devices(net, "group:guests")
        self.assertEqual([r["name"] for t in one["parts"] if t["kind"] == "table" for g in t["groups"] for r in g["rows"]][:1], ["tablet"])
        self.assertTrue(next(c for c in one["parts"][1]["counts"] if c["label"] == "1 guests")["on"])
        self.assertEqual(ui.devices(net, "nothing-like-it")["parts"][1]["empty"], "No device matches.")
        self.assertIn("secret store is closed", ui.devices(dict(net, locked=True))["parts"][1]["empty"])
        # without a master (backlog 728): nobody is sent onto a VPN there is not
        none = dict(net, devices=[])
        self.assertIn("puts a phone or a PC on the VPN", ui.devices(none)["parts"][1]["empty"])
        alone = ui.devices(dict(none, info=dict(net["info"], hosts=[h for h in net["info"]["hosts"] if h.get("role") != "master"])))
        self.assertEqual(alone["parts"][1]["empty"], "No VPN without a master. Add device… makes a phone a controller.")
        self.assertNotIn("only the VPN", str(alone))
        # Connect this controller: Kiwi Server's; the page's messages: its own
        self.assertIn("This controller", [p.get("title") for p in ui.for_side(place["parts"], "app")])
        self.assertNotIn("This controller", [p.get("title") for p in ui.for_side(place["parts"], "page")])

    def test_help_has_both_sides(self):
        place = ui.help_place("2.999.0")
        self.assertEqual([p["title"] for p in place["parts"]], ["Read", "How to", "Build tools", "Glossary", "About"])
        self.assertTrue(all(r["go"].startswith("https://") for r in place["parts"][0]["rows"]))
        page = ui.for_side(place["parts"], "page")
        self.assertIn("Login after restart", [r["title"] for r in page[1]["rows"]])
        self.assertNotIn("Login after restart", [r["title"] for r in ui.for_side(place["parts"], "app")[1]["rows"]])
        self.assertEqual([r["title"] for r in page[4]["rows"]], ["Version"])
        self.assertNotIn("unlock: {", str(place))           # (no configuration to type: the owner, 7 Dec 2026)

    def test_audit_log_as_kiwi_server(self):
        place = ui.audit_log(made_up_log())
        self.assertEqual([(i["label"], i["on"]) for i in place["parts"][0]["items"]][:2], [("All", True), ("Changes", False)])
        days = [p for p in place["parts"] if p["kind"] == "group" and p["title"]]
        rows = [r for p in days for r in p["rows"]]
        self.assertTrue(rows and rows[0]["title"].endswith("quince"))
        self.assertEqual(rows[0]["go"], "/jobs/j1")
        self.assertIn("bad", [k for _w, k in rows[0]["pills"]])
        self.assertEqual(ui.audit_log([])["parts"][-2]["kind"], "status")
        self.assertNotIn("Close store", str(ui.for_side(ui.audit_log([], host="quince")["parts"], "page")))

    def test_module_sources_as_kiwi_server(self):
        place = ui.module_sources(SOURCES, checked=True, said="Added community.\nThe machines that use its modules take it.")
        said, sources, form_ = place["parts"][:3]
        self.assertEqual(said["rows"][0]["title"], "Added community.")
        rows = {r["title"]: r for r in sources["rows"]}
        self.assertEqual(rows["community"]["pills"], [("v0.2.0 is out", "warn")])
        self.assertEqual([(b["label"], b["style"]) for b in rows["community"]["buttons"]], [("Update to v0.2.0", "suggested")])
        self.assertEqual([e["label"] for e in rows["community"]["menu"]], ["Repository", "Remove…"])
        self.assertFalse(rows["mine"]["buttons"])               # (a folder: nothing to update from)
        self.assertEqual([b["label"] for b in sources["buttons"]], ["Check for updates"])
        self.assertEqual((form_["kind"], [f["name"] for f in form_["fields"]]), ("form", ["url", "name", "ref"]))
        self.assertEqual(ui.module_sources([])["parts"][0]["rows"][0]["title"], "None yet: only the built-in modules.")
        self.assertEqual(ui.module_sources(None, error="no")["parts"][-1]["kind"], "status")

    def test_settings_as_kiwi_server(self):
        """Kiwi Server's sections: the machine (Machine with its next install folded, Role right after it, LAN, …,
        Advanced), then its apps (Add or remove…, a section per app it runs); one set here shows where it is set."""
        pages = made_up_settings("quince")["parts"][0]
        keys = [it.get("heading") or it["key"] for it in pages["items"] if not it.get("off")]
        self.assertEqual(keys[:3], ["This machine", "base:Machine", "role"])
        self.assertEqual(keys[keys.index("Apps"):], ["Apps", "parts", "mod:cloud", "mod:vault"])
        self.assertIn("base:Advanced", keys)
        self.assertTrue(next(it for it in pages["items"] if it.get("key") == "mod:games")["off"])     # (the page shows it when ticked)
        machine = next(it for it in pages["items"] if it.get("key") == "base:Machine")["parts"][0]["rows"]
        fold = next(r for r in machine if r.get("expand"))
        self.assertEqual(fold["title"], "Next install")
        self.assertIn("target", [x["field"]["name"] for x in fold["expand"]])
        cloud = next(it for it in pages["items"] if it.get("key") == "mod:cloud")
        self.assertEqual([p.get("key") for p in cloud["parts"]], [None, "open:cloud"])          # its settings, then Exposure
        more = next(r for r in cloud["parts"][0]["rows"] if r.get("expand"))
        self.assertEqual((more["title"], more["expand"][0]["field"]["value"]), ("More", "nextcloud:30"))
        # a choice on a machine starts with what every machine has (Kiwi Server's ComboRow)
        dhcp = next(r for it in pages["items"] for p in it.get("parts") or [] for r in p.get("rows") or []
                    if (r.get("field") or {}).get("name") == "network.dhcp")
        self.assertEqual((dhcp["field"]["kind"], dhcp["field"]["value"], dhcp["field"]["options"][0]["label"]),
                         ("choice", "no", "Every machine: on"))
        self.assertEqual([(b["label"], b["style"]) for b in pages["buttons"]], [("Save", "suggested"), ("Save and apply", "")])
        # only what it sets itself: the rest hidden, and the sections left empty
        only = made_up_settings("quince", only=True)["parts"][0]
        self.assertEqual([it.get("heading") or it["key"] for it in only["items"]],
                         ["This machine", "base:Machine", "role", "base:LAN", "Apps", "mod:cloud"])
        # what was typed wrong: its section is the one shown
        self.assertEqual(made_up_settings("quince", wrong={"network.dhcp": "yes or no"})["parts"][0]["at"], "base:LAN")
        # for every machine: Notifications with its test and the status page; Documents for audits
        every_ = made_up_settings(None, extras={"status": "/status"})["parts"][0]
        notify = next(it for it in every_["items"] if it.get("key") == "base:Notifications")["parts"][0]["rows"]
        self.assertEqual([r["go"] for r in notify if r.get("button_row")], ["tell-test", "/status"])
        self.assertEqual(every_["items"][-1]["key"], "base:Documents")
        self.assertIsNone(every_["only"])
        self.assertEqual(ui.settings_saved("quince", "1", True)[0]["rows"][0]["buttons"][0]["do"], "apply:quince")
        self.assertEqual(ui.settings_saved("quince", "", True), [])         # (Apply only when something waits)

    def test_the_page_draws_settings_as_one_form(self):
        class Ctx:
            tok = "<!--tok-->"
            open_details = False

            @staticmethod
            def act(do, label=""):
                return {"post": "/hosts/quince/settings"} if do.startswith("settings-") else {"href": do} if do.startswith("/") \
                    else {"post": "/run", "fields": {"action": do}}

            @staticmethod
            def slot(name, part):
                return "<!--%s-->" % name
        html = str(uihtml.draw(made_up_settings("quince")["parts"], Ctx()))
        # (no form in the form: a button that posts elsewhere names its own form, after the settings' one)
        self.assertEqual((html.count("<form") - html.count('<form id="xf'), html.count('class="adw-settings"')), (1, 1))
        self.assertLess(html.index("</form>"), html.index('<form id="xf'))
        self.assertLess(html.index('value="" data-blue="save">Save</button>'),
                        html.index('value="apply" data-blue="apply">Save and apply</button>'))  # Enter = Save
        self.assertLess(html.index('type="reset" disabled>Discard</button>'), html.index('data-blue="save">Save</button>'))
        self.assertIn('name="f:network.dhcp"', html)
        self.assertIn('<input type="hidden" name="shown:node.modules" value="1">', html)
        self.assertIn('data-sec="mod:games" hidden', html)
        everyone = str(uihtml.draw(made_up_settings(None, extras={"status": "/status"})["parts"], Ctx()))
        self.assertIn('<button form="xf0" class="adw-row button-row">', everyone)            # the test message, posted by its own form
        self.assertEqual(everyone.count("<form") - everyone.count('<form id="xf'), 1)

    def test_the_page_sends_back_nothing_it_did_not_change(self):
        """Every field of the page's Settings, sent back as drawn, is no change (form.changes): a switch that is off
        because nothing sets it, a choice with nothing set and nothing built in, an app's hidden settings."""
        import copy

        class Ctx:
            tok, open_details = "", False

            @staticmethod
            def act(do, label=""):
                return {"post": "/s"} if do.startswith("settings-") else {"href": "/x"}

            @staticmethod
            def slot(name, part):
                return ""
        fleet = copy.deepcopy(FLEET)            # (a Tang server in the network, one bound here: the Clevis binding's switches)
        fleet["hosts"]["lime"] = {"role": "node", "node": {"modules": ["tang"]}}
        fleet["hosts"]["quince"]["unlock"] = {"rings": ["infra"]}
        for host in (None, "quince"):
            found = form.groups(SCHEMA, ["ucore", "debian"], copy.deepcopy(fleet), host)
            page = str(uihtml.draw(ui.settings(found, host)["parts"], Ctx()))
            sent = sent_by(page)
            typed = {f["name"]: (sent.get("f:" + f["name"], []) if f["type"] == "modules" else
                                 " ".join(sent.get("f:" + f["name"], [])) if "multi:" + f["name"] in sent else sent["f:" + f["name"]][-1])
                     for g in found for f in g["fields"] if not f["secret"] and ("f:" + f["name"] in sent or "multi:" + f["name"] in sent
                                                                                 or f["type"] == "modules")}
            self.assertGreater(len(typed), 20)
            self.assertEqual(form.changes(found, typed), ({}, {}), host)
            self.assertIn('name="multi:unlock.rings"', page)          # (the network's Tang servers in sight, a switch each)
        self.assertIn('name="f:unlock.rings" value="infra" checked', page)

    def test_access_rules_as_kiwi_server(self):
        """Access rules: each group with what it reaches now, opening (more than two) to a switch per machine and service;
        the onion services; a new group; one form and one Save. Sent back as drawn, nothing changes (the same commands
        as the control node's: access.change_argv), and the onion services stay as they are."""
        from kiwiserver import access as accessmod
        rules, hidden = made_up_access()
        place = ui.access(rules, hidden, loose=["lone-phone"])
        sheet = next(p for p in place["parts"] if p["kind"] == "sheet")
        self.assertEqual([b["label"] for b in sheet["buttons"]], ["Save"])
        groups = [p for p in sheet["parts"] if (p.get("key") or "").startswith("who:")]
        self.assertEqual([g["title"] for g in groups], [w["name"] for w in rules["who"]])
        self.assertTrue(all(g["fold"] for g in groups))         # (more than two: each stands as its name and what it reaches)
        family = groups[0]
        self.assertIn("Now: every app.", family["desc"])
        machine = next(r for r in family["rows"] if r.get("expand"))
        self.assertEqual(machine["expand"][0]["field"]["name"], "m.family.%s" % machine["title"])
        self.assertEqual(machine["sub"], "its services, with Every app")
        self.assertIn("Onion services", [p["title"] for p in sheet["parts"]])
        self.assertEqual(sheet["parts"][-1]["title"], "New group")
        self.assertEqual(place["parts"][-1]["text"], "Devices in no group that reach everything on the VPN: lone-phone.")
        page = str(uihtml.draw(place["parts"], SheetCtx()))
        self.assertEqual(page.count('<form class="adw-sheet'), 1)
        self.assertNotIn("<form", page.split('<form class="adw-sheet')[1].split("</form>")[0])      # (no form in the form)
        sent = {k: v[-1] for k, v in sent_by(page.split('<form class="adw-sheet')[1]).items()}
        self.assertEqual(sent.get("tor"), "1")
        self.assertEqual(accessmod.change_argv(rules, ui.access_changes(rules, sent)), [])
        wanted, anyway = ui.onion_wanted(rules["machines"], sent)
        self.assertEqual({k: v for k, v in wanted.items() if v is not None}, {k: v["clients"] for k, v in hidden.items()})
        self.assertEqual(anyway, set())
        # one switch more: one command, as `kiwi-server access` takes it
        sent["peers.guests"] = "yes"
        self.assertEqual(accessmod.change_argv(rules, ui.access_changes(rules, sent)), [("guests", ["guests", "--add", "--peers", "yes"])])
        self.assertEqual(accessmod.change_argv(rules, {}, "kids", "", "apps"), [("kids", ["kids", "--new", "apps", "--peers", "yes"])])
        # not read: said, and no form
        self.assertNotIn("sheet", [p["kind"] for p in ui.access(None, error="the store is closed")["parts"]])

    def test_linked_networks_as_kiwi_server(self):
        """Linked networks: how to link one, then each with its settings in one form; with none, a status page that says
        what to do and its button (the UX review's finding 15)."""
        partners = made_up_partners()
        place = ui.linked_networks(partners, {"kiwi2": {"offered": False, "why": "its CA could sign any name", "mark": ""}})
        sheet = next(p for p in place["parts"] if p["kind"] == "sheet")
        kiwi2 = sheet["parts"][0]
        self.assertEqual([r["title"] for r in kiwi2["rows"]], ["Shared here", "Allowed IPs", "Exit through kiwi2", "VPN groups only",
                                                               "Allow as exit", "CA certificate"])
        self.assertEqual(kiwi2["rows"][-1]["buttons"], [])        # not offered: said why, no button
        page = str(uihtml.draw(place["parts"], SheetCtx()))
        sent = {k: v[-1] for k, v in sent_by(page.split('<form class="adw-sheet')[1]).items()}
        self.assertEqual(ui.federation_changes(partners, sent),
                         {"kiwi2": {"share": partners["kiwi2"]["share"], "from": ["10.10.3.0/24"], "exit": ["family"], "internet": False}})
        empty = ui.linked_networks({})
        status = empty["parts"][0]
        self.assertEqual((status["kind"], status["title"], status["buttons"][0]["label"]), ("status", "No linked networks", "Link a network…"))
        self.assertNotIn("sheet", [p["kind"] for p in empty["parts"]])
        self.assertIn('<textarea name="card"', str(uihtml.draw(empty["parts"], SheetCtx())))     # the page takes their link file pasted

    def test_a_machine_shows_its_disks(self):
        """docs/design/disks.md step 2: a machine's Overview lists each disk it reported (facts.disks_of), its model, size,
        connection and what it is; USB sticks are left out."""
        drives = [{"name": "nvme0n1", "size": 250059350016, "model": "Samsung SSD 980 250GB", "tran": "nvme", "is": "system",
                   "mounts": ["/sysroot"]},
                  {"name": "sda", "size": 2000398934016, "model": "ST2000DM008", "tran": "sata", "is": "data", "mounts": ["/var/mnt/data"]},
                  {"name": "sdb", "size": 4000787030016, "model": "", "tran": "sata", "is": "empty", "mounts": []},
                  {"name": "sdc", "size": 32017047552, "model": "SanDisk Ultra", "tran": "usb", "is": "usb", "mounts": []}]
        drives[1]["holds"] = [{"name": "sda1", "type": "part", "fstype": "crypto_LUKS"}]
        # how full (backlog 636): /sysroot and /var are one filesystem, counted once; sizes come in KiB
        filesystems = [{"mount": "/sysroot", "size": 200 << 20, "used": 50 << 20}, {"mount": "/var", "size": 200 << 20, "used": 50 << 20},
                       {"mount": "/var/mnt/data", "size": 1000 << 20, "used": 960 << 20}]
        g = ui.disks_group(drives, "", filesystems)
        self.assertEqual([(r["title"], r["sub"], [p[0] for p in r["pills"]], r.get("bar")) for r in g["rows"]],
                         [("System disk", "54 GB of 215 GB used\nSamsung SSD 980 250GB · 250 GB · NVMe", [], (.25, "ok")),
                          ("Data disk", "1.0 TB of 1.1 TB used\nST2000DM008 · 2.0 TB · SATA · encrypted", [], (.96, "bad")),
                          ("Not used", "sdb · 4.0 TB · SATA", ["no filesystem"], None)])
        self.assertEqual(g["rows"][1]["info"], "Mounted at /var/mnt/data. Device sda.")
        page = str(uihtml.draw([g], SheetCtx()))
        self.assertIn('<span class="ks-meter wide" title="96 %"><span class="bad" style="width:96%">', page)
        self.assertEqual([r.get("bar") for r in ui.disks_group(drives)["rows"]], [None] * 3)       # (it did not say)
        self.assertEqual(ui.disks_group([])["rows"][0]["title"], "No disk reported yet")

    def test_compliance_says_per_rule_how_much_holds_and_what_is_open_first(self):
        """Compliance (conformity.py; the owner, 12 Dec 2026): per rule family how many measures hold, what is open before
        what is partly met, what holds below; facts, never a seal."""
        place = ui.conformity(madeup.compliance())
        tiles = place["parts"][0]["tiles"]
        self.assertEqual([t["label"] for t in tiles][:3], ["DSGVO", "GoBD", "NIS2"])
        self.assertTrue(all("/" in t["value"] for t in tiles))
        todo = next(p for p in place["parts"] if p.get("title") == "To do")
        states = [r["pills"][0][0] for r in todo["rows"]]
        self.assertEqual(states, sorted(states, key=lambda w: w != "open"))     # open first
        self.assertIn("Logins by person", [r["title"] for r in todo["rows"]])
        self.assertIn("DSGVO", next(r for r in todo["rows"] if r["title"] == "Disks encrypted")["info"])
        self.assertIn("not a certificate", place["parts"][-1]["text"])
        self.assertEqual(ui.conformity({"error": "no answer"})["parts"][0]["rows"][0]["title"], "no answer")

    def test_compliance_a_laws_number_shows_its_measures_alone(self):
        """The owner, 16 Dec 2026: "click the huge x/y buttons and then only show the affected by that compliance law"."""
        got = madeup.compliance()
        everything = ui.conformity(got)
        laws = {t["label"]: t for t in everything["parts"][0]["tiles"]}
        self.assertEqual(laws["NIS2"]["go"], "/compliance?rule=NIS2")
        place = ui.conformity(got, "NIS2")
        rows = [r for p in place["parts"] if p.get("rows") for r in p["rows"]]
        mine = [c for c in got["checks"] if any(f == "NIS2" for f, _w in c["rules"])]
        self.assertEqual(sorted(r["title"] for r in rows), sorted(c["title"] for c in mine))
        self.assertEqual(len(rows), got["score"]["NIS2"][1])                    # as many as its number says
        self.assertIn("§30", " ".join(r["sub"] if "sub" in r else str(r) for r in rows))        # and where it asks for them
        self.assertEqual([p["title"] for p in place["parts"] if p["kind"] == "group"], ["To do: NIS2", "In place: NIS2"])
        tiles = {t["label"]: t for t in place["parts"][0]["tiles"]}
        self.assertEqual([(t["label"], t["go"]) for t in tiles.values() if t["on"]], [("NIS2", "/compliance")])     # again: all
        self.assertEqual(ui.conformity(got, "nonsense"), everything)
        from kiwiserver import uihtml

        class Ctx:
            def act(self, do, label=""):
                return {"href": do} if do.startswith("/") else None
        self.assertIn('class="adw-tile card on" href="/compliance" title="Show all" aria-current="true"', uihtml.tiles(place["parts"][0], Ctx()))

    def test_public_accounts_while_the_networks_own_wait_for_their_machine(self):
        """The network's accounts are not installed yet: no New account… of theirs, the public ones as ever."""
        public = {"people": ui.account_people([{"name": ["olga"], "displayname": ["Olga"]}]), "invites": [], "waiting": [], "error": None}
        base = {"available": True, "waits": "kiwi", "people": [], "invites": [], "waiting": [], "jabber": None, "error": None}
        parts = ui.accounts(dict(base, public=public), 1000)["parts"]
        titles = [p.get("title") for p in parts]
        self.assertIn("Not installed yet", titles)
        self.assertIn("Public accounts", titles)
        self.assertNotIn("Accounts", titles)
        self.assertNotIn('"accounts:new"', json.dumps(parts))
        self.assertEqual([p.get("title") for p in ui.accounts(base, 1000)["parts"]], ["Not installed yet"])

    def test_accounts_as_kiwi_server(self):
        place = ui.accounts(made_up_accounts())
        titles = [p.get("title") for p in place["parts"]]
        # (docs/design/look.md, the owner 12 Dec 2026: who waits first, the accounts, the codes that work; forms are pages,
        # what is rare under ⋮, single sign-on folded)
        self.assertEqual([t for t in titles if t][:4], ["Waiting for you", "Accounts", "Invite codes", "XMPP invite codes"])
        self.assertTrue(titles[-1].startswith("Single sign-on"))
        self.assertNotIn("tiles", [p["kind"] for p in place["parts"]])
        self.assertNotIn("form", [p["kind"] for p in place["parts"]])
        accounts = next(p for p in place["parts"] if p.get("title") == "Accounts")
        self.assertEqual([(b["label"], b["do"], b["style"]) for b in accounts["buttons"]],
                         [("Invite code…", "accounts:invite", "flat"), ("New account…", "accounts:new", "flat")])   # (Accept is blue)
        self.assertIn("accounts:erase", [e["do"] for e in place["menu"]])
        self.assertEqual(ui.account_new_place()["parts"][0]["submit"]["label"], "Create account")    # (it said Save)
        self.assertEqual(ui.invite_place("xmpp")["title"], "New XMPP invite code")
        self.assertEqual(ui.account_erase_place()["back"]["to"], "/accounts")
        nobody = ui.accounts(dict(made_up_accounts(), waiting=[], jabber=None))
        self.assertNotIn("Waiting for you", [p.get("title") for p in nobody["parts"]])         # (no section for nobody)
        self.assertEqual(next(p for p in nobody["parts"] if p.get("title") == "Accounts")["buttons"][1]["style"], "suggested")
        anna = next(r for p in place["parts"] if p.get("title") == "Accounts" for r in p["rows"] if r["title"] == "anna")
        self.assertEqual([x["title"] for x in anna["expand"]], ["Admin", "Desktop login", "Tech", "Game page"])
        self.assertEqual(anna["expand"][0]["switch"]["do"], "account-group:admins:off:anna")
        self.assertEqual([e["label"] for e in anna["menu"]], ["Display name…", "Make operator…", "Make viewer…", "Take role away…", "Disable…", "Offboard…", "Erase everywhere…", "Delete…"])      # (destructive last)
        none = ui.accounts({"available": False})["parts"][0]
        self.assertEqual((none["kind"], none["buttons"][0]["do"]), ("status", "/machines"))
        shown = ui.accounts(made_up_accounts(shown={"title": "An invite code", "value": "kiwi-1", "text": "Give it", "note": "Once"}))
        self.assertEqual(shown["parts"][0]["where"], "page")
        # (a controller gets the code apart, shown once: the part is marked and the place says it on top)
        self.assertTrue(shown["parts"][0]["once"])
        self.assertEqual(shown["shown_once"], [{"title": "An invite code", "text": "Give it", "code": "kiwi-1", "note": "Once"}])
        self.assertNotIn("shown_once", ui.accounts(made_up_accounts()))

    def test_public_accounts_have_sections_of_their_own(self):
        """docs/design/two-accounts.md: the accounts for people from outside are shown apart, with no rights to give."""
        pub = {"people": ui.account_people(madeup.accounts("list", "--public")), "invites": madeup.accounts("invites", "--public"),
               "waiting": madeup.accounts("requests", "--public"), "id_host": "id.example.org", "error": None,
               "connectable": [{"host": "medlar", "module": "git", "label": "Forgejo", "connected": False}]}
        place = ui.accounts(made_up_accounts(public=pub))
        by = {p.get("title"): p for p in place["parts"] if p.get("title")}
        self.assertEqual(list(by)[:6], ["Waiting for you", "Accounts", "Invite codes", "XMPP invite codes", "Public accounts", "Public invite codes"])
        waits = {r["title"]: r for r in by["Waiting for you"]["rows"]}
        # (521 D: ONE button, Review, opens the request; Deny and Accept are only inside it)
        self.assertEqual((waits["hanna"].get("buttons", []), waits["hanna"]["opens"]), ([], "Review"))
        self.assertEqual([b["do"] for b in waits["hanna"]["expand"][-1]["buttons"]], ["signup-deny:public:5e6f", "signup-accept:public:5e6f"])
        self.assertEqual((waits["hanna"]["pills"], waits["emil"]["pills"]), ([("public", "dim")], []))
        ida = by["Public accounts"]["rows"][0]
        self.assertEqual((ida["title"], [b["do"] for b in ida["buttons"]], [e["do"] for e in ida["menu"]], ida.get("expand")),
                         ("ida", ["account-link:public:ida"], ["account-disable:public:ida", "account-delete:public:ida"], None))
        self.assertEqual([b["do"] for b in by["Public accounts"]["buttons"]], ["accounts:invite-public", "accounts:new-public"])
        fold = place["parts"][-1]
        self.assertIn("1 of 3", fold["title"])
        self.assertEqual([b["do"] for r in fold["parts"][0]["rows"] for b in r["buttons"]], ["sso:git:medlar", "sso-public:git:medlar"])
        self.assertIn("https://id.example.org/join", [e["do"] for e in place["menu"]])
        self.assertEqual(ui.account_new_place("public")["parts"][0]["do"], "account-new:public")
        self.assertEqual(ui.invite_place("public")["parts"][0]["do"], "invite-make:public")
        # (where they signed up is named when all of them did so at one page)
        only = ui.accounts(made_up_accounts(public=pub, waiting=[], jabber=None))["parts"][0]
        self.assertEqual([by["Waiting for you"]["desc"], only["desc"]], ["They signed up and wait for your answer.",
                                                                         "They signed up at id.example.org/join and wait for your answer."])
        # without the network's own accounts: only what is there
        alone = ui.accounts({"available": False, "public": dict(pub, waiting=[], error="no answer")})
        self.assertEqual([p.get("title") for p in alone["parts"]], [None, "Public accounts", "Public invite codes", "Single sign-on: 0 of 1 services"]
                         if alone["parts"][0].get("title") is None else ["", "Public accounts", "Public invite codes", "Single sign-on: 0 of 1 services"])
        self.assertEqual([e["label"] for e in alone["menu"]], ["Public sign-up page"])
        # a person called `public` is a person
        self.assertEqual([ui.account_kind(x) for x in ("public", "public:ida", "xmpp:1c2d", "ida")], [("", "public"), ("public", "ida"),
                                                                                                    ("xmpp", "1c2d"), ("", "ida")])

    def test_a_machines_services_and_backups_tabs_as_kiwi_server(self):
        """A machine's Services tab: its services to open, then its containers (⋮ Restart, Stop… or Start, Log); its
        Backups tab: its backups, then Warm standby (Move…, Switch over); the page moves by its own form."""
        net = made_up_net()
        m = next(x for x in net["machines"] if x["facts"].get("services"))
        services = ui.machine_place(made_up_tabs(net, m["name"]), m["name"], "services")["parts"]
        titles = [p.get("title") for p in services if p["kind"] == "group"]
        self.assertIn("Containers", titles)
        box = next(p for p in services if p.get("title") == "Containers")
        first = box["rows"][0]
        if first.get("menu"):
            self.assertEqual([e["label"] for e in first["menu"]][-1], "Log")
            self.assertTrue(first["menu"][0]["do"].startswith("container:restart:"))
        backups = ui.machine_place(made_up_tabs(net, m["name"]), m["name"], "backups")["parts"]
        self.assertEqual(backups[0]["title"], "Backups of %s" % m["name"])
        if m["ok"]:
            standby = next(p for p in backups if p.get("title") == "Warm standby")
            self.assertEqual(standby["rows"][0]["buttons"][0]["do"], "switch:cloud:%s" % m["name"])
            move = next(p for p in backups if p["kind"] == "form")
            self.assertEqual((move["where"], move["do"]), ("page", "move-plan:%s" % m["name"]))
        fresh = dict(m, new=True, sites={}, logins=[], facts={})
        self.assertEqual(ui.machine_services(fresh, net)[-1]["title"], "No services")

    def test_a_backup_server_tells_its_own_backups_from_those_it_stores(self):
        """The owner, 19 Dec 2026, on a backup server's Backups page: "whose backups are these?", Move app's two lists taken
        for backup targets, and no way from there to the offsite copy's address."""
        net = made_up_net()
        both = lambda n, side="page": ui.for_side(ui.machine_place(made_up_tabs(net, n), n, "backups")["parts"], side)   # noqa: E731
        for side in ("page", "app"):
            parts = both("papaya", side)
            self.assertEqual([p["title"] for p in parts if p.get("title")], ["Backups of papaya", "Stored on papaya", "Move app", "Warm standby"])
            self.assertTrue(next(p for p in parts if p.get("title") == "Move app")["desc"].startswith("To another machine"))
        stored = both("papaya")[1]["rows"]
        self.assertEqual([r["title"] for r in stored], ["lychee", "kumquat", "Free space", "Offsite copy"])
        self.assertEqual((stored[0]["sub"], stored[0]["go"]), ("2.1 GiB · 34 backups", "/hosts/lychee?tab=backups"))
        self.assertEqual(stored[-1]["sub"], "Nightly at 05:30 to dav.offsite.example")
        none = both("lychee")[1]["rows"][-1]
        self.assertEqual((none["sub"], none["buttons"][0]["label"], none["buttons"][0]["do"]),
                         ("None yet: it takes a WebDAV or SFTP account", "Set up…", "/hosts/lychee?tab=settings&section=mod:backup-server"))
        # one that stores nobody's: its own only, and nothing of a standby where none is kept ready
        self.assertEqual([p.get("title") for p in ui.machine_backups(next(m for m in net["machines"] if m["name"] == "quince"), net)
                          if p["kind"] == "group"], ["Backups of quince", "Move app"])

    def test_the_apps_of_a_machine_that_does_not_answer_move_from_its_last_backup(self):
        """The Recovery plan leads to Move app of a lost machine, and the form was there only for one that answers."""
        net = made_up_net()
        up = next(m for m in net["machines"] if m["name"] == "papaya")
        self.assertTrue(up["ok"])
        silent = dict(up, ok=False, state="down")

        def move(m, side="page"):
            tabs = made_up_tabs(dict(net, machines=[m]), m["name"])
            return next((p for p in ui.for_side(ui.machine_backups(m, tabs), side) if p.get("key") == "move"), None)

        def last_backup(m):
            return bool(next(f for f in move(m)["fields"] if f["name"] == "gone")["value"])
        self.assertTrue(last_backup(silent))
        self.assertEqual(move(silent)["desc"], "papaya is unreachable: from its last backup")
        self.assertIn(' name="gone" value="1" checked', uihtml.draw([move(silent)], SheetCtx()))
        self.assertEqual(move(silent, "app")["rows"][0]["buttons"][0]["do"], "move-gone:papaya")
        self.assertEqual(move(up, "app")["rows"][0]["buttons"][0]["do"], "move:papaya")
        self.assertFalse(last_backup(up))
        # not lost: it waits for unlock, a person switched it off, or nobody looked at it yet. The form, without the last backup
        for more in ({"state": "unlock", "locked": True}, {"state": "down", "locked": True}, {"state": "off"}, {"state": "restarting"},
                     {"state": "unknown", "answered": False}):
            self.assertFalse(last_backup(dict(silent, **more)), more)
        # never set up: nothing of it can move, whatever its phase says
        for more in ({"new": True, "state": "new"}, {"phase": "install"}, {"phase": "enroll", "new": True}):
            self.assertIsNone(move(dict(silent, **more)), more)
            self.assertIsNone(move(dict(silent, **more), "app"), more)
        # a warm standby is a switchover's, which asks the machine: only while it answers
        self.assertNotIn("Warm standby", [p.get("title") for p in ui.machine_backups(silent, made_up_tabs(net, "papaya"))])
        finds = lambda m: [e[3] for e in ui.find_index(dict(net, machines=[m]), []) if e[0] == "action"]     # noqa: E731
        self.assertIn("move-gone:papaya", finds(silent))
        self.assertNotIn("move:papaya", finds(silent))
        self.assertNotIn("move-gone:papaya", finds(up))

    def test_the_list_says_where_an_offsite_copy_goes_and_never_its_account(self):
        import types
        from kiwiserver import cli
        h = lambda apps, **a: types.SimpleNamespace(modules=apps, module_settings={"backup-server": a})     # noqa: E731
        self.assertIsNone(cli.offsite_listed(h(["cloud"], offsite_url="https://dav.example/kiwi")))
        self.assertEqual(cli.offsite_listed(h(["backup-server"])), {"place": "", "time": "05:30", "until": ""})
        self.assertEqual(cli.offsite_listed(h(["backup-server"], offsite_url="sftp://u1:pw@box.example:23/kiwi", offsite_time="06:00",
                                              offsite_until="07:30", offsite_user="u1", offsite_password="pw")),
                         {"place": "box.example", "time": "06:00", "until": "07:30"})
        self.assertEqual(cli.offsite_listed(h(["backup-server"], offsite_url="https://[broken/"))["place"], "")

    def test_no_text_says_snapshot_for_a_backup(self):
        """One word for one thing (the owner, 19 Dec 2026: "We are calling it backups. Now it is called snapshots"). A
        hosting provider's image of a server's disk is its server snapshot."""
        found = []

        def walk(x, where):
            if isinstance(x, dict):
                for k, v in x.items():
                    if k in ("title", "sub", "desc", "info", "label", "line", "text", "tip", "hint", "help") and isinstance(v, str) \
                            and re.search(r"(?<!server )snapshot", v, re.I):
                        found.append((where, v))
                    if k == "ask" and v:
                        found.extend((where, w) for w in v if isinstance(w, str) and re.search(r"(?<!server )snapshot", w, re.I))
                    walk(v, where)
            elif isinstance(x, (list, tuple)):
                for v in x:
                    walk(v, where)
        for place, _sides in places():
            walk(place, place.get("key"))
        self.assertEqual(found, [])

    def test_the_time_of_a_backup_has_its_year_when_that_is_another(self):
        now = datetime.datetime(2026, 12, 22, 12).timestamp()
        self.assertEqual(ui.local_time("2026-11-10T19:01:07.123456789", now), "Tue 10 Nov 19:01")
        self.assertEqual(ui.local_time("2025-11-10T19:01:07", now), "Mon 10 Nov 2025 19:01")
        self.assertEqual(ui.local_time("no time at all, no", now), "no time at all, ")

    def test_an_age_has_no_zero_and_a_backup_says_where_it_went(self):
        """The owner, 22 Dec 2026: "Backup 5 h 0 min ago" and "lychee 5 h 0 min ago" under it."""
        self.assertEqual([ui.duration(s) for s in (40, 300, 5 * 3600, 5 * 3600 + 720, 3 * 86400, 3 * 86400 + 3600)],
                         ["40 s", "5 min", "5 h", "5 h 12 min", "3 d", "3 d 1 h"])
        b = {"last": 1, "age": 18000, "copies": [{"server": "backup.lychee.home", "age": 18060}, {"server": "backup.papaya.home", "age": 3 * 86400},
                                                 {"server": "backup.fig.home", "age": None}]}
        self.assertEqual(ui.copies_to(b), "To lychee, papaya (3 d ago)")
        self.assertEqual(ui.copies_to({"age": 5, "copies": []}), "")
        m = next(x for x in made_up_net()["machines"] if x["name"] == "papaya")
        self.assertEqual([(r["title"], r["sub"]) for r in ui.backup_rows(m)], [("Backup 5 h ago", "To lychee")])
        self.assertEqual(ui.backup_rows(m, listed=True)[0]["sub"], "Backup 5 h ago to lychee")
        # Restore… where there is something to restore, and Back up now in the ⋮ then; before the first backup it is the button
        never = dict(m, facts=dict(m["facts"], backup={"last": None, "age": None, "copies": [], "held": ""}))
        rebuilt = dict(m, facts=dict(m["facts"], backup={"last": None, "age": None, "copies": [], "held": "papaya was rebuilt"}))
        for machine, has in ((m, ["Open…", "Restore…"]), (never, ["Back up now"]), (rebuilt, ["Open…", "Restore…"])):
            r = ui.backup_rows(machine, listed=True)[0]
            self.assertEqual(([b["label"] for b in r["buttons"]], [b["label"] for b in r["menu"]], r["gap"]),
                             (has, [] if machine is never else ["Back up now"], True))
        # a late one says so in words, not only with its red dot; none yet is no "Backup never"
        for age, last, says in ((3 * 86400 + 3600, 1, "Late: last backup 3 d 1 h ago"), (None, None, "No backup yet")):
            old = dict(m, facts=dict(m["facts"], backup=dict(m["facts"]["backup"], age=age, last=last, copies=[])))
            self.assertEqual((ui.backup_rows(old, listed=True)[0]["sub"], ui.backup_rows(old, listed=True)[0]["dot"]), (says, "bad"))

    def test_an_apps_settings_keep_their_own_headings(self):
        """A backup server's offsite fields stood in one row of thirteen, after the rare ones (the owner, 19 Dec 2026): what
        a module groups under a heading is a group of its own, in the module's order; More last."""
        import copy
        schema = copy.deepcopy(SCHEMA)
        schema["modules"][0]["settings"][1:1] = [{"key": "url", "type": "string", "label": "Offsite URL", "group": "Offsite copy"}]
        pages = ui.settings(form.groups(schema, ["ucore"], copy.deepcopy(FLEET), "quince"), "quince")["parts"][0]
        cloud = next(it for it in pages["items"] if it.get("key") == "mod:cloud")["parts"]
        self.assertEqual([(p["title"], [r["title"] for r in p["rows"]]) for p in cloud[:3]],
                         [("Files (Nextcloud)", ["Host name"]), ("Offsite copy", ["Offsite URL"]), ("", ["More"])])

    def test_the_vpn_groups_are_ticked_on_a_page_of_their_own(self):
        """The owner, 18 and 29 Dec 2026: a device's and a desktop's VPN groups, a tick for each. A device's on a page of its own (its
        ⋮: VPN groups…), a desktop's above its Settings; never the phones' one-time group. What waits for an Apply is said there."""
        choices = made_up_choices() + [{"name": "kiwi-join", "says": "", "admin": False, "default": False}]
        phone = {"address": "10.9.3.2", "group": "family", "groups": ["family"], "reaches": "", "split": False}
        place = ui.vpn_group_place("annas-phone", phone, choices)
        self.assertEqual((place["title"], place["sub"], place["back"]["to"]), ("annas-phone", "VPN groups", "/devices"))
        self.assertEqual(place["parts"][0]["rows"][0]["sub"], "10.9.3.2 · family")
        form = place["parts"][1]
        self.assertEqual((form["kind"], form["do"], form["submit"]["label"]), ("form", "vpn-group:annas-phone", "Save"))
        self.assertEqual([(f["name"], f["kind"], f["value"]) for f in form["fields"]],
                         [("in:admins", "check", ""), ("in:family", "check", "1"), ("in:guests", "check", ""), ("in:staff", "check", "")])   # (no kiwi-join)
        page = str(uihtml.draw(place["parts"], SheetCtx()))
        self.assertEqual(sent_by(page.split("<form", 1)[1]).get("in:family"), ["1"])
        self.assertNotIn("in:staff", sent_by(page.split("<form", 1)[1]))
        # read back: the groups it has keep their place, new ones come after them, the one whose exit was chosen first
        two = dict(phone, groups=["staff", "family"])
        self.assertEqual(ui.vpn_groups_typed({"in:family": "1", "in:admins": "1", "in:staff": ""}, two), ["family", "admins"])
        self.assertEqual(ui.vpn_groups_typed({"in:family": "1", "in:staff": "1", "exit": "family"}, two), ["family", "staff"])
        self.assertEqual(ui.vpn_groups_typed({}, two), [])
        # two groups that name different exits: which one counts, and a choice of it
        there = ui.vpn_group_place("tablet", dict(two, exit_from="staff"), choices, {"staff": "gate-b", "family": "gate"})
        self.assertEqual(there["parts"][0]["rows"][1]["sub"], "gate-b, by the group staff")
        way = there["parts"][1]["fields"][-1]
        self.assertEqual((way["name"], way["value"], way["options"]), ("exit", "staff", [("staff", "gate-b (staff)"), ("family", "gate (family)")]))
        # changed, and not applied yet: said here, in Devices and on Overview, with the group that was taken away
        waits = {"machines": ["crumble", "papaya"], "less": ["admins"]}
        said = ui.vpn_group_place("tablet", dict(two, waits=waits), choices)["parts"][1]["rows"][0]
        self.assertEqual((said["title"], said["sub"]), ("Waits for Apply", "It still has the access of admins. Apply on crumble, papaya."))
        self.assertEqual([b["do"] for b in said["buttons"]], ["apply:crumble", "apply:papaya"])
        self.assertEqual(ui.device_row(dict(two, name="tablet", waits=waits))["sub"], "Waits for Apply")
        # in none: what that means, for a new one and for one from before
        self.assertEqual([ui.device_row({"name": "x", "groups": [], "reaches": r})["cells"]["group"]["text"] for r in ("nothing", "everything")],
                         ["No group: nothing", "No group: everything"])
        # one from before that reaches everything: asked first, whatever is ticked
        self.assertIn("It reaches everything now", ui.vpn_group_form("x", {"groups": [], "reaches": "everything"}, choices)["submit"]["ask"][1])
        self.assertIsNone(ui.vpn_group_form("x", phone, choices)["submit"]["ask"])
        self.assertIsNone(ui.vpn_group_form("tablet", phone, []))
        self.assertEqual(ui.vpn_group_place("tablet", phone, [])["parts"][1]["kind"], "status")
        # a desktop: above its Settings
        v = made_up_desktop(vpn={"address": "10.9.3.9", "group": "family", "groups": ["family"], "split": True}, groups=choices)
        parts = ui.desktop_place(v, "settings")["parts"]
        self.assertEqual([p["kind"] for p in parts], ["slot", "form", "sheet"])
        self.assertEqual(parts[1]["do"], "vpn-group:annas-laptop")
        self.assertEqual(parts[2]["parts"][0]["rows"][1]["sub"], "10.9.3.9 · family")
        self.assertEqual([p["kind"] for p in ui.desktop_place(made_up_desktop(), "settings")["parts"]], ["slot", "sheet"])
        self.assertEqual([p["kind"] for p in ui.desktop_place(dict(v, on_vpn=False), "settings")["parts"]], ["slot", "sheet"])

    def test_overview_names_a_device_whose_groups_wait(self):
        net = made_up_net()
        rows = lambda **info: {p["key"]: [(r["title"], r["sub"], r["go"]) for r in p["rows"]]          # noqa: E731
                               for p in ui.home(dict(net, info=dict(net["info"], **info)))["parts"] if p.get("key") in ("waiting", "groups-wait")}
        machine = ("papaya", "Changed since its last apply", "/hosts/papaya")
        self.assertEqual(rows(), {"waiting": [machine]})
        phone = lambda go: ("annas-phone", "Waits for Apply. It still has the access of admins.", go)          # noqa: E731
        got = rows(groups_wait={"annas-phone": {"machines": ["papaya"], "less": ["admins"]}})
        self.assertEqual(got, {"waiting": [phone("/devices/annas-phone/group"), machine], "groups-wait": [phone("device-group:annas-phone")]})         # (Kiwi Server: its foot bar has the machines)

    def test_a_desktop_as_kiwi_server(self):
        """A desktop's page from one definition (the page's /desktops/NAME and Kiwi Server's): its hero, its ⋮ with
        Remove… last and apart, the tabs; Settings one form whose fields come back as only what changed."""
        place = ui.desktop_place(made_up_desktop())
        self.assertEqual(place["hero"]["pill"], ("Reporting", "ok"))
        self.assertEqual([t["title"] for t in place["tabs"]], ["Overview", "Settings", "Jobs"])
        self.assertEqual([e["label"] for e in ui.menu_lines(place["menu"]) if e], ["Enrolment code…", "Make install media…",
                                                                                   "Install settings", "Show LUKS password…", "New LUKS password…", "Remove…"])
        # (looked up on the road: right under Actions, and in the ⋮ of every tab; the owner, 29 Dec 2026)
        self.assertEqual([p.get("title") for p in ui.for_side(place["parts"], "page") if p.get("title")][:3], ["Actions", "LUKS password", "Status"])
        other = ui.desktop_place(dict(made_up_desktop(), luks=None, luks_kept=True), "settings")
        self.assertIn("machine:luks:" + place["title"], [e["do"] for e in other["menu"]])
        self.assertIsNone(ui.menu_lines(place["menu"])[-2])                  # (a line before Remove…)
        new = next(e for e in place["menu"] if e["label"] == "New LUKS password…")
        self.assertEqual((new["do"], new["ask"][2]), ("desk-luks-new:" + place["title"], "New LUKS password"))
        self.assertIn("at its next report", new["ask"][1])
        waiting = made_up_desktop()
        waiting["report"]["disk_wait"] = "The computer is offline."
        self.assertEqual(str(ui.desktop_place(waiting)["parts"]).count("The computer is offline."), 1)
        # its person keeps its LUKS password: nothing to make new here
        own = made_up_desktop()
        own["block"] = dict(own.get("block") or {}, install={"disk_key": "own"})
        self.assertNotIn("New LUKS password…", [e["label"] for e in ui.desktop_place(own)["menu"]])
        # a new one that its disk has not taken yet: said above the one that still opens it
        waits = dict(made_up_desktop(), luks="abcdefgh23456789", luks_waits=True)
        luks = next(p for p in ui.desktop_place(waits)["parts"] if p.get("title") == "LUKS password")
        self.assertEqual(luks["desc"], ui.DESK_LUKS_WAITS)
        groups = [p.get("title") for p in ui.for_side(place["parts"], "app")]
        self.assertEqual(groups, ["Actions", "Status"])
        self.assertIn("LUKS password", [p.get("title") for p in ui.for_side(place["parts"], "page")])
        acts = place["parts"][1]["rows"]
        self.assertEqual([(r["title"], r.get("go")) for r in acts], [("Update OS", "desk-order:update:annas-laptop"),
                                                                     ("Apply profile", "desk-order:profile:annas-laptop")])
        v = made_up_desktop()                                                # a managed desktop with an agent that takes it: Restart, asked first
        v["block"] = dict(v["block"], kind="managed")
        v["report"]["facts"].update(agent="23", updates="staged")
        again = ui.desktop_place(v)["parts"][1]["rows"][1]
        self.assertEqual((again["title"], again["go"], again["sub"], again["ask"][2]),
                         ("Restart", "desk-order:restart:annas-laptop", "Its new system image starts with it", "Restart"))
        never = ui.desktop_place(made_up_desktop("office-pc"))
        self.assertTrue(all(r.get("off") for r in never["parts"][1]["rows"]))       # (no report: nothing to order yet)
        sheet = ui.desktop_place(made_up_desktop(), "settings")["parts"][1]
        self.assertEqual(sheet["kind"], "sheet")
        self.assertEqual([g["title"] for g in sheet["parts"]], ["This desktop", "Tunnel", "Disk", "Installation"])
        # the form sent back as the page draws it: nothing changed; then one switch and the disk
        page = str(uihtml.draw([sheet], SheetCtx()))
        typed = {k: v[0] for k, v in sent_by(page).items()}
        v = made_up_desktop()
        self.assertEqual(ui.desktop_changes(v["block"], v["install"], typed, v["rings"]), ({}, {}))
        typed.update({"managed": "yes", "ring.lime-tang": "yes", "disk": "/dev/nvme0n1"})
        self.assertEqual(ui.desktop_changes(v["block"], v["install"], typed, v["rings"]),
                         ({"managed": True, "rings": ["lime-tang"]}, {"disk": "/dev/nvme0n1"}))
        self.assertEqual(ui.desktop_changes(v["block"], v["install"], dict(typed, over_vpn="yes"), v["rings"])[1], {"disk": "/dev/nvme0n1", "over_vpn": True})
        # a managed one has its apps too: ticked, or by their ids
        block = {"kind": "managed", "apps": ["org.gimp.GIMP", "org.inkscape.Inkscape"]}
        sheet = ui.desktop_place(dict(made_up_desktop(), block=block), "settings")["parts"][1]
        self.assertEqual([g["title"] for g in sheet["parts"]], ["This desktop", "Tunnel", "Apps", "Disk", "Installation"])
        typed = {k: v[0] for k, v in sent_by(str(uihtml.draw([sheet], SheetCtx()))).items()}
        self.assertEqual(typed["apps_more"], "org.inkscape.Inkscape")
        self.assertEqual(ui.desktop_changes(block, v["install"], typed, v["rings"]), ({}, {}))
        # its tunnel, and whether its person may change it (the owner, 22 Dec 2026)
        self.assertEqual((typed["tunnel"], "tunnel_choice" in typed), ("full", False))
        self.assertEqual(ui.desktop_changes(block, v["install"], dict(typed, tunnel="split", tunnel_choice="yes"), v["rings"]),
                         ({"tunnel": "split", "choice": True}, {}))
        may = dict(block, tunnel="split", tunnel_choice=True)
        self.assertEqual(ui.desktop_changes(may, v["install"], typed, v["rings"]), ({"tunnel": "full", "choice": False}, {}))
        typed.pop("app.org.gimp.GIMP")
        typed.update({"app.org.mozilla.firefox": "yes"})
        self.assertEqual(ui.desktop_changes(block, v["install"], typed, v["rings"]),
                         ({"apps": ["org.mozilla.firefox", "org.inkscape.Inkscape"]}, {}))
        jobs = ui.desktop_place(made_up_desktop(), "history")["parts"][1]
        self.assertEqual(jobs["rows"][0]["title"], "OS update")
        self.assertEqual(ui.desktop_place(made_up_desktop(orders=None, why="no answer"), "history")["parts"][1]["kind"], "status")

    def test_home_says_which_change_waits_for_its_window_or_failed(self):
        """Found by the managed desktop's test drive, 16 Dec 2026: a restart held until Sunday was on the page only, not in Kiwi."""
        net = made_up_net()
        self.assertNotIn("Changes", [p.get("title") for p in ui.home(net)["parts"]])
        for m, e in zip(net["machines"], ({"whole": True, "state": "held", "held": ["vpn-server"], "window": "Sunday 03:30"},
                                          {"whole": True, "state": "failed", "held": [], "tries": 2, "said": "no space left"},
                                          {"whole": True, "state": "current", "held": []})):
            m["engine"] = e
        a, b = net["machines"][0]["name"], net["machines"][1]["name"]
        rows = next(p for p in ui.home(net)["parts"] if p.get("title") == "Changes")["rows"]
        # a restart that waits for its window is no warning and nothing for Home (the owner, 19 Dec 2026: "why is it orange? do I
        # need to know that?"): a plain line on the machine's page, whose button says what it does
        self.assertEqual([(r["title"], r["dot"], r["buttons"][0]["do"]) for r in rows], [(b, "bad", "again:" + b)])
        self.assertIn("no space left", rows[0]["sub"])
        line = next(p for p in ui.machine_place(net, a)["parts"] if p.get("key") == "changes")["rows"][0]
        self.assertEqual((line["title"], line["sub"], line.get("dot"), line["buttons"][0]["label"], line["buttons"][0]["do"], line["buttons"][0].get("style")),
                         ("Restart scheduled", "vpn-server, Sunday 03:30", None, "Restart now", "held-now:" + a, ""))
        self.assertEqual(line["buttons"][0]["ask"], ["Restart vpn-server now?", "It is away for a moment on %s." % a, "Restart now"])
        self.assertIsNone(next(p for p in ui.machine_place(net, a)["parts"] if p.get("key") == "changes").get("where"))    # (Kiwi Server's too)
        failed = next(p for p in ui.machine_place(net, b)["parts"] if p.get("key") == "changes")["rows"][0]
        self.assertEqual((failed["title"], failed["dot"], failed["buttons"][0]["label"]), ("Change not applied", "bad", "Try again"))
        self.assertFalse([p for p in ui.machine_place(net, net["machines"][2]["name"])["parts"] if p.get("key") == "changes"])
        net["machines"][1]["engine"] = net["machines"][0]["engine"]
        self.assertNotIn("Changes", [p.get("title") for p in ui.home(net)["parts"]])

    def test_a_machines_banner_says_its_one_next_step(self):
        """The UX review of 8 Dec 2026: an unreachable machine or one waiting for unlock says so on top, with the one
        button that helps; Preview is not offered where it cannot work; each action once."""
        net = made_up_net()
        medlar = ui.machine_place(net, "medlar")
        self.assertEqual(medlar["parts"][0]["kind"], "banner")
        self.assertIn(medlar["parts"][0]["button"]["label"], ("Check now", "Power on"))
        acts = next(p for p in medlar["parts"] if p.get("title") == "Actions")
        self.assertTrue(next(r for r in acts["rows"] if r["title"] == "Preview").get("off"))
        self.assertNotIn("Settings", [r["title"] for r in acts["rows"]])          # (its tab)
        for r in acts["rows"]:
            self.assertFalse([b for b in r.get("buttons") or [] if b["label"] == r["title"]], r["title"])
        quince = ui.machine_place(dict(net, machines=[dict(m, locked=True) if m["name"] == "quince" else m
                                                      for m in net["machines"]]), "quince")
        self.assertEqual((quince["parts"][0]["kind"], quince["parts"][0]["button"]["do"]), ("banner", "run:unlock:quince"))

    def test_reinstall_over_the_network(self):
        """A machine's ⋮ has Reinstall over the network…: its question names the netboot node and has a Restart now
        switch and a red Reinstall; greyed with the reason when it cannot be; then one line on top while it waits
        (until when, a quiet Cancel), when it fetched its installer, or when it did not happen (why, Reinstall…)."""
        import html
        import types
        net = made_up_net()
        for m in net["machines"]:
            m["netboot"] = madeup.netboot(m["name"], now=1000)

        def entry(name):
            return next(e for e in ui.machine_place(net, name)["menu"] if e["do"] == "machine:netboot:%s" % name)
        quince = entry("quince")
        self.assertEqual(quince["label"], "Netboot reinstall…")
        self.assertEqual(quince["ask"], ["Reinstall quince over the network?",
                                         "Its disk is wiped at its next network boot, and papaya installs it again.",
                                         "Reinstall", {"name": "restart", "label": "Restart now"}])
        self.assertIn("Reinstall", uihtml.DESTRUCTIVE)
        kumquat = entry("kumquat")
        self.assertEqual((kumquat.get("off"), kumquat["line"]),
                         (True, "No machine at its site runs the netboot app"))
        self.assertNotIn("ask", kumquat)
        self.assertIsNone(ui.netboot_banner(next(m for m in net["machines"] if m["name"] == "quince")))
        lime = ui.machine_overview(next(m for m in net["machines"] if m["name"] == "lime"))
        line = next(p for p in lime if p.get("key") == "netboot")
        self.assertTrue(line["title"].startswith("Waits for its reinstall on papaya until "), line["title"])
        self.assertEqual((line["button"]["label"], line["button"]["do"], line["button"]["style"]),
                         ("Cancel", "netboot-cancel:lime", "flat"))
        medlar = next(p for p in ui.machine_overview(next(m for m in net["machines"] if m["name"] == "medlar"))
                      if p.get("key") == "netboot")
        self.assertEqual(medlar["title"], "Not reinstalled: the control node restarted before papaya fetched its installer")
        self.assertEqual(medlar["button"]["do"], "machine:netboot:medlar")
        fetched = dict(next(m for m in net["machines"] if m["name"] == "lime"), netboot={"state": "fetched", "node": "papaya"})
        self.assertEqual(ui.netboot_banner(fetched)["title"], "Reinstalling from papaya")
        busy = dict(fetched, netboot={"state": "waiting", "node": "papaya", "until": None, "job": "j1"})
        self.assertEqual(ui.netboot_banner(busy)["title"], "Its reinstall on papaya is being prepared")
        # the page draws the question with its switch, the greyed entry with its reason
        ctx = types.SimpleNamespace(tok="", act=lambda do, label="": {"post": "/hosts/x/netboot"}, slots={}, open_details=False)
        drawn = uihtml.menu([quince, kumquat], ctx, "More")
        self.assertIn('"Reinstall", true, {"name": "restart", "label": "Restart now"}', html.unescape(drawn))
        self.assertIn('class="mi off"', drawn)
        self.assertEqual(drawn.count("<form"), 1)

    def test_hints_name_no_place_to_walk_to(self):
        """A hint says what is wrong and why; what helps is its button (facts.ACTIONS `do`), not a quoted label or a
        place to find (the UX review of 8 Dec 2026), and never a command."""
        from kiwiserver import facts
        for key, hint in facts.HINTS.items():
            self.assertNotRegex(hint, r'"[A-Z][^"]*"|“', key)
            self.assertNotIn("kiwi-server ", hint, key)
            self.assertNotIn("journalctl", hint, key)
        for key in ("backup-none", "backup-old", "service", "unhealthy", "restart-held", "backup-store-full"):
            self.assertTrue(any(a.get("do") for a in facts.ACTIONS[key]), key)
        rows = ui.problem_rows([("quince", {"level": "bad", "text": "nginx is not running (exited)", "key": "service", "target": "nginx",
                                            "hint": facts.HINTS["service"], "actions": facts.actions("service")})], True)
        self.assertEqual([b["do"] for b in rows[0]["buttons"]], ["container:restart:nginx:quince", "container:logs:nginx:quince"])
        rep = made_up_recovery()
        rep["checks"][0]["do"] = [{"label": "Back up now", "do": "backup-now"}]
        gap = ui.recovery(rep)["parts"][0]["rows"][0]
        self.assertEqual([b["do"] for b in gap["buttons"]], ["backup-now"])

    def test_rotate_keys(self):
        """Rotate keys: calm while nothing is under way (no "never rotated"), each step's question, and what waits."""
        idle = ui.rotate_keys(made_up_net(side="app"), made_up_rotation())
        groups = [p["title"] for p in idle["parts"] if p["kind"] == "group"]
        self.assertEqual(groups, ["SSH keys", "Service secrets", "Machine WireGuard keys", "Tang keys", "CA certificate",
                                  "Master WireGuard keys"])
        self.assertNotIn("ever rotated", json.dumps(idle))
        rows = {r["title"]: r for p in idle["parts"] if p["kind"] == "group" for r in p["rows"]}
        self.assertEqual(rows["SSH keys"]["sub"], "Last rotated 2026-11-20")
        self.assertEqual([b["label"] for b in rows["CA certificate"]["buttons"]], ["Rotate…"])
        self.assertEqual([e["do"] for e in rows["CA certificate"]["menu"]],
                         ["rotate:ca:rsa4096", "rotate:ca:ecdsa-p384", "rotate:ca:ecdsa-p256", "rotate:ca:ed25519"])
        self.assertEqual(rows["crumble"]["buttons"][0]["do"], "rotate:wireguard:crumble")
        page = ui.rotate_keys(made_up_net(side="page"), made_up_rotation())
        self.assertEqual((page["parts"][-1]["do"], page["parts"][-1]["where"]), ("page-password", "page"))   # (the page's own)
        self.assertEqual(page["back"], {"to": "/controllers", "label": "Controllers"})
        busy = ui.rotate_keys(made_up_net(side="page"), made_up_rotation(True))
        rows = {r["title"]: r for p in busy["parts"] if p["kind"] == "group" for r in p["rows"]}
        self.assertEqual(rows["SSH keys"]["sub"], "Under way: lime, quince still on the old ones")
        self.assertEqual([e["do"] for e in rows["SSH keys"]["menu"]], ["rotate:ssh:skip:lime", "rotate:ssh:skip:quince"])
        self.assertEqual(rows["lime-tang"]["menu"][0]["do"], "rotate:ring:lime-tang:skip:fig")
        self.assertTrue(rows["Finish"]["off"])
        self.assertIn("deb2", rows["Finish"]["sub"])
        self.assertIn("deb2 (accounts restarts", rows["CA certificate"]["info"])       # (why: behind the ⓘ beside it)
        for side in ("page", "app"):
            self.assertIn("/api/client/ca", dos(dict(busy, parts=ui.for_side(busy["parts"], side))))
        self.assertEqual(rows["crumble"]["sub"], "Switch: window, 2026-12-13 03:30")
        self.assertEqual(rows["sorbet"]["buttons"][0]["do"], "rotate:wireguard:sorbet:finish")
        self.assertIn("annas-pixel", rows["crumble: devices to update"]["sub"])
        # each do as each side runs it
        self.assertEqual(ui.rotate_job("ssh"), {"fields": {"action": "rotate"}, "argv": ["ssh"], "busy": "Rotating SSH keys…"})
        self.assertEqual(ui.rotate_job("seed:skip:lime")["fields"], {"action": "rotate-seed", "host": "lime"})
        self.assertEqual(ui.rotate_job("machine-key"), {"fields": {"action": "rotate-machine-key"}, "argv": ["machine-key"],
                                                        "busy": "Rotating WireGuard keys…"})
        self.assertEqual(ui.rotate_job("machine-key:skip:lime")["fields"], {"action": "rotate-machine-key", "host": "lime", "at": "skip"})
        # what kept its value at the last rotation: said, and tried again without a new seed
        self.assertNotIn("Old secrets", json.dumps(idle))
        left = ui.rotate_keys(made_up_net(side="page"), dict(made_up_rotation(), seed_left=["fig immich", "lime (not applied)"],
                                                                            seed_off=["fig paperless (switched off)"]))
        shown = next(r for p in left["parts"] if p["kind"] == "group" for r in p["rows"] if r["title"] == "Old secrets")
        self.assertEqual((shown["sub"], [(b["label"], b["do"]) for b in shown["buttons"]]),
                         ("fig immich, lime (not applied)", [("Retry", "rotate:seed:again")]))
        off = next(r for p in left["parts"] if p["kind"] == "group" for r in p["rows"] if r["title"] == "Not reached")
        self.assertEqual((off["sub"], off.get("buttons") or []), ("fig paperless (switched off)", []))     # (no Retry could help it)
        again = ui.rotate_job("seed:again")
        self.assertEqual((again["fields"], again["argv"]), ({"action": "rotate-seed", "at": "again"}, ["seed", "--again"]))
        self.assertIsNone(ui.rotate_job("ssh:again"))
        self.assertEqual(ui.rotate_job("ring:lime-tang:skip:fig")["argv"], ["ring", "lime-tang", "--waive", "fig"])
        self.assertEqual(ui.rotate_job("ca:ecdsa-p384")["argv"], ["ca", "--key-type", "ecdsa-p384"])
        self.assertEqual(ui.rotate_job("ca:undo")["fields"], {"action": "rotate-ca", "at": "undo"})
        self.assertEqual(ui.rotate_job("wireguard:crumble:back")["fields"],
                         {"action": "rotate-wireguard", "module": "crumble", "at": "back"})
        for bad in ("ca:md5", "wireguard:crumble:now", "ssh:skip", "machine-key:lime", "nothing"):
            self.assertIsNone(ui.rotate_job(bad), bad)
        # Controllers: the row while a CA or a WireGuard key is under way, and nothing then
        ctl = ui.controllers(made_up_net(side="app", rotation_under_way=["CA certificate"]))
        going = next(p for p in ctl["parts"] if p.get("title") == "Rotate keys")["rows"][0]
        self.assertEqual((going["sub"], going["go"]), ("CA certificate", "lost"))

    def test_every_do_has_a_way_on_each_side_or_is_the_others(self):
        """What a button, a row, a tile or a menu entry does is looked up by each side in its own table: a `do` neither
        knows would be a dead button. Kiwi Server's table is in gui/kiwi-server-gui (ui_action), the page's in web.py
        (page_act); what only one side does is said here. One that starts with a slash is a place: the page's routes and
        ui_action itself say whether it is there."""
        there, on_page = place_ways()
        with open(os.path.join(ROOT, "gui", "kiwi-server-gui")) as fh:
            app = fh.read()
        whole_app = app
        app = app[app.index("    def ui_action(self"):app.index("    def ui_then(self")]
        # (what an area gives ui_draw as its own: `local={"show": …}`)
        app += "".join(m.group(0) for m in re.finditer(r'local=\{[^}]*\}', whole_app))
        app += "".join(m.group(0) for m in re.finditer(r'self\.handlers = \{[^}]*\}', whole_app))      # (Accounts' own)
        app += whole_app[whole_app.index("    def offboard_ways(self"):whole_app.index("    def offboard(self, name")]
        with open(os.path.join(ROOT, "lib", "kiwiserver", "web.py")) as fh:
            page = fh.read()
        page = page[page.index("    def page_act(net"):page.index("    class PageCtx")]
        app_only = {"protect", "connect", "folder", "control-setup", "sync", "diff", "store-dialog", "sshca-trust", "apply-at",
                    "kept-on", "render-all", "build-all", "restore", "link-fleet"}
        # (Settings' rows Kiwi Server's form draws with its own: the test message, Disks it has… beside Data disks)
        app += '"tell-test": "disks":' if "def model_row(self, r)" in whole_app and "DisksDialog(self.win, self.scope" in whole_app else ""
        # (Add machine's and Add device's forms: their own dialogs run kiwi-server for them)
        app += '"add-machine": "add-device":' if "class AddForm" in whole_app and "addflow.command(" in whole_app else ""
        seen = set()
        for place, sides in places():
            for do in dos(dict(place, parts=[dict(p, rows=[r for r in p.get("rows") or [] if r.get("where") in (None,) + sides])
                                             for p in place["parts"] if p.get("where") in (None,) + sides])):
                if do.startswith("https://"):
                    continue
                if do.startswith("/"):
                    seen.add("/")
                    self.assertTrue("app" not in sides or there(do), "Kiwi Server has no way for %r" % do)
                    self.assertTrue("page" not in sides or on_page(do), "the page has no way for %r" % do)
                    continue
                verb = do.split(":")[0]
                seen.add(verb)
                if "app" in sides:
                    self.assertTrue(verb in ("run", "machine") or '"%s":' % verb in app, "Kiwi Server has no way for %r" % do)
                if "page" in sides and verb not in app_only:
                    self.assertTrue(verb in ("run", "machine") or '"%s"' % verb in page,
                                    "the page has no way for %r" % do)
        self.assertGreater(len(seen), 10)
        self.assertIn("/", seen)

    def test_every_place_named_in_the_models_opens_in_kiwi_server(self):
        """The made-up places do not hold every row: an address written in a model that Kiwi Server cannot open is a dead button
        there (Rotate keys in an offboarding's By hand, Compliance's Secrets encrypted: backlog 721, 29 Dec 2026)."""
        there, on_page = place_ways()
        page_only = {"/hosts/%s/settings", "/hosts/%s/disks", "/hosts/%s/install-media", "/hosts/%s/card", "/hosts/%s/disks/use?disk=%s",
                     "/hosts/%s/inspect?show=%s", "/desktops/%s/media",         # (Kiwi Server's own windows and submenus)
                     "/devices/%s/group", "/accounts/new",                      # (device-group:, account-new there)
                     "/recover", "/controllers/recovery", "/login/account?unlock=1&back=/controllers/accounts",      # (a login of the page)
                     "/api/hosts/%s/rescue-password", "/api/hosts/%s/luks-password", "/api/machines/%s/logins/%%s"}
        found = set()
        for name in ("ui", "offboard", "conformity", "facts"):
            with open(os.path.join(ROOT, "lib", "kiwiserver", name + ".py")) as fh:
                found |= {n.value for n in ast.walk(ast.parse(fh.read())) if isinstance(n, ast.Constant) and isinstance(n.value, str)
                          and re.match("/[a-z]", n.value) and on_page(n.value)}
        self.assertEqual({do for do in found if not there(do)}, page_only)
        self.assertGreater(len(found), 60)

    def test_what_a_side_draws_by_hand_is_all_of_it(self):
        """A way for a `do` is no button for it: Kiwi Server knew ticked:update and drew a bar of its own without it
        (22 Dec 2026). It draws the Machines table by hand (a table without widths, build_machines_page), so each field of
        the table that has actions is read from the model there, or its actions are on it under these window actions."""
        with open(os.path.join(ROOT, "gui", "kiwi-server-gui")) as fh:
            app = fh.read()
        by_hand = app[app.index("    def build_machines_page(self"):app.index("    def render_machines_classic(self")]
        own = {"update-all": '"win.update-all"', "add:machine": '"win.add-host"', "render-all": '"win.render-all"', "build-all": '"win.build-all"',
               "/settings": ""}                 # (Defaults is a place of its sidebar)
        tables = [p for place, sides in places() if "app" in sides for p in every(place["parts"]) if p["kind"] == "table" and not p.get("widths")]
        self.assertTrue(tables)
        for t in tables:
            for field, holds in t.items():
                todo = dos({"parts": [dict({"kind": "table"}, **{field: holds})]}) if field not in ("kind", "rows") else []
                if not todo or 't["%s"]' % field in by_hand or (field == "bar" and "uimod.ticked_bar()" in by_hand):
                    continue
                for do in todo:
                    self.assertIn(do, own, "Kiwi Server's Machines does not draw %r of the table's %s" % (do, field))
                    self.assertIn(own[do], by_hand, "Kiwi Server's Machines has no button for %r" % do)

    def test_the_bar_for_the_ticked_ones(self):
        """Each button of it does something on each side, and asks the model's question on the page too (Update and a
        desktop's Restart ran at once there)."""
        from kiwiserver import control
        bar = ui.ticked_bar()
        with open(os.path.join(ROOT, "gui", "kiwi-server-gui")) as fh:
            app = re.search(r'"ticked": lambda: \{.*?\}\[rest\]', fh.read(), re.S).group(0)
        with open(os.path.join(ROOT, "lib", "kiwiserver", "web.py")) as fh:
            page = fh.read()
        page = page[page.index("    async def run_many("):page.index('    @app.get("/jobs/{jid}")')]
        html = str(uihtml.draw(ui.machines(made_up_net())["parts"], SheetCtx()))
        for b in bar["machines"] + bar["desktops"]:
            what = b["do"].split(":", 1)[1]
            self.assertIn('"%s":' % what, app)
            self.assertTrue(what in control.MANY or '"%s"' % what in page, what)
            for drawn in re.findall(r'<button[^>]*name="action" value="%s"[^>]*>' % what, html):
                self.assertEqual("data-ask=" in drawn, bool(b.get("ask")), drawn)
            self.assertRegex(html, r'<button class="mi"[^>]*value="%s"' % what)          # every action stays in the ⋮

    def test_one_button_in_sight_for_the_ticked_ones(self):
        """Backlog 575: Power on where all are away and one can be woken, else Apply; desktops alone: Update OS."""
        self.assertEqual(ui.ticked_first(3, 3, 2), "ticked:wake")
        self.assertEqual(ui.ticked_first(3, 3, 0), "ticked:apply")       # none can be woken: Power on would do nothing
        self.assertEqual(ui.ticked_first(3, 2, 2), "ticked:apply")
        self.assertEqual(ui.ticked_first(0, 0, 0), "ticked:desk-update")
        html = str(uihtml.draw(ui.machines(made_up_net())["parts"], SheetCtx()))
        shown = re.search(r'<span id="mbf">(.*?)</span><details', html, re.S).group(1)
        self.assertEqual(re.findall(r'value="([^"]+)"', shown), ["wake", "apply", "desk-update"])
        self.assertEqual(shown.count(" hidden"), 3)                      # (TABLE_JS shows the one that fits)

    def test_why_a_machine_cannot_be_woken_is_a_badge_below_its_state(self):
        """The owner, 28 Dec 2026: "a sign symbol, like suspended, warning, okay". Its whole reason when pointed at, and the way there."""
        draw = lambda **why: uihtml._why(dict({"line": "Wake-on-LAN is off", "go": "", "badge": "WoL off"}, **why), SheetCtx())  # noqa: E731
        self.assertEqual(draw(), '<span class="ks-pill acc" title="Wake-on-LAN is off">WoL off</span>')
        self.assertRegex(draw(go="/hosts/quince?tab=settings&section=base:LAN"), '^<a class="ks-pill acc" href="[^"]+" title="Wake-on-LAN is off"')
        self.assertEqual(uihtml._why(None, SheetCtx()), "")

    def test_power_on_for_several_ends_with_a_row_each(self):
        from kiwiserver import jobsummary
        said = ["guava: packet sent from lime (sent)", "quince: not woken: wake-on-LAN is off", "medlar: is on and waits for unlock: Unlock disk",
                "guava: is on", "error: sloe: did not come up within 5 minutes: it has no power", "error: failed: sloe"]
        steps = jobsummary.summarize(["guava", "medlar", "quince", "sloe"], said, "failed")["steps"]
        line, rows = ui.power_on_several(steps, False)
        self.assertEqual(line, "guava is on. medlar is on and waits for unlock. sloe did not come up within 5 minutes: it has no power.")
        rows = {r["name"]: r for r in rows}
        self.assertEqual([rows[n]["state"] for n in ("guava", "medlar", "quince", "sloe")], ["ok", "wait", "off", "failed"])
        self.assertEqual(rows["medlar"]["button"]["label"], "Unlock disk")
        self.assertEqual((rows["quince"]["line"], bool(rows["quince"]["go"])), ("not woken · Wake-on-LAN is off", True))
        self.assertIsNone(rows["guava"]["button"])

    def test_find_ranks_as_kiwi_server_did(self):
        net = made_up_net()
        index = ui.find_index(net, ui.settings_index(form.BASE_GROUPS, {}, net))
        found = ui.find(index, "back")
        self.assertEqual(found[0][:2], ("area", "Backups"))
        self.assertEqual([f[1] for f in found[1:3]], ["Back up kumquat now", "Back up lime now"])
        self.assertNotIn("sorbet-b", " ".join(f[1] for f in found))     # a standby master: its master's
        self.assertEqual(ui.find(index, "   "), [])
        # (a machine's own setting: once per machine with none in sight, its own from its page: tests/test_place_names.py)
        self.assertEqual({f[2].split(", of ")[0] for f in ui.find(index, "hostname") if f[0] == "setting"}, {"Machine"})
        here = ui.find_index(net, ui.settings_index(form.BASE_GROUPS, {}, net, "quince"))
        self.assertEqual([f[2] for f in ui.find(here, "host name") if f[0] == "setting"], ["Machine, of quince"])

    def test_the_main_menu_has_no_stray_lines(self):
        for side in ("app", "page"):
            menu = ui.main_menu(side)
            self.assertIsNotNone(menu[0])
            self.assertIsNotNone(menu[-1])
            self.assertFalse(any(a is None and b is None for a, b in zip(menu, menu[1:])), side)
            self.assertFalse({"Lock now", "Log out"} & {e[0] for e in menu if e}, side)       # (they are the person's: logged_in)

    def test_who_is_logged_in_at_the_foot_of_the_sidebar(self):
        """One place for the page, a computer's own copy and a shared computer (backlog 670)."""
        net = made_up_net()
        self.assertIsNone(ui.sidebar(net)["person"])
        for side in ("page", "app", "shared"):
            mira = ui.sidebar(net, {"name": "mira", "role": "admin", "by": "account"}, side)["person"]
            self.assertEqual((mira["name"], mira["role"], [e[0] for e in mira["menu"]]), ("mira", "Admin", ["Lock now", "Switch user", "Log out"]))
            self.assertIn("mira logs in again", mira["menu"][0][1])
            admin = ui.logged_in({"name": "admin", "role": "", "by": "password"}, side)
            self.assertEqual((admin["role"], [e[2] for e in admin["menu"]]), ("", ["lock-page", "logout"]))
            self.assertNotRegex(str(admin), "(?i)account|user")
            self.assertEqual(ui.logged_in({"name": "No person", "by": ""}, side)["menu"], [])
            self.assertTrue(all(len(e[1]) <= 50 for e in mira["menu"] + admin["menu"]))

    def test_the_page_draws_the_model_in_libadwaitas_classes(self):
        class Ctx:
            tok = ""
            open_details = False

            @staticmethod
            def act(do, label=""):
                return None if do in ("connect",) else {"href": "/x"} if do.startswith("/") else {"post": "/run", "fields": {"a": do}}

            @staticmethod
            def slot(name, part):
                return "<!--%s-->" % name
        html = str(uihtml.draw(ui.home(made_up_net())["parts"], Ctx()))
        self.assertIn('class="adw-chips"', html)          # (Overview's counts as chips, 521 B1)
        self.assertIn('<h2 class="heading">Problems</h2>', html)
        self.assertNotIn("Not on VPN", html)        # Kiwi Server's own
        self.assertIn("<!--notices-->", html)
        self.assertEqual(html.count('class="adw-row') - html.count('class="adw-rowform'), len(re.findall(r'class="adw-row[ "]', html)))
        # the page asks with its own alert dialog, as Kiwi Server (heading, body, the verb; red where it removes)
        ctl = str(uihtml.draw(ui.controllers(made_up_net(side="page"))["parts"], Ctx()))
        self.assertNotIn("confirm(", html + ctl)
        self.assertIn('data-ask="[&quot;Remove office-laptop?&quot;, &quot;It can no longer open the secret store.&quot;, '
                      '&quot;Remove&quot;, true]"', ctl)
        self.assertIn('<dialog id="adw-alert"', uihtml.ALERT)
        # libadwaita's button measures in the page's CSS: 34 px high, 5 px 10 px, 9 px corners, bold
        self.assertIn("min-height:34px;padding:5px 10px;border:0;border-radius:9px", uihtml.CSS)

    def test_the_page_at_a_phones_width(self):
        """Under 760 px the page is Kiwi Server at its narrowest (the UX review's finding 14, 8 Dec 2026); what a phone
        does with it is pictured and checked by tests/drills/phone-width-shots.sh."""
        class Ctx:
            tok = ""
            open_details = False

            @staticmethod
            def act(do, label=""):
                return {"post": "/settings"} if do.startswith("settings-") else {"href": do} if do.startswith("/") \
                    else {"post": "/run", "fields": {"a": do}}

            @staticmethod
            def slot(name, part):
                return ""
        phone = uihtml.CSS.split("@media (max-width:760px){\n.adw-shell .top", 1)[1]
        for rule in ("aside.adw-side{display:flex;position:fixed", "html.adw-sideopen .adw-scrim", "details.pm>.pop{position:fixed;left:0;right:0;bottom:0",
                     "dialog.adw-alert{width:100%", ".adw-btn,.adw-shell input,.adw-shell select{min-height:44px}"):
            self.assertIn(rule, phone)
        # a table at a phone's width: the columns Kiwi Server leaves out at 760 px go, the others give way, ⋮ is 44 px
        net = made_up_devices(made_up_net())
        html = str(uihtml.draw(ui.devices(net)["parts"], Ctx()))
        narrow = re.search(r"#tbl-devices \.adw-tr\{grid-template-columns:([^}]*)\}[^@]*\.c-group\{display:none\}\}$", html.split("<style>")[1].split("</style>")[0])
        self.assertEqual(narrow.group(1), "minmax(120px,1fr) minmax(0,230px) minmax(0,150px) 44px")
        # Machines: Update network… in sight at every width (the owner looked for it on his phone, 12 Dec 2026)
        machines = str(uihtml.draw(ui.machines(made_up_net())["parts"], Ctx()))
        self.assertIn('class="adw-btn">Update network…', machines)
        self.assertNotIn('<button class="mi adw-narrow" role="menuitem"><span><b>Update network…</b>', machines)
        self.assertIn('<label class="c-tick"><input type="checkbox" name="host" value="quince"', machines)     # the row's height to tap
        # Settings: the sections in lists under their headings, a section's page with its back button; a section asked
        # for by its address (or an error) opens at once
        sets = made_up_settings(None)
        html = str(uihtml.draw(sets["parts"], Ctx()))
        self.assertIn('<div class="adw-sgroup"><a href="?section=', html)
        self.assertIn('data-sback title="Back to the sections"', html)
        self.assertIn('<form class="adw-settings" ', html)
        sets["parts"][-1]["at"] = "base:LAN"
        self.assertIn('<form class="adw-settings adw-in" ', str(uihtml.draw(sets["parts"], Ctx())))


class JobWordsTest(unittest.TestCase):
    def test_every_job_has_words_while_it_runs_and_after(self):
        """The bar said "Adopt-debian lime" and "Adopt-debian failed"."""
        from kiwiserver import control, timeline
        for action in control.ACTIONS:
            with self.subTest(action=action):
                for words in (timeline.DOING, timeline.VERBS, timeline.FAILED):
                    self.assertIn(action, words)
                for state in ("running", "failed"):
                    title = ui.bar_job({"id": "1", "action": action, "hosts": ["lime"], "state": state})["title"]
                    self.assertNotIn(action.capitalize() + " ", title + " " if "-" in action else "")
                    self.assertLessEqual(len(title), ui.TEXT_LIMITS["title"])


class SharedPageTest(unittest.TestCase):
    """The control page with KIWI_UI=shared: Home, Controllers and a machine from kiwiserver.ui, Find as JSON;
    ?look=classic still the page's own."""

    def test_the_page_draws_the_shared_places(self):
        import test_kiwiserver as t
        if not t._have_web():
            self.skipTest("fastapi or uvicorn not installed")
        if not (t.have("age") and t.have("age-keygen")):
            self.skipTest("age not installed")
        self.enterContext(mock.patch.dict(os.environ, KIWI_UI="shared"))
        case = t.TestWeb("test_the_page_changes_its_password_and_replaces_the_keys")
        self.addCleanup(case.doCleanups)
        case.setUp()
        self.addCleanup(case.tearDown)
        case.ask("/login", {"password": case.PW})
        status, body = case.ask("/")
        self.assertEqual(status, 200)
        self.assertIn('class="side adw-side"', body)            # Kiwi Server's sidebar: Find, the store at its foot
        self.assertIn('placeholder="Find…  (Ctrl+K)"', body)
        self.assertNotIn('href="/help"><svg', body.split('class="adw-nav"')[1].split("</nav>")[0])   # Help: in the menu
        # at a phone's width the sidebar opens over the page from the header bar's first button and from More
        self.assertIn('<div class="shell adw-shell">', body)
        self.assertIn('class="ib adw-sidebtn" data-side aria-controls="adw-side"', body)
        self.assertIn('class="adw-sidemore" data-side aria-controls="adw-side"', body)
        self.assertIn('<div class="adw-scrim" data-side></div>', body)
        # the made-up network's answers to `list` and `status`, as tests/drills/page-tour.py gives them
        import json
        import runpy
        tour = runpy.run_path(os.path.join(ROOT, "tests", "drills", "page-tour.py"), run_name="page_tour")
        listed, said = madeup.answers()
        stand_in = os.path.join(case.tmp, "stand-in.py")
        with open(stand_in, "w") as fh:
            # (this checkout's kiwiserver for madeup.nbde, not one installed elsewhere)
            fh.write("import sys\nsys.path.insert(0, %r)\n" % os.path.join(ROOT, "lib")
                     + tour["STAND_IN"] % {"here": os.path.join(ROOT, "tests", "drills"), "bin": tour["BIN"],
                                           "listed": json.dumps(listed), "status": json.dumps(said)})
        case.c.kiwi = [sys.executable, stand_in]
        case.c.refresh_status()
        names = [h["name"] for h in (case.c.fleet_info() or {}).get("hosts") or []]
        self.assertIn("quince", names)
        for name in names:                  # each machine: Kiwi Server's header, its tabs
            status, body = case.ask("/hosts/%s" % name)
            self.assertEqual(status, 200, name)
            self.assertIn('class="adw-hero"', body)
            self.assertIn('class="adw-vs"', body)
        import yaml as _yaml                # a desktop's page: Kiwi Server's (desktop_place), drawn, not shown as text
        with open(case.f.path) as fh:
            fleet = _yaml.safe_load(fh)
        fleet["clients"] = {"anna-pc": {}}
        with open(case.f.path, "w") as fh:
            _yaml.safe_dump(fleet, fh)
        for tab in ("overview", "settings", "history"):
            status, body = case.ask("/desktops/anna-pc?tab=%s" % tab)
            self.assertEqual(status, 200, tab)
            self.assertIn('class="adw-hero"', body)
            self.assertNotIn("&lt;div", body, tab)
        self.assertIn('<form class="adw-sheet adw-col" method="post" action="/desktops/anna-pc/save"',
                      case.ask("/desktops/anna-pc?tab=settings")[1])
        status, body = case.ask("/hosts/quince?tab=history&show=failed")      # its Audit log tab: the Audit log's place
        self.assertEqual(status, 200)
        self.assertIn('href="/hosts/quince?tab=history&amp;show=all"', body)
        status, body = case.ask("/machines")             # Kiwi Server's table: counts, filter, bar, a fold per site
        self.assertEqual(status, 200)
        for words in ('class="adw-counts"', 'id="mt"', 'class="boxed-list adw-table"', ">Update network…<", ">Add machine<",
                      'name="host" value="quince"', '<span class="c-name">'):
            self.assertIn(words, body)
        self.assertIn('class="tbl mt"', case.ask("/machines?look=classic")[1])
        status, body = case.ask("/services")             # Kiwi Server's groups by machine
        self.assertEqual(status, 200)
        self.assertIn('<h2 class="heading">papaya</h2>', body)
        self.assertIn('data-go="https://cloud.papaya.example"', body)
        status, body = case.ask("/backups")
        self.assertEqual(status, 200)
        self.assertIn('<h2 class="heading">Network backup</h2>', body)
        self.assertIn('href="/backups/network.tar"', body)
        status, body = case.ask("/controllers")
        self.assertEqual(status, 200)
        for title in ("Controllers", "Network data", "This controller", "SSH CA"):
            self.assertIn('<h2 class="heading">%s</h2>' % title, body)
        self.assertNotIn('<h2 class="heading">Rotate keys</h2>', body)     # (only while a rotation waits)
        self.assertNotIn(">Sync now<", body)                    # Kiwi Server's own
        self.assertIn('href="/controllers/lost"', body)         # a controller's ⋮, Lost or stolen…: Rotate keys as a page
        self.assertIn("Add controller…</a>", body.split("Controllers</h2>")[1].split('<div class="boxed-list">')[0])     # in the heading; accounts: whose it is first
        status, body = case.ask("/controllers/lost")            # Rotate keys, from kiwiserver.ui as Kiwi Server's dialog
        self.assertEqual(status, 200)
        for title in ("SSH keys", "Service secrets", "Network password"):
            self.assertIn('<h2 class="heading">%s</h2>' % title, body)
        self.assertIn('name="action" value="rotate"', body)
        self.assertIn('action="/controllers/password"', body)
        self.assertNotIn("ever rotated", body)
        self.assertIn("Rotate SSH keys", case.ask("/controllers/lost?look=classic")[1])
        status, body = case.ask("/devices")              # Devices: Kiwi Server's groups as tables
        self.assertEqual(status, 200)
        self.assertIn('<section class="adw-group adw-grid" id="tbl-devices">', body)
        self.assertIn('<section class="adw-group adw-grid" id="tbl-desktops">', body)
        self.assertNotIn("Connect this controller", body)
        self.assertIn("<h2>Devices on your VPN</h2>", case.ask("/devices?look=classic")[1])
        status, body = case.ask("/help")                 # Help: Kiwi Server's documentation and the page's glossary
        self.assertEqual(status, 200)
        self.assertIn('<h2 class="heading">Glossary</h2>', body)
        self.assertIn('data-go="https://github.com/derlocke-ng/kiwi-server/blob/main/docs/using.md"', body)
        status, body = case.ask("/activity")             # the audit log: its filters, a group a day
        self.assertEqual(status, 200)
        self.assertIn('<nav class="adw-linked"><a class="adw-btn on" href="/activity?show=all"', body)
        status, body = case.ask("/modules")              # Module sources: the list, the form to add one
        self.assertEqual(status, 200)
        self.assertIn('<form class="adw-form" method="post" action="/modules/add">', body)
        self.assertIn('<input name="url" placeholder="https://…"', body)
        status, body = case.ask("/unlock")               # Disk unlock: a restart, Pause, each machine, the Tang servers' switches
        self.assertEqual(status, 200)
        self.assertIn('<h2 class="heading">Machines</h2>', body)
        self.assertIn('class="adw-switch on" role="switch"', body)
        self.assertIn('name="action" value="ring-off"', body)
        self.assertIn('action="/unlock/pause"', body)
        self.assertIn('<details class="adw-exp" id="machine-papaya">', body)
        self.assertIn("Network-bound disk encryption", case.ask("/unlock?look=classic")[1])
        status, body = case.ask("/recovery")             # Recovery: readiness, then each scenario to open
        self.assertEqual(status, 200)
        self.assertIn('<h2 class="heading">Readiness</h2>', body)
        self.assertIn('<details class="adw-exp" id="case-machine">', body)
        status, body = case.ask("/settings")             # Settings: Kiwi Server's sections beside the one looked at, one form
        self.assertEqual(status, 200)
        self.assertIn('<form class="adw-settings" method="post" action="/settings"', body)
        self.assertIn('data-sec="base:Notifications"', body)
        self.assertIn('<form id="ksdocs" method="get" action="/settings/documents.zip">', body)
        import yaml                         # (papaya in the fleet file too, as the made-up listing has it)
        with open(case.f.path) as fh:
            fleet = yaml.safe_load(fh)
        fleet["hosts"]["papaya"] = {}
        with open(case.f.path, "w") as fh:
            yaml.safe_dump(fleet, fh)
        status, body = case.ask("/hosts/papaya/settings?section=base:LAN")
        self.assertEqual(status, 200)
        self.assertIn('class="adw-vs"', body)
        self.assertIn('<a href="/hosts/papaya/settings" class="on" aria-current="page">', body)
        self.assertIn('<div class="adw-spage adw-col" id="s-base-LAN" data-sec="base:LAN">', body)       # (the one asked for)
        csrf = re.search(r'name="csrf" value="([^"]+)"', body).group(1)
        saved = []                          # (the same handler as the page's own form: only what changed is written)
        with mock.patch.object(case.c, "save_settings", lambda host, changes, user="admin": saved.append((host, changes)) or ["x"]):
            code, where = case.ask("/hosts/papaya/settings", {"csrf": csrf, "then": "", "f:timezone": "Europe/Paris"})[:2]
        self.assertEqual((code, where.split("&answer=")[0]), (303, "/hosts/papaya/settings?saved=1"))
        self.assertEqual(saved, [("papaya", {("timezone",): "Europe/Paris"})])
        self.assertIn("Saved.", case.ask(where)[1])
        # lychee has reported from the friend's for two days (the made-up `reported`): one quiet row, and its Take posts
        # the site into its settings, through the same form's handler (backlog 12)
        with open(case.f.path) as fh:
            fleet = yaml.safe_load(fh)
        fleet["hosts"]["lychee"] = {}
        with open(case.f.path, "w") as fh:
            yaml.safe_dump(fleet, fh)
        body = case.ask("/hosts/lychee")[1]
        self.assertIn("Reports from friend", body)
        take = body[body.index("Reports from friend"):]
        take = take[:take.index("Take friend")]
        self.assertIn('action="/hosts/lychee/settings"', take)
        self.assertIn('name="f:network.site" value="friend"', take)
        saved.clear()
        with mock.patch.object(case.c, "save_settings", lambda host, changes, user="admin": saved.append((host, changes)) or ["x"]):
            code, where = case.ask("/hosts/lychee/settings", {"csrf": csrf, "f:network.site": "friend"})[:2]
        self.assertEqual((code, where.split("&answer=")[0]), (303, "/hosts/lychee/settings?saved=1"))
        self.assertEqual(saved, [("lychee", {("network", "site"): "friend"})])
        status, body = case.ask("/hosts/papaya/settings?look=classic")
        self.assertEqual(status, 200)
        self.assertIn('<form method="post" action="/hosts/papaya/settings"', body)
        self.assertIn('href="/hosts/papaya/settings?only=set"', body)
        case.c.accounts = madeup.accounts                       # Accounts: the made-up sign-up (as page-tour.py)
        case.c._accounts_kept = {}                              # (Controllers asked the stand-in before, which is no accounts app)
        case.c.has_jabber_join = lambda: True
        status, body = case.ask("/accounts")
        self.assertEqual(status, 200)
        for words in ('<h2 class="heading">Waiting for you</h2>', 'href="/accounts/new"', 'data-menu="area"',
                      '<details class="adw-exp" id="account-anna">', 'name="hint" value="4db9"'):
            self.assertIn(words, body)
        self.assertIn('<form class="adw-form" method="post" action="/accounts/invite">', case.ask("/accounts/invite")[1])
        self.assertIn('action="/accounts/create"', case.ask("/accounts/new")[1])
        self.assertIn('<table class="tbl">', case.ask("/accounts?look=classic")[1])
        status, body = case.ask("/access")               # Access rules: one form, its groups folded, one Save
        self.assertEqual(status, 200)
        self.assertEqual(body.count('<form class="adw-sheet adw-col" method="post" action="/access"'), 1)
        self.assertIn('<details class="adw-group adw-gfold" id="who-family">', body)
        self.assertIn('name="apps.family" value="yes" checked', body)
        csrf = re.search(r'name="csrf" value="([^"]+)"', body).group(1)
        asked = []
        with mock.patch.object(case.c, "save_access", lambda changes, **kw: asked.append((changes, kw)) or []):
            code, where = case.ask("/access", {"csrf": csrf, "apps.family": "yes", "p.family": ""})[:2]
        self.assertEqual((code, where.split("&")[0]), (303, "/access?saved=0"))
        self.assertEqual(asked[0][0]["family"]["reach"], ["apps"])
        status, body = case.ask("/federation")           # Linked networks: none yet, and what to do
        self.assertEqual(status, 200)
        self.assertIn('<h2 class="title-1">No linked networks</h2>', body)
        self.assertIn('<a class="adw-btn pill suggested" href="/federation#link">Link a network…</a>', body)
        self.assertIn('<form class="adw-form" method="post" action="/federation/card">', body)
        status, body = case.ask("/find?q=controllers")
        self.assertEqual(status, 200)
        self.assertIn('"href": "/controllers"'.replace(" ", ""), body.replace(" ", ""))
        status, body = case.ask("/controllers?look=classic")
        self.assertIn('<div class="gh" id="lost"><h2>Lost controller</h2>', body)


if __name__ == "__main__":
    unittest.main()
