"""The Machines table (docs/design/ui.md, step 4): one state per machine, the counts above the
list, the machines grouped by site, and a filter whose text form lives in the address, so a
view can be bookmarked: `site:main state:down part:dns lychee`.

Made for many machines (the owner, 20 Nov 2026: about 70 at five sites): a row per machine,
nothing asked of a machine here; it only reads what the last look wrote.
"""
import re

from . import targets as systems
from . import facts as factsmod, util
from .util import KiwiError

FRESH = ("enroll", "build", "install", "invalid", "bare")      # a machine's phases before it is set up

# (key, one, many, level), the worst first: a site's state is the first of these one of its
# machines has. Waiting for its key, asleep and being installed are their own, never "not reachable".
STATES = (
    ("bad", "critical", "critical", "bad"),
    ("down", "unreachable", "unreachable", "bad"),
    ("unlock", "waiting for unlock", "waiting for unlock", "warn"),
    ("warn", "warning", "warnings", "warn"),
    ("installing", "being installed", "being installed", "plain"),
    ("new", "not installed", "not installed", "plain"),
    ("unknown", "pending", "pending", "plain"),
    ("restarting", "restarting", "restarting", "plain"),       # on purpose (control.down): no fault
    ("starting", "starting", "starting", "plain"),             # its disk was unlocked from here, and it does not answer yet
    ("off", "switched off", "switched off", "plain"),          # ...by a person, from here
    ("asleep", "suspended", "suspended", "plain"),
    ("ok", "OK", "OK", "ok"),
)
WORDS = {k: one for k, one, _many, _level in STATES}
RESTS = ("restarting", "starting", "off", "asleep")         # away as it should be: not counted as unreachable, nothing to look at
# the words of before (8 Dec 2026): a filter saved with one of them still finds its machines
WORDS_BEFORE = {"bad": "has a problem", "down": "not reachable", "unlock": "waits for unlock", "warn": "wants a look",
                "new": "not set up yet", "unknown": "not checked yet", "ok": "fine"}
LEVEL = {k: level for k, _one, _many, level in STATES}
KEYS = ("state", "site", "part", "role")
ALIAS = {"app": "part"}       # an app is what runs on a machine (the word list of 8 Dec 2026); part: stays


MASTERS = "Masters"

# what a machine is, in words: the page and the app say the same
# what kind of machine it is, in the project's own words (the owner, 2 Dec 2026: "Master is named
# Master … but nodes are called Home server (node); why not just call it what it is, a node")
KIND = {"master": "Master", "node": "Node", "node-gw": "Gateway node", "node-cloud": "Node (Files and passwords)", "bare": "Bare machine"}



def as_it_runs(h):
    """Is this row of `list --porcelain` a machine added to be adopted with the Debian it runs, never installed from media?
    No disk of ours to erase is named for it (setup.add_home_machine, as_is)."""
    return (h.get("role") == "node" and systems.get(h.get("target")).MEDIA == "preseed" and not h.get("disk") and not h.get("provider")
            and str(h.get("address") or "dhcp") != "dhcp")


def not_adopted(h):
    """...and its adoption has not happened yet."""
    return as_it_runs(h) and h.get("phase") in ("enroll", "build", "invalid") and not h.get("adopted")


def not_set_up(h):
    """...or it is adopted, and its first apply is missing: Set up is its next step, never install media (27 Dec 2026)."""
    return as_it_runs(h) and h.get("phase") == "install" and bool(h.get("adopted"))


def kind(role, standby_of=""):
    return ("Standby master of %s" % standby_of) if standby_of else KIND.get(role, role or "")


# the parts nearly every machine has: they say least about what a machine is for
EVERYWHERE = ("mesh", "vpn-client", "reverse-proxy", "backup")


# A part in the Machines table's Parts column is its module's name: what runs, what `part:` filters
# by and the command line says, the same in the app and on the page (the owner, 2 Dec 2026: "just use
# their module names there, since that's what's running, fancy words can be used in the settings").
# The title ("Files (Nextcloud)") is the hint there, and stays where a part is set up.
def short(name, title=""):
    """A part's name in the Parts column: its module's name."""
    return str(name)


# A part's name in a list of the settings (Kiwi Server's narrow list of a machine's parts): the
# program's name where its title (module.yaml) has one in brackets, else the title. Said otherwise
# only where the brackets hold no program (NBDE, VRRP, policy routing), where two parts would get one
# name (restic: client and server), or where the program is not what people pick it for; by module name.
SETTINGS_SHORT = {"vpn-client": "VPN client", "vpn-server": "VPN server", "onion": "Onion services", "gateway": "Gateway",
                  "control": "Control node", "ai": "Local AI", "hub": "Hub", "tang": "Tang server", "vip": "Virtual IP",
                  "backup": "Backup client", "backup-server": "Backup server", "accounts-public": "Public accounts"}


def product_name(name, title=""):
    """A part's name in a list of the settings (Nextcloud, Pi-hole, nginx)."""
    if name in SETTINGS_SHORT:
        return SETTINGS_SHORT[name]
    title = str(title or name)
    m = re.fullmatch(r"[^()]*\(([^()]+)\)\s*", title)
    return m.group(1).strip() if m else title


# People's computers (`clients:`) in the Machines table, at the site they stand at, under its
# machines: what they are, whether they are on, their system. What is done with one is under Devices.
DESKTOP_STATE = {"on": ("on", "ok"), "away": ("away", "dim"), "never": ("not joined", "dim")}     # API values: the Kiwi app reads them
# what the page and the Kiwi Server app show for them (the word list of 8 Dec 2026)
DESKTOP_WORDS = {"on": "Reporting", "away": "Away", "not joined": "Not enrolled", "unlock": "Waiting for unlock"}
ELSEWHERE = "elsewhere"     # a place no machine of the network stands at (a laptop on the road)


def desktops(clients, reports=None, why=""):
    """[{name, kind, state, level, system, line, place}] by name. `clients`: {name: its block};
    `reports`: {name: its last report} from the control node, None when not asked yet or not to be
    had (`why` says so). Their site comes from where().
    """
    out = []
    for name in sorted(clients or {}):
        block = clients[name] if isinstance(clients[name], dict) else {}
        report = (reports or {}).get(name) if isinstance(reports, dict) else None
        facts = (report or {}).get("facts") or {}
        if report is None:
            words, level = ("–", "dim")
        else:
            words, level = DESKTOP_STATE.get(report.get("state"), (str(report.get("state") or "?"), "dim"))
            if report.get("waits"):             # (at boot, its Tang servers do not answer for it: a machine's word for it)
                words, level = "unlock", "warn"
        out.append({"name": name, "kind": "Managed desktop" if block.get("kind") == "managed" else "Desktop",
                    "state": words, "level": level, "system": str(facts.get("os") or ""), "place": str(facts.get("place") or ""),
                    "line": why if report is None else "runs on the VM host %s" % report["box_of"] if report.get("box_of") else ""})
    return out


TUNNELS = ("full", "split", "off")          # a managed desktop's `tunnel` (clientagent.tunnel_of); off: no VPN


def added_mode(conf):
    """The tunnel a desktop starts with as it was added: full when its VPN file (`conf`, a path) sends
    everything through the VPN (AllowedIPs 0.0.0.0/0), split otherwise."""
    try:
        with open(conf, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except OSError:
        return "split"
    return "full" if re.search(r"(?m)^\s*AllowedIPs\s*=.*\b0\.0\.0\.0/0", text) else "split"


def ring_holders(data):
    """{ring: machine} of the network, from its file's data: every machine with the tang module,
    its rings (the module's own default: infra)."""
    out = {}
    for name, h in sorted(((data or {}).get("hosts") or {}).items()):
        if not isinstance(h, dict):
            continue
        block = h.get(h.get("role") or "node")
        block = block if isinstance(block, dict) else {}
        if "tang" not in (block.get("modules") or h.get("modules") or []):
            continue
        tang = block.get("tang") if isinstance(block.get("tang"), dict) else {}
        for ring in (tang.get("rings") if isinstance(tang.get("rings"), dict) else None) or {"infra": "7500"}:
            out.setdefault(str(ring), str(name))
    return out


def rings_of(data):
    """The network's rings by name (ring_holders)."""
    return sorted(ring_holders(data))


def ring_gaps(data):
    """{ring: why} for the rings that a desktop cannot reach at boot (clientagent.unlock_tree): their machine has neither a
    static IP address nor, as a master, a public one. Said beside the ring where it is ticked, before the install media are
    made with it."""
    hosts, out = (data or {}).get("hosts") or {}, {}
    for ring, name in ring_holders(data).items():
        h = hosts.get(name) or {}
        net = h.get("network") if isinstance(h.get("network"), dict) else {}
        block = h.get(h.get("role") or "node")
        vpn = (block if isinstance(block, dict) else {}).get("vpn-server")
        if not net.get("address") and not (h.get("role") == "master" and (vpn if isinstance(vpn, dict) else {}).get("wg_host")):
            out[ring] = "On %s, which has no static IP address: the desktop cannot reach it at boot" % name
    return out


def desk_settings(block, managed=None, tunnel=None, choice=None, rings=None, network_rings=(), apps=None, auto=None, boot_ssh=None):
    """A desktop's block with its settings changed (None: left as it is), checked: what goes through the VPN is the
    network's to set on a managed desktop only (`tunnel`: full unless said, split or off; `choice`: its person may change
    it between full and split, off unless said), its person's own on any other (clientagent.killswitch_masters); its rings are the network's; `apps` the Flatpak ids a managed
    one has; `auto` Auto-connect with two masters (clientagent.auto_connect: on unless said). KiwiError says what is wrong."""
    b = dict(block or {})
    if auto is not None:                    # (backlog 196, 18 Dec 2026: on by default, so only `false` is written)
        if auto not in (True, False):
            raise KiwiError("Auto-connect is on or off")
        if auto:
            b.pop("auto_connect", None)
        else:
            b["auto_connect"] = False
    if managed is not None:
        if managed:
            b["kind"] = "managed"
        else:
            b.pop("kind", None)
    if b.get("kind") != "managed":
        if tunnel or choice:
            raise KiwiError("the tunnel of an unmanaged desktop is its person's: the network sets it on a managed desktop")
        b.pop("tunnel", None)
        b.pop("tunnel_choice", None)
    else:
        if tunnel is not None:
            if tunnel and tunnel not in TUNNELS:
                raise KiwiError("the tunnel is full, split or off")
            if tunnel in ("", "full"):      # full: a managed desktop's own
                b.pop("tunnel", None)
            else:
                b["tunnel"] = tunnel
        if choice is not None:
            if choice not in (True, False):
                raise KiwiError("the tunnel's user choice is on or off")
            if choice:
                b["tunnel_choice"] = True
            else:
                b.pop("tunnel_choice", None)
        if b.get("tunnel") == "off" and b.get("tunnel_choice"):
            if choice:
                raise KiwiError("with the tunnel off there is no user choice: it is between full and split tunnel")
            b.pop("tunnel_choice")          # (set to off now: the choice goes with it)
    if apps is not None:
        from . import clientagent
        ids = clientagent.app_ids(apps)
        if ids and b.get("kind") != "managed":
            raise KiwiError("apps are put on managed desktops; on any other its person installs them")
        if ids:
            b["apps"] = ids
        else:
            b.pop("apps", None)
    if boot_ssh is not None or rings is not None:
        from . import config
        u = dict(b["unlock"]) if isinstance(b.get("unlock"), dict) else {}
        if boot_ssh is not None:
            if not isinstance(boot_ssh, bool):
                raise KiwiError("Switch Boot SSH on or off.")
            if boot_ssh:
                u["ssh"] = True
            else:
                u.pop("ssh", None)
        if rings is not None:
            if why := config.repeated_tang(rings):
                raise KiwiError(why)
            bad = [r for r in rings if r not in network_rings]
            if bad:
                raise KiwiError("no Tang server called %s in this network" % ", ".join(bad))
            u = dict(config.disk_unlock(u))
            if rings:
                u["rings"] = [r for r in network_rings if r in rings]
            else:
                u.pop("rings", None)
        if u:
            b["unlock"] = u
        else:
            b.pop("unlock", None)
    return b


# ---- how a desktop is installed (its install media read these; the owner, 7 Dec 2026: "what about others?
# disk? network? and so on") -----------------------------------------------------------------
INSTALL_DEFAULTS = {"system": "bluefin", "keymap": "us", "timezone": "", "lang": "en_US.UTF-8", "disk": "all",
                    "disk_key": "network", "network": "dhcp", "over_vpn": False}
_IP = r"(?:\d{1,3}\.){3}\d{1,3}"


def desk_install(block, **changes):
    """A desktop's `install:` block with these changes (None or absent: left as it is; "" back to its
    default), checked: its system, keyboard, time zone, language, the disk it goes on (all: every disk
    is wiped; a device path: that one alone), who keeps its LUKS password (network: the network, and
    its rings open the disk; own: its person, who sets it at the install), its network (dhcp, or a fixed address), a Wi-Fi to join and the IT department's
    SSH key. KiwiError says what is wrong."""
    from . import clientiso
    b = dict(block or {})
    inst = dict(b.get("install") or {}) if isinstance(b.get("install"), dict) else {}
    for key, value in changes.items():
        if value is None:
            continue
        value = value.strip() if isinstance(value, str) else value
        if key == "over_vpn" and value != "":
            if value not in (True, False, "yes", "no"):
                raise KiwiError("installed over the VPN: yes or no")
            value = value in (True, "yes")
        if value in ("", {}, []) or value == INSTALL_DEFAULTS.get(key):
            inst.pop(key, None)
            continue
        if key == "system" and value not in clientiso.SYSTEMS:
            raise KiwiError("its operating system is one of %s" % ", ".join(sorted(clientiso.SYSTEMS)))
        if key == "keymap" and not re.fullmatch(r"[a-z0-9-]{2,24}", value):
            raise KiwiError("its keyboard is a layout's short name, like us, de or fr")
        if key == "timezone" and not re.fullmatch(r"[A-Za-z0-9_+-]{1,32}(/[A-Za-z0-9_+-]{1,32}){0,2}", value):
            raise KiwiError("its time zone is one like Europe/Berlin")
        if key == "lang" and not re.fullmatch(r"[a-z]{2,3}_[A-Z]{2}(\.UTF-8)?", value):
            raise KiwiError("its language is one like en_US.UTF-8 or de_DE.UTF-8")
        if key == "disk" and value != "all" and not re.fullmatch(r"/dev/(disk/by-id/)?[A-Za-z0-9._:-]{2,80}", value):
            raise KiwiError("its disk is all (every disk of the desktop) or one device, like /dev/nvme0n1")
        if key == "disk_key" and value not in ("network", "own"):
            raise KiwiError("its LUKS password is network-managed (network) or user-set (own)")
        if key == "network":
            if value != "dhcp":
                if not isinstance(value, dict) or not re.fullmatch(_IP + r"/\d{1,2}", str(value.get("address") or "")) \
                        or not re.fullmatch(_IP, str(value.get("gateway") or "")):
                    raise KiwiError("its network is dhcp, or a static IP address with its default gateway: 192.168.1.40/24 and 192.168.1.1")
                dns = value.get("dns") or []
                if isinstance(dns, str):
                    dns = [x for x in re.split(r"[\s,]+", dns) if x]
                if not all(re.fullmatch(_IP, str(x)) for x in dns):
                    raise KiwiError("its DNS servers are addresses, like 192.168.1.1")
                value = {"address": value["address"], "gateway": value["gateway"], **({"dns": list(dns)} if dns else {})}
        if key == "wifi":
            if not isinstance(value, dict) or not value.get("ssid"):
                raise KiwiError("a Wi-Fi has its name")
            ssid, pw = str(value.get("ssid")), str(value.get("password") or "")
            if len(ssid) > 32 or re.search(r"[\"'\\\n]", ssid):
                raise KiwiError("the Wi-Fi's name is up to 32 characters, without quotes")
            if pw and (not 8 <= len(pw) <= 63 or re.search(r"[\"'\\\n]", pw)):
                raise KiwiError("the Wi-Fi's password is 8 to 63 characters, without quotes")
            value = {"ssid": ssid, **({"password": pw} if pw else {})}
        if key == "admin_key":
            if "\n" in value or not re.match(r"^(ssh-ed25519|ssh-rsa|ecdsa-sha2-[a-z0-9-]+|sk-[a-z0-9@.-]+) [A-Za-z0-9+/=]+( [^\"]*)?$", value):
                raise KiwiError("the admin SSH key is one SSH public key, like ssh-ed25519 AAAA… it@company")
        if key not in ("system", "keymap", "timezone", "lang", "disk", "disk_key", "network", "wifi", "admin_key", "over_vpn"):
            raise KiwiError("a desktop's install has no setting %s" % key)
        inst[key] = value
    if inst:
        b["install"] = inst
    else:
        b.pop("install", None)
    return b


def install_of(block, fleet_timezone=""):
    """A desktop's install settings, every one filled in: its own, else the defaults."""
    inst = (block or {}).get("install") if isinstance((block or {}).get("install"), dict) else {}
    out = dict(INSTALL_DEFAULTS, **{k: v for k, v in inst.items() if v not in (None, "")})
    out["timezone"] = out.get("timezone") or fleet_timezone or "UTC"
    return out


def where(machines, desks=()):
    """Where each machine and desktop stands, worked out from where it reports from (the owner, 2 Dec
    2026: "as dynamic as possible", because nodes move too). Each agent reports its router's card,
    summed (`place`), and a machine its own card too (`here`): what sees the same router stands at
    the same place, and what has a gateway node as its router stands where that node stands. A place
    is called what most machines reporting from it have as their written site (`network.site`).
    A machine that reports no place stands where it is written; a desktop at a place no machine stands
    at is `elsewhere`. Masters stay a group of their own. Sets m["site"], m["written_site"] and
    m["moved"] (carried to another site than its settings say: "moved here" on the page), and
    d["site"] for each desktop."""
    parent = {}

    def find(p):
        parent.setdefault(p, p)
        while parent[p] != p:
            parent[p] = parent[parent[p]]
            p = parent[p]
        return p

    def facts(m):
        return m.get("facts") if isinstance(m.get("facts"), dict) else {}
    standing = [m for m in machines if not is_master(m)]
    for m in standing:
        place, here = str(facts(m).get("place") or ""), str(facts(m).get("here") or "")
        if place:
            find(place)
            if here and here != place:      # what has this machine as its router stands where it stands
                parent[find(here)] = find(place)
    votes = {}
    for m in standing:
        place = str(facts(m).get("place") or "")
        if place:
            site = str(m.get("site") or "home")
            votes.setdefault(find(place), {}).setdefault(site, 0)
            votes[find(place)][site] += 1
    named = {root: sorted(v.items(), key=lambda kv: (-kv[1], kv[0].lower()))[0][0] for root, v in votes.items()}
    for m in machines:
        m["written_site"] = str(m.get("site") or "home")
        place = str(facts(m).get("place") or "")
        if not is_master(m) and place and find(place) in named:
            m["site"] = named[find(place)]
        m["moved"] = not is_master(m) and str(m.get("site") or "home") != m["written_site"]
    for d in desks:
        place = d.get("place") or ""
        d["site"] = named.get(find(place), ELSEWHERE) if place and place in parent else ELSEWHERE
    return machines, list(desks)


def reported(machines, kept=None, now=0):
    """What the control node keeps of where the machines report from (the fleet's state, `reported`; cli.site_of reads
    it): {machine: {site, since}} for each machine that reports from another site than its settings say (where()),
    `since` the first look that found it there. `kept`: the map so far. A machine that reports no place now (off,
    asleep, no agent) keeps what was found last, unless its settings say that site by now; one that reports from its
    own site again has none, a master never. `machines`: {name, role, standby_of, site (its settings'), facts}."""
    kept = kept if isinstance(kept, dict) else {}
    ms = [dict(m) for m in machines if m.get("name")]
    where(ms)
    out = {}
    for m in ms:
        name, before = m["name"], kept.get(m["name"])
        before = before if isinstance(before, dict) and isinstance(before.get("site"), str) else None
        if is_master(m):
            continue
        facts = m.get("facts") if isinstance(m.get("facts"), dict) else {}
        if not facts.get("place"):
            if before and before["site"] != m["written_site"]:
                out[name] = before
        elif m["moved"]:
            out[name] = before if before and before["site"] == m["site"] and before.get("since") else \
                {"site": m["site"], "since": int(now)}
    return out


def stands(machines, kept=None, now=0):
    """What the control node keeps of the place each machine reported last (the fleet's state, `stands`): {machine: {place,
    here, lan, since}}: its router's card and its own, summed (as where() reads them), its LAN address, `since` the first look
    that found it there. Of one that says nothing now (it waits at boot, it is off) the last stays. A master has none. Two machines with
    one router stand at one site, whatever their settings say (bootrelay.evidence)."""
    out = {}
    for m in machines:
        name, facts = m.get("name"), m.get("facts") if isinstance(m.get("facts"), dict) else {}
        if not name or is_master(m):
            continue
        before = (kept if isinstance(kept, dict) else {}).get(name)
        place = str(facts.get("place") or "")
        if not place:
            if isinstance(before, dict):
                out[name] = before
            continue
        is_now = {"place": place, "here": str(facts.get("here") or "")}
        lan = str(facts.get("lan") or "") or (str(before.get("lan") or "") if isinstance(before, dict) and before.get("place") == place else "")
        if lan:
            is_now["lan"] = lan
        same = isinstance(before, dict) and before.get("place") == place
        out[name] = dict(is_now, since=before["since"] if same and isinstance(before.get("since"), int) else int(now))
    return out


def part_chips(modules, room=34):
    """The parts a row of the Parts column shows, each a small chip with its module's name, the
    telling ones first, as many as fit in about `room` characters: ([names], how many more)."""
    first = parts_first(modules)
    shown, used = [], 0
    for name in first:
        if shown and used + len(name) + 2 > room:
            break
        shown.append(name)
        used += len(name) + 2
    return shown, len(first) - len(shown)


def parts_first(modules):
    """A machine's parts with the telling ones first. The table's column shows the start of the
    list: in the order they are set up, every row began with "VPN connection, Web address"."""
    modules = list(modules or [])
    return [m for m in modules if m not in EVERYWHERE] + [m for m in modules if m in EVERYWHERE]


def vpn_client_note(apps):
    """The ⓘ at the VPN address of a machine that stays on the VPN client for some of its apps (kiwi-modules' vpn_client_for)."""
    return "On the VPN client for %s: no direct connections to other machines, one master at a time." % ", ".join(apps) if apps else ""


VPN_OPEN_INFO = "What the VPN reaches on this machine: the ports of its apps. More with the setting vpn_ports."


def vpn_open_line(ways):
    """The ports of a machine that answer on the VPN (kiwi-modules' vpn_open), app by app: "ssh 22/tcp · reverse-proxy 80, 443/tcp"."""
    by = {}
    for w in ways or []:
        rows = by.setdefault(w["app"], [])
        say = "%s/%s%s" % (", ".join(str(p).replace(":", "-") for p in w["ports"]), w["proto"], " from %s" % w["source"] if w.get("source") else "")
        if say not in rows:
            rows.append(say)
    return " · ".join("%s %s" % (app, ", ".join(rows)) for app, rows in by.items())


def is_master(m):
    return m.get("role") == "master" or bool(m.get("standby_of"))


def state(m):
    """One state for a machine, from what was done to it and what the last look saw."""
    if m.get("locked") or m.get("stage") == "waits":
        return "unlock"
    if m.get("stage") == "installing":
        return "installing"
    if m.get("phase") in FRESH and m.get("state") in (None, "", "unknown", "down"):
        return "new"
    s = m.get("state") or "unknown"
    return s if s in WORDS else "unknown"


def as_planned(st, going):
    """The last look with the machines that are down on purpose (`going`: control.down) as what they are: restarting or switched
    off, with who and when, and no problem. The API's status keeps what the look saw, and `down` beside it."""
    by = {x["name"]: x for x in going or []}
    rows = []
    for h in st.get("hosts") or []:
        x = by.get(h.get("host"))
        if x and not h.get("locked") and (h.get("state") == "down" or not h.get("ok")):
            h = dict(h, state="off" if x["why"] == "poweroff" else "restarting", problems=[], notes=["Planned%s, %s" % (
                ", by %s" % x["by"] if x["by"] else "", util.at(x["at"]))], details=[
                    {"title": "Planned", "line": " · ".join([util.at(x["at"])] + (["by %s" % x["by"]] if x["by"] else [])), "info": ""}])
        rows.append(h)
    return dict(st, hosts=rows) if by else st


def slug(text):
    return re.sub(r"[^a-z0-9]+", "-", str(text or "").lower()).strip("-")


def parse(q):
    """The filter's text -> {"state": [...], "site": [...], "part": [...], "role": [...], "text": [...]}.
    The same key twice is either-or; different keys must all match; a bare word is part of a name."""
    f = {k: [] for k in KEYS + ("text",)}
    for word in str(q or "").split()[:20]:
        key, sep, value = word.partition(":")
        key = ALIAS.get(key.lower(), key.lower())
        if sep and key in KEYS:
            if value:
                f[key].append(value.lower())
        else:
            f["text"].append(word.lower())
    return f


def _state_is(key, value):
    return value == key or any(value in slug(w).split("-") or value == slug(w)
                               for w in (WORDS[key], WORDS_BEFORE.get(key, WORDS[key])))


def match(m, f, titles=None):
    """Does this machine pass the filter? `titles`: {module name: its title}."""
    titles = titles or {}
    if f["state"] and not any(_state_is(m["st"], v) for v in f["state"]):
        return False
    if f["site"] and not any(v in slug(m.get("site")) for v in f["site"]):
        return False
    if f["role"] and not any(v in slug(m.get("role")) or v in slug(m.get("kind")) for v in f["role"]):
        return False
    if f["part"]:
        mine = [(n.lower(), slug(titles.get(n))) for n in m.get("modules") or []]
        if not any(v == n or (t and slug(v) in t) for v in f["part"] for n, t in mine):
            return False
    name = (m.get("name") or "").lower()
    return all(w in name for w in f["text"])


def counts(ms):
    """[{key, words, level, n}] of the states these machines have, the worst first."""
    out = []
    for key, one, many, level in STATES:
        n = sum(1 for m in ms if m["st"] == key)
        if n:
            out.append({"key": key, "words": one if n == 1 else many, "level": level, "n": n})
    return out


def toggled(q, key, value):
    """The filter's text with `key:value` set, or taken out if it is in already."""
    words = str(q or "").split()
    mine = "%s:%s" % (key, value)
    rest = [w for w in words if not w.lower().startswith(key + ":")]
    return " ".join(rest if mine in [w.lower() for w in words] else rest + [mine])


def desk_match(d, f):
    """Does this desktop pass the filter? By its name, its site, role:desktop; a filter by state or
    part is about the machines."""
    if f["state"] or f["part"] or [r for r in f["role"] if r != "desktop"]:
        return False
    if f["site"] and not any(v in slug(d.get("site")) for v in f["site"]):
        return False
    return all(w in d["name"].lower() for w in f["text"])


def table(machines, q="", titles=None, desks=()):
    """{all, shown, counts, groups, q, filtered}: every machine with its state (`st`), the ones
    the filter leaves, the counts of all of them, and the shown ones by site, each site's desktops
    (`desks`, with their site from where()) under its machines."""
    for m in machines:
        m["st"] = state(m)
    f = parse(q)
    shown = [m for m in machines if match(m, f, titles)]
    seen = [d for d in desks if desk_match(d, f)]
    # the masters are a group of their own, above the sites (the owner, 20 Nov 2026): a master is
    # the network's middle, mostly a rented server, not one of the machines "at home"
    by = {}
    for m in shown:
        by.setdefault((0, MASTERS) if is_master(m) else (1, m.get("site") or "home"), []).append(m)
    for d in seen:                  # (a place nobody stands at comes last)
        by.setdefault((2, ELSEWHERE) if d.get("site") == ELSEWHERE else (1, d.get("site") or "home"), [])
    order = {k: i for i, (k, _one, _many, _level) in enumerate(STATES)}
    groups = []
    for first, site in sorted(by, key=lambda k: (k[0], k[1].lower())):
        ms = sorted(by[(first, site)], key=lambda m: (order[m["st"]], bool(m.get("standby_of")), m["name"]))
        ds = [] if first == 0 else [d for d in seen if (d.get("site") or "home") == site]
        c = counts(ms)
        groups.append({"site": site, "slug": slug(site), "machines": ms, "desktops": ds, "counts": c, "masters": first == 0,
                       "level": c[0]["level"] if c else "plain", "fine": bool(ms) and all(x["key"] == "ok" for x in c)})
    return {"all": len(machines), "shown": len(shown), "counts": counts(machines), "groups": groups,
            "q": " ".join(str(q or "").split()), "filtered": len(shown) != len(machines) or len(seen) != len(desks),
            "desks": len(seen), "sites": sorted({m.get("site") or "home" for m in machines} | {d.get("site") for d in desks if d.get("site")},
                                               key=lambda s: s.lower())}


# What a controller (the Android app) reads of the table (GET /api/machine-table): each row as the page
# shows it, nothing more: no facts, no output, no address. A field the page adds later does not reach it.
TABLE_MACHINE = ("name", "st", "role", "kind", "standby_of", "site", "moved")
TABLE_DESKTOP = ("name", "state", "site")


def table_json(t):
    """table()'s answer as JSON for a controller: {all, shown, filtered, q, counts, sites, groups}, each
    group {site, masters, level, fine, counts, machines, desktops}; a machine's `kind` is the Role
    column's words (kind()), `moved` whether it was carried to another site (where())."""
    def machine(m):
        row = {k: m.get(k) for k in TABLE_MACHINE}
        row.update(kind=kind(m.get("role"), m.get("standby_of") or ""), standby_of=m.get("standby_of") or "",
                   site=str(m.get("site") or "home"), moved=bool(m.get("moved")))
        return row
    return {"all": t["all"], "shown": t["shown"], "filtered": t["filtered"], "q": t["q"], "counts": t["counts"],
            "sites": t["sites"],
            "groups": [{"site": g["site"], "masters": g["masters"], "level": g["level"], "fine": g["fine"], "counts": g["counts"],
                        "machines": [machine(m) for m in g["machines"]],
                        "desktops": [{k: d.get(k) for k in TABLE_DESKTOP} for d in g["desktops"]]} for g in t["groups"]]}


def device_names(folder):
    """The devices of a network by their WireGuard configs in secrets/devices (NAME@MASTER.conf is a device's config
    from a second master, not a device of its own)."""
    import os
    from . import access
    try:
        files = os.listdir(folder)
    except FileNotFoundError:
        return []
    except OSError as e:
        raise access.DeviceError("The list of VPN devices could not be read.") from e
    return sorted(f[:-5] for f in files if f.endswith(".conf") and access.DEVICE.fullmatch(f[:-5]))      # (a sync's conflict copy is no device)


def whose_of(folder):
    """The record of whose the controllers and the devices are, beside `folder` (secrets/devices); {} where there is none."""
    import json
    import os
    from . import util
    try:
        got = json.loads(util.read_text(os.path.join(os.path.dirname(folder), "controllers.json")))
        return got if isinstance(got, dict) else {}
    except (OSError, ValueError):
        return {}


def persons_of(whose):
    """{device: its person} by the controllers' record (secrets/controllers.json): a controller's own device by its controller."""
    from . import persons
    out = {n: e["person"] for n, e in persons.record(whose).items()}
    for n, e in (whose.get("controllers") or {}).items():
        if e.get("person") and e["person"] not in ("*", "-"):
            out.update({x: e["person"] for x in (n, (e.get("device") or {}).get("name")) if x})
    return out


def device_rows(folder, names, info):
    """Every device with what its WireGuard config says: [{name, address, group, master, site, split, places, internet,
    own_key, tunnel_choice}]. `tunnel_choice`: may the person of a controller's own phone change its tunnel (None: no such phone;
    from the record of whose the controllers are, beside `folder`)? Its address and what goes through the tunnel are read; its key stays where it is. With two masters in use
    (two-masters.md): its address on each (`places`), and the master that carries its Internet (`internet`, its first
    peer). The control page (control.device_rows) and Kiwi Server read them the same way."""
    import ipaddress
    import os
    from . import util, wgconf
    from . import access
    groups = (info or {}).get("groups") or {}
    member_of, closed = (info or {}).get("member_of") or {}, (info or {}).get("no_group") or ""
    admin, never = set((info or {}).get("admin_groups") or []), set((info or {}).get("admin_blocked") or [])
    waits, ways = (info or {}).get("groups_wait") or {}, (info or {}).get("group_exits") or {}
    two = masters_in_use(info)
    # the master a device connects to (its Endpoint) and that master's site
    masters = {str(h.get("wg_host")): (h["name"], h.get("site") or "home") for h in (info or {}).get("hosts") or [] if h.get("wg_host")}
    nets = []
    for g, cidr in groups.items():
        try:
            nets.append((g, ipaddress.ip_network(str(cidr), strict=False)))
        except ValueError:
            pass
    whose = whose_of(folder)
    try:
        own = {d["name"]: d.get("tunnel_choice") is True for d in (e.get("device") for e in whose["controllers"].values()) if d}
    except (KeyError, TypeError, AttributeError):
        whose, own = {}, {}
    persons = persons_of(whose)
    out = []
    for n in names:
        access.check_device(n, temporary=True)
        try:
            text = util.read_text(os.path.join(folder, n + ".conf"))
        except (OSError, UnicodeError):
            text = ""
        try:
            addr = access.checked_address(n, access.device_address(text, (info or {}).get("mesh")))
        except access.DeviceError:          # one broken config: its own row says so, the other devices stay in the list
            addr = ""
        allowed = re.search(r"^\s*AllowedIPs\s*=\s*(.*)$", text, re.M)
        end = re.search(r"^\s*Endpoint\s*=\s*(\S+)", text, re.M)
        at = masters.get(end.group(1).rsplit(":", 1)[0].strip("[]") if end else "", ("", ""))
        group = ""
        # with two masters its config has an address on each, its exit's first: the group is by the one in the groups' range
        every = re.search(r"^\s*Address\s*=\s*(.*)$", text, re.M)
        for a in [addr] + [x.strip().split("/")[0] for x in (every.group(1).split(",") if every else [])]:
            try:
                ip = ipaddress.ip_address(a) if a else None
                group = next((g for g, net in nets if ip is not None and ip in net), "")
            except ValueError:
                continue
            if group:
                break
        # its groups: the ones named for it, else the one of its address's range; in none it reaches nothing, or, from before, everything
        mine, reaches = ([group], "") if group and n not in member_of else \
            access.its_groups({}, member_of, n, addr, closed) if addr else (list(member_of.get(n) or []), "unknown")
        wait = waits.get(n)
        row = {"name": n, "address": addr, "group": ", ".join(mine), "groups": mine, "reaches": reaches,
               "admin": reaches == "everything" or bool(admin & set(mine) and not never & set(mine)),
               "exit_from": next((g for g in mine if ways.get(g)), "") if len({ways[g] for g in mine if ways.get(g)}) > 1 else "",
               "waits": wait, "master": at[0], "site": at[1],
               "split": bool(allowed) and "0.0.0.0/0" not in allowed.group(1), "places": [], "internet": "",
               "tunnel_choice": own.get(n), "person": persons.get(n, ""),
               "own_key": wgconf.own_key(text)}         # its key made on the phone: nothing here to scan
        if two:         # a phone's one config has both; a computer's agent has a config per master
            configs = {two[0]["name"]: text}
            for x in two[1:]:
                try:
                    configs[x["name"]] = util.read_text(os.path.join(folder, "%s@%s.conf" % (n, x["name"])))
                except OSError:
                    pass
            row.update(places=device_places(configs, two),
                       internet=internet_of(configs, two, groups, (info or {}).get("exits"), mine))
        out.append(row)
    return out


def device_groups(d):
    """The VPN groups in a device's row, the first one first."""
    return list(d["groups"] if d.get("groups") is not None else [d["group"]] if d.get("group") else [])


def device_table(rows, q=""):
    """The Devices table: {all, shown, q, filtered, devices, groups, sites}. The filter's text:
    `group:NAME` and `site:NAME` (twice is either-or) and bare words, each a part of a name or the
    start of an address. `groups`: [{group, n}] of all devices, for the counts above the table.
    `sites`: the shown devices by the site of the master they connect to, [{site, slug, devices}],
    as the Machines table (ui.md); one site: one group."""
    wanted, sites, words = [], [], []
    for word in str(q or "").split()[:20]:
        key, sep, value = word.partition(":")
        if sep and key.lower() == "group":
            if value:
                wanted.append(value.lower())
        elif sep and key.lower() == "site":
            if value:
                sites.append(slug(value))
        else:
            words.append(word.lower())

    def ok(d):
        if wanted and not {g.lower() for g in device_groups(d)} & set(wanted):
            return False
        if sites and slug(d.get("site") or "") not in sites:
            return False
        mine = [d.get("address") or ""] + [x.get("address") or "" for x in d.get("places") or []]     # (a place it has not yet is empty)
        return all(w in d["name"].lower() or any(a.startswith(w) for a in mine if a) for w in words)
    shown = sorted((d for d in rows if ok(d)), key=lambda d: ((d.get("group") or "~"), d["name"]))
    names = sorted({g for d in rows for g in device_groups(d)})
    by = {}
    for d in shown:
        by.setdefault(d.get("site") or "", []).append(d)
    return {"all": len(rows), "shown": len(shown), "q": " ".join(str(q or "").split()), "filtered": len(shown) != len(rows),
            "devices": shown, "groups": [{"group": g, "n": sum(1 for d in rows if g in device_groups(d))} for g in names if g],
            "sites": [{"site": s, "slug": slug(s), "devices": by[s]} for s in sorted(by, key=lambda s: (s == "", s.lower()))],
            "site_names": sorted({d.get("site") for d in rows if d.get("site")}, key=str.lower)}


# ---- two masters in use (docs/design/two-masters.md): what the page and the app show of them. With one
# master every function here gives nothing, and nothing changes anywhere ---------------------------------
def masters_in_use(listing):
    """[{name, mesh, address, dns, wg_host}] of the network's masters in use, from `list --porcelain`, the first
    master first; [] when the network has one."""
    ms = [x for x in (listing or {}).get("masters") or [] if isinstance(x, dict) and x.get("name")]
    return ms if len(ms) > 1 else []


def answer_words(st):
    """Whether a master answers now, in words, from its state in the last look: (words, level)."""
    if st in ("ok", "warn", "bad"):
        return "reachable", "ok"
    if st == "down":
        return "unreachable", "bad"
    return WORDS.get(st, "pending"), "warn" if st == "unlock" else "plain"


def masters_now(masters, machines):
    """Each master in use with whether it answers now (its state in the last look, nothing asked here):
    [{name, mesh, address, state, answers, words, level, away_from}], and the sentence that says who carries the network
    when one does not answer ("" when both do, or neither). `away_from`: which machines get no answer from one that
    answers elsewhere (cli.name_masters_away), in words."""
    by = {m.get("name"): m for m in machines or []}
    out = []
    for x in masters or []:
        st = state(by[x["name"]]) if x["name"] in by else "unknown"       # (one that waits for its key: said so)
        words, level = answer_words(st)
        lost = [n for n, m in by.items() if any(a.get("name") == x["name"] for a in (m.get("facts") or {}).get("masters_away") or [])]
        out.append(dict(x, state=st, answers=level == "ok", words=words, level=level,
                        away_from="unreachable from " + factsmod.listed(sorted(lost), 30) if lost and level == "ok" else ""))
    up = [x["name"] for x in out if x["answers"]]
    gone = [x["name"] for x in out if x["state"] == "down"]
    line = ("%s %s unreachable: %s carries the network until %s back" % (
        " and ".join(gone), "is" if len(gone) == 1 else "are", " and ".join(up) if len(up) < 4 else "one of the other %d" % len(up), "it is" if len(gone) == 1 else "they are")
        if gone and up else "")
    return out, line


def mesh_of(masters):
    """{master: its own range} of the masters in use, for the Machines table's masters and a master's page: a second
    master's range for phones with the plain WireGuard app (docs/design/one-address.md). "" for the network's first
    master, whose range is the network's VPN subnet, and for any other machine."""
    first = str((masters[0].get("mesh") if masters else "") or "")
    return {x["name"]: (x.get("mesh") or "") if (x.get("mesh") or "") != first else "" for x in masters or []}


def _addresses(text):
    out = []
    for m in re.finditer(r"(?im)^\s*Address\s*=\s*(.+)$", text or ""):
        out += [a.strip().split("/")[0] for a in m.group(1).split(",") if a.strip()]
    return out


def _in(addr, mesh):
    import ipaddress
    try:
        return ipaddress.ip_address(addr) in ipaddress.ip_network(str(mesh), strict=False)
    except ValueError:
        return False


def _peers(text):
    """[(the Endpoint's host, [its AllowedIPs])] of a config's peers, in its order."""
    out = []
    for m in re.finditer(r"(?ims)^\s*\[Peer\]\s*$(.*?)(?=^\s*\[|\Z)", text or ""):
        end = re.search(r"(?im)^\s*Endpoint\s*=\s*(\S+)", m.group(1))
        allowed = re.search(r"(?im)^\s*AllowedIPs\s*=\s*(.*)$", m.group(1))
        out.append((end.group(1).rsplit(":", 1)[0].strip("[]") if end else "",
                    [a.strip() for a in (allowed.group(1) if allowed else "").split(",") if a.strip()]))
    return out


def _same_net(a, b):
    import ipaddress
    try:
        return ipaddress.ip_network(str(a), strict=False) == ipaddress.ip_network(str(b), strict=False)
    except ValueError:
        return False


def peer_masters(text, masters):
    """Which master each peer of a config is: [name, or ""], in the config's order. A device has one address on every
    master (docs/design/one-address.md), so the address says nothing: a peer is known by its Endpoint (the master's
    wg_host), else by the master's own range among what it carries (the VPN subnet for the first, its range for phones
    for a second one), else it is the one master that is left."""
    peers, masters = _peers(text), list(masters or [])
    names = []
    for host, _allowed in peers:
        named = [x["name"] for x in masters if host and x.get("wg_host") == host]
        names.append(named[0] if len(named) == 1 else "")
    for i, (_host, allowed) in enumerate(peers):
        if not names[i]:
            mine = [x["name"] for x in masters if x["name"] not in names and any(_same_net(a, x.get("mesh")) for a in allowed)]
            names[i] = mine[0] if len(mine) == 1 else ""
    left = [x["name"] for x in masters if x["name"] not in names]
    if names.count("") == 1 and len(left) == 1:
        names[names.index("")] = left[0]
    return names


def device_places(configs, masters):
    """A device's place on each master in use, from its WireGuard configs ({master: text}: NAME.conf under the first
    master's name, NAME@MASTER.conf where a master issued one of its own): [{master, address}] in the masters' order.
    Its address is the same on every master it has a place on: one it has a config of, or a peer for in its one
    config; "" for a master it has no place on."""
    masters, configs = list(masters or []), dict(configs or {})
    if not masters:
        return []
    joined = configs.get(masters[0]["name"], "")
    own = (_addresses(joined) or [""])[0]
    in_one = peer_masters(joined, masters) if len(_peers(joined)) > 1 else [masters[0]["name"]] if joined else []
    out = []
    for x in masters:
        text = configs.get(x["name"], "") if x is not masters[0] else ""
        out.append({"master": x["name"], "address": (_addresses(text) or [""])[0] if text else own if x["name"] in in_one else ""})
    return out


def places_by(places):
    """A machine's or a device's places on the masters by address, for a row that says a thing once: [(address,
    [master, ...])] in the masters' order. One VPN address on every master is one entry; a master it has no place on yet
    is an entry of its own, with "" for the address."""
    out = []
    for p in places or []:
        a = p.get("address") or ""
        entry = next((e for e in out if e[0] == a), None)
        if entry is None:
            entry = (a, [])
            out.append(entry)
        entry[1].append(p.get("master") or "")
    return out


def internet_master(text, masters, owner=""):
    """The master that carries a device's Internet: its config's first peer, when that peer takes everything
    (AllowedIPs 0.0.0.0/0); "" for a device that sends only the network through the VPN. Which master the peer is:
    peer_masters; a config with one peer that names none is `owner`'s (the master that issued it)."""
    peers = _peers(text)
    if not peers or not masters or "0.0.0.0/0" not in peers[0][1]:
        return ""
    return peer_masters(text, masters)[0] or (owner if len(peers) == 1 else "")


def internet_of(configs, masters, groups=None, exits=None, mine=None):
    """The master that carries a device's Internet, from its configs ({master: config text}, the network's first
    master's under its name). A phone's one config has a peer per master: its first peer says it (internet_master).
    A computer has a config per master, and its agent makes its first connection to its group's exit
    (`exits`: {group: master}, `groups`: {group: subnet}; `mine`: its groups where they are named), else to the network's first master."""
    first = (configs or {}).get(masters[0]["name"], "") if masters else ""
    if not first:
        return ""
    if len(re.findall(r"(?im)^\s*\[Peer\]\s*$", first)) != 1:
        return internet_master(first, masters)
    addr = (_addresses(first) or [""])[0]
    group = next((g for g, net in (groups or {}).items() if _in(addr, net)), "")
    way = next((exits[g] for g in ([group] if mine is None else mine) if (exits or {}).get(g)), masters[0]["name"])
    if not configs.get(way):
        way = masters[0]["name"]
    return internet_master(configs[way], masters, way)


def desk_exit(facts, masters):
    """The master that carries a desktop's Internet now, as its agent reports it: where that connection asks its master
    (`exit_via`: the master's `dns`), else `exit a` or `exit b` in the network's order; the network's gateway on a LAN its agent checked (`exit_gateway`, agent 32: Auto-connect); "" when
    it does not say (one master, or not everything through the VPN)."""
    facts = facts or {}
    if facts.get("exit_gateway") and masters:
        return str(facts["exit_gateway"])
    via = str(facts.get("exit_via") or "")
    if via:
        return next((x["name"] for x in masters or [] if via in (x.get("dns"), x.get("address"))), "")
    i = {"a": 0, "b": 1}.get(str(facts.get("exit") or ""))
    return masters[i]["name"] if i is not None and i < len(masters or []) else ""
