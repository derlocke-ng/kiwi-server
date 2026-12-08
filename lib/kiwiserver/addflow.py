"""Adding a machine, the same in the app and on the control page: what it is, then how it gets its
system, then what it does (its parts) and its name. Every way is a form the control node does itself,
never a command to type (2 Dec 2026: the page had three loose forms that wrote a line into the file
and stopped, then ways that ended in kiwi-server commands): `stick` (the starter stick's take-in),
`media` (added; its page's next steps make its install media), `debian` (taken over as it runs, its
login's password given once), `bare`, `master` (at netcup or elsewhere), `standby` (a second rented
server), `board` (an Armbian image made for it), `router` (its script run on it, its password given
once), `desktop` (a person's computer)."""

KINDS = (
    ("home", "Node", "A PC or a small server at a site: at home, at an office"),
    ("rented", "Master", "A rented server at a hosting provider (netcup or another); a second one: a standby master"),
    ("board", "Board", "A node on an Odroid, a Rock Pi and the like"),
    ("desktop", "Desktop", "A person's PC or laptop with Kiwi Agent"),
    ("router", "Router", "An OpenWrt router: your LAN onto the VPN"),
)

# a word for each step's question
ASK = {"kind": "Kind", "way": "Install method", "what": "Preset and name"}


def ways(kind, alone=False, master=""):
    """The ways a machine of this kind gets its system: [{key, title, text, form}].
    `alone`: the network has no master yet; `master`: its name when it has one."""
    if kind == "home":
        return [
            dict(key="stick", title="It runs the starter stick", form="stick",
                 text="Its screen shows its IP address and a setup code: it is adopted and set up from here."),
            dict(key="media", title="Install media made here", form="media",
                 text="A file for a USB stick, made here; the machine installs itself from it."),
            dict(key="debian", title="It runs Debian already", form="debian",
                 text="Adopted as it is: its user name and password, given once, put the network's SSH key on it; "
                      "the password is kept nowhere."),
            dict(key="bare", title="Only its OS, a role later", form="bare",
                 text="A bare machine: its operating system and nothing else yet; its role later, in its settings."),
        ]
    if kind == "rented":
        if alone:
            return [
                dict(key="netcup", title="A server at netcup", form="master",
                     text="Log in at netcup, pick the server; it is installed for you (everything on it is erased)."),
                dict(key="elsewhere", title="A server at another hosting provider", form="master",
                     text="Its install media are made here; you upload them at your hosting provider as an ISO."),
            ]
        return [dict(key="standby", title="Standby master", form="standby",
                     text="A second rented server: failover for your master%s, it takes over when the master is gone; its "
                          "install media are made here." % (" (%s)" % master if master else ""))]
    if kind == "board":
        return [
            dict(key="image", title="A disk image made for it", form="board",
                 text="Armbian for the board, with the network in it, made here; you write it to its SD card."),
            dict(key="debian", title="It runs Armbian or Debian already", form="debian",
                 text="Adopted as it is: its user name and password, given once, put the network's SSH key on it; "
                      "the password is kept nowhere."),
        ]
    if kind == "desktop":
        return [dict(key="desktop", title="A desktop", form="desktop",
                     text="Added here; then its enrolment code for Kiwi Agent, or install media that enrol it by themselves.")]
    if kind == "router":
        return [dict(key="openwrt", title="An OpenWrt router", form="router",
                     text="Its LAN onto your VPN: its IP address and root password, given once and kept nowhere; it goes "
                          "onto the VPN and its script is run there for you.")]
    return []


def way(kind, key, alone=False, master=""):
    """One way of `ways`, or None."""
    return next((w for w in ways(kind, alone, master) if w["key"] == key), None)


# the parts, grouped by what they are for, in the order one looks for them (the app's Settings, Add a part)
GROUPS = (("productivity", "Productivity"), ("storage", "Storage"), ("network", "Network"),
          ("security", "Security"), ("gaming", "Gaming"), ("core", "Core"), ("system", "System"))
IMPLIED = ("vpn-client",)          # every machine on the VPN has it: not a choice


def parts(modules, node_type="node"):
    """The parts a machine of this kind may run, from the module catalogue (`roles --porcelain`'s
    modules, or the app's module_schemas' values): [(group, [{name, title, text}])], each by its
    module's name."""
    by = {}
    for m in modules or []:
        if node_type not in (m.get("node_types") or ["node"]) or m.get("name") in IMPLIED:
            continue
        text = " ".join(str(m.get("description") or "").split())
        first = text.split(". ")[0].rstrip(".")
        by.setdefault(m.get("category") or "system", []).append(
            {"name": m["name"], "title": m.get("title") or m["name"], "text": first[:140]})
    known = [k for k, _t in GROUPS]
    out = [(title, sorted(by[k], key=lambda x: x["name"])) for k, title in GROUPS if by.get(k)]
    out += [(k, sorted(v, key=lambda x: x["name"])) for k, v in sorted(by.items()) if k not in known]
    return out


def starts(roles, node_type="node"):
    """Where the ticks start: the role's presets [(key, title, modules)], its modules as they are
    written for it (the first is the suggestion)."""
    role = next((r for r in roles or [] if r.get("name") == node_type), None) or {}
    return [(k, str(v.get("title") or k), [m for m in v.get("modules") or [] if m not in IMPLIED])
            for k, v in (role.get("presets") or {}).items()]


def picked(ticked, catalogue, node_type="node"):
    """The parts ticked, checked against what a machine of this kind may run; KiwiError-free: what is
    not a part is left out (a page's form can be sent by hand)."""
    allowed = {x["name"] for _g, xs in parts(catalogue, node_type) for x in xs}
    return [m for m in dict.fromkeys(str(t) for t in ticked or []) if m in allowed]
