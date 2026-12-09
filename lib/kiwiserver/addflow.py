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
    ("desktop", "Desktop", "A person's PC or laptop with Kiwi Agent: Add smartphone or PC, at its desktop step"),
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


# ---- the forms as data, for the API (GET /api/machines/add): the page's add.html, field by field ------
# The page draws its forms in its template; these are the same fields with the same words, for Kiwi on a
# phone to draw natively. tests/test_api_provision.py holds the two together (every input of a form here,
# every field here on the form).

# the boards the page's Board field suggests: their names at dl.armbian.com (any other name is taken too)
BOARDS = ("odroidm1", "odroidn2", "odroidc4", "odroidhc4", "rockpi-e", "rockpi-4b", "rock-5b", "orangepi5", "rpi4b")
# the operating systems a form offers (the others come with a way: coreos with the starter stick, armbian
# with a board)
OS_CHOICES = (("ucore", "uCore (updates itself, rolls back)"), ("debian", "Debian 13"))
FRUIT = "Empty: it is named after a fruit."
PLAIN_DISK = ("Tick to accept it: its passwords and keys then rest on a disk that whoever takes it can read. Without "
              "the tick, a machine whose disk is not encrypted gets none of them and is not adopted.")
PLAIN_CARD = ("Tick to accept it: the disk image made here is not encrypted, so its passwords and keys rest on an SD "
              "card or eMMC that whoever takes it can read. Without the tick, the board gets none of them and is not set up.")
STATIC = "An address in your LAN that nothing else uses, like 192.168.1.30. Empty: DHCP (your router gives it one)."

# where the page's form for each way posts
ROUTES = {"stick": "/machines/take-in", "media": "/machines/add", "debian": "/machines/adopt", "bare": "/machines/bare",
          "master": "/machines/add-master", "standby": "/machines/standby", "board": "/machines/board",
          "router": "/machines/router", "desktop": "/devices/computer-add"}


def _f(name, label, kind="text", help="", required=False, default=None, **more):
    return dict({"name": name, "label": label, "type": kind, "help": help, "required": required, "default": default}, **more)


def fields(form, router="", presets=(), groups=(), default_group="", provider=None):
    """The fields of a way's form (ways()[i]["form"]), as add.html draws them: [{name, label, type, help, required,
    default, ...}]. `type`: text, password, choice (`choices`: [{value, label}]), check (true or false), apps (the
    module names ticked, from GET /api/machines/add's `apps`), sign-in and server (a hosting provider's login
    and the server picked from its list). `router`: the default gateway the network knows ("" asks for it,
    as the page does); `presets`: starts(); `groups`: the control node's group_choices() for a desktop;
    `provider`: (id, name) of the hosting provider of the master's `netcup` way."""
    def picker():
        return [_f("preset", "Preset", "choice", "Where the ticks start; then tick what else it runs.", default="cloud",
                   choices=[{"value": k, "label": t, "apps": ms} for k, t, ms in presets]),
                _f("modules", "Apps", "apps", "The apps it runs, by their module names. Left out: the preset's.")]
    name = _f("name", "Name", help=FRUIT)
    asked_gateway = [] if router else [_f("gateway", "Default gateway", placeholder="192.168.1.1", help=(
        "Your router's address: no machine of this network reports it yet, and this one keeps the IP address it has. "
        "Like 192.168.1.1." if form == "stick" else "Needed with a static IP address: no machine of this network "
        "reports your router's address yet. Like 192.168.1.1."))]
    os_pick = _f("target", "Operating system", "choice", default="ucore", choices=[{"value": k, "label": t} for k, t in OS_CHOICES])
    if form == "stick":
        return [_f("address", "IP address", required=True, placeholder="192.168.1.40"),
                _f("code", "Setup code", required=True, placeholder="abcd-1234",
                   help="The code on the machine's screen: it shows that you are at that machine.")] + picker() + [name] + asked_gateway
    if form == "debian":
        return [_f("address", "IP address", required=True, placeholder="192.168.1.40", help="It keeps it as its static IP address."),
                _f("login", "User name", required=True, default="root"),
                _f("password", "Password", "password", "Used once to put the network's SSH key on it (and for sudo), kept nowhere.",
                   required=True)] + picker() + [name,
                _f("gateway", "Default gateway", default=router if router and router != "?" else "", placeholder="192.168.1.1",
                   help="The router of the LAN it is in now. Filled in: your network's; change it for a machine elsewhere."),
                _f("plain", "Disk not encrypted", "check", default=False, info=PLAIN_DISK)]
    if form == "media":
        return picker() + [_f("address", "Static IP address", help=STATIC)] + asked_gateway + [name, dict(os_pick, advanced=True)]
    if form == "master":
        picked = []
        if provider:
            pid, pname = provider
            picked = [_f("hoster", "Log in at %s and pick it" % pname, "sign-in", provider=pid,
                         help="Log in at %s in your browser: its servers are listed, and the one you pick is installed for you "
                              "later (everything on it is erased then)." % pname),
                      _f("provider_server", "Your server at %s" % pname, "server", provider=pid)]
        return picked + [
            _f("address", "Public IP address", required=not provider,
               help="The IPv4 address your hosting provider shows, like 203.0.113.7, or a dynamic DNS name for a master at "
                    "home." + (" Picked above: filled in." if provider else "")),
            _f("name", "Name", help="Empty: it is named after a fruit dish.", advanced=True)]
    if form == "standby":
        return [_f("address", "Public IP address", required=True, placeholder="203.0.113.8", help="As your hosting provider shows it."),
                _f("name", "Name", help="Empty: the master's name with -b.")]
    if form == "board":
        return [_f("board", "Board", required=True, placeholder="odroidm1", help="Its name at dl.armbian.com.",
                   suggestions=list(BOARDS))] + picker() + [_f("address", "Static IP address", help=STATIC)] + asked_gateway + [
                name, _f("plain", "SD card not encrypted", "check", default=False, info=PLAIN_CARD)]
    if form == "router":
        from . import addone
        return [_f("name", "Name", required=True, default="router"),
                _f("address", "IP address", required=True, placeholder="192.168.1.1"),
                _f("password", "Root password", "password", "Used once to run its script there, kept nowhere.", required=True),
                _f("full", "Traffic through the VPN", "choice", default="no", info=addone.TRAFFIC_INFO,
                   choices=[{"value": "yes", "label": "Full tunnel"}, {"value": "no", "label": "Split tunnel"}])]
    if form == "desktop":
        from . import addone
        out = [_f("name", "Name", required=True, placeholder="annas-laptop"),
               _f("vpn", "On the VPN", "check", default=True, info="Its machine agent sets up its VPN connection, and keeps it.")]
        if groups:
            out.append(_f("group", "Group", "choice", default=default_group or None, info=addone.GROUP_INFO,
                          choices=[{"value": g["name"], "label": g["name"] + (": %s" % g["says"] if g.get("says") else "")}
                                   for g in groups]))
        return out + [_f("traffic", "Traffic through the VPN", "choice", default="network", info=addone.TRAFFIC_INFO,
                         choices=[{"value": k, "label": t} for k, t in addone.TRAFFIC_CHOICES])]
    if form == "bare":
        return [name, os_pick]
    return []


# a KiwiError of Add a machine's functions, by the field it is about: (words in it, the field), the first that fits
WRONG = (("setup code", "code"), ("not the code", "code"), ("already a machine called", "name"), ("not a machine name", "name"),
         ("a name for", "name"), ("ending in -join", "name"), ("which preset", "preset"), ("gateway node leads", "preset"),
         ("operating system", "target"), ("which board", "board"), ("default gateway", "gateway"),
         ("login is a user name", "login"), ("password", "password"), ("hosting provider's list", "provider_server"),
         ("login at the hosting provider", "hoster"), ("looks like", "address"), ("static ip address", "address"),
         ("inside a home network", "address"), ("public ip address", "address"), ("address", "address"))


def wrong_field(message, names):
    """The field of `names` a refusal is about, or None."""
    low = str(message).lower()
    return next((f for words, f in WRONG if words in low and f in names), None)
