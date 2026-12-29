"""Adding a machine, the same in the app and on the control page: what it is, then how it gets its
system, then what it does (its parts) and its name. Every way is a form the control node does itself,
never a command to type (2 Dec 2026: the page had three loose forms that wrote a line into the file
and stopped, then ways that ended in kiwi-server commands): `stick` (the starter stick's take-in),
`media` (added; its page's next steps make its install media), `debian` (taken over as it runs, with
a key or a password given once), `bare`, `master` (at netcup or elsewhere), `standby` (a second rented
server), `board` (an Armbian image made for it), `router` (its script run on it, its password given
once), `desktop` (a person's computer)."""

from . import targets as systems
from . import providers

KINDS = (
    ("home", "Node", "Server at a site"),
    ("rented", "Master", "Rented server"),
    ("board", "Board", "Odroid, Rock Pi and others"),
    ("desktop", "Desktop", "A person's PC"),
    ("router", "Router", "OpenWrt"),
)

# a word for each step's question
ASK = {"kind": "Kind", "way": "Install method", "what": "Preset and name"}


def ways(kind, alone=False, master=""):
    """The ways a machine of this kind gets its system: [{key, title, text, form}].
    `alone`: the network has no master yet; `master`: its name when it has one."""
    if kind == "home":
        return [
            dict(key="stick", title="Starter stick", form="stick", text="Adopted by its setup code"),
            dict(key="media", title="Install media", form="media", text="USB stick made here"),
            dict(key="debian", title="Debian", form="debian", text="Adopted as it runs"),
            dict(key="bare", title="Bare", form="bare", text="OS only, role later"),
        ]
    if kind == "rented":
        if alone:
            # (`untested`: nobody tried it with an account yet. Its text says so too, for an app that shows only that)
            return [dict(key=p.id, title=p.name, form="master", text="Installed for you" if providers.installs(p.id) else providers.iso_way(p.id),
                         **({"untested": True} if p.untested else {}))
                    for p in providers.hosters().values()] + [
                dict(key="elsewhere", title="Other provider", form="master", text="ISO to upload")]
        return [dict(key="standby", title="Standby master", form="standby",
                     text="Failover for %s" % master if master else "Failover for the master")]
    if kind == "board":
        return [
            dict(key="image", title="Disk image", form="board", text="Armbian for its SD card"),
            dict(key="debian", title="Armbian or Debian", form="debian", text="Adopted as it runs"),
        ]
    if kind == "desktop":
        return [dict(key="desktop", title="Desktop", form="desktop", text="Then its enrolment code")]
    if kind == "router":
        return [dict(key="openwrt", title="OpenWrt", form="router", text="Its LAN onto the VPN")]
    return []


def way(kind, key, alone=False, master=""):
    """One way of `ways`, or None."""
    return next((w for w in ways(kind, alone, master) if w["key"] == key), None)


# the parts, grouped by what they are for, in the order one looks for them (the app's Settings, Add a part)
GROUPS = (("productivity", "Productivity"), ("storage", "Storage"), ("network", "Network"),
          ("security", "Security"), ("gaming", "Gaming"), ("core", "Core"), ("system", "System"))
IMPLIED = ("mesh", "vpn-client")          # every machine on the VPN has it: not a choice


def parts(modules, node_type="node"):
    """The parts a machine of this kind may run, from the module catalogue (`roles --porcelain`'s
    modules, or the app's module_schemas' values): [(group, [{name, title, text}])], each by its
    module's name."""
    by = {}
    for m in modules or []:
        if node_type not in (m.get("node_types") or ["node"]) or m.get("name") in IMPLIED:
            continue
        text = " ".join(str(m.get("summary") or "").split())
        if not text:            # a module of a person's own without a summary: its description's first sentence
            text = " ".join(str(m.get("description") or "").split()).split(". ")[0].rstrip(".")
            text = text if len(text) <= 80 else text[:80].rsplit(" ", 1)[0].rstrip(",;:") + " …"
        by.setdefault(m.get("category") or "system", []).append({"name": m["name"], "title": m.get("title") or m["name"], "text": text})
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


# ---- the forms as data: the control page (ui.add_machine_place), Kiwi Server (AddMachineDialog) and the API (GET
# /api/machines/add) draw these fields, with these words. ------------------------------------------------

# the boards the page's Board field suggests: their names in Armbian's build framework, as dl.armbian.com has them (any
# other name is taken too)
BOARDS = ("odroidm1", "odroidn2", "odroidc4", "odroidhc4", "rockpi-e", "rockpi-4b", "rock-5b", "orangepi4-lts", "orangepi5", "rpi4b")
# the operating systems a form offers (the others come with a way: coreos with the starter stick, armbian
# with a board)
OS_CHOICES = (("ucore", "uCore"), ("debian", "Debian 13"))
FRUIT = "Empty: named after a fruit."
PLAIN_DISK = ("On: accepted. Whoever takes the disk can read its passwords and keys. Off: a machine with an unencrypted "
              "disk is not adopted.")
PLAIN_CARD = ("On: Armbian's own image, not encrypted. Whoever takes the SD card can read its passwords and keys. Off: "
              "encrypted (LUKS).")
# what a machine needs to build a board's encrypted image (Armbian's build framework in a container): measured on sh3,
# 26 Dec 2026, its folder took 24 GB with its cache after one board; RAM as Armbian asks
BUILD_MEMORY_GB, BUILD_DISK_GB = 4, 30
STATIC = "A free address in your LAN, like 192.168.1.30. Empty: DHCP."

# each form's button, and what follows it
GO = {"stick": "Adopt", "debian": "Adopt", "master": "Add master", "router": "Add to VPN"}
NEXT = {"media": "Next, on its page: its install media.", "board": "Next, on its page: its disk image, built and downloaded.",
        "bare": "Next, on its page: its install media. Its role later.", "master": "Next, on its page: its install."}

# a board's steps after Add (backlog 539, the owner on 26 Dec 2026: "just build the image so that we can write it ... downloadable
# through the app ... I want that we can write it manually too"): its image is built on the network, downloaded on the page,
# in Kiwi Server or in Kiwi, written with any image writer or by Write card… (backlog 542); never written to a card unasked
IMAGE_READY = "Image ready"
BUILD_IMAGE = "Build image"
BOARD_STEPS = ("Write it to its SD card: Write card…, or any image writer (balenaEtcher, Raspberry Pi Imager, GNOME Disks).",
               "Put the card into the board, then its network cable and power.",
               "Its first start waits for its LUKS password: Set up gives it, then sets the board up.")
BOARD_STEP_PLAIN = "It sets itself up at its first start. Then Set up."


def board_build(builder, kernel_build=False):
    """(title, line, info) of a board's step before its image: built encrypted on `builder`, or Armbian's own made here."""
    if builder:
        # minutes only where Armbian's cache has the kernel; else the build stops and says so, or with Build kernel (armbian.kernel_build)
        # the builder compiles it for hours (26-27 Dec 2026: the page said "Some minutes", the builder began a kernel unasked)
        title = "Next: its encrypted disk image, built on %s." % builder
        if kernel_build:
            return title, "Minutes, or hours if Armbian has no kernel ready.", "Without a kernel from Armbian the builder builds it. The download follows here."
        return title, "Some minutes if Armbian has the kernel ready.", "If not, the job stops and says why. The download follows here."
    return "Next: its disk image, Armbian's own, not encrypted.", "A file of about 1 GB, made here.", ""


def board_steps(builder):
    """The three lines after Image ready, numbered: encrypted (`builder`) or Armbian's own."""
    lines = list(BOARD_STEPS[:2]) + [BOARD_STEPS[2] if builder else BOARD_STEP_PLAIN]
    return ["%d. %s" % (i + 1, x) for i, x in enumerate(lines)]


# where the page's form for each way posts
ROUTES = {"stick": "/machines/take-in", "media": "/machines/add", "debian": "/machines/adopt", "bare": "/machines/bare",
          "master": "/machines/add-master", "standby": "/machines/standby", "board": "/machines/board",
          "router": "/machines/router", "desktop": "/devices/computer-add"}


def _f(name, label, kind="text", help="", required=False, default=None, **more):
    return dict({"name": name, "label": label, "type": kind, "help": help, "required": required, "default": default}, **more)


def at_boot_field():
    """At boot, as Disk unlock has it (unlock.AT_BOOT): asked wherever a machine is added (docs/design/unlock.md)."""
    from . import unlock
    return _f("at_boot", "At boot", "choice", "First machine here: you unlock it in Kiwi. A second machine here adds Tang for this one.",
              default="", choices=[{"value": "", "label": "As the network", "sub": "Its default, in Network settings"}] +
              [{"value": v, "label": label, "sub": line} for v, label, line in unlock.AT_BOOT])


def builders(hosts, said, control=""):
    """The machines of the network that can build a board's encrypted image (targets/armbian/build.py): set up, on site (no
    master: a rented server's provider reads its disk), with a disk of its own and the room, as they last reported it:
    [{value, label, sub}], the control node's machine (`control`) last, so that it builds only when it has the room and no other
    machine does. `hosts`: `list --porcelain`'s rows; `said`: {machine: its facts}."""
    out = []
    for h in hosts or []:
        f = said.get(h.get("name")) or {}
        if h.get("phase") != "applied" or h.get("role") == "master" or h.get("standby_of") or systems.get(h.get("target")).IN_RAM:
            continue
        mem = int((f.get("memory") or {}).get("total") or 0) / 1048576.0          # kB, as /proc/meminfo
        disk = next((d for d in f.get("disks") or [] if d.get("mount") == "/var"), None) or next(iter(f.get("disks") or []), None)
        free = (int(disk.get("size") or 0) - int(disk.get("used") or 0)) >> 20 if disk else 0      # kB, as df -k
        if mem >= BUILD_MEMORY_GB - 0.5 and free >= BUILD_DISK_GB:          # (4 GB RAM shows as 3.7 GiB)
            out.append({"value": h["name"], "label": h["name"], "sub": "%d GB RAM · %d GB free" % (round(mem), free),
                        "free": free, "control": h["name"] == control})
    out.sort(key=lambda b: (b.pop("control"), -b.pop("free")))
    return out


def _on_lan(ip, address):
    """Is `ip` in the LAN of a machine with this static `address` (with its prefix)?"""
    import ipaddress
    try:
        return ipaddress.ip_address(ip) in ipaddress.ip_interface(str(address)).network
    except ValueError:
        return False


def board_context(hosts, said, data, control=""):
    """What the board's form says and fills in (fields(board=…)): {builders, unlock, gateway, dns}. `unlock`: who opens its disk at
    boot, in the words of Disk unlock (docs/design/unlock.md); `gateway`: the router the network's machines name; `dns`: the
    site's gateway machine, whose DNS answers the network's names and blocks ads ("" without one: its default gateway)."""
    from . import setup
    running = {h.get("name") for h in hosts or [] if h.get("phase") == "applied"}     # (one not installed unlocks nothing yet)
    at_home = [m for m in dict.fromkeys(setup.rings_at_home(data or {}).values()) if m in running]
    # who unlocks it at boot, said on the encryption switch's row as "unlocked by …" (who, not how)
    unlock = ("Tang on %s" % " or ".join(at_home) if at_home else control if control in running else "you in Kiwi")
    router = setup.router_on_record(data or {})
    sites = {h.get("name"): h.get("site") or "home" for h in hosts or []}
    # the gateway machine of the site whose router is filled in: one of another site does not answer on this LAN
    here = next((sites[n] for n, h in ((data or {}).get("hosts") or {}).items() if n in sites and isinstance(h, dict)
                 and str((h.get("network") or {}).get("gateway") or "") == router), None) if router else None
    gw = next((h for h in hosts or [] if "gateway" in (h.get("modules") or []) and "/" in str(h.get("address") or "")
               and h.get("role") != "master" and (not router or (here in (None, sites[h.get("name")])
                                                                 and _on_lan(router, h["address"])))), None)
    return {"builders": builders(hosts, said, control), "unlock": unlock, "gateway": router,
            "dns": str(gw["address"]).split("/")[0] if gw else ""}


def fields(form, router="", presets=(), groups=(), default_group="", provider=None, board=None):
    """The fields of a way's form (ways()[i]["form"]): [{name, label, type, help, required,
    default, ...}]. `type`: text, password, choice (`choices`: [{value, label}]), check (true or false), apps (the
    module names ticked, from GET /api/machines/add's `apps`), sign-in and server (a hosting provider's login
    and the server picked from its list). `router`: the default gateway the network knows ("" asks for it,
    as the page does); `presets`: starts(); `groups`: the control node's group_choices() for a desktop;
    `provider`: (id, name) of the hosting provider of the master's `netcup` way; `board`: board_context(), for a board's."""
    def picker():
        return [_f("preset", "Preset", "choice", "Where the ticks start; then tick what else it runs.", default="cloud",
                   choices=[{"value": k, "label": t, "apps": ms} for k, t, ms in presets]),
                _f("modules", "Apps", "apps", "The apps it runs, by their module names. Left out: the preset's.")]
    name = _f("name", "Name", help=FRUIT)
    asked_gateway = [] if router else [_f("gateway", "Default gateway", placeholder="192.168.1.1", help=(
        "Your router's address: no machine reports it yet, and this one keeps its IP address." if form == "stick" else
        "Your router's address, needed with a static IP address: no machine reports it yet."))]
    os_pick = _f("target", "Operating system", "choice", "uCore updates itself and rolls back an update that fails.", default="ucore",
                  choices=[{"value": k, "label": t} for k, t in OS_CHOICES])
    if form == "stick":
        return [_f("address", "IP address", required=True, placeholder="192.168.1.40"),
                _f("code", "Setup code", required=True, placeholder="abcd-1234",
                   help="The code on the machine's screen: it shows that you are at that machine.")] + picker() + [name, at_boot_field()] + asked_gateway
    if form == "debian":
        return [_f("address", "IP address", required=True, placeholder="192.168.1.40", help="It keeps it as its static IP address."),
                _f("login", "User name", required=True, default="root"),
                _f("password", "Password", "password", "Leave blank with an SSH key and passwordless sudo. Used once and never kept.")] + picker() + [name,
                _f("gateway", "Default gateway", default=router if router and router != "?" else "", placeholder="192.168.1.1",
                   help="The router of the LAN it is in now, filled in with your network's."),
                _f("plain", "Accept unencrypted disk", "check", default=False, info=PLAIN_DISK), at_boot_field()]
    if form == "media":
        return picker() + [_f("address", "Static IP address", help=STATIC)] + asked_gateway + [name, at_boot_field(), dict(os_pick, advanced=True)]
    if form == "master":
        picked = []
        if provider:
            pid, pname = provider
            keys = {"keys": [dict(f) for f in providers.get(pid).fields]} if providers.get(pid).fields else {}
            picked = [_f("hoster", "Log in at %s and pick it" % pname, "sign-in", provider=pid, **keys,
                         help="Its servers are listed after your login there." + (" The one you pick is erased and installed for you." if providers.installs(pid) else
                                                                                 " " + providers.iso_words(pid) if providers.iso_words(pid) else "")),
                      _f("provider_server", "Your server at %s" % pname, "server", provider=pid)]
        return picked + [
            _f("address", "Public IP address", required=not provider,
               help="As your hosting provider shows it, like 203.0.113.7. A master on site: its dynamic DNS name." + (
                   " Picked above: filled in." if provider else "")),
            _f("name", "Name", help="Empty: named after a fruit dish.", advanced=True), at_boot_field()]
    if form == "standby":
        return [_f("address", "Public IP address", required=True, placeholder="203.0.113.8", help="As your hosting provider shows it."),
                _f("name", "Name", help="Empty: the master's name with -b.")]
    if form == "board":
        # encrypted, as every machine (7 Dec 2026): its image is built on a machine of the network that has the room, its
        # disk unlocked as Disk unlock says; Armbian's own image only with the tick (backlog 539)
        b = board or {}
        made = b.get("builders") or [{"value": "", "label": "No machine can",
                                      "sub": "One needs %d GB RAM and %d GB free" % (BUILD_MEMORY_GB, BUILD_DISK_GB)}]
        gateway = b.get("gateway") or (router if router and router != "?" else "")
        return [_f("board", "Board", required=True, placeholder="orangepi4-lts", help="Its name at Armbian, like orangepi4-lts.",
                   suggestions=list(BOARDS))] + picker() + [
                _f("address", "Static IP address", help=STATIC),
                _f("gateway", "Default gateway", default=gateway, placeholder="192.168.1.1",
                   help="Your router's address, filled in with your network's."),
                _f("dns", "DNS server", default=b.get("dns") or "", placeholder=gateway or "192.168.1.1",
                   help="Filled in with the site's gateway: it answers your network's names. Empty: the default gateway."),
                name,
                _f("builder", "Built on", "choice", default=made[0]["value"], choices=made,
                   help="The machine that builds its encrypted image, in a container. It needs %d GB RAM and %d GB free."
                   % (BUILD_MEMORY_GB, BUILD_DISK_GB)),
                # (what its disk gets and how it unlocks: this switch's, not the builder's)
                _f("plain", "Accept unencrypted SD", "check", default=False, info=PLAIN_CARD,
                   sub="Off: encrypted (LUKS), unlocked by %s" % (b.get("unlock") or "you in Kiwi")), at_boot_field()]
    if form == "router":
        from . import addone
        return [_f("name", "Name", required=True, default="router"),
                _f("address", "IP address", required=True, placeholder="192.168.1.1"),
                _f("password", "Root password", "password", "Used once to run its script there, kept nowhere.", required=True),
                _f("full", addone.TRAFFIC, "choice", default="no", info=addone.TRAFFIC_INFO,
                   choices=[{"value": "yes", "label": "Full tunnel"}, {"value": "no", "label": "Split tunnel"}])]
    if form == "desktop":
        from . import addone
        # (a choice as one text: "family: every app")
        return [dict(f, help="", info=f["help"], **({"choices": [{"value": c["value"], "label": ": ".join(x for x in (c["label"], c.get("sub")) if x)}
                                                                 for c in f["choices"]]} if f.get("choices") else {}))
                for f in addone.fields("desktop", groups, default_group) if f["name"] != "manage"]
    if form == "bare":
        return [name, os_pick, at_boot_field()]
    return []


def command(form, v, kind=""):
    """(kiwi-server's arguments, what it says meanwhile) for a filled-in form, as Kiwi Server runs it: "{fleet}" stands for
    the network's file, a password is not in them (it goes to stdin, for --password-stdin). `v`: {field: value}, the name
    given; `kind`: what the machine is (a board that runs Debian is an arm64)."""
    t = lambda k: str(v.get(k) or "").strip()  # noqa: E731
    name, address = t("name"), t("address")
    at_boot = ["--at-boot", t("at_boot")] if t("at_boot") in ("automatic", "planned", "on-demand") else []
    apps = ["--preset", t("preset"), "--modules", ",".join(v.get("modules") or [])]
    gateway = ["--gateway", t("gateway")] if t("gateway") else []
    board = ([] if v.get("plain") else ["--builder", t("builder")] if t("builder") else []) + (["--dns", t("dns")] if t("dns") else [])
    plain = ["--accept-plain-disk"] if v.get("plain") else []
    adding = "Adding %s…" % name
    if form == "stick":
        return ["take-in", "{fleet}", address, "--code", t("code"), "--name", name] + apps + gateway + at_boot, "Adopting the machine at %s…" % address
    if form == "debian":
        return (["add", "{fleet}", "node", name, "--take-over", "%s@%s" % (t("login") or "root", address), "--password-stdin"] + apps
                + (["--arch", "arm64"] if kind == "board" else []) + plain + gateway + at_boot), "Adopting %s at %s…" % (name, address)
    if form in ("media", "board"):
        return (["add", "{fleet}", "node", name, "--home"] + apps
                + (["--target", "armbian", "--board", t("board").lower()] + board if form == "board" else ["--target", t("target") or "ucore"])
                + plain + (["--address", address] if address else []) + gateway + at_boot), adding
    if form == "bare":
        return ["add", "{fleet}", "bare", name, "--target", t("target") or "ucore"] + at_boot, adding
    if form in ("master", "standby"):
        return ["add", "{fleet}", form, name, "--address", address] + at_boot, adding
    return (["openwrt", "{fleet}", "--router", name, "--apply", "root@%s" % address, "--password-stdin"]
            + (["--full"] if t("full") == "yes" else [])), "Putting the router %s on the VPN…" % name


# a KiwiError of Add a machine's functions, by the field it is about: (words in it, the field), the first that fits
WRONG = (("setup code", "code"), ("not the code", "code"), ("already a machine called", "name"), ("not a machine name", "name"),
         ("a name for", "name"), ("ending in -join", "name"), ("which preset", "preset"), ("gateway node leads", "preset"),
         ("operating system", "target"), ("which board", "board"), ("builds its", "builder"), ("cannot build", "builder"), ("dns server", "dns"),
         ("default gateway", "gateway"),
         ("login is a user name", "login"), ("password", "password"), ("hosting provider's list", "provider_server"),
         ("login at the hosting provider", "hoster"), ("looks like", "address"), ("static ip address", "address"),
         ("inside a local network", "address"), ("public ip address", "address"), ("address", "address"))


def wrong_field(message, names):
    """The field of `names` a refusal is about, or None."""
    low = str(message).lower()
    return next((f for words, f in WRONG if words in low and f in names), None)
