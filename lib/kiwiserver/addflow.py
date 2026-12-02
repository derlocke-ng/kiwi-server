"""Adding a machine, the same in the app and on the control page: what it is, then how it gets its
system, then what it does and its name. Each way names what does it: a form there (`form`), or the
commands of kiwi-server to run on a computer (`commands`) where a page cannot do it yet, with why.

The forms: `stick` (take-in: a machine that runs the starter stick), `media` (added, then its install
media are made), `debian` (added; it is taken over with `adopt`, which asks the machine's own
passwords on a terminal), `master` (the network's master, at netcup or elsewhere), `desktop` (a
person's computer). Kept in one place so that the app and the page offer the same, in the same
words (2 Dec 2026: the page had three loose forms that wrote a line into the file and stopped)."""

KINDS = (
    ("home", "A machine at home", "A PC or a small server in your house"),
    ("rented", "A rented server", "At a hoster: netcup or another"),
    ("board", "A board", "An Odroid, a Rock Pi and the like"),
    ("desktop", "A desktop", "A person's computer: desktop or laptop"),
    ("router", "A router", "An OpenWrt router: your LAN onto the VPN"),
)

# a word for each step's question
ASK = {"kind": "What is it?", "way": "How does it get its system?", "what": "What it does, and its name"}


def ways(kind, alone=False, master=""):
    """The ways a machine of this kind gets its system: [{key, title, text, form | commands, why}].
    `alone`: the network has no master yet; `master`: its name when it has one."""
    if kind == "home":
        return [
            dict(key="stick", title="It runs the starter stick", form="stick",
                 text="Its screen shows an address and a setup code: it is taken in and set up from here."),
            dict(key="media", title="Install media made here", form="media",
                 text="A file for a USB stick, made here; the machine installs itself from it."),
            dict(key="debian", title="It runs Debian already", form="debian",
                 text="Added here, then taken over as it is, over SSH, from a computer with kiwi-server.",
                 commands=["kiwi-server enroll fleet.yaml {name}", "kiwi-server adopt fleet.yaml {name} --as USER@ADDRESS"],
                 why="Taking it over asks for its own login and sudo passwords on a terminal."),
            dict(key="bare", title="Only its system, a role later", form="bare",
                 text="A bare machine: kiwi-server installs its system and nothing else yet.",
                 commands=["kiwi-server add fleet.yaml bare {name}", "kiwi-server build fleet.yaml {name}"],
                 why="The page has no form for a bare machine; the app adds one."),
        ]
    if kind == "rented":
        if alone:
            return [
                dict(key="netcup", title="A server at netcup", form="master",
                     text="Sign in at netcup, pick the server; it is installed for you (everything on it is erased)."),
                dict(key="elsewhere", title="A server at another hoster", form="master",
                     text="Its install media are made here; you upload them at your hoster as an ISO."),
            ]
        return [dict(key="standby", title="A second rented server", commands=[
                    "kiwi-server add fleet.yaml master {name}"],
                     text="Your network has its master%s. A second one stands by for it: its standby block in the "
                          "master's settings, then its install media." % (" (%s)" % master if master else ""),
                     why="A standby is written into the master's settings; the page has no form for it yet.")]
    if kind == "board":
        return [
            dict(key="image", title="An image made for it", commands=[
                "kiwi-server add fleet.yaml node {name}", "kiwi-server enroll fleet.yaml {name}",
                "kiwi-server build fleet.yaml {name}"],
                 text="Armbian for the board, with the network in it, written to its card.",
                 why="Its board's name goes into its settings first (target: armbian, armbian.board); docs/boards.md."),
            dict(key="debian", title="It runs Armbian or Debian already", commands=[
                "kiwi-server add fleet.yaml node {name}", "kiwi-server enroll fleet.yaml {name}",
                "kiwi-server adopt fleet.yaml {name} --as USER@ADDRESS"],
                 text="Taken over as it is, over SSH.",
                 why="Taking it over asks for its own login and sudo passwords on a terminal."),
        ]
    if kind == "desktop":
        return [dict(key="desktop", title="A desktop", form="desktop",
                     text="Added here; then a one-time command on it, or install media that join by themselves.")]
    if kind == "router":
        return [dict(key="openwrt", title="An OpenWrt router", commands=[
                    "kiwi-server enroll fleet.yaml router --group routers",
                    "kiwi-server openwrt fleet.yaml --wireguard secrets/devices/router.conf > kiwi.sh"],
                     text="Its LAN onto your VPN: a script for the router, run there once.",
                     why="The script is run on the router itself; docs/routers.md.")]
    return []


PAGE_FORMS = ("stick", "media", "debian", "master", "desktop")     # what the control page has a form for


def on_page(w):
    """Can the control page do this way itself (else: the commands)?"""
    return (w or {}).get("form") in PAGE_FORMS


def way(kind, key, alone=False, master=""):
    """One way of `ways`, or None."""
    return next((w for w in ways(kind, alone, master) if w["key"] == key), None)


def commands(w, name):
    """A way's commands with the machine's name filled in."""
    return [c.replace("{name}", name or "NAME") for c in (w or {}).get("commands") or []]
