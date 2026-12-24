"""The network's areas: the control page's menu and the app's sidebar, in one order under the same
words, each with its line drawing. Who knows one knows the other (docs/design/ui.md; the review of
1 December 2026: the app had places for machines only).

Plain data: the page (web.py) and the app (gui/kiwi-server-gui) both read it.
"""

# the menu: (address, label, picture, group). The first three are the phone's bar; they and Activity stand alone, the
# rest come under the word of their group. The names and groups of the outside review of 20 Dec 2026 (backlog: names):
# a noun per place, the addresses as they were. An area's key is its address ("home" for /), whatever it is called.
NAV = (("/", "Overview", "home", ""), ("/machines", "Machines", "server", ""), ("/services", "Services", "grid", ""),
       ("/activity", "Activity", "pulse", ""),
       ("/devices", "Devices", "phone", "Network"), ("/accounts", "Accounts", "people", "Network"),
       ("/access", "Access rules", "shield", "Network"),
       ("/federation", "Linked networks", "link", "Network"),
       ("/backups", "Backups", "box", "Recovery"), ("/recovery", "Recovery plan", "buoy", "Recovery"),
       ("/unlock", "Disk unlock", "lock", "Recovery"),
       ("/controllers", "Controllers", "screen", "Administration"), ("/settings", "Network settings", "sliders", "Administration"),
       ("/modules", "Module sources", "stack", "Administration"), ("/compliance", "Compliance", "shield", "Administration"),
       ("/help", "Help", "help", "Administration"))
# The words a place or a setting had before, and the ones people type for it: Find answers them with the place as it
# is called now (the review counted no hit for "disk unlock" and twelve for "NBDE"). (kind, name) as Find's index has
# them (kiwiserver.ui.find_index): what else is typed for it. What stands under a place with other words (a setting "in
# Network settings") is found by them too. A fleet key or a command that still carries an old word: docs/words.md.
ALSO = {
    ("area", "Overview"): ("home", "start", "dashboard"),
    ("area", "Activity"): ("audit log", "history", "jobs"),
    ("area", "Recovery plan"): ("readiness", "scenarios", "disaster recovery"),
    ("area", "Disk unlock"): ("nbde", "network unlock", "network-bound disk encryption", "tang", "clevis", "luks",
                              "encryption", "automated unlocking"),
    ("area", "Network settings"): ("defaults", "every machine"),
    ("area", "Linked networks"): ("federation",),
    ("area", "Module sources"): ("repositories",),
    ("setting", "At boot"): ("automated unlocking", "automatic", "manual"),
    ("setting", "Tang servers"): ("clevis binding", "rings"),
    ("setting", "Dedicated Tang server"): ("switch tang server", "own tang server"),
    ("setting", "Required responses"): ("threshold",),
    ("setting", "Boot SSH"): ("initramfs ssh", "dropbear", "ssh in the initramfs"),
    ("setting", "Allowed networks"): ("only from",),
    ("setting", "Reboot on Tang loss (min)"): ("leash",),
    ("setting", "Control node unlock"): ("remote unlock", "controller unlock"),
    ("setting", "Maintenance window days"): ("update window", "reboot days"),
    ("setting", "Maintenance window start"): ("update window", "reboot time"),
    ("setting", "SMTP server"): ("mail server",),
}
# a settings section's address under the name it had: /settings?section=base:NBDE still opens it (a link in a mail or a
# note, Kiwi's own lists)
SECTION_ALIASES = {"base:NBDE": "base:Disk unlock", "base:Machine gone": "base:Runbook", "base:When a machine is gone": "base:Runbook"}


def section(key):
    """A settings section's key as it is now, for one that came by an address from before."""
    return SECTION_ALIASES.get(key, key)


# what the + in the corner adds (the owner, 8 Dec 2026: "maybe use a nice popup menu and then ppl can choose what to
# add"): one popup menu on the control page and in Kiwi Server, in this order and these words, each entry opening the
# flow that was there already: (key, name, one line, picture)
ADD = (("phone", "Smartphone", "VPN, or a controller", "phone"),
       ("pc", "PC or laptop", "Desktop or VPN only", "screen"),
       ("node", "Node", "Server at a site", "server"),
       ("board", "Board", "Odroid, Rock Pi …", "server"),
       ("master", "Master", "Rented server", "server"),
       ("router", "Router", "OpenWrt", "link"),
       ("app", "App", "On a machine", "grid"),
       ("account", "Account", "A person's login", "people"),
       ("link", "Linked network", "Another Kiwi network", "link"),
       ("controller", "Controller", "Manages this network", "screen"))
# (docs/design/look.md, 12 Dec 2026: the + asks what it is first, so its entries are the kinds themselves, each to its
# next step; a line between what a person has, the network's machines, and the rest)
ADD_SECTION = {"phone": 1, "pc": 1, "node": 2, "board": 2, "master": 2, "router": 2}
# a button that starts one of them says it by the entry's name (the UX review of 8 Dec 2026: the same thing was added
# under three names); Add desktop… is the same flow at its desktop step (the word list: desktop, button Add desktop)
ADD_LABELS = {"device": "Add device…", "desktop": "Add desktop…", "machine": "Add machine…", "controller": "Add controller…"}


def add_label(key):
    return ADD_LABELS.get(key) or "Add %s…" % next(n for k, n, _l, _p in ADD if k == key).lower()


ADD_APP = "To which machine?"           # the App entry's own list: the machines, each to its apps in its Settings
# a machine's rarer actions, under its ⋮; in sight stay Check now, Preview, Settings, and Apply when something waits:
# (key, name, one line, section). A line between sections (GNOME HIG: what destroys stands last, in a section of its
# own; the UX review of 8 Dec 2026); Kiwi Server's Install media and Inspect come before the last one.
MACHINE_MENU = (("reboot", "Reboot…", "Down a few minutes", 1),
                # (its question says what a theft means meanwhile; not for a machine without a TPM 2.0: ui.machine_menu)
                ("reboot-self", "Reboot with self-unlock…", "Its TPM unlocks its disk, once", 1),
                ("poweroff", "Power off…", "It stays off until someone powers it on", 1),
                # a rented server that hangs: off and on at its hosting provider (the research of 13 Dec 2026: Help said
                # "reboot it in its hosting provider's panel"). Only for a machine with a provider (vps.provider)
                ("vps-restart", "Restart at provider…", "Off and on at its hosting provider", 1),
                ("apply", "Apply again…", "Sets it up again the way the settings say", 2),
                # this one machine as Update network does it (the owner, 13 Dec 2026: "all, but not one single one")
                ("update", "Update…", "OS and apps; reboot if needed", 2),
                ("mtu", "Measure the MTU", "Packet size through its tunnel. Changes nothing", 2),
                # a copy of a rented server's disk at its provider, while it runs (the research of 13 Dec 2026, D5)
                # its server snapshots (take one, go back to one) and its provider's rescue system: a page of their own
                ("vps-server", "Server snapshots…", "At its hosting provider; its rescue system", 2),
                # its LUKS password, for its screen: rare, so under ⋮, not in its Overview (the owner, 13 Dec 2026)
                ("luks", "Show LUKS password…", "For its screen; each time in the audit log", 3),
                # somebody was told it, or typed it on site (17 Dec 2026)
                ("luks-new", "New LUKS password…", "The old one opens its disk no longer", 3),
                # a standby master beside its first master, both in use (its preview first: ui.master_place)
                ("in-use", "Use as master…", "Beside its first master, both in use", 4),
                # the way back: the second master in use (its preview first: ui.standby_place)
                ("standby", "Use as standby…", "The first master's standby again", 4),
                ("netboot", "Netboot reinstall…", "Its disk is wiped at its next network boot", 4),
                ("rebuild", "Rebuild…", "For a machine that is lost or was replaced", 4),
                ("remove", "Remove…", "Permanent", 4))
# of these, what runs on the machine: no entries of one that is not installed yet (its Next step sets it up)
MACHINE_MENU_INSTALLED = ("reboot", "reboot-self", "poweroff", "apply", "update", "mtu")
# what is made of a machine's settings, under its ⋮ before the last section: Kiwi Server's two submenus, the control
# page's two places with their entries (14 Dec 2026, page parity): (key, name, one line, section, [(key, name)]). The
# entries' keys are Kiwi Server's actions (build-host …); the page offers the ones it can, a file as a download
MACHINE_SUBMENUS = (("media", "Install media", "Its ISO or disk image", 3,
                     (("build", "Make install media…"), ("folder", "Open the output folder"))),
                    ("inspect", "Inspect", "What kiwi-server makes of its settings", 3,
                     (("script", "Role script"), ("stack", "Compose file"), ("status", "Full status"), ("render", "Render"))))
# what the list of controllers (Controllers, on the page and in Kiwi Server) says each one is: the keys that are not a
# controller of their own, the first controller, and the others by what they joined as
CONTROLLER_WORDS = {"control": "Network password", "recovery": "Recovery key (paper)",
                    "desktop": "Kiwi Server, first controller"}
CONTROLLER_KINDS = {"computer": "Kiwi Server", "phone": "Kiwi app"}


def controller_words(name, kind=None):
    """What the list of controllers says a controller is (a subtitle that is always there)."""
    return CONTROLLER_WORDS.get(name) or CONTROLLER_KINDS.get(kind or "") or "Kiwi Server or the Kiwi app"

NOT_REMOVED = ("control", "recovery")   # removed nowhere: the control node's own key, the recovery key
# line drawings, 24 by 24, drawn here: nothing is fetched from anywhere
ICONS = {
    "home": '<path d="M3 11l9-7 9 7"/><path d="M5 10v10h14V10"/><path d="M10 20v-6h4v6"/>',
    "people": '<circle cx="9" cy="8" r="3.2"/><path d="M3.5 19c.6-3.2 2.8-5 5.5-5s4.9 1.8 5.5 5"/><circle cx="17" cy="9" r="2.5"/><path d="M15.5 14.2c2.4.2 4.2 1.9 4.8 4.8"/>',
    "phone": '<rect x="7" y="3" width="10" height="18" rx="2"/><path d="M11 17.5h2"/>',
    "box": '<path d="M3 5h18v4H3z"/><path d="M5 9v10h14V9"/><path d="M10 13h4"/>',
    "shield": '<path d="M12 3l8 3v6c0 4.5-3.2 7.8-8 9-4.8-1.2-8-4.5-8-9V6z"/>',
    "link": '<path d="M10 14a4 4 0 0 0 5.7 0l3-3A4 4 0 0 0 13 5.3l-1 1"/><path d="M14 10a4 4 0 0 0-5.7 0l-3 3A4 4 0 0 0 11 18.7l1-1"/>',
    "buoy": '<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="4"/>'
            '<path d="M5.6 5.6l3.6 3.6M14.8 14.8l3.6 3.6M18.4 5.6l-3.6 3.6M9.2 14.8l-3.6 3.6"/>',
    "lock": '<rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/>',
    "screen": '<rect x="3" y="5" width="18" height="11" rx="1.5"/><path d="M8 20h8M12 16v4"/>',
    "pulse": '<path d="M3 12h4l3-7 4 14 3-7h4"/>',
    "sliders": '<path d="M4 7h10M18 7h2M4 17h2M10 17h10"/><circle cx="16" cy="7" r="2"/><circle cx="8" cy="17" r="2"/>',
    "help": '<circle cx="12" cy="12" r="9"/><path d="M9.6 9.5a2.5 2.5 0 1 1 3.6 2.2c-.8.5-1.2 1-1.2 1.9M12 17h.01"/>',
    "more": '<path stroke-width="3" d="M5 12h.01M12 12h.01M19 12h.01"/>',
    "grid": '<rect x="4" y="4" width="7" height="7" rx="1.5"/><rect x="13" y="4" width="7" height="7" rx="1.5"/>'
            '<rect x="4" y="13" width="7" height="7" rx="1.5"/><rect x="13" y="13" width="7" height="7" rx="1.5"/>',
    "moon": '<path d="M20 14.5A8 8 0 0 1 9.5 4 8 8 0 1 0 20 14.5z"/>',
    "server": '<rect x="3" y="4" width="18" height="7" rx="1.5"/><rect x="3" y="13" width="18" height="7" rx="1.5"/><path d="M7 7.5h.01M7 16.5h.01"/>',
    "stack": '<path d="M12 3l9 5-9 5-9-5z"/><path d="M3 12l9 5 9-5"/><path d="M3 16l9 5 9-5"/>',
    "plus": '<path d="M12 5v14M5 12h14"/>',
    "dots": '<path stroke-width="3" d="M12 5h.01M12 12h.01M12 19h.01"/>',
    # the control page's header bar, as Kiwi Server's: back (go-previous) and Check now (view-refresh)
    "back": '<path d="M15 5l-7 7 7 7"/>',
    "refresh": '<path d="M19.5 12a7.5 7.5 0 1 1-2.2-5.3"/><path d="M19.5 4.5v4h-4"/>',
    # a machine's tabs, as Kiwi Server's view switcher: Settings (emblem-system), Backups (drive-harddisk), Audit log
    # and Jobs (document-open-recent); Overview has "screen" (computer), Services "grid" (view-app-grid)
    "gear": '<path d="M19.3 10.5L21.5 10.8L21.5 13.2L19.3 13.5L18.2 16.1L19.6 17.9L17.9 19.6L16.1 18.2L13.5 19.3L13.2 21.5L10.8 21.5'
            'L10.5 19.3L7.9 18.2L6.1 19.6L4.4 17.9L5.8 16.1L4.7 13.5L2.5 13.2L2.5 10.8L4.7 10.5L5.8 7.9L4.4 6.1L6.1 4.4L7.9 5.8'
            'L10.5 4.7L10.8 2.5L13.2 2.5L13.5 4.7L16.1 5.8L17.9 4.4L19.6 6.1L18.2 7.9z"/><circle cx="12" cy="12" r="3"/>',
    # the page's copy of Kiwi Server's frame: open-menu, system-search, go-next (kiwiserver.ui, uihtml)
    "menu": '<path d="M4 7h16M4 12h16M4 17h16"/>',
    "find": '<circle cx="10.5" cy="10.5" r="6"/><path d="M15 15l5 5"/>',
    "go": '<path d="M9 5l7 7-7 7"/>',
    "disk": '<rect x="3" y="13" width="18" height="7" rx="2"/><path d="M4.5 13.5L7.5 5h9l3 8.5"/><path d="M16.5 16.5h.01"/>',
    "clock": '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3.5 2"/>',
}


def keys():
    """[(key, words, picture, group)]: an area's short name ("home", "machines", "access" …) instead of its address."""
    return [((address.strip("/") or "home"), words, picture, group) for address, words, picture, group in NAV]
