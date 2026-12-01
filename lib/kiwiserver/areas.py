"""The network's areas: the control page's menu and the app's sidebar, in one order under the same
words, each with its line drawing. Who knows one knows the other (docs/design/ui.md; the review of
1 December 2026: the app had places for machines only).

Plain data: the page (web.py) and the app (gui/kiwi-server-gui) both read it.
"""

# the menu: (address, words, picture); the first three are the phone's bar, the rest its "More"
# (address, label, picture, group): the first three stand alone and are the phone's bar; the
# rest come under the word of their group
NAV = (("/", "Home", "home", ""), ("/machines", "Machines", "server", ""), ("/services", "Services", "grid", ""),
       ("/devices", "Devices", "phone", "Access"), ("/accounts", "Accounts", "people", "Access"),
       ("/access", "Access rules", "shield", "Access"),
       ("/federation", "Linked networks", "link", "Access"),
       ("/backups", "Backups", "box", "Safety"), ("/recovery", "Recovery", "buoy", "Safety"),
       ("/unlock", "Disk unlock", "lock", "Safety"),
       ("/controllers", "Controllers", "screen", "Safety"),
       ("/activity", "Activity", "pulse", "More"), ("/settings", "Settings", "sliders", "More"),
       ("/modules", "Module sources", "stack", "More"), ("/help", "Help", "help", "More"))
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
}


def keys():
    """[(key, words, picture, group)]: an area's short name ("home", "machines", "access" …) instead of its address."""
    return [((address.strip("/") or "home"), words, picture, group) for address, words, picture, group in NAV]
