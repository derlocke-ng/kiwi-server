#!/usr/bin/env python3
"""Kiwi Server's pictures of the places said once in kiwiserver.ui (Home, Controllers, a machine's Overview), with
Find and the menus open, to lie beside the control page's (tests/drills/shared-ui-shots.sh). KIWI_UI=classic takes
the same with the old drawing code: the two sets must be the same pictures (Kiwi Server is the reference).

    KIWI_SHOTS=FOLDER KIWI_SHOTS_SIZE=1280x860 tests/drills/app-preview.sh tests/drills/shared-ui-app.py

Like app-shots.py (whose helpers it uses) it runs only through app-preview.sh: a private session, the made-up
network, no network at all.
"""
import os
import runpy
import sys

from gi.repository import Gtk  # noqa: E402  (app-shots.py has required the versions)

HERE = os.path.dirname(os.path.abspath(__file__))
sys.argv = [os.path.join(HERE, "app-shots.py")] + sys.argv[1:]
shots = runpy.run_path(os.path.join(HERE, "app-shots.py"), run_name="app_shots")
gui, shot, settled, whole, BASE = shots["gui"], shots["shot"], shots["settled"], shots["whole"], shots["BASE"]
MACHINE = os.environ.get("KIWI_SHOTS_MACHINE", "quince")


def script(win):
    yield 1200
    import madeup                   # (a linked network beside the fleet file, as the page's pictures have it)
    import yaml
    with open(os.path.join(os.path.dirname(shots["FLEET"]), "federation.yaml"), "w") as fh:
        yaml.safe_dump(madeup.partners(), fh)
    win.open_path(shots["FLEET"], sync=False)
    waited = 0
    while (win.polling or not win.live) and waited < 60000:
        yield 500
        waited += 500
    BASE[0] = shots["threading"].active_count()
    yield from settled()
    print("shared-ui-app: hosts at the start", win.doc.hosts(), flush=True)
    win.select_scope(gui.FLEET)
    yield from settled(900)
    yield from shot("01-home", win)
    print("shared-ui-app: hosts after Home", win.doc.hosts(), flush=True)
    whole("01-home", win.pages.get_visible_child())
    if os.environ.get("KIWI_SHOTS_ROTATION_WAITS"):     # (NAME,NAME: a rotation of the SSH keys that still waits for them)
        waits = os.environ["KIWI_SHOTS_ROTATION_WAITS"].split(",")
        win.rotation_pending = lambda: {"ssh": waits, "seed": [], "ring": []}
    win.select_scope(":controllers")
    yield from settled(1500)
    win.render_area("controllers")          # (its list and SSH CA came after the first drawing)
    yield from settled(700)
    yield from shot("02-controllers", win)
    whole("02-controllers", win.pages.get_visible_child())
    win.select_scope(":machines")
    yield 300
    win.select_scope(MACHINE)
    win.host_stack.set_visible_child_name("overview")
    yield from settled(900)
    yield from shot("03-machine", win)
    win.b_more.popup()
    yield 600
    yield from shot("04-machine-menu", win, win.b_more.get_popover())
    win.b_more.popdown()
    yield 300
    win.select_scope(gui.FLEET)
    yield from settled(600)
    win.b_add.popup()
    yield 600
    yield from shot("05-add-menu", win, win.b_add.get_popover())
    win.b_add.popdown()
    yield 300
    menu = next((x for x in shots["walk"](win) if isinstance(x, Gtk.MenuButton) and x.get_icon_name() == "open-menu-symbolic"), None)
    if menu is not None:
        menu.popup()
        yield 600
        yield from shot("06-main-menu", win, menu.get_popover())
        menu.popdown()
        yield 300
    win.find.set_text("back")
    win.find_changed()
    yield from settled(500)
    yield from shot("07-find", win)
    win.find.set_text("")
    win.find_changed()
    win.select_scope(":help")
    yield from settled(700)
    yield from shot("08-help", win)
    win.select_scope(":machines")
    yield from settled(900)
    yield from shot("09-machines", win)
    whole("09-machines", win.pages.get_visible_child())
    win.select_scope(":services")
    yield from settled(900)
    yield from shot("10-services", win)
    whole("10-services", win.pages.get_visible_child())
    win.select_scope(":backups")
    yield from settled(900)
    yield from shot("11-backups", win)
    for n, key in (("12", "recovery"), ("13", "unlock"), ("14", "devices"), ("15", "activity"), ("16", "modules")):
        win.select_scope(":" + key)
        area, waited = win.area_bins[key].get_child(), 0
        while key != "devices" and getattr(area, "stack", None) is not None and area.stack.get_visible_child_name() != "shared" \
                and waited < 30000:         # (Recovery and NBDE ask kiwi-server beside the window)
            yield 300
            waited += 300
        yield from settled(2500 if key in ("activity", "modules") else 1500)
        name = "%s-%s" % (n, {"unlock": "nbde", "activity": "audit-log", "modules": "sources"}.get(key, key))
        yield from shot(name, win)
        whole(name, win.pages.get_visible_child())
    for name, scope in (("17-settings", "defaults"), ("18-machine-settings", "quince")):     # Settings: its sections, Machine
        win.open_settings(scope, "base:Machine")
        yield from settled(1500)
        yield from shot(name, win)
    for n, key in (("19", "accounts"), ("20", "access"), ("21", "federation")):     # (they ask kiwi-server beside the window)
        win.select_scope(":" + key)
        yield from settled(3000)
        name = "%s-%s" % (n, key)
        yield from shot(name, win)
        whole(name, win.pages.get_visible_child())
    for name, tab in (("22-machine-services", "services"), ("23-machine-backups", "backups"), ("26-machine-audit-log", "history")):
        win.select_scope(MACHINE)
        win.host_stack.set_visible_child_name(tab)
        yield from settled(2500 if tab == "history" else 1200)
        yield from shot(name, win)
    for name, tab in (("24-desktop", "overview"), ("25-desktop-settings", "settings")):     # a desktop's page (desktop_place)
        win.show_computer("annas-laptop")
        yield from settled(900)
        win.open_desk_tab(tab)
        yield from settled(1200)
        yield from shot(name, win)
    win.select_scope("medlar")                  # (an unreachable machine: its banner, Preview that cannot work)
    win.host_stack.set_visible_child_name("overview")
    yield from settled(900)
    yield from shot("27-machine-unreachable", win)


def narrow(win):
    """Kiwi Server at its narrowest (KIWI_SHOTS_SIZE=480x844: the window's least width; under 760 px its sidebar is a
    page of its own and its tables leave out columns), for tests/drills/phone-width-shots.sh: the places the control
    page is shown at a phone's width beside it."""
    yield 1200
    win.open_path(shots["FLEET"], sync=False)
    waited = 0
    while (win.polling or not win.live) and waited < 60000:
        yield 500
        waited += 500
    BASE[0] = shots["threading"].active_count()
    yield from settled()
    for name, scope in (("01-home", gui.FLEET), ("02-machines", ":machines"), ("03-machine", MACHINE), ("04-settings", "defaults"),
                        ("05-devices", ":devices"), ("06-controllers", ":controllers"), ("07-access", ":access")):
        if scope == "defaults":
            win.open_settings(scope, "base:Machine")
        else:
            win.select_scope(scope)
        if scope == MACHINE:
            win.host_stack.set_visible_child_name("overview")
        win.split.set_show_content(True)
        yield from settled(3000 if scope in (":access", ":controllers") else 1200)
        yield from shot(name, win)
    win.split.set_show_content(False)
    yield 600
    yield from shot("00-sidebar", win)


shots["script"] = script
shots["main"].__globals__["script"] = script
shots["main"].__globals__["narrow"] = narrow
shots["main"]()
