#!/usr/bin/env python3
"""Pictures of Kiwi Server with a person (backlog 670): the person's menu, the control node's closed store, the lock, the login of a
shared computer, and somebody's places. Through app-preview.sh, as menu-app-shots.py: the made-up network, KIWI_SHOTS says where.
KIWI_PREVIEW_ME=mira for a network where admins have accounts; without it the menu of a network with one password."""
import os
import runpy
import sys
import time
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import madeup  # noqa: E402
SHOTS = runpy.run_path(os.path.join(HERE, "app-shots.py"), run_name="app_shots")
gui, shot, settled, FLEET, Gtk = SHOTS["gui"], SHOTS["shot"], SHOTS["settled"], SHOTS["FLEET"], SHOTS["Gtk"]
MIRA = os.environ.get("KIWI_PREVIEW_ME") == "mira"


def plain(widget):
    """No row under a pointer or a key."""
    for x in SHOTS["walk"](widget):
        x.unset_state_flags(Gtk.StateFlags.PRELIGHT | Gtk.StateFlags.FOCUSED | Gtk.StateFlags.FOCUS_VISIBLE | Gtk.StateFlags.SELECTED)


def menu(win, button, name):
    button.popup()
    yield 900
    plain(button.get_popover())
    yield 300
    yield from shot(name, win, button.get_popover())
    button.popdown()
    yield 400


def script(win):
    yield 1200
    win.open_path(FLEET, sync=False)
    waited = 0
    while (win.polling or not win.live or not win.me.get("kind")) and waited < 60000:
        yield 500
        waited += 500
    SHOTS["BASE"][0] = __import__("threading").active_count()
    yield from settled()
    win.fleet_info["changed"] = []
    win.update_changes()
    win.select_scope(gui.FLEET)
    yield from settled(1200)
    if not MIRA:
        yield from menu(win, win.person, "one-password-menu")
        win.lock_window()
        yield 900
        yield from shot("one-password-locked", win)
        return
    yield from menu(win, win.person, "06-app-person-menu")
    win.me = dict(win.me, node="closed", opens=True)
    win.update_store()
    yield 900
    yield from shot("07-app-store-closed", win)
    win.lock_window()
    yield 900
    yield from shot("08-app-locked", win)
    os.makedirs(gui.SHARED_DIR, exist_ok=True)
    now = int(time.time())
    gui.nodeview._keep(gui.SHARED_DIR, {"url": "https://control.example", "address": None,
                                        "people": [{"name": "mira", "at": now - 1300}, {"name": "jonas", "at": now - 86400 + 900}]})
    path, win.doc.path = win.doc.path, None         # (a shared computer has no copy)
    win.show_start()
    yield 1200
    yield from shot("05-app-shared-start", win)
    win.get_content().get_child().waits("closed")
    yield 700
    yield from shot("09-app-shared-closed", win)
    win.doc.path = path
    login = madeup.Login(gui, win)
    win.doc.path = None
    win.logged_in(login)
    yield from settled(1500)
    yield from menu(win, win.node_view.person, "10-app-shared-places")
    win.node_view.open("/machines")
    yield from settled(1500)
    yield from shot("11-app-shared-machines", win)


SHOTS["main"].__globals__["script"] = script
SHOTS["main"]()
