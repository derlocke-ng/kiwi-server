#!/usr/bin/env python3
"""Kiwi Server's dialogs for who may do what (backlog 184, step 2) with the made-up network, as pictures:

    KIWI_SHOTS=FOLDER tests/drills/app-preview.sh tests/drills/roles-app-shots.py

A shared controller's Person dialog with its Admin here off and on, the question it asks first, and the same dialog on
the controller itself (said, no switch); then Accounts, and a person's ⋮ with the roles. Only through app-preview.sh (a private session); nothing real is asked.
"""
import importlib.util
import os
import sys

spec = importlib.util.spec_from_file_location("appshots", os.path.join(os.path.dirname(os.path.abspath(__file__)), "app-shots.py"))
shots = importlib.util.module_from_spec(spec)
spec.loader.exec_module(shots)
gui, Adw = shots.gui, shots.Adw


def script(win):
    yield 1200
    win.open_path(shots.FLEET, sync=False)
    waited = 0
    while (win.polling or not win.live) and waited < 60000:
        yield 500
        waited += 500
    yield from shots.settled()
    row = {"name": "office-laptop", "words": "Kiwi Server", "kind": "computer", "removable": True, "person": "*"}
    for n, (name, more) in enumerate((("admin-here-off", {"admin_here": False}), ("admin-here-on", {"admin_here": True}),
                                      ("admin-here-itself", {"admin_here": True, "me": True})), 1):
        win._controllers = (win.doc.path, [dict(row, **more)], "", [])
        win.controller_person("office-laptop")
        yield from shots.settled(900)
        yield from shots.shot("%02d-%s" % (n, name), win)
        if name == "admin-here-off":            # its switch: the question before it goes on, Cancel leaves it off
            switch = next(x for x in shots.walk(win.get_visible_dialog()) if isinstance(x, shots.Gtk.Switch))
            switch.set_active(True)
            yield from shots.settled(700)
            ask = win.get_visible_dialog()
            yield from shots.shot("04-admin-here-asks", win)
            ask.emit("response", "cancel") if isinstance(ask, Adw.AlertDialog) else print("roles-app-shots: nothing was asked", flush=True)
            yield from shots.settled(900)
            again = win.get_visible_dialog() and next((x for x in shots.walk(win.get_visible_dialog()) if isinstance(x, shots.Gtk.Switch)), None)
            print("after Cancel: %s" % ("no switch" if again is None else "on" if again.get_active() else "off"), flush=True)
        while win.get_visible_dialog() is not None:
            win.get_visible_dialog().force_close()
            yield 300
    win.select_scope(":accounts")
    yield from shots.settled(1500)
    yield from shots.shot("05-accounts", win)
    area = win.area_bins["accounts"].get_child()
    menus = [x for x in shots.walk(area) if isinstance(x, shots.Gtk.MenuButton) and x.get_mapped()]
    for n, button in enumerate([m for m in menus if (m.get_tooltip_text() or "").startswith("More for ")][:3]):
        button.popup()
        yield 700
        yield from shots.shot("%02d-account-menu-%s" % (6 + n, "admin operator none".split()[n]), win, button.get_popover())
        button.popdown()
        yield 300


shots.script = script
if __name__ == "__main__":
    shots.main()
