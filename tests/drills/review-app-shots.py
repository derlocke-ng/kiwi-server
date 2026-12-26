#!/usr/bin/env python3
"""Kiwi Server's side of UI build 3 with the made-up network, as pictures (backlog 521 D, 514 step 3):

    KIWI_SHOTS=FOLDER [KIWI_SHOTS_SIZE=480x900] tests/drills/app-preview.sh tests/drills/review-app-shots.py

Accounts with its sign-up requests, each with one button, Review; emil's request opened by its Review; papaya's Rebuild…
(its data comes back unless Restore after rebuild is hold: a link) and medlar's (no backups: a link to its apps); Erase
everywhere for carla (the backups keep it: a link to the backup server's settings). Only through app-preview.sh (a private
session); nothing real is asked or changed.
"""
import importlib.util
import os

spec = importlib.util.spec_from_file_location("appshots", os.path.join(os.path.dirname(os.path.abspath(__file__)), "app-shots.py"))
shots = importlib.util.module_from_spec(spec)
spec.loader.exec_module(shots)
gui, Adw, Gtk = shots.gui, shots.Adw, shots.Gtk


def script(win):
    yield 1200
    win.open_path(shots.FLEET, sync=False)
    waited = 0
    while (win.polling or not win.live) and waited < 60000:
        yield 500
        waited += 500
    yield from shots.settled()
    win.select_scope(":accounts")
    win.split.set_show_content(True)        # (a narrow window shows the page, not the sidebar)
    yield from shots.settled(2000)
    yield from shots.shot("01-accounts", win)
    area = win.area_bins["accounts"].get_child()
    emil = next((x for x in shots.walk(area) if isinstance(x, Adw.ExpanderRow) and getattr(x, "ks_request", "") == "emil"), None)
    review = emil and next((x for x in shots.walk(emil) if isinstance(x, Gtk.Button) and x.get_label() == "Review"), None)
    print("review-app-shots: emil's row %s, its Review %s" % ("found" if emil else "MISSING", "found" if review else "MISSING"), flush=True)
    if review is not None:
        review.emit("clicked")              # (as a click does: the row opens)
        yield from shots.settled(900)
        print("review-app-shots: after Review the row is %s" % ("open" if emil.get_expanded() else "SHUT"), flush=True)
        yield from shots.shot("02-accounts-review", win)
    for n, host in ((3, "papaya"), (4, "medlar")):
        gui.RebuildDialog(win, host).present(win)
        yield from shots.settled(900)
        yield from shots.shot("%02d-rebuild-%s" % (n, host), win)
        win.get_visible_dialog().force_close()
        yield 300
    area.erase("carla")
    yield from shots.settled(2500)
    yield from shots.shot("05-erase-carla", win)
    while win.get_visible_dialog() is not None:
        win.get_visible_dialog().force_close()
        yield 300


shots.script = script
shots.narrow = script                       # (a narrow window too: KIWI_SHOTS_SIZE=480x900)
if __name__ == "__main__":
    shots.main()
