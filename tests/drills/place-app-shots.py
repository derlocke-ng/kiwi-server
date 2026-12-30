#!/usr/bin/env python3
"""Kiwi Server's pictures of the places named, with the made-up network: page-files.py's counterpart for the app.

    KIWI_SHOTS=FOLDER KIWI_SHOTS_PLACES="/hosts/papaya?tab=backups /backups move:papaya" \\
        tests/drills/app-preview.sh tests/drills/place-app-shots.py

A place is a `do` of kiwiserver.ui, as a row's button has it: a path (/backups, /hosts/quince?tab=settings&section=mod:cloud) or
something that opens a dialog (move:papaya, snapshots:papaya). Pictures are numbered in the order given; `*-whole.png` is a
place's whole content. KIWI_SHOTS_ON_VPN=1: as on a computer that is on the network's VPN. KIWI_SHOTS_DETAILS=1: a
machine's System fold open (its maintenance window, what is installed). KIWI_SHOTS_UNFOLD=lime: the rows of these titles opened (comma),
KIWI_SHOTS_PRESS="Publicly available": then this row's switch pressed, for the question it asks. Nothing real is asked; what
would change something is not for here.
"""
import os
import re
import runpy
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.argv = [os.path.join(HERE, "app-shots.py")] + sys.argv[1:]
shots = runpy.run_path(os.path.join(HERE, "app-shots.py"), run_name="app_shots")
gui, shot, settled, whole, BASE = shots["gui"], shots["shot"], shots["settled"], shots["whole"], shots["BASE"]

if os.environ.get("KIWI_SHOTS_ON_VPN"):         # (the made-up services open for nobody: Home would say "Not on VPN")
    gui.Window.on_network = property(lambda _win: True, lambda _win, _found: None)


def script(win):
    yield 1200
    win.open_path(shots["FLEET"], sync=False)
    waited = 0
    while (win.polling or not win.live) and waited < 60000:
        yield 500
        waited += 500
    BASE[0] = shots["threading"].active_count()
    win.details_open = bool(os.environ.get("KIWI_SHOTS_DETAILS"))
    yield from settled()
    for n, do in enumerate(os.environ.get("KIWI_SHOTS_PLACES", "/").split(), 1):
        name = "%02d-%s" % (n, re.sub(r"[^a-z0-9]+", "-", do.lower()).strip("-") or "home")
        then = win.ui_action(do)
        if then is None:
            print("place-app-shots: Kiwi Server has no way for %s" % do, flush=True)
            continue
        then()
        yield from settled(2000)
        rows = [x for x in shots["walk"](win) if isinstance(x, shots["Adw"].ExpanderRow) and x.get_mapped()]
        for title in filter(None, os.environ.get("KIWI_SHOTS_UNFOLD", "").split(",")):
            for r in [x for x in rows if x.get_title() == title][-1:]:      # (the last of that name: the Tang server's, below the machine's)
                r.set_expanded(True)
                yield 700
        for r in [x for x in shots["walk"](win) if os.environ.get("KIWI_SHOTS_PRESS") and isinstance(x, shots["Adw"].ActionRow)
                  and x.get_title() == os.environ["KIWI_SHOTS_PRESS"] and x.get_mapped()][:1]:
            [x for x in shots["walk"](r) if isinstance(x, shots["Gtk"].Switch)][0].activate()
            yield 900
        yield from shot(name, win)
        dialog = win.get_visible_dialog()
        if dialog is not None:
            dialog.force_close()
            yield 400
        elif do.startswith("/"):
            page = win.host_stack if do.startswith("/hosts/") else win.pages
            whole(name, page.get_visible_child())


shots["script"] = script
shots["main"].__globals__["script"] = script
shots["main"]()
