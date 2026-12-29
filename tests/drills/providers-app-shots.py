#!/usr/bin/env python3
"""Add machine > Rented server in Kiwi Server for a network without a master: the list of hosting providers, one of them opened
and its login's fields, with the made-up network. Nothing is typed and no provider is asked.

    KIWI_SHOTS=FOLDER tests/drills/app-preview.sh tests/drills/providers-app-shots.py
"""
import os
import runpy
import sys

if os.environ.get("KIWI_PRIVATE_SESSION") != "1" or os.environ.get("GDK_BACKEND") not in ("broadway", "wayland"):
    sys.exit("providers-app-shots: only through tests/drills/app-preview.sh (a private session, without a network)")
HERE = os.path.dirname(os.path.abspath(__file__))
SHOTS = runpy.run_path(os.path.join(HERE, "app-shots.py"), run_name="app_shots")    # its drawing and its waiting
gui, shot, settled = SHOTS["gui"], SHOTS["shot"], SHOTS["settled"]
ways = gui.addflow.ways
gui.addflow.ways = lambda kind, alone=False, master="": ways(kind, True, "")        # (the made-up network has a master)


def script(win):
    yield 1200
    win.open_path(SHOTS["FLEET"], sync=False)
    waited = 0
    while (win.polling or not win.live) and waited < 60000:
        yield 500
        waited += 500
    yield from settled()
    for name, way in (("01-app-providers", ""), ("02-app-hetzner", "hetzner")):
        dlg = gui.AddMachineDialog(win, "rented", way)
        dlg.present(win)
        yield from settled(1500)
        yield from shot(name, win)
        if way:
            gui.ask_hoster_keys(win, way, lambda keys: None, lambda: None)
            yield from settled(1500)
            yield from shot("03-app-hetzner-login", win)
        dlg.force_close()
        yield from settled()


SHOTS["main"].__globals__["script"] = script
SHOTS["main"]()
