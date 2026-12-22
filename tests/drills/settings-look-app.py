#!/usr/bin/env python3
"""Kiwi Server's Settings of a machine, a few sections, as pictures (tests/drills/settings-look-shots.sh puts them beside
the control page's): how a setting shows its value, what it inherits, its ⓘ, the Tang servers of a Clevis binding.

    KIWI_SHOTS=FOLDER KIWI_SHOTS_SIZE=1280x860 tests/drills/app-preview.sh tests/drills/settings-look-app.py

Like app-shots.py (whose helpers it uses) it runs only through app-preview.sh: a private session, the made-up network,
no network at all. KIWI_SHOTS_SECTIONS: the sections (default base:Disk unlock,base:LAN), KIWI_SHOTS_MACHINE: whose (quince).
"""
import os
import runpy
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.argv = [os.path.join(HERE, "app-shots.py")] + sys.argv[1:]
shots = runpy.run_path(os.path.join(HERE, "app-shots.py"), run_name="app_shots")
gui, shot, settled, whole, BASE = shots["gui"], shots["shot"], shots["settled"], shots["whole"], shots["BASE"]
MACHINE = os.environ.get("KIWI_SHOTS_MACHINE", "quince")
SECTIONS = (os.environ.get("KIWI_SHOTS_SECTIONS") or "base:Disk unlock,base:LAN").split(",")


def script(win):
    yield 1200
    win.open_path(shots["FLEET"], sync=False)
    waited = 0
    while (win.polling or not win.live) and waited < 60000:
        yield 500
        waited += 500
    BASE[0] = shots["threading"].active_count()
    yield from settled()
    for i, section in enumerate(SECTIONS, 1):
        win.open_settings(MACHINE, section)
        yield from settled(1500)
        name = "%02d-settings-%s" % (i, section.split(":", 1)[-1].lower().replace(" ", "-"))
        yield from shot(name, win)


shots["script"] = script
shots["main"].__globals__["script"] = script
shots["main"]()
