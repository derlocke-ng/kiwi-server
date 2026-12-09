#!/usr/bin/env python3
"""Kiwi Server's pictures of Rotate keys (ui.rotate_keys in its dialog) and Controllers' row while a rotation is under
way, to lie beside the control page's (tests/drills/rotate-keys-shots.sh). The states are madeup.rotation's: nothing
under way, then a bit of everything.

    KIWI_SHOTS=FOLDER KIWI_SHOTS_SIZE=1280x860 tests/drills/app-preview.sh tests/drills/rotate-keys-app.py

Like app-shots.py (whose helpers it uses) it runs only through app-preview.sh: a private session, the made-up
network, no network at all. Nothing is started: the dialog is drawn from the made-up state and closed.
"""
import os
import runpy
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.argv = [os.path.join(HERE, "app-shots.py")] + sys.argv[1:]
shots = runpy.run_path(os.path.join(HERE, "app-shots.py"), run_name="app_shots")
gui, shot, settled, BASE = shots["gui"], shots["shot"], shots["settled"], shots["BASE"]


def script(win):
    import madeup
    from gi.repository import GLib
    from kiwiserver import rotate as rotatemod
    yield 1200
    win.open_path(shots["FLEET"], sync=False)
    waited = 0
    while (win.polling or not win.live) and waited < 60000:
        yield 500
        waited += 500
    BASE[0] = shots["threading"].active_count()
    yield from settled()
    for n, busy in ((1, False), (2, True)):
        gui.RotateDialog.load = lambda self, b=busy: GLib.idle_add(self.show, madeup.rotation(b))
        dlg = gui.RotateDialog(win)
        dlg.present(win)
        yield from settled(1200)
        yield from shot("%02d-rotate-keys%s" % (n, "-busy" if busy else ""), win)
        shots["whole"]("%02d-rotate-keys%s" % (n, "-busy" if busy else ""), dlg)
        dlg.close()
        yield 500
    # Controllers while it is under way: its one row
    rotatemod.under_way_words = lambda fleet_dir: list(madeup.ROTATION_UNDER_WAY)
    win.rotation_pending = lambda: {"ssh": ["lime", "quince"], "seed": [], "ring": ["fig"]}
    win.select_scope(":controllers")
    yield from settled(1500)
    win.render_area("controllers")
    yield from settled(700)
    yield from shot("03-controllers-busy", win)
    shots["whole"]("03-controllers-busy", win.pages.get_visible_child())


shots["script"] = script
shots["main"].__globals__["script"] = script
shots["main"]()
