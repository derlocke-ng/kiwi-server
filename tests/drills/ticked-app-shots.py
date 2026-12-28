#!/usr/bin/env python3
"""Kiwi Server's Machines with machines ticked, with the made-up network (backlog 575): the bar with its one button, its
menu, and what Power on for several asks.

    KIWI_SHOTS=FOLDER KIWI_PREVIEW_AWAY=1 tests/drills/app-preview.sh tests/drills/ticked-app-shots.py
"""
import os
import runpy
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.argv = [os.path.join(HERE, "app-shots.py")] + sys.argv[1:]
shots = runpy.run_path(os.path.join(HERE, "app-shots.py"), run_name="app_shots")
shot, settled, BASE = shots["shot"], shots["settled"], shots["BASE"]


def script(win):
    yield 1200
    win.open_path(shots["FLEET"], sync=False)
    waited = 0
    while (win.polling or not win.live) and waited < 60000:
        yield 500
        waited += 500
    BASE[0] = shots["threading"].active_count()
    yield from settled()
    win.ui_action("/machines")()
    win.split.set_show_content(True)
    yield from settled(1500)
    for name, ticked in (("01-app-off-ticked", {"guava", "medlar", "quince"}), ("02-app-menu", {"guava", "kumquat"})):
        win.ticked = set(ticked)
        win.render_machines()
        yield from settled(600)
        if name.endswith("menu"):
            win.m_more.popup()
            yield 800
        yield from shot(name, win)
        if name.endswith("menu"):
            win.m_more.popdown()
            yield 300
    win.ticked = {"guava", "medlar", "quince"}
    win.render_machines()
    yield 300
    win.power_on_ticked()
    yield 1000
    yield from shot("03-app-power-on", win)
    win.get_visible_dialog().force_close()


shots["script"] = script
shots["main"].__globals__["script"] = script
shots["main"]()
