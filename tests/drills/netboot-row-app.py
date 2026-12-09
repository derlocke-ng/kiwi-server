#!/usr/bin/env python3
"""Kiwi Server's pictures of Reinstall over the network… (ui.netboot_ask, ui.netboot_banner, ui.netboot_entry), to lie
beside the control page's (tests/drills/netboot-row-shots.sh): quince's ⋮ and its question, lime waiting for its
reinstall, medlar's that did not happen, kumquat's entry greyed with the reason. The states are madeup.netboot's.

    KIWI_SHOTS=FOLDER KIWI_SHOTS_SIZE=1280x860 tests/drills/app-preview.sh tests/drills/netboot-row-app.py

Like app-shots.py (whose helpers it uses) it runs only through app-preview.sh: a private session, the made-up
network, no network at all. Nothing is started: the question is drawn and closed with Cancel.
"""
import os
import runpy
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.argv = [os.path.join(HERE, "app-shots.py")] + sys.argv[1:]
shots = runpy.run_path(os.path.join(HERE, "app-shots.py"), run_name="app_shots")
gui, shot, settled, BASE = shots["gui"], shots["shot"], shots["settled"], shots["BASE"]


def machine(win, name):
    """A machine's Overview, with its reinstall as the stand-in says it (asked in the background, then drawn again)."""
    win.select_scope(":machines")
    yield 300
    win.select_scope(name)
    win.host_stack.set_visible_child_name("overview")
    win.split.set_show_content(True)
    yield from settled(900)
    win.netboot_of(name)
    yield from settled(1500)
    win.render_host(name)
    yield from settled(700)


def script(win):
    yield 1200
    win.open_path(shots["FLEET"], sync=False)
    waited = 0
    while (win.polling or not win.live) and waited < 60000:
        yield 500
        waited += 500
    BASE[0] = shots["threading"].active_count()
    yield from settled()
    yield from machine(win, "quince")
    yield from shot("01-quince", win)
    win.b_more.popup()
    yield 600
    yield from shot("02-quince-menu", win, win.b_more.get_popover())
    win.b_more.popdown()
    yield 300
    dlg = win.netboot_ask("quince")
    yield 900
    yield from shot("03-quince-ask", win)
    dlg.close()
    yield 500
    yield from machine(win, "lime")
    yield from shot("04-lime-waits", win)
    yield from machine(win, "medlar")
    yield from shot("05-medlar-not-reinstalled", win)
    yield from machine(win, "kumquat")
    win.b_more.popup()
    yield 600
    yield from shot("06-kumquat-menu", win, win.b_more.get_popover())
    win.b_more.popdown()
    yield 300


shots["script"] = script
shots["main"].__globals__["script"] = script
shots["main"]()
