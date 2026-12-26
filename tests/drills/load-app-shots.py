#!/usr/bin/env python3
"""Kiwi Server's Machines with the made-up network (backlog 521 C): the load's three bars under CPU, RAM and DISK in a
wide window, and in a narrow one (where that column is left out) the same as a line under each machine's name. The places
of KIWI_SHOTS_PLACES as place-app-shots.py takes them, in a narrow window too.

    KIWI_SHOTS=FOLDER [KIWI_SHOTS_SIZE=480x900] [KIWI_PREVIEW_WAIT=lime] [KIWI_SHOTS_PLACES="/machines"] \\
        tests/drills/app-preview.sh tests/drills/load-app-shots.py
"""
import os
import re
import runpy
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.argv = [os.path.join(HERE, "app-shots.py")] + sys.argv[1:]
shots = runpy.run_path(os.path.join(HERE, "app-shots.py"), run_name="app_shots")
gui, shot, settled, whole, BASE = shots["gui"], shots["shot"], shots["settled"], shots["whole"], shots["BASE"]


def script(win):
    yield 1200
    win.open_path(shots["FLEET"], sync=False)
    waited = 0
    while (win.polling or not win.live) and waited < 60000:
        yield 500
        waited += 500
    BASE[0] = shots["threading"].active_count()
    yield from settled()
    for n, do in enumerate(os.environ.get("KIWI_SHOTS_PLACES", "/machines").split(), 1):
        name = "%02d-%s" % (n, re.sub(r"[^a-z0-9]+", "-", do.lower()).strip("-") or "home")
        then = win.ui_action(do)
        if then is None:
            print("load-app-shots: Kiwi Server has no way for %s" % do, flush=True)
            continue
        then()
        win.split.set_show_content(True)        # (a narrow window shows the page, not the sidebar)
        yield from settled(2000)
        yield from shot(name, win)
        page = win.host_stack if do.startswith("/hosts/") else win.pages
        whole(name, page.get_visible_child())


shots["script"] = script
shots["main"].__globals__["script"] = script
shots["main"].__globals__["narrow"] = script        # (a narrow window too: KIWI_SHOTS_SIZE=480x900)
shots["main"]()
