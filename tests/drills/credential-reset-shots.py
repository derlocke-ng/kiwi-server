#!/usr/bin/env python3
"""Kiwi Server's pictures of a credential reset under way, with the made-up network: Overview and Controllers for who can stop
or confirm it, and Controllers as it is with none (backlog 378).

    KIWI_SHOTS=FOLDER tests/drills/app-preview.sh tests/drills/credential-reset-shots.py
"""
import os
import runpy
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.argv = [os.path.join(HERE, "app-shots.py")] + sys.argv[1:]
shots = runpy.run_path(os.path.join(HERE, "app-shots.py"), run_name="app_shots")
gui, shot, settled, whole, BASE = shots["gui"], shots["shot"], shots["settled"], shots["whole"], shots["BASE"]
UNDER_WAY = {"state": "waiting", "by": "laptop", "person": "anna", "at": int(time.time()) - 5 * 3600, "left": 19 * 3600, "confirmed": "",
             "mine": False, "begun": False, "can": ["confirm", "stop"], "closed": False, "hours": 24, "last": None}
NONE = {"state": "none", "can": ["ask"], "closed": False, "hours": 24, "last": None}


def script(win):
    yield 1200
    win.open_path(shots["FLEET"], sync=False)
    waited = 0
    while (win.polling or not win.live) and waited < 60000:
        yield 500
        waited += 500
    BASE[0] = shots["threading"].active_count()
    yield from settled()
    for name, state, do in (("overview", UNDER_WAY, "/"), ("controllers", UNDER_WAY, "/controllers"), ("controllers-none", NONE, "/controllers")):
        win.answer_reset(win.generation, state)
        win.ui_action(do)()
        yield from settled(2000)
        yield from shot("credential-reset-" + name, win)
        whole("credential-reset-" + name, win.pages.get_visible_child())


shots["script"] = script
shots["main"].__globals__["script"] = script
shots["main"]()
