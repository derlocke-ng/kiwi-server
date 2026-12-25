#!/usr/bin/env python3
"""Kiwi Server while the control node restarts as somebody asked (backlog 233), with the made-up network: pictures of Overview,
Machines and that machine's page, and of the message of a sync at that moment. In a checkout from before that change the same
pictures show what it was: unreachable.

    KIWI_SHOTS=FOLDER tests/drills/app-preview.sh tests/drills/planned-app-shots.py

What the control node sends (`control watch`: down) and the look at the machines while it is away are made up here.
"""
import os
import runpy
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "lib"))
from kiwiserver import facts                                 # noqa: E402

sys.argv = [os.path.join(HERE, "app-shots.py")] + sys.argv[1:]
shots = runpy.run_path(os.path.join(HERE, "app-shots.py"), run_name="app_shots")
gui, shot, settled, BASE = shots["gui"], shots["shot"], shots["settled"], shots["BASE"]
NODE = "papaya"


def script(win):
    yield 1200
    win.open_path(shots["FLEET"], sync=False)
    waited = 0
    while (win.polling or not win.live) and waited < 60000:
        yield 500
        waited += 500
    BASE[0] = shots["threading"].active_count()
    yield from settled()
    if hasattr(win, "heard_down"):          # (told before it goes)
        win.heard_down(win.generation, {"say": None, "down": [{"name": NODE, "why": "reboot", "by": "anna", "at": time.time() - 60,
                                                                "control": True, "unlock": False}]})
    away = {"host": NODE, "target": "core@%s.example" % NODE, "ok": False, "state": "down", "facts": {}, "notes": [], "details": [], "output": "",
            "problems": [facts.problem("bad", "unreachable", "unreachable")]}
    win.answer_machines(win.generation, {"hosts": [away if h == NODE else x for h, x in win.live.items()]})
    for name, do in (("overview", "/"), ("machines", "/machines"), ("machine", "/hosts/" + NODE)):
        win.ui_action(do)()
        yield from settled(1500)
        yield from shot("planned-" + name, win)
    win.toast("Out of sync with the other controllers: the control node at control.%s.example does not answer: "
              "[Errno 111] Connection refused" % NODE, "warn")
    yield from settled(800)
    yield from shot("planned-message", win)


shots["script"] = script
shots["main"].__globals__["script"] = script
shots["main"]()
