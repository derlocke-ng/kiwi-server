#!/usr/bin/env python3
"""Kiwi Server's applying bar and Overview with the made-up network (backlog 521 A and B1): Overview while an apply of every
machine runs (6 of 9 through, kumquat failed), then after it ended with that failure. The job is staged as the window's own
job: what an apply says while it runs, fed to the bar as its output would be; nothing runs.

    KIWI_SHOTS=FOLDER [KIWI_SHOTS_SIZE=480x844] [KIWI_PREVIEW_WAIT=lime] tests/drills/app-preview.sh tests/drills/bar-app-shots.py
"""
import os
import runpy
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.argv = [os.path.join(HERE, "app-shots.py")] + sys.argv[1:]
shots = runpy.run_path(os.path.join(HERE, "app-shots.py"), run_name="app_shots")
gui, shot, settled, whole, BASE = shots["gui"], shots["shot"], shots["settled"], shots["whole"], shots["BASE"]


def lines(names, ended):
    """What an apply of these says: five through, kumquat not, lime under way (or all through when it ended)."""
    out = [":: one after the other, each asked before the next: %s\n" % ", ".join(names)]
    for i, n in enumerate(names):
        if n == "kumquat":
            out.append(":: %s: sending the role script\n" % n)
            out.append(":: %s: not rebooted: its disk is full\n" % n)
        elif i < 6 or ended:
            out += [":: %s: sending the role script\n" % n, ":: %s: its 4 services answer\n" % n]
        elif i == 6:
            out.append(":: %s: sending the role script\n" % n)
    return out


def script(win):
    yield 1200
    win.open_path(shots["FLEET"], sync=False)
    waited = 0
    while (win.polling or not win.live) and waited < 60000:
        yield 500
        waited += 500
    BASE[0] = shots["threading"].active_count()
    yield from settled()
    win.ui_action("/")()
    names = sorted(win.status)
    names = [n for n in names if n != "kumquat"][:5] + ["kumquat"] + [n for n in names if n != "kumquat"][5:]
    # (as spawn() leaves it, without a command: the window's job is an apply of every machine)
    win._job_info, win._job_lines, win._jobbar_failed = {"action": "apply", "hosts": names, "msg": "Applying…"}, lines(names, False), None
    win.set_busy(True, "Applying %s…" % ", ".join(names[:2]))
    win.update_jobbar()
    yield from settled(2000)
    yield from shot("01-overview-running", win)
    whole("01-overview-running", win.pages.get_visible_child())
    win._job_lines = lines(names, True)
    win._job_ok = False
    win.set_busy(False, "")
    win.jobbar_end(False)
    yield from settled(1500)
    yield from shot("02-overview-failed", win)


shots["script"] = script
shots["main"].__globals__["script"] = script
shots["main"].__globals__["narrow"] = script        # (a narrow window too: KIWI_SHOTS_SIZE=480x844)
shots["main"]()
