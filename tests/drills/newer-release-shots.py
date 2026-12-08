#!/usr/bin/env python3
"""Kiwi Server's overview of the network when a newer kiwi-server release has steps for some machines and
nothing else changed (PR #572): the quiet line with Update network, as a PNG (the owner: pictures before a
change of the app merges). The made-up network lists kumquat and lime under newer_release.

    KIWI_SHOTS=FOLDER tests/drills/app-preview.sh tests/drills/newer-release-shots.py

Like app-shots.py it runs only through app-preview.sh (a private session, without any network) and asks
nothing real; no button is pressed.
"""
import os
import runpy
import sys
import threading

if os.environ.get("KIWI_PRIVATE_SESSION") != "1" or os.environ.get("GDK_BACKEND") not in ("broadway", "wayland"):
    sys.exit("newer-release-shots: only through tests/drills/app-preview.sh (a private session, without a network)")
HERE = os.path.dirname(os.path.abspath(__file__))
SHOTS = runpy.run_path(os.path.join(HERE, "app-shots.py"), run_name="app_shots")    # its drawing and its waiting
gui, shot, settled, whole = SHOTS["gui"], SHOTS["shot"], SHOTS["settled"], SHOTS["whole"]
Gtk, GLib = SHOTS["Gtk"], SHOTS["GLib"]


def script(win):
    yield 1200
    win.open_path(SHOTS["FLEET"], sync=False)
    waited = 0
    while (win.polling or not win.live) and waited < 60000:
        yield 500
        waited += 500
    SHOTS["BASE"][0] = threading.active_count()
    yield from settled()
    win.select_scope(gui.FLEET)                                   # Home: the network's overview
    yield from settled(1200)
    yield from shot("01-overview-newer-release", win)
    whole("01-overview-newer-release", win.pages.get_visible_child())


def main():
    app = gui.Application()
    state = {}

    def finish(code=0):
        win = state.get("win")
        if win is not None:
            win.doc.dirty = False
            win.busy = False
        print("newer-release-shots: done (%d)" % code, flush=True)
        os._exit(code)

    def drive(gen):
        try:
            wait = next(gen)
        except StopIteration:
            finish()
            return False
        except Exception:  # noqa: BLE001
            import traceback
            traceback.print_exc()
            finish(1)
            return False
        GLib.timeout_add(wait, drive, gen)
        return False

    def started():
        win = app.get_active_window()
        if win is None:
            return True
        state["win"] = win
        Gtk.Settings.get_default().set_property("gtk-enable-animations", False)
        drive(script(win))
        return False
    GLib.timeout_add(300, started)
    GLib.timeout_add_seconds(300, lambda: finish(2))
    app.run([sys.argv[0]])
    finish(2)


if __name__ == "__main__":
    main()
