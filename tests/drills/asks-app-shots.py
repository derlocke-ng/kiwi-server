#!/usr/bin/env python3
"""What an apply asked a person (backlog 724), in the app with the made-up network: Overview's rows, the question of Update without
backup…, and Choose data… with the data of one app and of two.

    KIWI_PREVIEW_ASKS=1 KIWI_SHOTS=FOLDER tests/drills/app-preview.sh tests/drills/asks-app-shots.py

Only through app-preview.sh (a private session, without any network); no button that starts something is pressed."""
import os
import runpy
import sys

if os.environ.get("KIWI_PRIVATE_SESSION") != "1" or os.environ.get("GDK_BACKEND") not in ("broadway", "wayland"):
    sys.exit("asks-app-shots: only through tests/drills/app-preview.sh (a private session, without a network)")
SHOTS = runpy.run_path(os.path.join(os.path.dirname(os.path.abspath(__file__)), "app-shots.py"), run_name="app_shots")
gui, shot, settled, walk = SHOTS["gui"], SHOTS["shot"], SHOTS["settled"], SHOTS["walk"]
Gtk = SHOTS["Gtk"]


def script(win):
    yield 1200
    win.open_path(SHOTS["FLEET"], sync=False)
    waited = 0
    while (win.polling or not win.live) and waited < 60000:
        yield 500
        waited += 500
    SHOTS["BASE"][0] = __import__("threading").active_count()
    win.select_scope(gui.FLEET)
    yield from settled(1500)
    yield from shot("91-asks-overview", win)
    for number, label in (("92-asks-backup", "Update without backup…"), ("93-asks-data", "Choose data…")):
        button = next(x for x in walk(win.pages.get_visible_child()) if isinstance(x, Gtk.Button) and x.get_label() == label)
        button.emit("clicked")
        yield from settled(900)
        yield from shot(number, win)
        dialog = win.get_visible_dialog()
        if label.startswith("Choose"):
            use = next((x for x in walk(dialog) if isinstance(x, Gtk.Button) and x.get_label() == "Use this data"), None)
            if use is not None:
                use.emit("clicked")
                yield from settled(900)
                yield from shot("94-asks-data-question", win)
        for _ in range(4):
            d = win.get_visible_dialog()
            if d is None:
                break
            d.force_close()
        yield 300


if __name__ == "__main__":
    SHOTS["main"].__globals__["script"] = script        # (its window, its clock and its end, with this walk)
    SHOTS["main"]()
