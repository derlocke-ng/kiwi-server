#!/usr/bin/env python3
"""Write card… in Kiwi Server with the made-up network, drawn into PNGs (backlog 542): loquat's Image ready with the button,
the dialog with the SD card in this computer and the drives in papaya's card reader (a refused one too), and the question
for a USB stick (its name typed). Nothing is written and no drive is looked at: this computer's lsblk is a stand-in
(madeup.lsblk_cards), papaya's drives are the made-up network's report, and Write is never pressed.

    cp IMAGE.img.xz FOLDER/loquat.img.xz
    KIWI_SHOTS=FOLDER KIWI_PREVIEW_BOARD=FOLDER/loquat.img.xz KIWI_PREVIEW_CARDS=1 \\
        tools/private-session.sh tests/drills/app-preview.sh tests/drills/card-app-shots.py

Like app-shots.py it runs only through app-preview.sh (a private session, without any network).
"""
import json
import os
import runpy
import sys

if os.environ.get("KIWI_PRIVATE_SESSION") != "1" or os.environ.get("GDK_BACKEND") not in ("broadway", "wayland"):
    sys.exit("card-app-shots: only through tests/drills/app-preview.sh (a private session, without a network)")
if not os.environ.get("KIWI_PREVIEW_CARDS") or not os.path.isfile(os.environ.get("KIWI_PREVIEW_BOARD") or ""):
    sys.exit("card-app-shots: KIWI_PREVIEW_CARDS=1 and KIWI_PREVIEW_BOARD=an .img.xz in KIWI_SHOTS")
HERE = os.path.dirname(os.path.abspath(__file__))
SHOTS = runpy.run_path(os.path.join(HERE, "app-shots.py"), run_name="app_shots")    # its drawing and its waiting
gui, shot, settled, walk = SHOTS["gui"], SHOTS["shot"], SHOTS["settled"], SHOTS["walk"]
Adw, Gtk, GLib = SHOTS["Adw"], SHOTS["Gtk"], SHOTS["GLib"]
FLEET, OUT, ROOT = SHOTS["FLEET"], SHOTS["OUT"], SHOTS["ROOT"]
sys.path[:0] = [os.path.join(ROOT, "lib"), HERE]
from kiwiserver import card as cardmod  # noqa: E402
import madeup  # noqa: E402

# this computer's drives: made up, never this computer's own (lsblk would read them from /sys)
cardmod.here = lambda: cardmod.parse_probe(json.dumps(madeup.lsblk_cards(here=True)) + "\n--- by-id\n")


def button(where, label):
    return next((w for w in walk(where) if isinstance(w, Gtk.Button) and w.get_label() == label and w.get_mapped()), None)


def script(win):
    yield 1200
    win.open_path(FLEET, sync=False)
    waited = 0
    while (win.polling or not win.live) and waited < 60000:
        yield 500
        waited += 500
    SHOTS["BASE"][0] = __import__("threading").active_count()
    yield from settled()
    win.poll = lambda *a, **k: None     # (the made-up network as it is: no new look at it)
    spawned = []
    win.spawn = lambda argv, *a, **k: spawned.append(argv)       # (Write is never pressed; were it, nothing would run)
    win.select_scope("loquat")
    yield from settled(900)
    write = button(win, "Write card…")
    print("Image ready: Write card… shown:", write is not None, flush=True)
    yield from shot("05-app-image-ready", win)
    write.emit("clicked")
    yield from settled(1500)
    dlg = win.get_visible_dialog()
    yield from settled(900)
    print("dialog:", dlg.get_title() if dlg else None, flush=True)
    yield from shot("06-app-drives", dlg)
    stick = next((w for w in walk(dlg) if isinstance(w, Adw.ActionRow) and "Stick" in (w.get_subtitle() or "")), None)
    print("stick row:", stick is not None, flush=True)
    if stick is not None:
        stick.emit("activated")
        yield from settled(900)
        yield from shot("07-app-typed-name", dlg)
    print("spawned (none expected):", spawned, flush=True)
    if spawned:
        raise RuntimeError("a command was started: %s" % spawned)


def main():
    app = gui.Application()
    state = {}

    def finish(code=0):
        win = state.get("win")
        if win is not None:
            win.doc.dirty = False
            win.busy = False
        print("card-app-shots: done (%d): %s" % (code, " ".join(SHOTS["MADE"])), flush=True)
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
    GLib.timeout_add_seconds(240, lambda: finish(2))
    app.run([sys.argv[0]])
    finish(2)


if __name__ == "__main__":
    main()
