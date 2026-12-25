#!/usr/bin/env python3
"""Use for data… in Kiwi Server with the made-up network, drawn into PNGs: a machine's Overview with its Disks, the dialog with
its disks as they are now, and the question for an empty disk, for one whose files can be kept (also with Erase it picked),
and for one that can only be erased, before and after its name is typed. Prints when the button can be pressed, and what it
sends. Nothing is erased.

    KIWI_SHOTS=FOLDER [KIWI_SHOTS_DARK=1] tests/drills/app-preview.sh tests/drills/disks-app-shots.py

The disks are madeup.disks', the same as in the control page's pictures (disks-files.py). Like app-shots.py it runs only
through app-preview.sh (a private session, without any network); the command is answered here.
"""
import json
import os
import runpy
import sys

if os.environ.get("KIWI_PRIVATE_SESSION") != "1" or os.environ.get("GDK_BACKEND") not in ("broadway", "wayland"):
    sys.exit("disks-app-shots: only through tests/drills/app-preview.sh (a private session, without a network)")
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "..", "lib"), HERE]
import madeup  # noqa: E402
SHOTS = runpy.run_path(os.path.join(HERE, "app-shots.py"), run_name="app_shots")    # its drawing and its waiting
gui, shot, settled, walk, Gtk = SHOTS["gui"], SHOTS["shot"], SHOTS["settled"], SHOTS["walk"], SHOTS["Gtk"]
GOT, SENT = madeup.disks(), []
TAG = "-dark" if os.environ.get("KIWI_SHOTS_DARK") else ""
real = gui.run_cli


def cli(c, argv, *a, **k):
    """`disks papaya --porcelain` as the machine would answer; nothing is ever used or erased."""
    if argv[:1] == ["disks"]:
        return (0, json.dumps(GOT), "") if "--use" not in argv else (1, "", "error: disks-app-shots erases nothing")
    return real(c, argv, *a, **k)


gui.run_cli = cli


def use_button(dlg):
    return next(w for w in walk(dlg) if isinstance(w, Gtk.Button) and w.get_label() == "Use for data" and w.get_mapped())


def script(win):
    yield 1200
    win.open_path(SHOTS["FLEET"], sync=False)
    waited = 0
    while (win.polling or not win.live) and waited < 60000:
        yield 500
        waited += 500
    SHOTS["BASE"][0] = __import__("threading").active_count()
    yield from settled()
    win.spawn = lambda argv, *a, **k: SENT.append(list(argv))       # (nothing runs from here)
    win.select_scope("papaya")
    yield from settled(1500)
    yield from shot("11-app-overview" + TAG, win)
    SHOTS["whole"]("11-app-overview" + TAG, win.pages.get_visible_child())
    for n, (what, disk) in enumerate((("empty", "sdb"), ("keep", "sdd"), ("erase", "sde")), 13):
        d = next(x for x in GOT["drives"] if x["name"] == disk)
        dlg = gui.DisksDialog(win, "papaya", None)
        dlg.present(win)
        yield from settled(1200)
        if what == "empty":
            yield from shot("12-app-disks" + TAG, win)
        dlg.use_for_data(d)
        yield 900
        ask = win.get_visible_dialog()
        print(what, "| Use for data can be pressed:", use_button(ask).get_sensitive(), flush=True)
        yield from shot("%d-app-%s%s" % (n, what, TAG), win)
        if what == "keep":          # the same question with Erase it picked: its line, its ⓘ and the name to type
            pick = {w.get_label(): w for w in walk(ask) if isinstance(w, Gtk.CheckButton)}
            pick["Erase it"].set_active(True)
            yield 500
            yield from shot("17-app-keep-erase" + TAG, win)
            pick["Keep its data"].set_active(True)
            yield 300
        if what == "erase":
            entry = next(w for w in walk(ask) if isinstance(w, Gtk.Entry))
            entry.set_text(d["type_name"][:-1])
            yield 300
            print("another name typed | Use for data can be pressed:", use_button(ask).get_sensitive(), flush=True)
            entry.set_text(d["type_name"])
            yield 500
            print("its name typed | Use for data can be pressed:", use_button(ask).get_sensitive(), flush=True)
            yield from shot("16-app-erase-typed" + TAG, win)
        use_button(ask).emit("clicked")
        yield 700
        print("sent:", " ".join(SENT[-1][:1] + SENT[-1][2:]) if SENT else "nothing", flush=True)
        dlg.force_close()
        yield 500


SHOTS["main"].__globals__["script"] = script
SHOTS["main"]()
