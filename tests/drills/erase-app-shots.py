#!/usr/bin/env python3
"""Remove… of a machine in Kiwi Server with the made-up network, drawn into PNGs: the dialog while the machines are asked, with
nothing that is only on it, with data to give up (as it opens, and with everything ticked and the name typed), for a machine
that does not answer, and for one whose system disk is not encrypted. Nothing is erased: Cancel ends each.

    KIWI_SHOTS=FOLDER tests/drills/app-preview.sh tests/drills/erase-app-shots.py

FOLDER holds what tests/drills/erase-files.py wrote there: NN-NAME.json is what `kiwi-server remove NETWORK NAME --erase
--dry-run --porcelain` answers then, so Kiwi Server draws the same states as the control page's pictures. Like app-shots.py it
runs only through app-preview.sh (a private session, without any network); the command is answered here.
"""
import json
import os
import runpy
import sys
import time

if os.environ.get("KIWI_PRIVATE_SESSION") != "1" or os.environ.get("GDK_BACKEND") not in ("broadway", "wayland"):
    sys.exit("erase-app-shots: only through tests/drills/app-preview.sh (a private session, without a network)")
HERE = os.path.dirname(os.path.abspath(__file__))
SHOTS = runpy.run_path(os.path.join(HERE, "app-shots.py"), run_name="app_shots")    # its drawing and its waiting
gui, shot, settled, walk = SHOTS["gui"], SHOTS["shot"], SHOTS["settled"], SHOTS["walk"]
Adw, Gtk, GLib = SHOTS["Adw"], SHOTS["Gtk"], SHOTS["GLib"]
FLEET, OUT = SHOTS["FLEET"], SHOTS["OUT"]
STATES = ["01-asking", "02-normal", "03-only-here", "04-silent", "05-not-possible", "06-silent-record"]
NOW, SENT = {"answer": None}, []


def answer(name):
    path = os.path.join(OUT, name + ".json")
    if not os.path.isfile(path):
        sys.exit("erase-app-shots: %s is missing: tests/drills/erase-files.py writes it" % path)
    with open(path) as fh:
        return json.load(fh)


real = gui.run_cli


def cli(c, argv, *a, **k):
    """`remove NAME --erase --dry-run` as the machines would answer; nothing else of remove is ever run."""
    if argv[:1] == ["remove"]:
        SENT.append(argv)
        if "--dry-run" not in argv:
            return 1, "", "error: erase-app-shots erases nothing"
        while NOW["answer"].get("asking"):
            time.sleep(.2)
        return 0, json.dumps(NOW["answer"]), ""
    return real(c, argv, *a, **k)


gui.run_cli = cli


def erases(dlg):
    """Whether Remove and erase can be pressed: its button, or None where there is none."""
    return next((w.get_sensitive() for w in walk(dlg) if isinstance(w, Gtk.Button) and w.get_label() == "Remove and erase"), None)


def script(win):
    yield 1200
    win.open_path(FLEET, sync=False)
    waited = 0
    while (win.polling or not win.live) and waited < 60000:
        yield 500
        waited += 500
    SHOTS["BASE"][0] = __import__("threading").active_count()
    yield from settled()
    win.spawn = lambda argv, *a, **k: SENT.append(["spawned"] + list(argv))       # (nothing runs from here)
    for n, state in enumerate(STATES, 11):
        NOW["answer"] = answer(state)
        win.select_scope(NOW["answer"]["host"])
        yield from settled()
        win.remove_host_dialog(NOW["answer"]["host"])
        yield 1500
        dlg = win.get_visible_dialog()
        yield from shot("%d-app-%s" % (n if n < 16 else n + 1, state[3:]), win)          # (16 is 03's, ticked and typed)
        print(state, "| Remove and erase can be pressed:", erases(dlg), flush=True)
        if state == "03-only-here":
            for w in walk(dlg):
                if isinstance(w, Adw.SwitchRow):
                    w.set_active(True)
                elif isinstance(w, Adw.EntryRow):
                    w.set_text("quince")
            yield 500
            print("ticked, another name | Remove and erase can be pressed:", erases(dlg), flush=True)
            for w in walk(dlg):
                if isinstance(w, Adw.EntryRow):
                    w.set_text(NOW["answer"]["host"])
            yield 500
            for w in walk(dlg):
                if isinstance(w, Gtk.ScrolledWindow):
                    w.get_vadjustment().set_value(w.get_vadjustment().get_upper())
            yield 300
            yield from shot("16-app-ready", win)
            print("ticked and typed | Remove and erase can be pressed:", erases(dlg), flush=True)
        NOW["answer"] = dict(NOW["answer"], asking=False)       # (the one that waits ends)
        if state == "05-not-possible":
            NOW["answer"] = answer("03-only-here")
        dlg.force_close()
        yield 700
    # what it sends: Remove and erase, ticked and typed, and nothing before
    NOW["answer"] = answer("03-only-here")
    win.select_scope("medlar")
    yield from settled()
    dlg = win.remove_host_dialog("medlar")
    yield 1500
    for w in walk(dlg):
        if isinstance(w, Adw.SwitchRow):
            w.set_active(True)
        elif isinstance(w, Adw.EntryRow):
            w.set_text("medlar")
    next(w for w in walk(dlg) if isinstance(w, Gtk.Button) and w.get_label() == "Remove and erase").emit("clicked")
    yield 700
    print("sent:", [a[1:2] + a[3:] for a in SENT if a[0] == "spawned"], flush=True)
    print("asked for:", sorted({" ".join(a[2:]) for a in SENT}), flush=True)


def main():
    app = gui.Application()
    state = {}

    def finish(code=0):
        win = state.get("win")
        if win is not None:
            win.doc.dirty = False
            win.busy = False
        print("erase-app-shots: done (%d): %s" % (code, " ".join(SHOTS["MADE"])), flush=True)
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
