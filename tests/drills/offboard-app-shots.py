#!/usr/bin/env python3
"""Offboarding in Kiwi Server with the made-up network, drawn into PNGs: what ends and what is rotated, the question, a run
under way with a step that failed and a phone that is off the VPN, its last line, and Accounts when it is over.
`*-whole.png` is a place's whole content, also what is below the window's edge.

    KIWI_SHOTS=FOLDER tests/drills/app-preview.sh tests/drills/offboard-app-shots.py

FOLDER holds what tests/drills/offboard-files.py wrote there: NN-NAME.json is what the control node answers
`kiwi-server control offboard NETWORK carla --porcelain` at that moment (Offboarding.view), so Kiwi Server draws the same
states as the control page's pictures. Like app-shots.py it runs only through app-preview.sh (a private session, without
any network); `control offboard` and `accounts list` are answered here, nothing real is asked.
"""
import json
import os
import runpy
import sys

if os.environ.get("KIWI_PRIVATE_SESSION") != "1" or os.environ.get("GDK_BACKEND") not in ("broadway", "wayland"):
    sys.exit("offboard-app-shots: only through tests/drills/app-preview.sh (a private session, without a network)")
HERE = os.path.dirname(os.path.abspath(__file__))
SHOTS = runpy.run_path(os.path.join(HERE, "app-shots.py"), run_name="app_shots")    # its drawing and its waiting
gui, shot, settled, walk, whole = SHOTS["gui"], SHOTS["shot"], SHOTS["settled"], SHOTS["walk"], SHOTS["whole"]
Adw, Gtk, GLib = SHOTS["Adw"], SHOTS["Gtk"], SHOTS["GLib"]
FLEET, OUT = SHOTS["FLEET"], SHOTS["OUT"]
PEOPLE = [{"name": ["anna"], "displayname": ["Anna Berg"], "memberof": ["admins@id"]},
          {"name": ["bert"], "displayname": ["Bert"], "memberof": ["computers@id"]},
          {"name": ["carla"], "displayname": ["Carla Weiss"], "memberof": ["admins@id"]}]
NOW = {"view": None, "ended": False}        # what the control node answers now
ASKED = []


def view(name):
    path = os.path.join(OUT, name + ".json")
    if not os.path.isfile(path):
        sys.exit("offboard-app-shots: %s is missing: tests/drills/offboard-files.py writes it" % path)
    with open(path) as fh:
        return json.load(fh)


real = gui.run_cli


def cli(c, argv, *a, **k):
    """`control offboard` as the control node answers it, and Accounts' own list."""
    if argv[:2] == ["control", "offboard"]:
        ASKED.append(argv[3:])
        if argv[3] == "--porcelain":        # who is being offboarded
            rec = (NOW["view"] or {}).get("record")
            return 0, json.dumps({"open": [rec] if rec and not NOW["ended"] else []}), ""
        if "--yes" in argv:                 # it begins: the state the page's pictures show next
            NOW["view"] = view("02-under-way")
        elif "--mark" in argv and argv[argv.index("--mark") + 1].startswith("done="):
            NOW["ended"] = True             # (the last line of By hand)
            for p in PEOPLE:
                if p["name"] == ["carla"]:
                    p["memberof"] = []
            return 0, json.dumps({"name": "carla", "record": None, "ended": True}), ""
        return 0, json.dumps(NOW["view"]), ""
    if argv[:1] == ["accounts"] and argv[2:3] == ["list"]:
        return 0, json.dumps(PEOPLE), ""
    return real(c, argv, *a, **k)


gui.run_cli = cli


def under(widget, kind):
    return [w for w in walk(widget) if isinstance(w, kind)]


def button(widget, label):
    found = [b for b in under(widget, Gtk.Button) if b.get_label() == label]
    if not found:
        raise RuntimeError("no button %r" % label)
    return found[0]


def script(win):
    yield 1200
    win.open_path(FLEET, sync=False)
    waited = 0
    while (win.polling or not win.live) and waited < 60000:
        yield 500
        waited += 500
    SHOTS["BASE"][0] = __import__("threading").active_count()
    yield from settled()
    win.select_scope(":accounts")
    yield from settled(1500)
    area = win.area_bins["accounts"].get_child()
    NOW["view"] = view("01-offboard")
    area.handlers["account-offboard"]("carla")              # a person's ⋮, Offboard…
    yield from settled(1200)
    yield from shot("11-app-offboard", win)
    whole("11-app-offboard", area.nav.get_visible_page())            # (and what is below the window's edge)
    page = area.nav.get_visible_page()
    button(page, "Offboard carla").emit("clicked")
    yield from settled(700)
    asks = win.get_visible_dialog()
    yield from shot("12-app-asks", win)
    button(asks, "Offboard").emit("clicked")
    yield from settled(1500)
    print("begun with:", [a for a in ASKED if "--yes" in a], flush=True)
    yield from shot("13-app-under-way", win)
    whole("13-app-under-way", area.nav.get_visible_page())            # (and what is below the window's edge)
    NOW["view"] = view("03-last-line")
    area.offboard("carla")                                  # (Refresh, later: the rotations are done)
    yield from settled(1500)
    if area.nav.get_visible_page().get_title() != "Offboarding carla":      # (Refresh led back to Accounts, 22 Dec 2026)
        raise RuntimeError("after Refresh the place is %r" % area.nav.get_visible_page().get_title())
    yield from shot("14-app-last-line", win)
    whole("14-app-last-line", area.nav.get_visible_page())            # (and what is below the window's edge)
    button(area.nav.get_visible_page(), "Done").emit("clicked")
    yield from settled(1500)
    print("marked:", [a for a in ASKED if "--mark" in a], "| now at:", area.nav.get_visible_page().get_title(), flush=True)
    yield from shot("15-app-finished", win)


def main():
    app = gui.Application()
    state = {}

    def finish(code=0):
        win = state.get("win")
        if win is not None:
            win.doc.dirty = False
            win.busy = False
        print("offboard-app-shots: done (%d): %s" % (code, " ".join(SHOTS["MADE"])), flush=True)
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
