#!/usr/bin/env python3
"""The app's places after the word list of 8 Dec 2026 (one name per thing), with the made-up network: each
into a PNG, numbered from 21 (the owner: pictures before anything merges).

    KIWI_SHOTS=FOLDER tests/drills/app-preview.sh tests/drills/words-app-shots.py

Like app-shots.py it runs only through app-preview.sh (a private session, without any network) and asks
nothing real; no button that does something is pressed, no file chooser is opened.
"""
import os
import runpy
import sys

if os.environ.get("KIWI_PRIVATE_SESSION") != "1" or os.environ.get("GDK_BACKEND") not in ("broadway", "wayland"):
    sys.exit("words-app-shots: only through tests/drills/app-preview.sh (a private session, without a network)")
HERE = os.path.dirname(os.path.abspath(__file__))
SHOTS = runpy.run_path(os.path.join(HERE, "app-shots.py"), run_name="app_shots")    # its drawing and its waiting
gui, shot, settled, walk, whole = SHOTS["gui"], SHOTS["shot"], SHOTS["settled"], SHOTS["walk"], SHOTS["whole"]
Adw, Gtk, GLib = SHOTS["Adw"], SHOTS["Gtk"], SHOTS["GLib"]
FLEET = SHOTS["FLEET"]


def close_all(win):
    for _ in range(4):
        d = win.get_visible_dialog()
        if d is None:
            break
        d.force_close()


def apply_shots(win, calm, pending):
    """A machine with nothing to apply and one whose changes are not applied yet (the owner, 8 Dec 2026: "WHY
    ALWAYS APPLY?"): its view, and the window's foot. KIWI_SHOTS_TAG (before/after) goes into the names."""
    tag = os.environ.get("KIWI_SHOTS_TAG", "after")
    was = list(win.fleet_info.get("changed") or [])
    for number, name, changed in (("40", calm, []), ("41", pending, [pending])):
        win.fleet_info["changed"] = changed
        win.update_changes()
        win.select_scope(":machines")
        yield 300
        win.select_scope(name)
        win.host_stack.set_visible_child_name("overview")
        yield from settled(900)
        yield from shot("%s-apply-%s-%s" % (number, tag, "nothing-pending" if not changed else "change-pending"), win)
    win.b_more.popup()
    yield 600
    yield from shot("42-apply-%s-machine-menu" % tag, win, win.b_more.get_popover())
    win.b_more.popdown()
    win.fleet_info["changed"] = was
    win.update_changes()
    yield 300


def script(win):
    yield 1200
    win.open_path(FLEET, sync=False)
    waited = 0
    while (win.polling or not win.live) and waited < 60000:
        yield 500
        waited += 500
    SHOTS["BASE"][0] = __import__("threading").active_count()
    yield from settled()
    hosts = list(win.doc.hosts())
    node = "papaya" if "papaya" in hosts else next(h for h in hosts if win.group_of(h) == "Nodes")
    yield from apply_shots(win, node, next((h for h in ("quince", "lime") if h in hosts and h != node), hosts[-1]))
    if os.environ.get("KIWI_SHOTS_ONLY") == "apply":
        return

    win.select_scope(gui.FLEET)                                   # Home: the network's overview
    yield from settled(1200)
    yield from shot("21-overview", win)
    whole("21-overview", win.pages.get_visible_child())
    win.select_scope(":machines")
    yield from settled(900)
    yield from shot("22-machines", win)
    win.select_scope(node)                                        # a machine: its overview, its menu, its settings
    win.host_stack.set_visible_child_name("overview")
    yield from settled(900)
    yield from shot("23-machine", win)
    whole("23-machine", win.host_stack.get_visible_child())
    win.b_more.popup()
    yield 600
    yield from shot("23b-machine-menu", win, win.b_more.get_popover())
    win.b_more.popdown()
    yield 300
    win.host_stack.set_visible_child_name("settings")
    yield from settled(900)
    yield from shot("23c-machine-settings", win)
    win.host_stack.set_visible_child_name("overview")
    yield 300

    win.select_scope(":devices")                                  # Devices: a desktop opened
    yield from settled(1500)
    area = win.area_bins["devices"].get_child()
    for row in [x for x in walk(area) if isinstance(x, Adw.ExpanderRow)][:1]:
        row.set_expanded(True)
    yield 400
    yield from shot("24-devices", win)
    whole("24-devices", win.pages.get_visible_child())
    area.add_one()                                                # Add: what it is first
    yield from settled(500)
    yield from shot("25-add", win)
    area.show_form("desktop")
    yield from settled(500)
    yield from shot("25b-add-desktop", win)
    area.nav.pop_to_tag("devices")
    yield 300
    add = gui.AddMachineDialog(win)                               # Add machine: its first step
    add.present(win)
    yield from settled(700)
    yield from shot("25c-add-machine", win)
    add.force_close()
    yield 300

    for number, key in (("26", "controllers"), ("27", "access"), ("28", "unlock"), ("29", "settings")):
        win.select_scope("defaults" if key == "settings" else ":" + key)
        yield from settled(1500)
        name = "%s-%s" % (number, {"unlock": "nbde"}.get(key, key))
        yield from shot(name, win)
        whole(name, win.pages.get_visible_child())
    win.get_application().show_about()
    yield from settled(1500)
    yield from shot("30-about", win)
    close_all(win)
    yield 300

    gui.LockDialog(win).present(win)                              # the secret store, under Controllers
    yield from settled(700)
    yield from shot("31-secret-store", win)
    close_all(win)
    yield 300
    win.rotate_dialog()                                           # a lost controller
    yield from settled(500)
    yield from shot("32-lost-controller", win)
    close_all(win)
    yield 300
    desks = sorted(win.clients_of())
    if desks:                                                     # a desktop's page
        win.show_computer(desks[0])
        yield from settled(900)
        yield from shot("33-desktop", win)
        page = win.desk_bin.get_child()
        stack = next(x for x in walk(page) if isinstance(x, Adw.ViewStack))
        stack.set_visible_child_name("settings")
        yield from settled(500)
        yield from shot("33b-desktop-settings", win)
    for number, key in (("34", "recovery"), ("35", "backups")):
        win.select_scope(":" + key)
        yield from settled(1500)
        yield from shot("%s-%s" % (number, key), win)


def main():
    app = gui.Application()
    state = {}

    def finish(code=0):
        win = state.get("win")
        if win is not None:
            win.doc.dirty = False
            win.busy = False
        print("words-app-shots: done (%d)" % code, flush=True)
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
