#!/usr/bin/env python3
"""The popup menus in the app, with the made-up network: the + in the corner, a machine's ⋮, a device's and a
desktop's ⋮, the list of controllers, a desktop page's ⋮, and the two buttons that replaced "from the command line" (the owner, 8 Dec 2026: "maybe use popup
menu for stuff? … ppl can choose what to add in a fancy way"). Each into a PNG named with KIWI_SHOTS_TAG
(before/after), so the same walk draws the code before the change and after it.

    KIWI_SHOTS=FOLDER KIWI_SHOTS_TAG=after tests/drills/app-preview.sh tests/drills/menu-app-shots.py

Like app-shots.py it runs only through app-preview.sh (a private session, without any network) and asks
nothing real; no button that does something is pressed, no file chooser is opened.
"""
import os
import runpy
import sys

if os.environ.get("KIWI_PRIVATE_SESSION") != "1" or os.environ.get("GDK_BACKEND") not in ("broadway", "wayland"):
    sys.exit("menu-app-shots: only through tests/drills/app-preview.sh (a private session, without a network)")
HERE = os.path.dirname(os.path.abspath(__file__))
SHOTS = runpy.run_path(os.path.join(HERE, "app-shots.py"), run_name="app_shots")    # its drawing and its waiting
gui, shot, settled, walk, whole = SHOTS["gui"], SHOTS["shot"], SHOTS["settled"], SHOTS["walk"], SHOTS["whole"]
Adw, Gtk, GLib = SHOTS["Adw"], SHOTS["Gtk"], SHOTS["GLib"]
FLEET = SHOTS["FLEET"]
TAG = os.environ.get("KIWI_SHOTS_TAG", "after")


def name(number, what):
    return "%s-%s-%s" % (number, TAG, what)


def close_all(win):
    for _ in range(4):
        d = win.get_visible_dialog()
        if d is None:
            break
        d.force_close()


def popover_shot(number, what, win, button):
    """A MenuButton's popover, drawn open over the window."""
    button.popup()
    yield 700
    yield from shot(name(number, what), win, button.get_popover())
    button.popdown()
    yield 300


def script(win):
    yield 1200
    import madeup                   # (a linked network beside the fleet file, as the page's pictures have it)
    import yaml
    with open(os.path.join(os.path.dirname(FLEET), "federation.yaml"), "w") as fh:
        yaml.safe_dump(madeup.partners(), fh)
    win.open_path(FLEET, sync=False)
    waited = 0
    while (win.polling or not win.live) and waited < 60000:
        yield 500
        waited += 500
    SHOTS["BASE"][0] = __import__("threading").active_count()
    yield from settled()
    hosts = list(win.doc.hosts())
    node = "papaya" if "papaya" in hosts else next(h for h in hosts if win.group_of(h) == "Nodes")
    win.fleet_info["changed"] = []          # nothing waits: Apply is not a call to action (#568/#570)
    win.update_changes()

    # the + in the sidebar's corner: before, a button that opened Add machine; now one menu of what to add
    win.select_scope(gui.FLEET)
    yield from settled(1200)
    if isinstance(win.b_add, Gtk.MenuButton):
        yield from popover_shot("51", "plus-menu", win, win.b_add)
        pop = win.b_add.get_popover()
        if hasattr(pop, "show_page"):               # App: which machine, as its second page
            win.b_add.popup()
            yield 500
            pop.show_page("app")
            yield 500
            yield from shot(name("52", "plus-menu-app"), win, pop)
            win.b_add.popdown()
            yield 300
    else:
        yield from shot(name("51", "plus-button"), win)
        win.b_add.emit("clicked")                   # what it opened: Add machine
        yield from settled(700)
        yield from shot(name("52", "plus-opened"), win)
        close_all(win)
        yield 300

    # a machine: its Actions in sight, the rarer ones under ⋮
    win.select_scope(":machines")
    yield 300
    win.select_scope(node)
    win.host_stack.set_visible_child_name("overview")
    yield from settled(900)
    yield from shot(name("53", "machine"), win)
    whole(name("53", "machine"), win.host_stack.get_visible_child())
    yield from popover_shot("54", "machine-menu", win, win.b_more)

    # Devices: each row's buttons, or one ⋮ per row
    win.select_scope(":devices")
    yield from settled(1500)
    area = win.area_bins["devices"].get_child()
    for row in [x for x in walk(area) if isinstance(x, Adw.ExpanderRow)][:1]:
        row.set_expanded(True)                      # (before: a desktop opened to its buttons)
    yield 400
    yield from shot(name("55", "devices"), win)
    whole(name("55", "devices"), win.pages.get_visible_child())
    menus = [x for x in walk(area) if isinstance(x, Gtk.MenuButton) and x.get_mapped()]
    for number, what, button in zip(("56", "57"), ("device-menu", "desktop-menu"),
                                    [next((m for m in menus if getattr(m, "ks_for", "") == kind), None)
                                     for kind in ("device", "desktop")]):
        if button is not None:
            yield from popover_shot(number, what, win, button)

    # Controllers: the controllers the control node knows, each removable one with its ⋮; a desktop's own page and its ⋮
    if hasattr(win, "kept_on"):             # (the made-up network's folder belongs to no control node; its papaya plays one)
        win.kept_on = lambda: "control node papaya"
        win.synced_when = lambda: "synced 4 minutes ago"
    win.select_scope(":controllers")
    yield from settled(1500)
    yield from shot(name("62", "controllers"), win)
    whole(name("62", "controllers"), win.pages.get_visible_child())
    button = next((x for x in walk(win.area_columns["controllers"].widget)
                   if isinstance(x, Gtk.MenuButton) and getattr(x, "ks_for", "") == "controller" and x.get_mapped()), None)
    if button is not None:
        yield from popover_shot("63", "controller-menu", win, button)
    desks = sorted(win.clients_of())
    if desks:
        win.show_computer(desks[0])
        yield from settled(900)
        button = next((x for x in walk(win.desk_bin.get_child()) if isinstance(x, Gtk.MenuButton)), None)
        if button is not None:
            yield from popover_shot("64", "desktop-page-menu", win, button)

    # Linked networks: the ⋮ of one, and the question of End link…
    win.select_scope(":federation")
    yield from settled(1500)
    button = next((x for x in walk(win.pages.get_visible_child()) if isinstance(x, Gtk.MenuButton) and x.get_mapped()
                   and (x.get_tooltip_text() or "").startswith("More for ")), None)
    if button is not None:
        yield from popover_shot("65", "linked-network-menu", win, button)
        button.popup()
        yield 500
        end = next(x for x in walk(button.get_popover()) if isinstance(x, Gtk.ListBoxRow) and any(
            isinstance(y, Gtk.Label) and y.get_label() == "End link…" for y in walk(x)))
        end.get_parent().emit("row-activated", end)
        yield from settled(700)
        yield from shot(name("66", "linked-network-end"), win)
        close_all(win)
        yield 300

    # a machine whose name does not resolve from here: before, a hint at the command line; now a button
    live = win.live.get(node)
    win.live[node] = dict(live or {}, ok=False, output="ssh: Could not resolve hostname %s.example: Name or service not known" % node)
    win.select_scope(":machines")
    yield 300
    win.select_scope(node)
    win.host_stack.set_visible_child_name("overview")
    yield from settled(900)
    box = win.host_columns["overview"].widget
    yield from shot(name("58", "address"), win)
    button = next((x for x in walk(box) if isinstance(x, Gtk.Button) and (x.get_label() or "").startswith("Apply over")), None)
    if button is not None:
        button.emit("clicked")
        yield from settled(600)
        yield from shot(name("59", "address-dialog"), win)
        close_all(win)
        yield 300
    win.live[node] = live

    # the secret store did not open: before, "from the command line"; now a button for the recovery key
    said = "error: the keyring holds no controller key for this secret store"
    if hasattr(win, "store_did_not_open"):
        win.store_did_not_open("unlock", said)
    else:
        win.alert("Store not opened", "%s\n\nThe recovery key opens it as well, from the command line." % said)
    yield from settled(600)
    yield from shot(name("60", "store-alert"), win)
    if hasattr(win, "recovery_key_dialog"):
        close_all(win)
        yield 300
        win.recovery_key_dialog()
        yield from settled(600)
        yield from shot(name("61", "recovery-key-dialog"), win)
    close_all(win)
    yield 300


def main():
    app = gui.Application()
    state = {}

    def finish(code=0):
        win = state.get("win")
        if win is not None:
            win.doc.dirty = False
            win.busy = False
        print("menu-app-shots: done (%d)" % code, flush=True)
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
