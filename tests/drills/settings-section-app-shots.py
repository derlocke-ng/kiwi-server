#!/usr/bin/env python3
"""Sections of Kiwi Server's Settings with the made-up network, each into a PNG: a node's NBDE (quince), the
control node's (papaya), quince's other sections, and When a machine is gone and Notifications for every machine. The same
NBDE settings as tests/drills/settings-section-files.py gives the page.

    KIWI_SHOTS=FOLDER KIWI_SHOTS_TAG=before|after tests/drills/app-preview.sh tests/drills/settings-section-app-shots.py

A section is found by its name now or before 8 Dec 2026's word list, so the same run works for an older
checkout. Like app-shots.py it runs only through app-preview.sh (a private session, without any network) and
asks nothing real; nothing is saved, no button that does something is pressed, no file chooser is opened.
"""
import os
import runpy
import sys

if os.environ.get("KIWI_PRIVATE_SESSION") != "1" or os.environ.get("GDK_BACKEND") not in ("broadway", "wayland"):
    sys.exit("settings-section-app-shots: only through tests/drills/app-preview.sh (a private session, without a network)")
HERE = os.path.dirname(os.path.abspath(__file__))
SHOTS = runpy.run_path(os.path.join(HERE, "app-shots.py"), run_name="app_shots")    # its drawing and its waiting
gui, shot, settled, whole = SHOTS["gui"], SHOTS["shot"], SHOTS["settled"], SHOTS["whole"]
Gtk, GLib = SHOTS["Gtk"], SHOTS["GLib"]
FLEET = SHOTS["FLEET"]
sys.path.insert(0, HERE)
import madeup  # noqa: E402
TAG = os.environ.get("KIWI_SHOTS_TAG", "after")
# a section's name in the app's list, now and before the word list
NAMES = {"nbde": ("base:NBDE", "base:Disk unlock"), "machine": ("base:Machine",), "lan": ("base:LAN", "base:Network"),
         "updates": ("base:OS updates", "base:Updates"), "advanced": ("base:Advanced",), "role": ("role",),
         "gone": ("base:Runbook", "base:Machine gone", "base:When a machine is gone"), "notify": ("base:Notifications", "base:Messages when something is wrong")}


def with_nbde():
    """The made-up fleet with quince's and papaya's NBDE settings, as the page's drill has them."""
    import yaml
    with open(FLEET) as fh:
        data = yaml.safe_load(fh)
    for name, unlock in madeup.nbde_settings().items():
        if name in data.get("hosts", {}):
            data["hosts"][name]["unlock"] = unlock
    with open(FLEET, "w") as fh:
        yaml.safe_dump(data, fh, sort_keys=False)


def section(form, key):
    names, row = [], form.side.get_first_child()
    while row is not None:
        if getattr(row, "ks_name", None):
            names.append(row.ks_name)
        row = row.get_next_sibling()
    return next((n for n in NAMES[key] if n in names), None)


def close_all(win):
    for _ in range(4):
        d = win.get_visible_dialog()
        if d is None:
            break
        d.force_close()


def script(win):
    yield 1200
    with_nbde()
    win.open_path(FLEET, sync=False)
    waited = 0
    while (win.polling or not win.live) and waited < 60000:
        yield 500
        waited += 500
    SHOTS["BASE"][0] = __import__("threading").active_count()
    yield from settled()
    for number, host, key in (("51", "quince", "nbde"), ("52", "papaya", "nbde"), ("53", "quince", "machine"), ("54", "quince", "lan"),
                              ("56", "quince", "updates"), ("57", "quince", "advanced"), ("58", "quince", "role")):
        win.open_settings(host, "")
        yield from settled(900)
        name = section(win.form, key)
        if name is None:
            print("settings-section-app-shots: %s has no section %s" % (host, key), flush=True)
            continue
        win.open_settings(host, name)
        yield from settled(900)
        label = "%s-%s-%s-%s" % (number, host, key, TAG)
        yield from shot(label, win)
        whole(label, win.host_stack.get_visible_child())
    win.open_settings("defaults", "")
    yield from settled(1200)
    for number, key in (("55", "gone"), ("59", "notify")):
        name = section(win.defaults_form, key)
        if name:
            win.open_settings("defaults", name)
            yield from settled(900)
            label = "%s-every-machine-%s-%s" % (number, key, TAG)
            yield from shot(label, win)
            whole(label, win.pages.get_visible_child())
    win.doc.dirty = False


def main():
    app = gui.Application()
    state = {}

    def finish(code=0):
        win = state.get("win")
        if win is not None:
            win.doc.dirty = False
            win.busy = False
        print("settings-section-app-shots: done (%d)" % code, flush=True)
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
