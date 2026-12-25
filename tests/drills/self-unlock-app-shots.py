#!/usr/bin/env python3
"""Kiwi Server's pictures of Self-unlock, to lie beside the control page's (tests/drills/self-unlock-shots.sh): the machine's ⋮
and its question, Disk unlock with a machine opened (its two switches, the question, one without a TPM, the control node's),
its settings; with KIWI_PREVIEW_SELF=on or stuck the same places while it is on, or when its key slot did not go.

    [KIWI_PREVIEW_SELF=on|stuck] KIWI_SHOTS=FOLDER KIWI_SHOTS_SIZE=1280x860 tests/drills/app-preview.sh tests/drills/self-unlock-app-shots.py

Like app-shots.py (whose helpers it uses) it runs only through app-preview.sh: a private session, the made-up network, no
network at all. Nothing is turned on: each question is closed with Cancel."""
import os
import runpy
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.argv = [os.path.join(HERE, "app-shots.py")] + sys.argv[1:]
names = runpy.run_path(os.path.join(HERE, "app-shots.py"), run_name="app_shots")
gui, shot, settled, walk, BASE = names["gui"], names["shot"], names["settled"], names["walk"], names["BASE"]
Adw, Gtk = names["Adw"], names["Gtk"]
sys.path.insert(0, HERE)
import madeup  # noqa: E402
STATE = os.environ.get("KIWI_PREVIEW_SELF", "")


def with_nbde():
    """The made-up fleet with quince's and papaya's Tang servers, as the page's pictures have them."""
    import yaml
    with open(names["FLEET"]) as fh:
        data = yaml.safe_load(fh)
    for name, unlock in madeup.nbde_settings().items():
        data["hosts"][name]["unlock"] = unlock
    with open(names["FLEET"], "w") as fh:
        yaml.safe_dump(data, fh, sort_keys=False)


def overview(win, name):
    win.select_scope(":machines")
    yield 300
    win.select_scope(name)
    win.host_stack.set_visible_child_name("overview")
    win.split.set_show_content(True)
    yield from settled(1200)


def opened(win, name):
    """Disk unlock with this machine's row opened, and no other."""
    win.select_scope(":unlock")
    area, waited = win.area_bins["unlock"].get_child(), 0
    while area.stack.get_visible_child_name() != "shared" and waited < 30000:
        yield 300
        waited += 300
    yield from settled(900)
    for row in [x for x in walk(area) if isinstance(x, Adw.ExpanderRow)]:
        row.set_expanded(row.get_title() == name)
    yield 900


def cancel(win):
    dialog = win.get_visible_dialog()
    if dialog is not None:
        dialog.force_close()
    yield 500


def script(win):
    yield 1200
    with_nbde()
    win.open_path(names["FLEET"], sync=False)
    waited = 0
    while (win.polling or not win.live) and waited < 60000:
        yield 500
        waited += 500
    BASE[0] = names["threading"].active_count()
    yield from settled()
    if STATE:
        yield from opened(win, "quince")
        yield from shot("07-once-on" if STATE == "on" else "09-stuck", win)
        yield from overview(win, "quince")
        yield from shot("08-machine-while-on" if STATE == "on" else "10-machine-stuck", win)
        return
    yield from overview(win, "quince")
    win.b_more.popup()
    yield 600
    yield from shot("01-menu", win, win.b_more.get_popover())
    win.b_more.popdown()
    yield 300
    win.power_ask("quince", "restart", "Reboot", self_unlock=True)
    yield from settled(1500)
    yield from shot("02-menu-question", win)
    yield from cancel(win)
    yield from opened(win, "quince")
    yield from shot("03-once-off", win)
    switch = next(s for s in walk(win.area_bins["unlock"].get_child()) if isinstance(s, Gtk.Switch) and s.get_tooltip_text() == "Self-unlock once" and s.get_mapped())
    switch.set_active(True)
    yield 900
    yield from shot("04-once-question", win)
    yield from cancel(win)
    yield from opened(win, "lychee")
    yield from shot("05-no-tpm", win)
    yield from opened(win, "papaya")
    yield from shot("06-control-node", win)
    yield from opened(win, "")
    yield from shot("13-each-machine", win)
    yield from opened(win, "Tang servers and control node")
    yield from shot("14-servers", win)
    for number, name in (("11", "quince"), ("12", "papaya")):
        win.open_settings(name, "")
        yield from settled(900)
        win.open_settings(name, "base:Disk unlock")
        yield from settled(1500)
        side = max((x for x in walk(win.host_stack.get_visible_child()) if isinstance(x, Gtk.ScrolledWindow) and x.get_mapped()),
                   key=lambda x: x.get_width() * x.get_height())
        side.get_vadjustment().set_value(side.get_vadjustment().get_upper())        # (its last fields: Self-unlock's)
        yield 600
        yield from shot("%s-settings-%s" % (number, name), win)


names["script"] = script
names["main"].__globals__["script"] = script
names["main"]()
