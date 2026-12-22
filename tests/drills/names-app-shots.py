#!/usr/bin/env python3
"""Kiwi Server's pictures for a change of names (tests/drills/names-shots.sh puts them beside the control page's): the
first area with the menu beside it, a machine's Settings at its disk unlock section, the network's disk unlock area,
the settings for every machine with their sections, Find with "disk unlock" typed, Activity, the recovery plan, Help, the
runbook's settings, the notifications' settings, disk unlock for every machine, adding a phone, a machine's menu, moving
an app and a machine that is not installed yet.

    KIWI_SHOTS=FOLDER KIWI_SHOTS_SIZE=1280x860 [KIWI_SHOTS_DARK=1] tests/drills/app-preview.sh tests/drills/names-app-shots.py

Like app-shots.py (whose helpers it uses) it runs only through app-preview.sh: a private session, the made-up network,
no network at all. The section and the words are found by what the checkout has (KIWI_SHOTS_FIND: what is typed into
Find), so the same walk draws a checkout from before the change.
"""
import os
import runpy
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.argv = [os.path.join(HERE, "app-shots.py")] + sys.argv[1:]
shots = runpy.run_path(os.path.join(HERE, "app-shots.py"), run_name="app_shots")
gui, shot, settled, whole, BASE = shots["gui"], shots["shot"], shots["settled"], shots["whole"], shots["BASE"]
sys.path.insert(0, HERE)
import madeup  # noqa: E402
from kiwiserver import form as formmod  # noqa: E402
FIND = os.environ.get("KIWI_SHOTS_FIND", "disk unlock")
SECTIONS = ("base:Disk unlock", "base:NBDE")        # a machine's section, now and before 22 Dec 2026
RUNBOOK = ("Runbook", "Machine gone")               # the section of what happens when a machine is gone, the same way


def with_nbde():
    """The made-up fleet with quince's and papaya's Tang servers, as the page's pictures have them."""
    import yaml
    with open(shots["FLEET"]) as fh:
        data = yaml.safe_load(fh)
    for name, unlock in madeup.nbde_settings().items():
        if name in data.get("hosts", {}):
            data["hosts"][name]["unlock"] = unlock
    with open(shots["FLEET"], "w") as fh:
        yaml.safe_dump(data, fh, sort_keys=False)


def section(form):
    names, row = [], form.side.get_first_child()
    while row is not None:
        if getattr(row, "ks_name", None):
            names.append(row.ks_name)
        row = row.get_next_sibling()
    return next((n for n in SECTIONS if n in names), SECTIONS[-1])


def script(win):
    yield 1200
    with_nbde()
    win.open_path(shots["FLEET"], sync=False)
    waited = 0
    while (win.polling or not win.live) and waited < 60000:
        yield 500
        waited += 500
    BASE[0] = shots["threading"].active_count()
    yield from settled()
    win.select_scope(gui.FLEET)
    yield from settled(900)
    yield from shot("01-overview", win)
    win.open_settings("quince", "")
    yield from settled(900)
    win.open_settings("quince", section(win.form))
    yield from settled(1500)
    yield from shot("02-machine-disk-unlock", win)
    win.select_scope(":unlock")
    area, waited = win.area_bins["unlock"].get_child(), 0
    while getattr(area, "stack", None) is not None and area.stack.get_visible_child_name() != "shared" and waited < 30000:
        yield 300                           # (it asks kiwi-server beside the window)
        waited += 300
    yield from settled(1500)
    yield from shot("03-disk-unlock", win)
    whole("03-disk-unlock", win.pages.get_visible_child())
    win.open_settings("defaults", "base:Machine")
    yield from settled(1500)
    yield from shot("04-settings", win)
    win.select_scope(gui.FLEET)
    yield from settled(900)
    win.find.set_text(FIND)
    win.find_changed()
    yield from settled(500)
    yield from shot("05-find", win)
    win.find.set_text("")
    win.find_changed()
    for name, scope in (("06-activity", ":activity"), ("07-recovery-plan", ":recovery"), ("08-help", ":help")):
        win.select_scope(scope)
        area, waited = win.area_bins[scope[1:]].get_child() if scope[1:] in win.area_bins else None, 0
        while getattr(area, "stack", None) is not None and area.stack.get_visible_child_name() != "shared" and waited < 30000:
            yield 300
            waited += 300
        yield from settled(1500)
        yield from shot(name, win)
    win.open_settings("defaults", next(("base:" + g for g, _f in formmod.BASE_GROUPS if g in RUNBOOK), "base:Machine"))
    yield from settled(1500)
    yield from shot("09-runbook", win)
    win.open_settings("defaults", "base:Notifications")
    yield from settled(1500)
    yield from shot("10-notifications", win)
    win.open_settings("defaults", section(win.form))
    yield from settled(1500)
    yield from shot("11-network-disk-unlock", win)
    win.select_scope(":devices")
    yield from settled(1500)
    area = win.area_bins["devices"].get_child()
    area.add_one()
    yield from settled(500)
    area.show_form("phone")
    yield from settled(800)
    yield from shot("12-add-phone", win)
    dialog = win.get_visible_dialog()
    if dialog is not None:
        dialog.force_close()
    win.select_scope("quince")
    win.host_stack.set_visible_child_name("overview")
    yield from settled(900)
    win.b_more.popup()
    yield 600
    yield from shot("13-machine-menu", win, win.b_more.get_popover())
    win.b_more.popdown()
    yield 300
    move = gui.MoveDialog(win, "papaya")
    move.part.set_selected(move.parts.index("cloud"))
    move.present(win)
    yield from settled(500)
    move.plan()
    yield from settled(3000)
    yield from shot("14-move-app", win)
    move.force_close()
    win.select_scope("guava")
    win.host_stack.set_visible_child_name("overview")
    yield from settled(1500)
    yield from shot("15-setup-steps", win)


shots["script"] = script
shots["main"].__globals__["script"] = script
shots["main"]()
