#!/usr/bin/env python3
"""Kiwi Server's pictures of Disk unlock, to lie beside the control page's (tests/drills/disk-unlock-shots.sh). KIWI_SHOTS_STATE:
plain (Disk unlock closed, then quince, lychee and medlar opened), wait (KIWI_PREVIEW_WAIT=quince: Disk unlock, Overview, quince's
page), pause (KIWI_PREVIEW_PAUSE=1: Disk unlock), ram (KIWI_PREVIEW_RAM=alone: no control node), tangoff (KIWI_PREVIEW_TANG_OFF=1:
lime's Tang server off), refused (lychee: one of its two required Tang servers turned off from its row: refused).

    KIWI_SHOTS_STATE=plain KIWI_SHOTS=FOLDER KIWI_SHOTS_SIZE=1280x900 tests/drills/app-preview.sh tests/drills/disk-unlock-app-shots.py

Like app-shots.py (whose helpers it uses) it runs only through app-preview.sh: a private session, the made-up network, no
network at all. Nothing is turned on or unlocked."""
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
STATE = os.environ.get("KIWI_SHOTS_STATE", "plain")


def with_nbde():
    """The made-up fleet with quince's and papaya's Tang servers, as the page's pictures have them."""
    import yaml
    with open(names["FLEET"]) as fh:
        data = yaml.safe_load(fh)
    for name, unlock in madeup.nbde_settings().items():
        data["hosts"][name]["unlock"] = unlock
    with open(names["FLEET"], "w") as fh:
        yaml.safe_dump(data, fh, sort_keys=False)


def place(win, scope):
    win.select_scope(scope)
    yield from settled(1200)


def opened(win, name, inner=""):
    """Disk unlock with this machine's row opened, and no other; `inner`: its row of that title too."""
    win.select_scope(":unlock")
    area, waited = win.area_bins["unlock"].get_child(), 0
    while area.stack.get_visible_child_name() != "shared" and waited < 30000:
        yield 300
        waited += 300
    yield from settled(900)
    for row in [x for x in walk(area) if isinstance(x, Adw.ExpanderRow)]:
        row.set_expanded(row.get_title() in (name, inner) and bool(row.get_title()))
    yield 900


def machine(win, name):
    win.select_scope(":machines")
    yield 300
    win.select_scope(name)
    win.host_stack.set_visible_child_name("overview")
    win.split.set_show_content(True)
    yield from settled(1200)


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
    if STATE == "plain":
        for n, who, inner in (("01-closed", "", ""), ("02-on-demand", "quince", ""), ("03-both-needed", "lychee", ""),
                              ("04-boot-ssh", "medlar", ""), ("13-one-tang", "lime", "Tang"), ("14-two-needed", "lychee", "Tang"),
                              ("15-boot-ssh-set", "medlar", "Boot SSH")):
            yield from opened(win, who, inner)
            yield from shot(n, win)
    elif STATE == "wait":
        yield from opened(win, "")
        yield from shot("05-waiting", win)
        yield from place(win, ":")
        yield from shot("06-waiting-overview", win)
        yield from machine(win, "quince")
        yield from shot("07-waiting-machine", win)
    elif STATE == "refused":         # its switch, as a click turns it: the refusal in words, nothing saved
        yield from opened(win, "lychee", "Tang")
        win.ui_action("unlock-set:tang-off:lime-tang:lychee")()
        yield 600
        yield from opened(win, "lychee", "Tang")
        yield from shot("16-refused", win)
    else:
        yield from opened(win, "")
        yield from shot({"pause": "08-paused", "ram": "10-ram-alone", "tangoff": "11-tang-off"}[STATE], win)


names["script"] = script
names["main"].__globals__["script"] = script
names["main"]()
