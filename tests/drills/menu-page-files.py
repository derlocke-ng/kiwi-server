#!/usr/bin/env python3
"""The control page's popup menus with the made-up network (madeup.py), as HTML files for pictures: Home,
a machine, Devices and Controllers as page-tour.py makes them, then each again with its menu opened (the
+ in the corner, a machine's ⋮, a device's, a desktop's and a controller's ⋮, a desktop page's ⋮). medlar's name does not
resolve here, so its page shows how to apply it over its IP address. TAG (before/after) goes into the names.

    podman run --rm --network none -v "$PWD":/src:ro,z -v OUT:/out:z -w /src --entrypoint python3 \\
        -e PYTHONPATH=/src/lib ghcr.io/derlocke-ng/kiwi-server-control:2 tests/drills/menu-page-files.py /out after
    tests/drills/add-shots.sh OUT PICTURES

Code before the menus has none: its pages are written as they are, without the opened copies.
"""
import os
import re
import runpy
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
out = sys.argv[1] if len(sys.argv) > 1 else "/out"
tag = sys.argv[2] if len(sys.argv) > 2 else "after"
tour = runpy.run_path(os.path.join(HERE, "page-tour.py"), run_name="page_tour")
madeup = sys.modules["madeup"]
made = madeup.answers


def answers():
    listed, status = made()
    for w in status.get("hosts") or []:
        if w.get("host") == "medlar":        # a machine whose name does not resolve from the control node
            w["output"] = "ssh: Could not resolve hostname medlar.example: Name or service not known"
    return listed, status


madeup.answers = answers
from kiwiserver import control as controlmod                 # noqa: E402
_now = __import__("time").time()
# two controller invites not used yet, as the made-up network's Kiwi Server lists them (madeup.py)
controlmod.Control.invites_out = lambda self: [
    {"id": "a1b2c3d4e5f6", "for": "annas-pixel", "by": "admin", "made": _now - 120, "expires": _now + 780, "phone": True},
    {"id": "0f9e8d7c6b5a", "for": "work-laptop", "by": "admin", "made": _now - 300, "expires": _now + 600, "phone": False}]
tour["main"].__globals__["PAGES"] = (("home", "/"), ("machine", "/hosts/quince"), ("machine-unresolved", "/hosts/medlar"),
                                     ("devices", "/devices"), ("controllers", "/controllers"), ("desktop", "/desktops/laptop"))
raw = os.path.join(out, "raw")
tour["main"].__globals__["sys"].argv = [sys.argv[0], raw]
tour["main"]()

# which menu to open on which page: (its file, the menu's mark in the page, the picture's name)
OPEN = (("01-home", 'data-menu="add"', "home-plus-menu"),
        ("01-home", 'data-menu="add-app"', "home-plus-menu-app"),
        ("02-machine", 'data-menu="machine"', "machine-menu"),
        ("04-devices", 'data-menu="device"', "device-menu"),
        ("04-devices", 'data-menu="desktop"', "desktop-menu"),
        ("05-controllers", 'data-menu="controller"', "controller-menu"),
        ("06-desktop", 'data-menu="desktop-page"', "desktop-page-menu"))
n = 60
for f in sorted(os.listdir(raw)):
    n += 1
    with open(os.path.join(raw, f)) as fh:
        body = fh.read()
    with open(os.path.join(out, "%02d-%s-page-%s" % (n, tag, f[3:])), "w") as fh:
        fh.write(body)
    for page, mark, what in OPEN:
        if not f.startswith(page + ".") or mark not in body:
            continue
        n += 1
        opened = body
        if what.endswith("-app"):       # the App entry's own list, opened inside the + menu
            opened = opened.replace('data-menu="add"', 'data-menu="add" open', 1)
        opened = opened.replace(mark, mark + " open", 1)
        with open(os.path.join(out, "%02d-%s-page-%s.html" % (n, tag, what)), "w") as fh:
            fh.write(re.sub(r"<script>setTimeout\(function\(\)\{location\.replace[^<]*</script>", "", opened))
for f in os.listdir(raw):
    os.remove(os.path.join(raw, f))
os.rmdir(raw)
print("menu-page-files: %d files in %s" % (n - 60, out))
