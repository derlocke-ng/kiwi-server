#!/usr/bin/env python3
"""The control page's header bar (the owner, 8 Dec 2026: "the webui should look and work like an app and not like
a website"), with the made-up network (madeup.py): Home, Machines, a machine with and without its ⋮ opened, its
Settings, Devices with a device's ⋮ opened, a desktop with its ⋮, Controllers and NBDE, as HTML files for
pictures. TAG (before/after) goes into the names; code without the bar writes the same places as they were (the
desktop's old ⋮ fold is opened the same way).

    podman run --rm --network none -v "$PWD":/src:ro,z -v OUT:/out:z -w /src --entrypoint python3 \\
        -e PYTHONPATH=/src/lib ghcr.io/derlocke-ng/kiwi-server-control:2 tests/drills/app-bar-files.py /out after
    tests/drills/add-shots.sh OUT PICTURES               # desktop width
    tests/drills/add-shots.sh OUT PHONE 390x844          # phone width

Like page-tour.py it asks nothing real: the stand-in answers from madeup.py inside the container's empty network.
"""
import os
import re
import runpy
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
out = sys.argv[1] if len(sys.argv) > 1 else "/out"
tag = sys.argv[2] if len(sys.argv) > 2 else "after"
tour = runpy.run_path(os.path.join(HERE, "page-tour.py"), run_name="page_tour")
PLACES = (("home", "/"), ("machines", "/machines"), ("machine", "/hosts/quince"), ("machine-settings", "/hosts/quince/settings"),
          ("devices", "/devices"), ("desktop", "/desktops/laptop"), ("controllers", "/controllers"), ("nbde", "/unlock"))
tour["main"].__globals__["PAGES"] = PLACES
madeup = sys.modules["madeup"]
clients, mine = madeup.page_clients, {}


def page_clients(machine):
    mine["machine"] = machine
    return clients(machine)


# quince's Settings: the listing is made up, the settings form is read from the test's fleet file, whose machine is
# another; its form stands in for quince's
from kiwiserver import control as controlmod  # noqa: E402
form = controlmod.Control.settings
controlmod.Control.settings = lambda self, host=None: form(self, mine.get("machine") if host else None)
madeup.page_clients = page_clients
raw = os.path.join(out, "raw-" + tag)
tour["main"].__globals__["sys"].argv = [sys.argv[0], raw]
tour["main"]()

# which menu to open on which place, as a second picture: (the place, the menu's mark in the page, the picture's name)
OPEN = (("machine", 'data-menu="machine"', "machine-menu"),
        ("devices", 'data-menu="device"', "device-menu"),
        ("desktop", 'data-menu="desktop-page"', "desktop-menu"),
        ("desktop", '<details class="menu"', "desktop-menu"))         # before the bar: the desktop's ⋮ was a fold
# one number per picture, the same before and after, so that the two lie side by side
NUMBER = {name: i for i, name in enumerate(("home", "machines", "machine", "machine-menu", "machine-settings", "devices",
                                            "device-menu", "desktop", "desktop-menu", "controllers", "nbde"), 1)}
n = 0
for f in sorted(os.listdir(raw)):
    with open(os.path.join(raw, f)) as fh:
        body = fh.read()
    place = f[3:-5]
    n += 1
    with open(os.path.join(out, "%02d-%s-%s.html" % (NUMBER[place], tag, place)), "w") as fh:
        fh.write(body)
    for where, mark, what in OPEN:
        if where != place or mark not in body:
            continue
        n += 1
        with open(os.path.join(out, "%02d-%s-%s.html" % (NUMBER[what], tag, what)), "w") as fh:
            fh.write(re.sub(r"<script>setTimeout\(function\(\)\{location\.replace[^<]*</script>", "", body.replace(mark, mark + " open", 1)))
for f in os.listdir(raw):
    os.remove(os.path.join(raw, f))
os.rmdir(raw)
print("app-bar-files: %d files in %s" % (n, out))
