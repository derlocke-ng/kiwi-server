#!/usr/bin/env python3
"""The inside of the control page as Kiwi Server's (the owner, 8 Dec 2026: the page should look and work like the app):
boxed lists of rows, compact tiles, one list of problems, the view switcher of a machine. With the made-up network
(madeup.py): Home, Machines, a machine, its Settings, Devices, Controllers, NBDE and Backups, as HTML files for
pictures. TAG (before/after) goes into the names, so the same places are written from the code before and after.

    podman run --rm --network none -v "$PWD":/src:ro,z -v OUT:/out:z -w /src --entrypoint python3 \\
        -e PYTHONPATH=/src/lib ghcr.io/derlocke-ng/kiwi-server-control:2 tests/drills/app-rows-files.py /out after
    tests/drills/add-shots.sh OUT PICTURES               # desktop width
    tests/drills/add-shots.sh OUT PHONE 390x844          # phone width

Like page-tour.py it asks nothing real: the stand-in answers from madeup.py inside the container's empty network.
"""
import os
import runpy
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
out = sys.argv[1] if len(sys.argv) > 1 else "/out"
tag = sys.argv[2] if len(sys.argv) > 2 else "after"
tour = runpy.run_path(os.path.join(HERE, "page-tour.py"), run_name="page_tour")
PLACES = (("home", "/"), ("machines", "/machines"), ("machine", "/hosts/quince"), ("machine-settings", "/hosts/quince/settings"),
          ("devices", "/devices"), ("controllers", "/controllers"), ("nbde", "/unlock"), ("backups", "/backups"))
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

# one number per place, the same before and after, so that the two lie side by side
NUMBER = {name: i for i, (name, _path) in enumerate(PLACES, 1)}
for f in sorted(os.listdir(raw)):
    with open(os.path.join(raw, f)) as fh:
        body = fh.read()
    place = f[3:-5]
    with open(os.path.join(out, "%02d-%s-%s.html" % (NUMBER[place], tag, place)), "w") as fh:
        fh.write(body)
    os.remove(os.path.join(raw, f))
os.rmdir(raw)
print("app-rows-files: %d places in %s" % (len(NUMBER), out))
