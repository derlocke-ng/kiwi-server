#!/usr/bin/env python3
"""The control page's copies of the places said once in kiwiserver.ui (Home, Controllers, a machine's Overview),
with the made-up network (madeup.py), as HTML files to lie beside Kiwi Server's pictures (tests/drills/shared-ui-app.py):
tests/drills/shared-ui-shots.sh takes both and puts them side by side. TAG goes into the names; KIWI_UI=shared draws
the places from kiwiserver.ui, without it the page's own templates (the page before).

    podman run --rm --network none -v "$PWD":/src:ro,z -v OUT:/out:z -w /src --entrypoint python3 \\
        -e PYTHONPATH=/src/lib -e KIWI_UI=shared ghcr.io/derlocke-ng/kiwi-server-control:2 tests/drills/shared-ui-files.py /out page

Like page-tour.py it asks nothing real: the stand-in answers from madeup.py inside the container's empty network.
Find is asked as the page's script asks it (/find?q=back) and written as JSON beside the pages.
"""
import os
import runpy
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
out = sys.argv[1] if len(sys.argv) > 1 else "/out"
tag = sys.argv[2] if len(sys.argv) > 2 else "page"
tour = runpy.run_path(os.path.join(HERE, "page-tour.py"), run_name="page_tour")
PLACES = (("home", "/"), ("controllers", "/controllers"), ("machine", "/hosts/quince"), ("find", "/find?q=back"),
          ("lost", "/controllers/lost"), ("help", "/help"), ("machines", "/machines"),
          ("services", "/services"), ("backups", "/backups"), ("recovery", "/recovery"), ("nbde", "/unlock"), ("devices", "/devices"),
          ("audit-log", "/activity"), ("sources", "/modules"), ("settings", "/settings"), ("machine-settings", "/hosts/quince/settings"),
          ("accounts", "/accounts"), ("access", "/access"), ("federation", "/federation"),
          ("machine-services", "/hosts/quince?tab=services"), ("machine-backups", "/hosts/quince?tab=backups"),
          ("desktop", "/desktops/desk"), ("desktop-settings", "/desktops/desk?tab=settings"),     # (page-tour.py's desktops)
          ("machine-audit-log", "/hosts/quince?tab=history"), ("machine-unreachable", "/hosts/medlar"))
if os.environ.get("KIWI_SHOTS_PLACES"):        # (NAME=ADDRESS|…: only these, settings-look-shots.sh)
    PLACES = tuple(tuple(x.split("=", 1)) for x in os.environ["KIWI_SHOTS_PLACES"].split("|") if "=" in x)
tour["main"].__globals__["PAGES"] = PLACES
# the made-up control node's controllers and open invites, the same as Kiwi Server's stand-in answers (madeup.py)
madeup = sys.modules["madeup"]
from kiwiserver import control as controlmod  # noqa: E402
controlmod.Control.controllers = lambda self: [(n, "") for n in madeup.CONTROLLERS]
controlmod.Control.controller_kinds = lambda self: dict(madeup.CONTROLLER_KINDS)
controlmod.Control.invites_out = lambda self: madeup.open_invites()


def made_up_settings(self, host=None):
    """Settings of the made-up network's fleet file (madeup.fleet_yaml), as Kiwi Server's stand-in opens it."""
    from kiwiserver import form as formmod
    schema = self.schema()
    text = madeup.fleet_yaml()
    if os.environ.get("KIWI_SHOTS_NBDE"):       # (quince's and papaya's Tang servers, as madeup.nbde() shows them: names-shots.sh)
        import yaml
        data = yaml.safe_load(text)
        for name, unlock in madeup.nbde_settings().items():
            data["hosts"][name]["unlock"] = unlock
        text = yaml.safe_dump(data, sort_keys=False)
    doc = formmod.Doc.parse(text)
    doc.block(host)
    return {"host": host, "groups": formmod.groups(schema, schema.get("targets") or {}, doc, host)}


controlmod.Control.settings = made_up_settings
controlmod.Control.own_history = lambda self, name: None                    # (a machine's own journal: not asked here)
controlmod.Control.federation = lambda self: madeup.partners()      # (Kiwi Server's pictures have the same beside the fleet file)
# a phone's one QR code as the control node makes it (its place on the VPN wants a master that is set up: none here)
controlmod.Control.phone_code = lambda self, base_url, name, group, user="admin": {
    "name": name, "link": "%s/join#K7QX2-M0PD9-RTA4H-PCW3N-B5E8G" % (base_url or "https://control.papaya.example"),
    "until": int(__import__("time").time()) + 900, "vpn": True}
controlmod.Control.partner_cas = lambda self: {}
# the network's CA, in name only: its mark is shown (Use this network)
controlmod.Control.ca_pem = lambda self: "-----BEGIN CERTIFICATE-----\nmade up\n-----END CERTIFICATE-----\n"
# a machine's reinstall over the network, as Kiwi Server's stand-in answers it (madeup.netboot)
controlmod.Control.netboot_state = lambda self, name: madeup.netboot(name)
controlmod.Control.netboot_states = lambda self, jobs=None: {
    m[0]: madeup.netboot(m[0]) for m in madeup.MACHINES if madeup.netboot(m[0])["state"] != "none"}
if os.environ.get("KIWI_SHOTS_ROTATION_WAITS"):     # (NAME,NAME: a rotation of the SSH keys that still waits for them)
    _waits = os.environ["KIWI_SHOTS_ROTATION_WAITS"].split(",")
    controlmod.Control.rotation = lambda self: {"pending": _waits, "last": None, "seed_pending": [], "seed_last": None, "rings": []}
if os.environ.get("KIWI_SHOTS_ROTATION") in ("idle", "busy"):     # (Rotate keys as madeup.rotation says it)
    _busy = os.environ["KIWI_SHOTS_ROTATION"] == "busy"
    controlmod.Control.rotation = lambda self: madeup.rotation(_busy)
    from kiwiserver import rotate as rotatemod  # noqa: E402
    rotatemod.under_way_words = lambda fleet_dir: list(madeup.ROTATION_UNDER_WAY) if _busy else []
raw = os.path.join(out, "raw-" + tag)
tour["main"].__globals__["sys"].argv = [sys.argv[0], raw]
tour["main"]()
for i, (name, _path) in enumerate(PLACES, 1):
    src = os.path.join(raw, "%02d-%s.html" % (i, name))
    ext = ".json" if name == "find" else ".html"
    os.replace(src, os.path.join(out, "%02d-%s-%s%s" % (i, tag, name, ext)))
os.rmdir(raw)
print("shared-ui-files: %d places in %s" % (len(PLACES), out))
