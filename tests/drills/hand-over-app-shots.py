#!/usr/bin/env python3
"""Backlog 742 in Kiwi Server with the made-up network, as pictures: whose a device and a controller is, Add controller, Offboard with
Who takes over? (with an account and without one) and its question, one under way, and Enable single sign-on for an app people use already.
`*-whole.png` is a place's whole content.

    KIWI_SHOTS=FOLDER tests/drills/app-preview.sh tests/drills/hand-over-app-shots.py

Only through app-preview.sh (a private session, without any network); `control offboard`, `control persons` and `accounts` are answered here."""
import json
import os
import runpy
import sys

if os.environ.get("KIWI_PRIVATE_SESSION") != "1" or os.environ.get("GDK_BACKEND") not in ("broadway", "wayland"):
    sys.exit("hand-over-app-shots: only through tests/drills/app-preview.sh (a private session, without a network)")
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import madeup  # noqa: E402
SHOTS = runpy.run_path(os.path.join(HERE, "app-shots.py"), run_name="app_shots")
gui, shot, settled, walk, whole, FLEET = (SHOTS[k] for k in ("gui", "shot", "settled", "walk", "whole", "FLEET"))
Adw, Gtk, GLib = SHOTS["Adw"], SHOTS["Gtk"], SHOTS["GLib"]
CHOICES = {"accounts": True, "mine": "", "names": [["anna", "anna (Anna Berg)"], ["bert", "bert (Bert)"], ["carla", "carla (Carla from the club)"]]}
PERSONS = {"accounts": True, "choices": {"device": CHOICES, "controller": CHOICES}, "persons": [
    {"name": "anna", "account": True, "display": "Anna Berg", "controllers": ["desktop"], "devices": ["annas-phone"]},
    {"name": "carla", "account": True, "display": "Carla from the club", "controllers": ["office-laptop"], "devices": ["tablet"]}]}
ASKED = []


def view(alone=False):
    """What the control node says of Carla (Offboarding.view)."""
    take = [dict(x, user="carla" if alone else x["user"], at="%s.papaya.example" % x["app"]) for x in madeup.accounts("handover", "carla")["apps"]]
    return {"name": "carla", "display": "" if alone else "Carla from the club", "account": not alone, "record": None, "admin": False,
            "controllers": [{"name": "office-laptop", "kind": "computer"}], "shared": [], "unset": [], "named": [], "last_admin": False, "mode": "accounts",
            "emergency_only": True, "warning": "", "devices": ["tablet"], "take": take, "take_error": "",
            "steps": [{"key": "ssh", "title": "SSH keys", "why": "They held the network's data", "on": True, "with": "", "hosts": []},
                      {"key": "seed", "title": "Service secrets", "why": "They held the network's data. Some apps restart", "on": True, "with": "", "hosts": []}],
            "hand": [{"key": "give:immich@papaya", "group": "take", "title": "Photos (Immich)", "why": "86 photos: no transfer in Immich",
                      "do": "https://immich.papaya.example", "open": "Open Immich"},
                     {"key": "password", "title": "Network password", "why": "Change it if they knew it", "do": "network-password", "open": "New password…"}]}


def record():
    return {"name": "carla", "display": "Carla from the club", "account": True, "record": {"name": "carla", "steps": [
        {"key": "account", "title": "Account", "state": "ok"}, {"key": "controller:office-laptop", "title": "office-laptop", "state": "ok"},
        {"key": "over:cloud@papaya", "title": "Files (Nextcloud)", "why": "To anna: 212 files, 1 calendar", "to": "anna", "came": "212 files, 1 calendar", "state": "ok"},
        {"key": "over:git@medlar", "title": "Git (Forgejo)", "why": "To bert: 3 repositories", "to": "bert", "state": "failed", "error": "Forgejo does not run", "job": "j2"},
        {"key": "over:paperless@papaya", "title": "Documents (Paperless)", "why": "To hand over: 38 documents", "to": "", "state": "failed", "error": "", "has": "38 documents", "user": "carla",
         "people": [["anna", "anna"], ["bert", "bert"]]},        # (it did not answer when this began; it does now)
        {"key": "ssh", "title": "SSH keys", "why": "They held the network's data", "state": "running", "job": "j3"}],
        "hand": [dict(h, done=False) for h in view()["hand"]]}}


NOW = {"view": view()}
real = gui.run_cli


def cli(c, argv, *a, **k):
    if argv[:2] == ["control", "persons"]:
        return 0, json.dumps(PERSONS), ""
    if argv[:2] == ["control", "offboard"]:
        ASKED.append(argv[3:])
        if NOW.pop("silent", False):
            return 1, "", "error: the control node does not answer (papaya.home: No route to host)\n"
        if argv[3] == "--porcelain":
            return 0, json.dumps({"open": []}), ""
        if "--yes" in argv:
            NOW["view"] = record()
        return 0, json.dumps(NOW["view"]), ""
    if argv[:1] == ["accounts"] and argv[2:3] and argv[2] in ("users", "join", "connect"):
        ASKED.append(argv[2:])
        return 0, json.dumps(madeup.accounts(*argv[2:])), ""
    return real(c, argv, *a, **k)


gui.run_cli = cli


def button(widget, label):
    found = [b for b in walk(widget) if isinstance(b, Gtk.Button) and b.get_label() == label]
    if not found:
        raise RuntimeError("no button %r" % label)
    return found[0]


def script(win):
    yield 1200
    win.open_path(FLEET, sync=False)
    waited = 0
    while (win.polling or not win.live) and waited < 60000:
        yield 500
        waited += 500
    SHOTS["BASE"][0] = __import__("threading").active_count()
    yield from settled()
    for name, do in (("b2-app-device-person", lambda: win.device_person("tablet")), ("b2-app-add-controller", win.invite_controller)):
        do()
        yield from settled(1500)
        yield from shot(name, win)
        win.get_visible_dialog().force_close()
        yield from settled(500)
    win.select_scope(":accounts")
    yield from settled(1500)
    area = win.area_bins["accounts"].get_child()
    area.handlers["account-offboard"]("carla")
    yield from settled(1500)
    whole("b2-app-offboard", area.nav.get_visible_page())
    page = area.nav.get_visible_page()
    combos = [w for w in walk(page) if isinstance(w, Adw.ComboRow)]
    combos[0].set_selected(1)
    combos[1].set_selected(2)
    button(page, "Offboard carla").emit("clicked")
    yield from settled(700)
    yield from shot("b2-app-offboard-asks", win)
    button(win.get_visible_dialog(), "Offboard").emit("clicked")
    yield from settled(1500)
    print("begun with:", [a for a in ASKED if "--yes" in a], flush=True)
    yield from shot("b2-app-offboard-going", win)
    area.nav.pop()
    yield from settled(1500)
    NOW["view"], NOW["silent"] = view(alone=True), True
    dlg = gui.OffboardDialog(win, "carla")
    dlg.present(win)
    yield from settled(1500)
    yield from shot("b2-app-offboard-silent", win)
    button(win.get_visible_dialog(), "Retry").emit("clicked")
    yield from settled(1500)
    if len(dlg.nav.get_navigation_stack()) != 1:
        raise RuntimeError("a page is left under the answer")
    yield from shot("b2-app-offboard-alone", win)
    win.get_visible_dialog().force_close()
    yield from settled(700)
    area = win.area_bins["accounts"].get_child()
    ASKED.clear()
    area.handlers["sso"]("paperless:papaya")
    yield from settled(1500)
    yield from shot("b2-app-sign-on", win)
    button(area.nav.get_visible_page(), "Enable single sign-on").emit("clicked")
    yield from settled(1500)
    print("signed on with:", [a for a in ASKED], flush=True)


def main():
    app, state = gui.Application(), {}

    def finish(code=0):
        win = state.get("win")
        if win is not None:
            win.doc.dirty = win.busy = False
        print("hand-over-app-shots: done (%d): %s" % (code, " ".join(SHOTS["MADE"])), flush=True)
        os._exit(code)

    def drive(gen):
        try:
            wait = next(gen)
        except StopIteration:
            finish()
        except Exception:  # noqa: BLE001
            import traceback
            traceback.print_exc()
            finish(1)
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
    GLib.timeout_add_seconds(240, lambda: finish(2))
    app.run([sys.argv[0]])
    finish(2)


if __name__ == "__main__":
    main()
