#!/usr/bin/env python3
"""Add a phone or computer in the app, step by step, with the made-up network: each step drawn into a PNG,
numbered in the order a person sees them (the owner, 2 Dec 2026: pictures before anything merges).

    KIWI_SHOTS=FOLDER tests/drills/app-preview.sh tests/drills/add-app-shots.py

Like app-shots.py it runs only through app-preview.sh (a private session, without any network) and asks
nothing real: `control add` and `control invite` are answered by madeup.py; a device's VPN config is a
made-up one written into the throwaway fleet before its step is shown (enroll would ask a master).
"""
import os
import runpy
import sys

if os.environ.get("KIWI_PRIVATE_SESSION") != "1" or os.environ.get("GDK_BACKEND") not in ("broadway", "wayland"):
    sys.exit("add-app-shots: only through tests/drills/app-preview.sh (a private session, without a network)")
HERE = os.path.dirname(os.path.abspath(__file__))
SHOTS = runpy.run_path(os.path.join(HERE, "app-shots.py"), run_name="app_shots")    # its drawing and its waiting
gui, shot, settled, walk = SHOTS["gui"], SHOTS["shot"], SHOTS["settled"], SHOTS["walk"]
Adw, Gtk, GLib = SHOTS["Adw"], SHOTS["Gtk"], SHOTS["GLib"]
FLEET = SHOTS["FLEET"]
N = [20]


def snap(win, name):
    N[0] += 1
    yield from shot("%02d-app-%s" % (N[0], name), win)


def made_up_config(fleet_dir, name, split):
    d = os.path.join(fleet_dir, "secrets", "devices")
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, name + ".conf"), "w") as fh:
        fh.write("[Interface]\nPrivateKey = made-up\nAddress = 10.9.3.%d/32\nDNS = 10.9.0.1\n\n[Peer]\nPublicKey = made-up\n"
                 "AllowedIPs = %s\nEndpoint = sorbet.example:51820\n" % (20 + len(os.listdir(d)),
                                                                       "10.9.0.0/16" if split else "0.0.0.0/0, ::/0"))


def script(win):
    yield 1200
    win.open_path(FLEET, sync=False)
    waited = 0
    while (win.polling or not win.live) and waited < 60000:
        yield 500
        waited += 500
    SHOTS["BASE"][0] = __import__("threading").active_count()
    yield from settled()
    win.select_scope(":devices")
    yield from settled(1500)
    area = win.area_bins["devices"].get_child()
    yield from snap(win, "devices")
    area.add_one()                                          # 1. what is it?
    yield from settled(500)
    yield from snap(win, "add")
    area.show_form("phone")                                 # a smartphone: the default group opens no admin pages
    yield from settled(800)
    area.name.set_text("annas-pixel")
    yield 300
    yield from snap(win, "phone")
    if "admins" in (area.groups or []):                     # a group with the admin pages: may manage the network ticks itself
        area.group.set_selected(area.groups.index("admins"))
    yield 400
    yield from snap(win, "phone-admins")
    area.add()                                              # its one QR code, from the control node (madeup.py here)
    yield from settled(1500)
    yield from snap(win, "phone-code")
    area.nav.pop_to_tag("devices")
    yield 300
    area.add_one()                                          # a phone that does not manage the network: its VPN config
    area.show_form("phone")
    area.name.set_text("kids-phone")
    if "family" in (area.groups or []):
        area.group.set_selected(area.groups.index("family"))
    area.set_manage(False)
    yield 300
    made_up_config(win.doc.dir, "kids-phone", False)
    area.done(0, "", "kids-phone")
    yield from settled(800)
    yield from snap(win, "phone-family")
    area.nav.pop_to_tag("devices")
    yield 300
    area.add_one("pc")                                      # a PC or laptop: how it is looked after
    yield from settled(500)
    yield from snap(win, "pc")
    area.add_computer_page()
    yield from settled(500)
    yield from snap(win, "pc-desktop")
    area.nav.pop()
    yield 300
    area.add_computer_page(managed=True)
    yield from settled(500)
    yield from snap(win, "pc-managed")
    area.nav.pop()
    yield 300
    area.show_form("vpn")
    area.name.set_text("work-laptop")
    area.traffic.set_selected(1)
    yield 300
    yield from snap(win, "pc-vpn")
    made_up_config(win.doc.dir, "work-laptop", True)
    area.done(0, "", "work-laptop", invite=True, computer=True)     # may manage the network: its invite (madeup.py)
    yield from settled(1500)
    yield from snap(win, "pc-vpn-made")
    d = win.get_visible_dialog()
    if d is not None:
        yield from snap(win, "pc-vpn-invite")
        d.force_close()
        yield 300
    area.nav.pop_to_tag("devices")
    area.fill()
    yield from settled(800)
    yield from snap(win, "devices-after")


def main():
    app = gui.Application()
    state = {}

    def finish(code=0):
        win = state.get("win")
        if win is not None:
            win.doc.dirty = False
            win.busy = False
        print("add-app-shots: done (%d)" % code, flush=True)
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
    GLib.timeout_add_seconds(240, lambda: finish(2))
    app.run([sys.argv[0]])
    finish(2)


if __name__ == "__main__":
    main()
