#!/usr/bin/env python3
"""Write stick… in Kiwi Server with the made-up network, drawn into PNGs: the button beside a machine's install step, the
choice of drive, the question before writing (a stick, and a USB disk the system does not call removable), and the end.
No drive is touched: UDisks2 and lsblk are stand-ins here (a stick and a USB SSD, made up), and the command the button
starts is this checkout's `kiwi-server stick` with the same stand-ins, writing into a file of the made-up network.

    KIWI_SHOTS=FOLDER tests/drills/app-preview.sh tests/drills/stick-app-shots.py

Like app-shots.py it runs only through app-preview.sh (a private session, without any network).
"""
import os
import runpy
import sys

B = "/org/freedesktop/UDisks2/block_devices/"
D = "/org/freedesktop/UDisks2/drives/"
STICKS = [("/dev/sdb", "14.9G Made Up Stick"), ("/dev/sdc", "465.8G Made Up SSD")]


def standin(stick, target):
    """kiwi-server's stick module on made-up drives: lsblk's list, and a UDisks2 whose stick opens `target`."""
    class Bus:
        def objects(self):
            return {
                B + "sdb": {stick.BLOCK: {"Device": b"/dev/sdb\0", "Drive": D + "stick", "Size": 16 * 10 ** 9, "HintSystem": False,
                                          "Symlinks": [b"/dev/disk/by-id/usb-Made_Up_Stick_0001-0:0\0"]}},
                D + "stick": {stick.DRIVE: {"ConnectionBus": "usb", "Removable": True, "Vendor": "Made Up", "Model": "Stick"}},
                B + "sdc": {stick.BLOCK: {"Device": b"/dev/sdc\0", "Drive": D + "ssd", "Size": 500 * 10 ** 9, "HintSystem": False,
                                          "Symlinks": [b"/dev/disk/by-id/usb-Made_Up_SSD_0002-0:0\0"]}},
                D + "ssd": {stick.DRIVE: {"ConnectionBus": "usb", "Removable": False, "Vendor": "Made Up", "Model": "SSD"}},
            }

        def unmount(self, path):
            pass

        def open_for_writing(self, path):
            if path != B + "sdb":
                raise SystemExit("stick-app-shots: only the made-up stick is written")
            return os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    stick.Bus = Bus
    stick.usb_sticks = lambda: list(STICKS)


if sys.argv[1:2] == ["--cli"]:          # the command the button starts: this checkout's, on the stand-ins
    root, target = os.environ["KIWI_STICK_ROOT"], os.environ["KIWI_STICK_TARGET"]
    sys.path.insert(0, os.path.join(root, "lib"))
    from kiwiserver import cli as climod, stick as stickmod  # noqa: E402
    standin(stickmod, target)
    sys.exit(climod.main(sys.argv[2:]) or 0)

if os.environ.get("KIWI_PRIVATE_SESSION") != "1" or os.environ.get("GDK_BACKEND") not in ("broadway", "wayland"):
    sys.exit("stick-app-shots: only through tests/drills/app-preview.sh (a private session, without a network)")
HERE = os.path.dirname(os.path.abspath(__file__))
SHOTS = runpy.run_path(os.path.join(HERE, "app-shots.py"), run_name="app_shots")    # its drawing and its waiting
gui, shot, settled, walk = SHOTS["gui"], SHOTS["shot"], SHOTS["settled"], SHOTS["walk"]
Adw, Gtk, GLib = SHOTS["Adw"], SHOTS["Gtk"], SHOTS["GLib"]
FLEET, OUT, ROOT = SHOTS["FLEET"], SHOTS["OUT"], SHOTS["ROOT"]
sys.path.insert(0, os.path.join(ROOT, "lib"))
from kiwiserver import stick as stickmod  # noqa: E402


def script(win):
    yield 1200
    win.open_path(FLEET, sync=False)
    waited = 0
    while (win.polling or not win.live) and waited < 60000:
        yield 500
        waited += 500
    SHOTS["BASE"][0] = __import__("threading").active_count()
    yield from settled()
    # a node that waits for its install, its media made (a small made-up file)
    h = next(n for n in win.doc.hosts() if win.group_of(n) != "Masters" and (win.status.get(n) or {}).get("role") == "node"
             and "control" not in ((win.status.get(n) or {}).get("modules") or []))
    win.status[h].update(phase="install", applied=None)         # never installed: its next step is the install
    win.live.pop(h, None)
    win.last_seen.pop(h, None)
    media = os.path.join(win.doc.dir, "output", h, h + ".iso")
    os.makedirs(os.path.dirname(media), exist_ok=True)
    with open(media, "wb") as f:
        f.write(os.urandom(8 * 2 ** 20))
    target = os.path.join(win.doc.dir, "made-up-stick.img")
    standin(stickmod, target)
    wrapper = os.path.join(win.doc.dir, "kiwi-server-stick")
    with open(wrapper, "w") as f:
        f.write('#!/bin/sh\nKIWI_STICK_ROOT="%s" KIWI_STICK_TARGET="%s" exec python3 "%s" --cli "$@"\n'
                % (ROOT, target, os.path.abspath(__file__)))
    os.chmod(wrapper, 0o700)
    win.cli = wrapper       # (Write runs `kiwi-server stick` on the stand-ins, nothing else)
    win.select_scope(h)
    yield from settled(900)
    button = next((w for w in walk(win) if isinstance(w, Gtk.Button) and w.get_label() == "Write stick…" and w.get_mapped()), None)
    print("machine:", h, "| Write stick… shown:", button is not None, flush=True)
    yield from shot("01-button", win)
    button.emit("clicked")
    yield from settled(900)
    dlg = win.get_visible_dialog()
    pick = next(w for w in walk(dlg) if isinstance(w, Gtk.DropDown))
    pick.emit("activate")
    yield 900
    pop = next((w for w in walk(pick) if isinstance(w, Gtk.Popover) and w.get_mapped()), None)
    yield from shot("02-drive-choice", win, pop)
    if pop is not None:
        pop.popdown()
    pick.set_selected(1)        # the USB SSD: not removable
    yield 600
    print("question, USB SSD:", dlg.get_body(), flush=True)
    yield from shot("03-question-not-removable", win)
    pick.set_selected(0)
    yield 600
    print("question, stick:", dlg.get_body(), flush=True)
    yield from shot("04-question", win)
    win.poll = lambda *a, **k: None     # (the made-up network as it was: no new look at it after the job)
    dlg.emit("response", "go")
    dlg.force_close()
    waited = 0
    while win.busy and waited < 30000:
        yield 300
        waited += 300
    yield from settled(900)
    print("written:", os.path.getsize(target) if os.path.exists(target) else 0, "bytes of", os.path.getsize(media), flush=True)
    yield from shot("05-written", win)
    for p in (target, wrapper, media):
        os.remove(p)


def main():
    app = gui.Application()
    state = {}

    def finish(code=0):
        win = state.get("win")
        if win is not None:
            win.doc.dirty = False
            win.busy = False
        print("stick-app-shots: done (%d): %s" % (code, " ".join(SHOTS["MADE"])), flush=True)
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
