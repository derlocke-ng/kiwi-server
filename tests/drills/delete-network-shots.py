#!/usr/bin/env python3
"""Delete network… in Kiwi Server with the made-up network, drawn into PNGs: while the machines are asked, what is asked before,
everything answered and the name typed, the machines one after the other, one that stops at a machine, what Kiwi Server says then,
the window opened again, and the end; then a network backup kept: the recovery key asked for, a wrong one, and the end with the file opened.
No network is deleted: `delete-network` and `recovery --try` are answered by a stand-in that says what the command says, and the folder
chooser by one that names a folder. The keys typed are made up.

    KIWI_SHOTS=FOLDER tests/drills/app-preview.sh tests/drills/delete-network-shots.py

Like app-shots.py it runs only through app-preview.sh (a private session, without any network).
"""
import json
import os
import runpy
import sys

if os.environ.get("KIWI_PRIVATE_SESSION") != "1" or os.environ.get("GDK_BACKEND") not in ("broadway", "wayland"):
    sys.exit("delete-network-shots: only through tests/drills/app-preview.sh (a private session, without a network)")
HERE = os.path.dirname(os.path.abspath(__file__))
SHOTS = runpy.run_path(os.path.join(HERE, "app-shots.py"), run_name="app_shots")    # its drawing and its waiting
gui, shot, settled, walk = SHOTS["gui"], SHOTS["shot"], SHOTS["settled"], SHOTS["walk"]
Adw, Gtk, GLib, FLEET = SHOTS["Adw"], SHOTS["Gtk"], SHOTS["GLib"], SHOTS["FLEET"]
WORK = os.environ["XDG_RUNTIME_DIR"]
SAID, GO, ARGS = (os.path.join(WORK, "delete-" + x) for x in ("answer.json", "go", "args"))
# what `delete-network --porcelain` answers and what the deletion says; it waits before each machine until the picture is drawn
STAND_IN = """#!/usr/bin/env python3
import os, sys, time
WORK, REAL = %r, %r             # (its folder, and the preview's own kiwi-server)
if sys.argv[1:2] == ["recovery"] and "--try" in sys.argv:     # (made up: the key that the pictures type as the right one)
    if sys.stdin.readline().strip() == "AGE-SECRET-KEY-1MADEUPRECOVERYKEYFORTHEPICTURES":
        sys.exit(0)
    print("error: that is not this network's recovery key", file=sys.stderr)
    sys.exit(1)
if sys.argv[1:2] != ["delete-network"]:
    os.execv(REAL, [REAL] + sys.argv[1:])
def wait(n):
    while not os.path.exists(os.path.join(WORK, "delete-go")) or int(open(os.path.join(WORK, "delete-go")).read() or 0) < n:
        time.sleep(.1)
def note(x):
    print("kiwi-note: " + x, file=sys.stderr, flush=True)
if "--porcelain" in sys.argv:
    wait(1)
    print(open(os.path.join(WORK, "delete-answer.json")).read())
    sys.exit(0)
given = sys.stdin.readline().strip() if "--key-stdin" in sys.argv else ""
open(os.path.join(WORK, "delete-args"), "w").write(" ".join(sys.argv[3:]) + (" (a key on stdin)" if given else ""))
sys.path.insert(0, %r)
from kiwiserver import fleetstate
folder = os.path.dirname(sys.argv[2])
kept = sys.argv[sys.argv.index("--backup") + 1] + "/example-2026-12-25.tar" if "--backup" in sys.argv else ""
fleetstate.change(folder, lambda state: state.__setitem__("delete", {"at": 1, "shown": {}, "backup": kept, "opened": bool(given)}))
order = os.environ.get("DELETE_ORDER", "").split()
for n, name in enumerate(order):
    note("erase-begins:" + name)
    wait(2 + n)
    if name == os.environ.get("DELETE_STOPS"):
        print("error: %%s: it answers no more, whether its disk is erased is not known. Start it, then run it again" %% name, file=sys.stderr)
        sys.exit(1)
    note("erase-done:" + name)
fleetstate.change(folder, lambda state: state["delete"].__setitem__("done", 2))
"""


def go(n):
    with open(GO, "w") as fh:
        fh.write(str(n))


def answer(hosts, **more):
    """The look of netdelete.look on the made-up network: the machines in their order, the control node last."""
    system = {"what": "system", "dev": "nvme0n1p4", "at": "/", "size": "465 GB", "fate": "goes"}
    data = {"what": "data", "dev": "sda", "at": "/mnt/photos", "size": "3.6 TB", "fate": "goes"}
    base = {"why": "", "provider": [], "rented": False, "server": "", "erased": False, "lost": [], "disks": [system], "seen": "0" * 16, "answers": True}
    rows = []
    for name in hosts:
        r = dict(base, host=name)
        if name == "medlar":
            r.update(disks=[system, data], lost=[{"what": "disk-mnt-photos", "why": "/mnt/photos: files no app keeps are in no backup"},
                                                 {"what": "immich", "why": "Its only backup is on quince"}])
        if name == "sorbet":
            r.update(rented=True, server="v2202612", provider=[{"what": "disk", "id": "1", "name": "vda", "size": "256 GB", "at": ""}])
        rows.append(r)
    return dict({"name": gui_name(), "rows": rows, "desktops": ["office-pc"], "outside": True, "offsite": {}, "began": None, "shown": "x=0",
                 "folder": os.path.dirname(FLEET), "rented": ["sorbet"]}, **more)


def gui_name():
    from kiwiserver import federation
    return federation.network_name(os.path.dirname(os.path.abspath(FLEET)), "example")


class Chooser:
    """Gtk.FileDialog as the pictures need it: the folder is chosen at once (the desktop's own chooser is no part of Kiwi Server)."""
    def __init__(self, **_k):
        pass

    def select_folder(self, _parent, _cancel, then):
        GLib.idle_add(lambda: then(self, None) and False)

    def select_folder_finish(self, _res):
        from gi.repository import Gio
        return Gio.File.new_for_path(os.path.join(os.environ.get("HOME") or "/home/anna", "Documents"))


def buttons(dlg, label):
    return next((w for w in walk(dlg) if isinstance(w, Gtk.Button) and w.get_label() == label), None)


def fill(dlg, name, keep=False):
    for w in walk(dlg):
        if isinstance(w, Adw.SwitchRow):
            w.set_active(True)
        elif isinstance(w, Adw.ComboRow):
            w.set_selected(1 if keep else 2)        # (keep: a file, into the folder the Chooser names)
        elif isinstance(w, Adw.PasswordEntryRow):
            w.set_text(name)
        elif isinstance(w, Adw.EntryRow):
            w.set_text(name)


def bottom(dlg):
    for w in walk(dlg):
        if isinstance(w, Gtk.ScrolledWindow):
            w.get_vadjustment().set_value(w.get_vadjustment().get_upper())


def opened(win):
    win.lookup_action("delete-network").activate(None)      # (its entry in the menu)
    return win.get_visible_dialog()


def script(win):
    yield 1200
    win.open_path(FLEET, sync=False)
    waited = 0
    while (win.polling or not win.live) and waited < 60000:
        yield 500
        waited += 500
    SHOTS["BASE"][0] = __import__("threading").active_count()
    yield from settled()
    real, win.cli = win.cli, os.path.join(WORK, "delete-stand-in")
    with open(win.cli, "w") as fh:
        fh.write(STAND_IN % (WORK, os.path.abspath(real), os.path.join(os.path.dirname(os.path.dirname(HERE)), "lib")))
    os.chmod(win.cli, 0o700)
    hosts = ["medlar", "quince", "sorbet", "damson"]
    with open(SAID, "w") as fh:
        json.dump(answer(hosts), fh)
    go(0)
    dlg = opened(win)
    yield 1200
    yield from shot("20-app-delete-asking", win)
    go(1)
    yield 1500
    dlg = win.get_visible_dialog()
    yield from shot("21-app-delete-before", win)
    fill(dlg, "another")
    yield 500
    print("another name | Delete network can be pressed:", buttons(dlg, "Delete network").get_sensitive(), flush=True)
    fill(dlg, gui_name())
    yield 500
    bottom(dlg)
    yield 300
    print("all answered | Delete network can be pressed:", buttons(dlg, "Delete network").get_sensitive(), flush=True)
    yield from shot("22-app-delete-ready", win)
    os.environ["DELETE_ORDER"], os.environ["DELETE_STOPS"] = " ".join(hosts), "sorbet"
    buttons(dlg, "Delete network").emit("clicked")
    yield 1000
    go(3)
    yield 1200
    yield from shot("23-app-delete-running", win)
    go(9)
    yield 2500
    yield from settled()
    yield from shot("24-app-delete-stopped", win)
    print("sent:", open(ARGS).read(), flush=True)
    dlg.force_close()
    yield 700
    yield from shot("25-app-delete-banner", win)        # (the window is closed: Kiwi Server says that it is not finished)
    # opened again after it was cut off: two machines are left, and it says so
    with open(SAID, "w") as fh:
        json.dump(answer(hosts[2:], began={"at": 1, "shown": {}}, desktops=[]), fh)
    dlg = opened(win)
    yield 1500
    yield from shot("26-app-delete-again", win)
    go(1)
    os.environ["DELETE_ORDER"], os.environ["DELETE_STOPS"] = " ".join(hosts[2:]), ""
    fill(dlg, gui_name())
    yield 500
    buttons(dlg, "Delete network").emit("clicked")
    yield 500
    go(9)
    yield 2500
    yield from settled()
    yield from shot("27-app-delete-done", win)
    dlg.force_close()
    yield 700
    # a network backup kept: the recovery key, a wrong one, then the right one
    with open(SAID, "w") as fh:
        json.dump(answer(hosts[2:], desktops=[]), fh)
    gui.Gtk.FileDialog = Chooser
    go(0)
    dlg = opened(win)
    go(1)
    yield 1500
    fill(dlg, gui_name(), keep=True)
    yield 500
    os.environ["DELETE_ORDER"], os.environ["DELETE_STOPS"] = " ".join(hosts[2:]), ""
    buttons(dlg, "Delete network").emit("clicked")
    yield 1200
    print("the key asked | Open can be pressed:", buttons(dlg, "Open").get_sensitive(), flush=True)
    yield from shot("28-app-delete-key", win)
    fill(dlg, "AGE-SECRET-KEY-1NOTTHEONE")
    yield 300
    buttons(dlg, "Open").emit("clicked")
    yield 2500
    yield from settled()
    yield from shot("29-app-delete-key-wrong", win)
    fill(dlg, "AGE-SECRET-KEY-1MADEUPRECOVERYKEYFORTHEPICTURES")
    yield 300
    buttons(dlg, "Open").emit("clicked")
    yield 1500
    go(9)
    yield 2500
    yield from settled()
    print("sent:", open(ARGS).read(), flush=True)
    yield from shot("30-app-delete-key-done", win)
    log = win.logbuf.get_text(win.logbuf.get_start_iter(), win.logbuf.get_end_iter(), False)
    seen = log + open(ARGS).read() + str(getattr(win, "_said_last", "")) + json.dumps(__import__("kiwiserver.fleetstate").fleetstate.read(os.path.dirname(FLEET)))
    print("a typed key in the log, the arguments, the last error or the state:", any(k in seen for k in ("MADEUPRECOVERYKEY", "NOTTHEONE")), flush=True)
    dlg.force_close()


def main():
    app = gui.Application()
    state = {}

    def finish(code=0):
        win = state.get("win")
        if win is not None:
            win.doc.dirty = False
            win.busy = False
        print("delete-network-shots: done (%d): %s" % (code, " ".join(SHOTS["MADE"])), flush=True)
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
