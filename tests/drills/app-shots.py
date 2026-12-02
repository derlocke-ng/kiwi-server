#!/usr/bin/env python3
"""Pictures of the app with the made-up network, one per place: to show a change before anything
is built on it (the owner, 1 Dec 2026: each step of the app's restructure as pictures first).

    KIWI_SHOTS=FOLDER tests/drills/app-preview.sh tests/drills/app-shots.py

The window is drawn into PNG files without a screen: every area of the sidebar, the Machines
table (filtered, ticked), a machine's page with its menu and its settings, and the
main menu. `*-whole.png` is a page's whole content, however long. KIWI_SHOTS_DARK=1 takes them in
the dark style. KIWI_SHOTS_SIZE=480x820 makes
the pictures of a narrow window instead (a second run). Like app-walk.py it runs only through
app-preview.sh (a private session, Broadway) and asks nothing real.
"""
import importlib.machinery
import importlib.util
import os
import sys
import threading

if os.environ.get("KIWI_PRIVATE_SESSION") != "1" or os.environ.get("GDK_BACKEND") not in ("broadway", "wayland"):
    sys.exit("app-shots: only through tests/drills/app-preview.sh (a private session, drawn by Broadway)")
ROOT, FLEET = sys.argv[1], sys.argv[2]
OUT = os.environ.get("KIWI_SHOTS") or sys.exit("app-shots: KIWI_SHOTS=FOLDER says where the pictures go")
os.makedirs(OUT, exist_ok=True)
sys.dont_write_bytecode = True

loader = importlib.machinery.SourceFileLoader("ksgui", os.path.join(ROOT, "gui", "kiwi-server-gui"))
spec = importlib.util.spec_from_loader("ksgui", loader)
gui = importlib.util.module_from_spec(spec)
loader.exec_module(gui)
import gi  # noqa: E402
gi.require_version("Gsk", "4.0")
from gi.repository import Adw, Gdk, GLib, Graphene, Gsk, Gtk  # noqa: E402

SIZE = tuple(int(x) for x in os.environ["KIWI_SHOTS_SIZE"].split("x")) if os.environ.get("KIWI_SHOTS_SIZE") else None
BASE, MADE = [0], []
BG = Gdk.RGBA()
BG.parse("#fafafb")


def walk(w):
    stack = [w] if w is not None else []
    while stack:
        x = stack.pop()
        yield x
        c = x.get_last_child()
        while c is not None:
            stack.append(c)
            c = c.get_prev_sibling()


def shoot(name, widget, over=None):
    """The widget as it is drawn now, into NAME.png; `over`: an open popover, drawn where it stands."""
    w, h = widget.get_width(), widget.get_height()
    if not w or not h:
        print("app-shots: nothing to draw for %s" % name, flush=True)
        return
    snap = Gtk.Snapshot.new()
    snap.append_color(BG, Graphene.Rect().init(0, 0, w, h))
    Gtk.WidgetPaintable.new(widget).snapshot(snap, w, h)
    if over is not None and over.get_width():
        surface = over.get_surface()
        x, y = surface.get_position_x(), surface.get_position_y()
        snap.save()
        snap.translate(Graphene.Point().init(x, y))
        Gtk.WidgetPaintable.new(over).snapshot(snap, over.get_width(), over.get_height())
        snap.restore()
        w, h = max(w, x + over.get_width()), max(h, y + over.get_height())
    renderer = Gsk.CairoRenderer.new()
    renderer.realize_for_display(Gdk.Display.get_default())
    renderer.render_texture(snap.to_node(), Graphene.Rect().init(0, 0, w, h)).save_to_png(os.path.join(OUT, name + ".png"))
    renderer.unrealize()
    if name not in MADE:
        MADE.append(name)
    return os.path.getsize(os.path.join(OUT, name + ".png")) > 9000


def shot(name, widget, over=None):
    """shoot(), again after a while when the picture came out blank: without a screen a page that
    filled itself after it was shown is laid out late (a second or so), and until then it draws nothing."""
    for _again in range(6):
        if shoot(name, widget, over):
            return
        yield 700
    print("app-shots: %s stayed blank" % name, flush=True)


def whole(name, page):
    """A page's whole content: what is behind its largest scrolling part."""
    parts = [x for x in walk(page) if isinstance(x, Gtk.ScrolledWindow) and x.get_mapped()]
    if parts:
        child = max(parts, key=lambda x: x.get_width() * x.get_height()).get_child()
        child = child.get_child() if isinstance(child, Gtk.Viewport) else child
        if child is not None and child.get_height() > page.get_height():
            shoot(name + "-whole", child)


def settled(least=450, limit=9000):
    yield least
    waited = 0
    while threading.active_count() > BASE[0] and waited < limit:
        yield 200
        waited += 200
    if waited >= limit:
        BASE[0] = threading.active_count()
    yield 250


def script(win):
    yield 1200
    win.open_path(FLEET, sync=False)
    waited = 0
    while (win.polling or not win.live) and waited < 60000:
        yield 500
        waited += 500
    BASE[0] = threading.active_count()
    yield from settled()
    hosts = list(win.doc.hosts())
    node = "papaya" if "papaya" in hosts else next(h for h in hosts if win.group_of(h) == "Nodes")
    n = 0
    for key, _title, _picture, _group in gui.areasmod.keys():
        n += 1
        win.select_scope(gui.FLEET if key == "home" else "defaults" if key == "settings" else ":" + key)
        yield from settled(1200 if key in win.area_bins else 700)
        if key == "devices":                        # a person's computer opened: what one can do with it
            for row in [x for x in walk(win.area_bins[key].get_child()) if isinstance(x, Adw.ExpanderRow)][:1]:
                row.set_expanded(True)
            yield 400
        yield from shot("%02d-%s" % (n, key), win)
        if key in ("home", "machines", "services", "devices", "accounts", "access", "backups", "controllers"):
            whole("%02d-%s" % (n, key), win.pages.get_visible_child())
        if key == "access":                         # one group opened to its switches
            folds = [r.get("fold") for r in getattr(win.area_bins[key].get_child(), "rows", {}).values() if r.get("fold")]
            if folds:
                folds[0].set_active(True)
                yield from settled(400)
                yield from shot("%02d-%s-a-group-opened" % (n, key), win)
                folds[0].set_active(False)
                yield 300
        if key == "devices" and os.environ.get("KIWI_PREVIEW") != "fresh":     # a person's computer: its join command, the form to add one
            area = win.area_bins[key].get_child()
            area.join_command("annas-laptop")
            yield from settled(900)
            if win.get_visible_dialog() is not None:
                yield from shot("%02d-%s-join" % (n, key), win)
                win.get_visible_dialog().force_close()
                yield 300
            area.add_computer_page()
            yield from settled(500)
            yield from shot("%02d-%s-add-a-computer" % (n, key), win)
            area.nav.pop()
            yield 300

    win.doc.set(node, ("hostname",), "shots.example")           # something changed and not saved, two machines not applied
    win.mark_dirty()
    win.fleet_info["changed"] = hosts[:2]
    win.update_changes()
    win.select_scope(":services")
    yield 300
    win.select_scope(":machines")
    yield from settled()
    yield from shot("42-changes-bar", win)
    win.discard_changes()
    if hasattr(win.toasts, "dismiss_all"):      # (its message with Undo would stand in the next pictures)
        win.toasts.dismiss_all()
    win.fleet_info["changed"] = []
    win.update_changes()
    win.select_scope(gui.FLEET)
    yield 300
    win.find.set_text("back")
    win.find_changed()
    yield from settled(500)
    yield from shot("41-find", win)
    win.find.set_text("")
    win.find_changed()
    win.select_scope(":machines")
    yield from settled()
    win.m_filter.set_text("state:down")
    win.render_machines()
    yield 400
    yield from shot("20-machines-filtered", win)
    win.m_filter.set_text("role:desktop")          # people's computers, the group under the machines
    win.render_machines()
    yield from settled(700)
    yield from shot("22-machines-desktops", win)
    win.m_filter.set_text("")
    win.render_machines()
    yield 300
    desks = sorted(win.clients_of())
    if desks:                                   # a desktop ticked, then its own page, its tabs, its menu, its media
        win.select_scope(gui.FLEET)
        yield 300
        win.ticked_desks.add(desks[0])
        win.select_scope(":machines")
        yield from settled()
        yield from shot("23-machines-desktop-ticked", win)
        win.ticked_desks.clear()
        win.render_machines()
        win.show_computer(desks[0])
        yield from settled(900)
        page = win.desk_bin.get_child()
        stack = next(x for x in walk(page) if isinstance(x, Adw.ViewStack))
        for n, tab in (("24", "overview"), ("25", "settings"), ("26", "history")):
            stack.set_visible_child_name(tab)
            yield from settled(700 if tab == "history" else 400)
            yield from shot("%s-desktop-%s" % (n, tab), win)
        stack.set_visible_child_name("overview")
        yield 300
        mb = next(x for x in walk(page) if isinstance(x, Gtk.MenuButton))
        mb.popup()
        yield 600
        yield from shot("27-desktop-menu", win, mb.get_popover())
        mb.popdown()
        yield 300
        win.desk_media()
        yield 700
        yield from shot("28-desktop-media", win)
        for _ in range(3):
            d = win.get_visible_dialog()
            if d is None:
                break
            d.force_close()
        yield 300
        managed = [n for n in desks if (win.clients_of().get(n) or {}).get("kind") == "managed"]
        if managed:                             # a managed desktop's Settings: the network sets its kill switch
            win.desk_tab = "settings"
            win.show_computer(managed[0])
            yield from settled(900)
            yield from shot("29-managed-desktop-settings", win)
            win.desk_tab = "overview"
    # Add a machine: its steps, as on the control page (addflow); nothing is added
    from kiwiserver import addflow
    add = gui.AddMachineDialog(win)
    add.present(win)
    yield from settled(700)
    yield from shot("40-add-what", win)
    add.ways_page("home", "A machine at home")
    yield from settled(500)
    yield from shot("41-add-home", win)
    add.go(addflow.way("home", "media"))
    yield from settled(500)
    yield from shot("42-add-media", win)
    sw = next((x for x in walk(add) if isinstance(x, Adw.ExpanderRow)), None)
    if sw is not None:                          # what it does: the parts, shown
        sw.grab_focus()
        yield from settled(400)
        yield from shot("42b-add-media-parts", win)
    add.nav.pop()
    add.nav.pop()
    yield 300
    add.ways_page("board", "A board")
    yield from settled(500)
    yield from shot("43-add-board", win)
    add.nav.pop()
    add.ways_page("router", "A router")
    add.go(addflow.way("router", "openwrt"))
    yield from settled(500)
    yield from shot("44-add-router", win)
    add.force_close()
    yield 300
    win.select_scope(gui.FLEET)            # (ticked before the page shows: without a screen nothing is laid out anew in place)
    yield 300
    win.ticked.update(h for h in ("quince", "lime", "papaya") if h in hosts)
    win.select_scope(":machines")
    yield from settled()
    yield from shot("21-machines-ticked", win)
    win.ticked.clear()
    win.render_machines()

    win.select_scope(node)
    win.host_stack.set_visible_child_name("overview")
    yield from settled()
    yield from shot("30-machine", win)
    win.b_more.popup()
    yield 600
    yield from shot("31-machine-menu", win, win.b_more.get_popover())
    win.b_more.popdown()
    yield 300
    win.host_stack.set_visible_child_name("settings")
    yield from settled(900)
    yield from shot("32-machine-settings", win)
    if win.form.only is not None:               # only what the machine sets itself
        win.form.only.set_active(True)
        yield from settled(400)
        yield from shot("32-machine-settings-only-its-own", win)
        win.form.only.set_active(False)
        yield from settled(300)
    win.form.select("parts")
    yield from settled(700)
    yield from shot("39-machine-settings-parts", win)
    win.form.select("mod:cloud")
    yield from settled(600)
    yield from shot("39-machine-settings-a-part", win)
    for number, tab in ((33, "services"), (34, "backups"), (35, "history")):
        win.host_stack.set_visible_child_name(tab)
        yield from settled(900)
        yield from shot("%d-machine-%s" % (number, tab), win)
    win.host_stack.set_visible_child_name("overview")
    win.details_open = True
    win.select_scope(":machines")
    yield 300
    win.select_scope(node)
    yield from settled()
    whole("30-machine", win.host_stack.get_visible_child())
    win.details_open = False
    for number, name in [x for x in ((36, "medlar"), (37, "quince"), (38, "guava")) if x[1] in hosts]:     # not reachable, wants a look, asleep
        win.select_scope(":machines")
        yield 300
        win.select_scope(name)
        yield from settled()
        yield from shot("%d-machine-%s" % (number, name), win)

    win.select_scope(gui.FLEET)
    yield from settled()
    menu = next((x for x in walk(win) if isinstance(x, Gtk.MenuButton) and x.get_icon_name() == "open-menu-symbolic"), None)
    if menu is not None:
        menu.popup()
        yield 600
        yield from shot("40-menu", win, menu.get_popover())
        menu.popdown()
        yield 300



def narrow(win):
    """The same in a narrow window (KIWI_SHOTS_SIZE=480x820: a window without a screen takes its size only at its start)."""
    yield 1200
    win.open_path(FLEET, sync=False)
    waited = 0
    while (win.polling or not win.live) and waited < 60000:
        yield 500
        waited += 500
    BASE[0] = threading.active_count()
    yield from settled()
    hosts = list(win.doc.hosts())
    node = "papaya" if "papaya" in hosts else next(h for h in hosts if win.group_of(h) == "Nodes")
    for name, scope in (("50-narrow-machines", ":machines"), ("51-narrow-machine", node), ("52-narrow-home", gui.FLEET),
                        ("54-narrow-controllers", ":controllers")):
        win.select_scope(scope)
        yield from settled()
        yield from shot(name, win)
    win.split.set_show_content(False)
    yield 600
    yield from shot("53-narrow-sidebar", win)


def main():
    app = gui.Application()
    state = {}

    def finish(code=0):
        win = state.get("win")
        if win is not None:
            win.doc.dirty = False
            win.busy = False
        print("app-shots: %d pictures in %s" % (len(MADE), OUT), flush=True)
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
        if os.environ.get("KIWI_SHOTS_DARK"):       # the same pictures in the dark style
            Adw.StyleManager.get_default().set_color_scheme(Adw.ColorScheme.FORCE_DARK)
        drive((narrow if SIZE and SIZE[0] < 760 else script)(win))
        return False
    if SIZE:                    # the window's size from its start
        made = gui.Window.__init__

        def sized(self, *a, **kw):
            made(self, *a, **kw)
            self.set_default_size(*SIZE)
        gui.Window.__init__ = sized
    GLib.timeout_add(300, started)
    GLib.timeout_add_seconds(300, lambda: finish(2))
    app.run([sys.argv[0]])
    finish(2)


if __name__ == "__main__":
    main()
