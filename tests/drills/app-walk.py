#!/usr/bin/env python3
"""The app, started for real and walked through without a person: the made-up network opened,
every area of the sidebar, the Machines table with its filter and ticks, every machine's page and
settings, the menus, Preferences, every dialog, the setup wizard, a narrow window. It ends with 1
and the errors when Python raised anywhere on the way.

GTK goes on after an error in a callback, so a broken place is a blank dialog or a list that
stays on "Checking…", found by a person weeks later: the review of 1 Dec 2026 found two that
way the first time the app was started by a script (Activity without a control node; a machine
that is asleep).

Never run by itself: tests/drills/app-preview.sh WALK makes the network and the stand-in for
kiwi-server and starts this in a private session (tests/test_app_starts.py does that). It names
the app's own parts (win.form, the dialogs' classes): when the app is regrouped, this walk moves
with it.
"""
import importlib.machinery
import importlib.util
import os
import shutil
import sys
import tempfile
import threading
import traceback
import types
import madeup  # noqa: E402  (the made-up network the walk opens: its disks, below)

if os.environ.get("KIWI_PRIVATE_SESSION") != "1" or os.environ.get("GDK_BACKEND") not in ("broadway", "wayland"):
    sys.exit("app-walk: only through tests/drills/app-preview.sh (a private session, drawn by Broadway)")
ROOT, FLEET = sys.argv[1], sys.argv[2]
sys.dont_write_bytecode = True

loader = importlib.machinery.SourceFileLoader("ksgui", os.path.join(ROOT, "gui", "kiwi-server-gui"))
spec = importlib.util.spec_from_loader("ksgui", loader)
gui = importlib.util.module_from_spec(spec)
loader.exec_module(gui)
from gi.repository import Adw, GLib, Gtk  # noqa: E402

ERRORS, SEEN, WHERE = [], [], ["starting"]
# KIWI_PREVIEW=fresh: a network as the first run leaves it (app-preview.sh), nothing installed
FRESH = os.environ.get("KIWI_PREVIEW") == "fresh"
# what says so in a message instead of a dialog: this network is on no other computer yet; and
# in a network nobody has installed yet there is nothing to update
NO_DIALOG = {"Compare network data"} | ({"Update network"} if os.environ.get("KIWI_PREVIEW") == "fresh" else set())


def caught(kind, value, tb):
    """An error anywhere (a callback, an idle function, a worker thread), under the place it came at."""
    ERRORS.append("at %s:\n%s" % (WHERE[0], "".join(traceback.format_exception(kind, value, tb))))


sys.excepthook = caught
threading.excepthook = lambda a: caught(a.exc_type, a.exc_value, a.exc_traceback)
sys.unraisablehook = lambda a: caught(a.exc_type, a.exc_value, a.exc_traceback)


def at(place):
    WHERE[0] = place
    SEEN.append(place)


def walk(w):
    stack = [w] if w is not None else []
    while stack:
        x = stack.pop()
        yield x
        c = x.get_last_child()
        while c is not None:
            stack.append(c)
            c = c.get_prev_sibling()


def settled(least=350, limit=60000):
    """Only the control watcher lives with the window. A slow command is still work, even after a poll or reload."""
    yield least

    def idle():
        return all(t is threading.main_thread() or t.name == "kiwi-control-watch" for t in threading.enumerate())

    yield from until(idle, "the window's workers to finish", limit)
    yield 200


def until(ready, what, limit=60000):
    """Wait for what the window did with the answer. A worker can be gone with its idle callback still to run."""
    waited = 0
    while not ready():
        if waited >= limit:
            raise RuntimeError("waited %d s for %s" % (limit // 1000, what))
        yield 200
        waited += 200


def rules_read(win, old=None):
    """Access and onion answered, and build ran (26 Dec 2026: settled alone found the spinner). After Save the
    dirty mark can be gone while the old switches still stand there: area_again runs at idle."""
    def built():
        area = win.area_bins["access"].get_child()
        return area is not old and any(hasattr(area, x) for x in ("rules", "who"))
    yield from until(built, "Access rules to read the rules")


def desktops_read(area):
    """The desktops are listed before client list answers, and again with its reports or the reason it could not."""
    if area.clients() and not area.people_locked:
        if gui.CLASSIC_UI:
            yield from until(lambda: all("asking the control node…" not in said_by(r) for r in area.people_rows),
                             "the desktops' reports")
        else:
            yield from until(lambda: area.people_reports is not None or area.people_why, "the desktops' reports")


def page_read(win):
    """Before reading the rows, also when measuring the narrow window."""
    key = win.area_of(win.current_scope)
    if win.current_scope == "defaults":
        yield from until(lambda: not win.defaults_form.todo, "all the defaults sections")
    elif win.is_host():
        tab = win.host_stack.get_visible_child_name()
        if tab == "settings":
            yield from until(lambda: not win.form.todo, "all the settings sections")
        elif tab == "history":
            yield from until(lambda: hasattr(win.host_history.get_child(), "items"), "the machine's history")
        elif tab == "overview" and not gui.CLASSIC_UI:
            yield from until(lambda: win.current_scope not in win._netboot[2], "the machine's reinstall status")
    elif key == "controllers":
        yield from until(lambda: win._controllers[2] is not None and getattr(win, "_sshca", None), "Controllers and SSH CA")
    elif key == "access":
        yield from rules_read(win)
    elif key in win.area_bins:
        area = win.area_bins[key].get_child()
        if key in ("accounts", "activity", "modules"):
            yield from until(lambda: not isinstance(area.get_child(), Adw.StatusPage), key)
        elif key in ("recovery", "unlock", "compliance"):
            yield from until(lambda: area.stack.get_visible_child_name() != "wait" or area.status.get_child() is None,
                             key, 20000 if key in ("recovery", "unlock") else 60000)
        elif key == "devices":
            yield from desktops_read(area)


def join_read(win):
    yield from until(lambda: isinstance(win.get_visible_dialog(), gui.ComputerJoinDialog)
                     and win.get_visible_dialog().lead.get_label() != "Loading…", "the enrolment code's answer")


def desktop_tab(win, name, tab):
    """A poll draws the desktop anew, stack and all. Look at the one in the window on every turn."""
    def shown():
        stack = win.desk_stack
        if win.current_scope != "@" + name or win.pages.get_visible_child_name() != "desktop" \
                or stack.get_visible_child_name() != tab or not stack.get_visible_child().get_mapped():
            return False
        if tab == "history" and not gui.CLASSIC_UI:      # control orders fills Jobs in place
            return not any(isinstance(x, Adw.StatusPage) and x.get_description() == "Loading…" for x in walk(stack.get_visible_child()))
        return True
    yield from until(shown, "%s's desktop page at %s" % (name, tab))


def close_dialogs(win):
    for _ in range(4):
        d = win.get_visible_dialog()
        if d is None:
            return
        d.force_close()


def said_by(row):
    """What a row says: an AdwActionRow its subtitle, a table's row (kiwiserver.ui) its cells."""
    if isinstance(row, Adw.ActionRow):
        return row.get_subtitle() or ""
    return " · ".join(x.get_label() for x in walk(row) if isinstance(x, Gtk.Label) and x.get_label())


def words(w):
    """What a page says in its groups and rows (titles and descriptions)."""
    out = []
    for x in walk(w):
        if isinstance(x, Adw.PreferencesGroup):
            out += [x.get_title() or "", x.get_description() or ""]
        elif isinstance(x, Adw.PreferencesRow):
            out.append(x.get_title() or "")
    return out


def widest(top, limit):
    """What makes a page too wide: the innermost widgets that need more than `limit` px, with what they say."""
    out = []
    for x in walk(top):
        if not x.get_mapped() or x.measure(Gtk.Orientation.HORIZONTAL, -1)[0] <= limit:
            continue
        if any(c.get_mapped() and c.measure(Gtk.Orientation.HORIZONTAL, -1)[0] > limit for c in list(walk(x))[1:]):
            continue
        said = [c.get_label() for c in walk(x) if isinstance(c, (Gtk.Label, Gtk.Button)) and c.get_label()]
        out.append("%s (%d px): %s" % (type(x).__name__, x.measure(Gtk.Orientation.HORIZONTAL, -1)[0], " | ".join(said)[:160]))
    return out


def sections(listbox):
    row, out = listbox.get_first_child() if listbox is not None else None, []
    while row is not None:
        if getattr(row, "ks_name", None):
            out.append(row)
        row = row.get_next_sibling()
    return out


def never_waits():
    """From here on a command asked on the window's own thread is an error: the window stands still until it has answered
    (the setup wizard 0.9 s, every Add a machine 0.5 s, 16 Dec 2026)."""
    real = gui.run_cli

    def run_cli(cli, args, *more, **kw):
        if threading.current_thread() is threading.main_thread():
            ERRORS.append("at %s: the window waits for `kiwi-server %s`" % (WHERE[0], " ".join(str(x) for x in list(args)[:2])))
        return real(cli, args, *more, **kw)
    gui.run_cli = run_cli


def labels(w):
    """Every word on a screen."""
    return [x.get_label() for x in walk(w) if isinstance(x, Gtk.Label) and x.get_mapped() and x.get_label()]


def persons(win):
    """The person at the foot of the sidebar, the lock, the login of a shared computer and somebody's places (backlog 670)."""
    at("the person's menu")
    yield from until(lambda: win.me.get("kind"), "whose computer this is")
    if win.person_name() != "admin" or [e[1] for e in win.person_entries()] != ["Lock now", "Log out"]:
        raise RuntimeError("with one password the person is %r, with %s" % (win.person_name(), win.person_entries()))
    if [w for w in labels(win.person) if "ccount" in w or "mergency" in w]:
        raise RuntimeError("a network with one password speaks of accounts: %s" % labels(win.person))
    win.person.popup()
    yield from settled()
    win.person.popdown()
    at("the locked window")
    before = win.get_content().get_child()
    win.lock_window()
    yield from settled()
    if win.get_content().get_child() is before or win.lookup_action("open").get_enabled() or "Locked" not in labels(win.get_content()):
        raise RuntimeError("the locked window still shows the network, or takes its keys")
    win.toast("a message of the network")
    win.alert("Held", "while it is locked")
    if win.get_visible_dialog() is not None or len(win.held) != 1:
        raise RuntimeError("a dialog of the network came over the lock")
    win.held.clear()
    at("a window closed while it was locked")
    kept = gui.gui_conf().get("window_locked")
    win.uncover()                       # (as a new window starts: nothing covers it yet)
    win.open_path(FLEET, sync=False)
    yield from settled(900)
    if kept != [os.path.abspath(FLEET)] or win.covered != "lock" or "Locked" not in labels(win.get_content()):
        raise RuntimeError("opened again, the locked network is %r (kept: %s)" % (win.covered, kept))
    win.own_again(None)
    if gui.gui_conf().get("window_locked"):
        raise RuntimeError("unlocked, and the next window would open locked")
    yield from settled()
    if win.get_content().get_child() is not before or not win.lookup_action("open").get_enabled():
        raise RuntimeError("the window did not come back as it was")
    at("a computer of a person with an account")
    had, win.me = win.me, {"kind": "accounts", "person": "mira", "role": "admin", "node": "closed", "opens": True, "locks": True}
    win.update_store()
    if [e[1] for e in win.person_entries()] != ["Lock now", "Switch user", "Log out"] or not win.store_banner.get_revealed() \
            or win.store_banner.get_button_label() != "Open secret store" or win.pages.get_visible_child_name() == "empty":
        raise RuntimeError("the control node's closed store: the banner over the area, with one button")
    at("the login of a shared computer")
    os.makedirs(gui.SHARED_DIR, exist_ok=True)
    gui.nodeview._keep(gui.SHARED_DIR, {"url": "https://control.example", "address": None, "people": [{"name": "jonas", "at": 1}]})
    win.show_start()
    yield from settled()
    seen = labels(win.get_content())
    for w in ("Log in", "Last used here", "jonas", "Another name", "Log in with account", "Can't log in?"):
        if w not in seen:
            raise RuntimeError("the login lacks %r: %s" % (w, seen))
    win.get_content().get_child().help()
    yield from settled()
    close_dialogs(win)
    at("somebody's places")
    login = madeup.Login(gui, win)
    win.logged_in(login)
    yield from settled(900)
    view = win.node_view
    if view.title.get_title() != "Overview" or "Switch user" not in [e[1] for e in view.entries()]:
        raise RuntimeError("the control page's Overview is not drawn: %s" % view.title.get_title())
    for path in ("/machines", "/services", "/hosts/papaya", "/settings", "/jobs/7"):
        view.open(path)
        yield from settled(700)
        if not labels(view.column.widget):
            raise RuntimeError("%s is empty" % path)
        if path == "/machines" and [x for x in walk(view.column.widget) if isinstance(x, Gtk.CheckButton) and x.get_mapped()]:
            raise RuntimeError("somebody's Machines has boxes to tick, and nothing that takes the ticked ones")
    view.go_back()
    yield from settled()
    view.do({"post": "/run", "fields": {"action": "check"}, "type": "job"}, {"at": "x"})
    yield from settled()
    if login.posted != [("/run", {"action": "check", "at": "x"})] or view.where != "/jobs/7":
        raise RuntimeError("a button's form went as %s, to %s" % (login.posted, view.where))
    at("somebody's login ends")
    win.lock_window()
    yield from settled()
    if win.node_view is not None or labels(view.column.widget) or "jonas" not in " ".join(labels(win.get_content())):
        raise RuntimeError("the locked login's place is still there")
    win.locked_view, win.node_view = None, view
    win.switch_user()
    yield from until(lambda: win.covered == "start" and login.ended, "the login's end")
    yield from settled()
    if any("papaya" in w for w in labels(win.get_content())):
        raise RuntimeError("something of the login before is on the screen")
    at("the app closes with a login open, and one locked")
    open_one, locked_one = madeup.Login(gui, win), madeup.Login(gui, win)
    win.logged_in(locked_one)
    win.lock_window()
    locked_view = win.locked_view
    win.logged_in(open_one)
    win.locked_view = locked_view
    win.end_login()
    if (open_one.ended, locked_one.ended) != (1, 1):
        raise RuntimeError("closing the app ends the open login %d times, the locked one %d" % (open_one.ended, locked_one.ended))
    at("Shared computer in Join as controller")
    gui.nodeview.forget(gui.SHARED_DIR)
    asked, had_set_up, had_recent, had_doc = [], gui.nodeview.set_up, gui.load_copies, win.doc
    gui.nodeview.set_up = lambda folder, where: (asked.append(where), gui.nodeview._keep(folder, {"url": "https://control.example", "address": None, "people": []}))
    try:
        for recent in ([], [FLEET]):                    # (with a copy of a network here it is said first)
            asked.clear()
            gui.load_copies = lambda recent=recent: recent
            win.uncover()
            dlg = gui.JoinDialog(win)
            dlg.present(win)
            yield from settled()
            dlg.where.set_text("control.example")
            dlg.everybody.set_active(True)
            dlg.join()
            yield from settled()
            if recent:
                if asked or not isinstance(win.get_visible_dialog(), Adw.AlertDialog):
                    raise RuntimeError("a copy of a network stays here, and nothing says so")
                win.get_visible_dialog().close()
                yield from settled()
                if asked:
                    raise RuntimeError("set up as shared beside a copy of a network")
                close_dialogs(win)
            elif asked != ["control.example"] or win.covered != "start" or gui.gui_conf().get("shared") is not True or win.doc.path:
                raise RuntimeError("set up as shared: %s, the window shows %r of %r" % (asked, win.covered, win.doc.path))
            win.doc = had_doc
    finally:
        gui.nodeview.set_up, gui.load_copies, win.doc = had_set_up, had_recent, had_doc
        gui.gui_conf_set(shared=False)
    gui.nodeview.forget(gui.SHARED_DIR)
    win.me = had
    win.own_again(None)
    yield from settled()


JOINS = """#!/usr/bin/env python3
# `kiwi-server control join PATH --login ADDRESS --porcelain`, as far as Kiwi Server sees it: its lines, and what it reads
import json, os, sys
def say(**kw):
    print(json.dumps(kw), flush=True)
with open(os.environ["KIWI_WALK_JOINS"], "a") as f:
    f.write(" ".join(sys.argv[1:]) + "\\n")
if "--force" not in sys.argv:
    print("kiwi-error: key-here\\nerror: this computer has a key for that network already", file=sys.stderr)
    sys.exit(1)
say(state="asked", page="https://control.example/join/x", name="desk", fingerprint="AB12-CD34")
say(state="login")
say(state="yes", by=["mira's phone", "admin", "recovery"])
key = sys.stdin.readline()
if not key:
    sys.exit(1)
with open(os.environ["KIWI_WALK_JOINS"], "a") as f:
    f.write("typed %d\\n" % len(key.strip()))
say(state="wrong-key")
sys.stdin.readline()
with open(os.environ["KIWI_WALK_JOINS"], "a") as f:
    f.write("ended\\n")
sys.exit(1)
"""


def joins_by_login(win):
    """Join as controller by logging in: the command's states, the recovery key as its yes, Cancel, and Join again (backlog 670)."""
    at("Join as controller by a login")
    folder = tempfile.mkdtemp()
    command, heard = os.path.join(folder, "kiwi-server"), os.path.join(folder, "heard")
    with open(command, "w") as f:
        f.write(JOINS)
    os.chmod(command, 0o700)
    os.environ["KIWI_WALK_JOINS"] = heard
    launched, had_cli, had_launcher = [], win.cli, gui.Gtk.UriLauncher
    gui.Gtk.UriLauncher = types.SimpleNamespace(new=lambda page: types.SimpleNamespace(launch=lambda *_: launched.append(page)))
    win.cli = command

    def log():
        try:
            with open(heard) as f:
                return f.read().splitlines()
        except FileNotFoundError:
            return []
    try:
        dlg = gui.JoinDialog(win)
        dlg.folder = os.path.join(folder, "kiwi")
        dlg.present(win)
        yield from settled()
        if dlg.go.get_sensitive() or dlg.everybody.get_sensitive():
            raise RuntimeError("Join, or Shared computer, can be pressed with no address")
        dlg.where.set_text("control.example")
        dlg.join()
        yield from until(lambda: isinstance(win.get_visible_dialog(), Adw.AlertDialog), "Join again?")
        if "--force" in log()[0] or launched:
            raise RuntimeError("a key that is here was replaced without a question: %s" % log())
        again = win.get_visible_dialog()
        again.force_close()
        dlg.join_by_login("control.example", force=True)        # (its button)
        yield from until(lambda: dlg.key_group.get_visible(), "the recovery key's row")
        if launched != ["https://control.example/join/x"] or "mira's phone or another admin" not in dlg.note.get_label().lower() \
                or "AB12-CD34" not in dlg.note.get_label() or dlg.go.get_label() != "Cancel":
            raise RuntimeError("the join says %r, its button %r, the browser got %s" % (dlg.note.get_label(), dlg.go.get_label(), launched))
        dlg.key.set_text("  made up key ")
        dlg.send_key()
        yield from until(lambda: "not this network's" in dlg.note.get_label(), "the wrong key's answer")
        if dlg.key.get_text() or "typed 9" not in log():
            raise RuntimeError("the typed key stayed, or did not arrive: %s" % log())
        dlg.join()                                              # (Cancel)
        yield from until(lambda: "ended" in log(), "the request's end")
        if dlg.go.get_label() != "Join" or dlg.key_group.get_visible() or dlg.asking:
            raise RuntimeError("after Cancel the dialog still waits")
        dlg.force_close()
        yield from settled()
    finally:
        win.cli, gui.Gtk.UriLauncher = had_cli, had_launcher
        shutil.rmtree(folder)


def script(win):
    at("the welcome page")
    yield 1200
    never_waits()
    at("opening the network")
    win.open_path(FLEET, sync=False)
    waited = 0
    while (win.polling or not win.live) and waited < 60000:
        yield 500
        waited += 500
    if win.polling or not win.live:
        raise RuntimeError("the look at the machines did not end in a minute (the sidebar stays on Checking…)")
    hosts = list(win.doc.hosts())
    states = {h: win.state_of(h) for h in hosts}
    for want in () if FRESH else ("ok", "warn", "down", "asleep"):
        if want not in states.values():
            raise RuntimeError("the made-up network has no machine that is %s: %s" % (want, states))
    if FRESH and set(states.values()) != {"new"}:
        raise RuntimeError("a network nobody has installed yet shows %s" % states)
    # a node and the master to look at closely, and a machine that is asleep (the made-up network has one)
    node = "papaya" if "papaya" in hosts else next(h for h in hosts if win.group_of(h) == "Nodes")
    master = "sorbet" if "sorbet" in hosts else next(h for h in hosts if win.group_of(h) == "Masters")
    asleep = "guava" if "guava" in hosts else hosts[-1]
    if FRESH:
        at("Overview: Setup steps")
        yield from settled()
        titles = [x.get_title() for x in walk(win.fleet_column.widget) if isinstance(x, Adw.PreferencesGroup)]
        if "Setup steps" not in titles:
            raise RuntimeError("Overview of a network nobody has installed yet has no Setup steps: %s" % titles)
    at("Overview")
    yield from settled()
    if not FRESH:
        yield from persons(win)
        yield from joins_by_login(win)

    for key, title, _picture, _group in gui.areasmod.keys():      # every area of the sidebar: a page of its own
        at("the area %s" % title)
        win.select_scope(gui.FLEET if key == "home" else "defaults" if key == "settings" else ":" + key)
        yield from settled(600)
        shown = win.pages.get_visible_child_name()
        want = {"home": "fleet", "settings": "defaults"}.get(key, key)
        if shown != want:
            raise RuntimeError("the area %s shows the page %r, not %r" % (title, shown, want))
        yield from page_read(win)
        if key == "controllers" and not FRESH:      # the controllers as the control page lists them, each removable one with ⋮
            rows = {x.ks_controller: x for x in walk(win.area_columns[key].widget) if getattr(x, "ks_controller", None)}
            menus = {n for n, r in rows.items() if any(getattr(m, "ks_for", "") == "controller" for m in walk(r))}
            if sorted(rows) != ["bens-pixel", "control", "desktop", "office-laptop", "recovery"] or menus != {"bens-pixel", "office-laptop"} \
                    or not any(isinstance(x, Gtk.Label) and x.get_label() == "this controller" for x in walk(rows["desktop"])) \
                    or rows["control"].get_subtitle() != "Network password":
                raise RuntimeError("Controllers lists %s, with ⋮ on %s" % (sorted(rows), sorted(menus)))
            # Add controller… in the header of Controllers, the invites not used yet a group of their own, each with
            # ⋮ Revoke…; no "Add controller" or "In sync" group any more, and Network data says where it is kept
            titles = [x.get_title() for x in walk(win.area_columns[key].widget) if isinstance(x, Adw.PreferencesGroup)]
            if titles[:3] != ["Controllers", "Controller invites", "Network data"] or "Add controller" in titles or "In sync" in titles:
                raise RuntimeError("Controllers has the groups %s" % titles)
            invites = [x.ks_invite for x in walk(win.area_columns[key].widget) if getattr(x, "ks_invite", None)]
            if invites != ["a1b2c3d4e5f6", "0f9e8d7c6b5a"]:
                raise RuntimeError("Controllers lists the invites %s" % invites)
            win.ask_revoke_invite({"id": "a1b2c3d4e5f6", "for": "annas-pixel"})
            yield 300
            d = win.get_visible_dialog()
            if d is None or not d.get_heading().startswith("Revoke the controller invite for annas-pixel"):
                raise RuntimeError("Revoke… asks %r" % (d.get_heading() if d else None))
            close_dialogs(win)
            # a credential reset that begins and ends while the page is open: its row comes and goes
            asked = {"state": "waiting", "by": "office-laptop", "at": 1766500000, "left": 80000, "can": ["confirm", "stop"]}
            for state, there in ((asked, True), ({"state": "none", "can": ["ask"]}, False)):
                win.answer_reset(win.generation, state)
                yield from settled(600)
                if ("Asked by office-laptop" in words(win.area_columns[key].widget)) != there:
                    raise RuntimeError("Controllers: a credential reset that is %s: %s" % (state["state"], "not shown" if there else "still shown"))
        if key in win.area_bins:
            area = win.area_bins[key].get_child()
            if not isinstance(area, gui.AREA_CLASSES[key]):
                raise RuntimeError("the area %s holds %r" % (title, area))
            if key in ("recovery", "unlock") and not FRESH and not gui.CLASSIC_UI:
                opens = [x for x in walk(area) if isinstance(x, Adw.ExpanderRow)
                         or (key == "unlock" and getattr(x, "ks_machine", None))]     # (Disk unlock: a row per machine)
                if area.stack.get_visible_child_name() != "shared" or not opens:
                    raise RuntimeError("%s from kiwiserver.ui shows %r, with %d rows" % (
                        title, area.stack.get_visible_child_name(), len(opens)))
            if key == "devices" and area.groups:
                # a new device is offered the group without the admin pages, not the first by alphabet (in both
                # networks of this walk another group sorts first; the app dropped the listing's default until 1 Dec 2026)
                # The first device of a new network is its maker's: there the group that opens them (access.suggested_group)
                want = win.fleet_info.get("default_group")
                area.show_form("phone")
                yield from settled(300)
                if not want or (area.groups[0] == want) != FRESH or area.groups[area.group.get_selected()] != want:
                    raise RuntimeError("Add a phone or laptop offers the group %r of %s; the network's default is %r"
                                       % (area.groups[area.group.get_selected()], area.groups, want))
                area.nav.pop_to_tag("devices")
                yield 300
            if isinstance(area, gui.ActivityDialog):    # each of its filters: one of them has nothing to show
                chips = [x for x in walk(area) if isinstance(x, Gtk.ToggleButton)]
                if len(chips) < 2 or not all(x.get_mapped() for x in chips):
                    raise RuntimeError("Activity as a page has lost its filter: %d shown of %d"
                                       % (sum(x.get_mapped() for x in chips), len(chips)))
                for label in [x.get_label() for x in chips]:     # (each filter draws the list anew, its buttons too)
                    chip = next(x for x in walk(area) if isinstance(x, Gtk.ToggleButton) and x.get_label() == label)
                    at("the area %s, filtered by %s" % (title, label))
                    chip.set_active(True)
                    yield from settled(200)
            if not FRESH and key in ("accounts", "access", "devices"):  # the made-up network answers for them (madeup.py):
                said = words(area)                              # people and who asked; groups, devices, a linked network;
                if key == "devices":                            # people's computers and how the control node sees them
                    said += [x.get_subtitle() or "" for x in walk(area) if isinstance(x, (Adw.ActionRow, Adw.ExpanderRow))]
                    said += [x.get_title() or "" for x in walk(area) if isinstance(x, Adw.ActionRow)]
                    said += [x.get_label() or "" for x in walk(area) if isinstance(x, Gtk.Button)]
                    if not gui.CLASSIC_UI:      # (Devices from kiwiserver.ui: tables, their cells are labels)
                        said += [x.get_label() or "" for x in walk(area) if isinstance(x, Gtk.Label)]
                    # what a device and a desktop offer is under its row's ⋮ (the owner, 8 Dec 2026: popup menus)
                    menus = [x for x in walk(area) if isinstance(x, Gtk.MenuButton) and getattr(x, "ks_for", "")]
                    if {m.ks_for for m in menus} != {"device", "desktop"}:
                        raise RuntimeError("Devices has no ⋮ on its device and desktop rows: %s" % [m.ks_for for m in menus])
                    for m in menus:
                        m.popup()
                        yield 150
                        said += [x.get_label() or "" for x in walk(m.get_popover()) if isinstance(x, Gtk.Label)]
                        m.popdown()
                if key == "access":                             # a group's devices are behind its ⓘ
                    for b in [x for x in walk(area) if isinstance(x, Gtk.MenuButton) and x.has_css_class("ks-help") and x.get_mapped()]:
                        b.popup()
                        yield 60
                        said += [x.get_label() or "" for x in walk(b.get_popover()) if isinstance(x, Gtk.Label)]
                        b.popdown()
                for word in {"accounts": ("The accounts" if gui.CLASSIC_UI else "Accounts", "anna", "Sign-up requests" if gui.CLASSIC_UI else "Waiting for you", "emil"),
                             "access": ("family", "guests", "kiwi2", "annas-phone"),
                             "devices": ("Desktops", "annas-laptop", "reporting · Bluefin 43 · VPN kiwi-home · encrypted, bound to Tang servers",
                                         "VM host annas-laptop", "managed desktop · not enrolled",
                                         "Add desktop…", "Update OS", "Apply profile", "Enrolment code…", "Remove…",
                                         "through the VPN", "Change to", "Show QR code") if gui.CLASSIC_UI else
                             ("Desktops", "annas-laptop", "Reporting", "Bluefin 43", "kiwi-home", "encrypted, network unlock", "managed desktop",
                              "Not enrolled", "Add desktop…", "Update OS", "Apply profile", "Enrolment code…", "Remove…",
                              "Full tunnel", "Split tunnel", "Show QR code", "Add device…")}[key]:
                    if not any(word in s for s in said):
                        raise RuntimeError("the area %s does not show %r: %s" % (title, word, [s for s in said if s][:16]))
                if key == "devices":
                    said = []
                    area.add_computer("annas-laptop", False, False, None, said.append)
                    if said != ["annas-laptop is a desktop of the network already."]:
                        raise RuntimeError("a computer added under a name that exists: %s" % said)
                    real_locked = win.locked       # the secrets locked: said in the rows, and asked again when they open
                    win.locked = lambda: True
                    try:
                        area.fill_people()
                        rows = [said_by(x) for x in walk(area) if getattr(x, "ks_desktop", None)]
                    finally:
                        win.locked = real_locked
                    if not any("secret store is closed" in s for s in rows):
                        raise RuntimeError("Devices with the secrets locked says %s" % rows)
                    win.render_current()
                    yield from desktops_read(area)
                    rows = [said_by(x) for x in walk(area) if getattr(x, "ks_desktop", None)]
                    if not any(s.startswith("reporting · Bluefin") or ("Reporting" in s and "Bluefin" in s) for s in rows):
                        raise RuntimeError("Devices after the secrets opened again says %s" % rows)
                    at("Devices: a desktop's enrolment code")
                    area.join_command("annas-laptop")
                    yield from join_read(win)
                    d = win.get_visible_dialog()
                    shown = [x.get_label() for x in walk(d) if isinstance(x, Gtk.Label) and x.get_visible()] if d else []
                    # a code to type into Kiwi Agent, and no command anywhere (the owner, 7 Dec 2026)
                    if "MADE0-UP000-C0DE0-00000-00000" not in shown or "control.papaya.example/" not in shown:
                        raise RuntimeError("the join code's dialog shows %s" % shown)
                    if any(w in s for s in shown for w in ("sudo", "base64", "api/client/join", "terminal")):
                        raise RuntimeError("the join code's dialog shows a command: %s" % shown)
                    close_dialogs(win)
                    at("Devices: Add desktop")
                    area.show_form("desktop")
                    yield from settled(400)
                    form = area.nav.get_visible_page()
                    if form.get_title() != "Desktop":
                        raise RuntimeError("Add desktop… opens %r" % form.get_title())
                    # a name that exists: said in the form, and the button is there again (it stayed on "Adding…")
                    name = next(x for x in walk(form) if isinstance(x, Adw.EntryRow))
                    go = next(x for x in walk(form) if isinstance(x, Gtk.Button) and x.get_label() == "Add desktop")
                    name.set_text("annas-laptop")
                    go.emit("clicked")
                    yield from settled(400)
                    notes = [x.get_label() for x in walk(form) if isinstance(x, Gtk.Label) and "error" in x.get_css_classes()
                             and x.get_visible()]
                    if go.get_label() != "Add desktop" or not go.get_sensitive() or notes != ["annas-laptop is a desktop of the network already."]:
                        raise RuntimeError("Add desktop refused: the button says %r (usable: %s), the form says %s"
                                           % (go.get_label(), go.get_sensitive(), notes))
                    area.nav.pop()
                    yield 300
                    # Add a phone or computer: what it is first, then only what that kind needs (the owner, 8 Dec 2026)
                    at("Devices: Add a phone or computer")
                    area.add_one()
                    yield from settled(400)
                    kinds = [x.get_title() for x in walk(area.nav.get_visible_page()) if isinstance(x, Adw.ActionRow)]
                    if kinds != ["Smartphone", "PC or laptop"]:
                        raise RuntimeError("Add a phone or computer offers %s" % kinds)
                    # The group names come from list, what each reaches later from access.
                    yield from until(lambda: any(c["admin"] is not None for c in area.choices), "the VPN groups' access rules")
                    area.show_form("phone")
                    names = [area.group.get_model().get_string(i) for i in range(area.group.get_model().get_n_items())]
                    if area.group.get_title() != "Group" or not any(n.startswith("admins: ") and "admin pages" in n for n in names):
                        raise RuntimeError("a smartphone's Group offers %s" % names)
                    if area.manage.get_title() != "Controller":
                        raise RuntimeError("a smartphone's switch is called %r, not Controller" % area.manage.get_title())
                    if area.manage.get_active() or not area.traffic.get_visible() or area.tunnel_choice.get_visible():
                        raise RuntimeError("a smartphone in the default group: may manage %s, tunnel choice asked %s"
                                           % (area.manage.get_active(), area.tunnel_choice.get_visible()))
                    # Controller picks a group that opens the admin services and offers only such; off: the group from before. A group alone
                    # makes nobody a controller (backlog 773)
                    usual = area.picked_group()
                    area.group.set_selected(area.offers.index("admins"))
                    yield 200
                    if area.manage.get_active():
                        raise RuntimeError("a smartphone in admins is a controller, and nobody said so")
                    area.group.set_selected(area.offers.index(usual))
                    area.manage.set_active(True)
                    yield 200
                    if area.picked_group() != "admins" or usual in area.offers or not area.traffic.get_visible() \
                            or not area.tunnel_choice.get_visible() or area.tunnel_choice.get_active():      # (off as it starts)
                        raise RuntimeError("a smartphone as a controller: group %s of %s, traffic asked %s, tunnel choice asked %s, on %s"
                                           % (area.picked_group(), area.offers, area.traffic.get_visible(), area.tunnel_choice.get_visible(),
                                              area.tunnel_choice.get_active()))
                    area.manage.set_active(False)
                    yield 200
                    if area.picked_group() != usual or area.tunnel_choice.get_visible():
                        raise RuntimeError("Controller off again: group %s, not %s" % (area.picked_group(), usual))
                    area.add_one("pc")
                    yield from settled(400)
                    ways = [x.get_title() for x in walk(area.nav.get_visible_page()) if isinstance(x, Adw.ActionRow)]
                    if ways != ["Desktop", "Managed desktop", "VPN only"]:
                        raise RuntimeError("PC or laptop offers %s" % ways)
                    area.show_form("managed")
                    yield from settled(400)
                    form = area.nav.get_visible_page()
                    if form.get_title() != "Managed desktop" or not any(isinstance(x, Adw.ComboRow) and x.get_title() == "VPN traffic" for x in walk(form)):
                        raise RuntimeError("a managed desktop's form: %s" % [x.get_title() for x in walk(form) if isinstance(x, Adw.PreferencesRow)])
                    area.nav.pop_to_tag("devices")
                    yield 300
                    # (the controller invites not used yet: in Controllers, each with ⋮ Revoke…, walked there)

    for typed, lands in (("time zone", "defaults"), (node, node), ("recov", ":recovery"), ("%s audit" % node[:3], node)):
        at("Find: %r" % typed)                  # Ctrl+K: one field for a machine, an area, a part, a setting, something to do
        win.find.set_text(typed)
        win.find_changed()
        yield 200
        if not win.found_then or win.side_stack.get_visible_child_name() != "found":
            raise RuntimeError("Find finds nothing for %r" % typed)
        win.find_go(0)
        yield from settled(500)
        if win.current_scope != lands or win.find.get_text():
            raise RuntimeError("Find: %r leads to %r, not to %r" % (typed, win.current_scope, lands))
    at("Find: every entry it knows, and a word it does not")
    kinds = {kind for kind, *_ in win.find_index()}
    if kinds != {"machine", "area", "action", "app", "service", "setting"}:
        raise RuntimeError("Find knows %s" % sorted(kinds))
    win.find.set_text("no-such-thing-anywhere")
    win.find_changed()
    yield 200
    if win.found_then:
        raise RuntimeError("Find finds something for a word nothing has")
    win.find.set_text("")
    win.find_changed()
    if win.side_stack.get_visible_child_name() != "areas":
        raise RuntimeError("the areas do not come back when Find is empty")

    at("a new release installed under the open window")
    installed, execv, ran = gui.installed_version, os.execv, []
    gui.installed_version, os.execv = (lambda: "9999.1.0"), (lambda *a: ran.append(a))
    try:
        win.look_for_update()
        yield 200
        if not win.newer_banner.get_revealed() or win.newer_banner.get_title() != "Kiwi Server 9999.1.0 is installed":
            raise RuntimeError("a new release under the window: %r" % win.newer_banner.get_title())
        win.newer_banner.emit("button-clicked")
        yield 200
        if len(ran) != 1 or ran[0][1][1] != os.path.realpath(gui.__file__):
            raise RuntimeError("Restart starts %s" % ran)
    finally:
        gui.installed_version, os.execv = installed, execv
    win.look_for_update()
    if win.newer_banner.get_revealed():
        raise RuntimeError("the same release as before, and it says a new one is installed")

    at("the bar for changes")                   # not saved: Save and Discard; saved and not applied: Apply
    if win.changes.get_visible():
        raise RuntimeError("the bar for changes shows with nothing changed")
    win.select_scope(node)
    win.host_stack.set_visible_child_name("settings")
    yield from settled(600)
    named = win.doc.get(node, ("hostname",))
    # (looked at in one go, without waiting in between: the app's own look at the machines, once a
    # minute, writes the list of changed machines anew and would take the made-up one away)
    win.doc.set(node, ("hostname",), "walk.example")
    win.mark_dirty()
    win.fleet_info["changed"] = [master, node]
    win.update_changes()
    said = [x.get_label() for x in walk(win.changes) if isinstance(x, Gtk.Button)]
    if said != ["Discard", "Save"]:         # (a machine's own view: its one Apply is in its Actions)
        raise RuntimeError("the bar for changes on a machine's view offers %s" % said)
    win.select_scope(":machines")
    win.update_changes()
    said = [x.get_label() for x in walk(win.changes) if isinstance(x, Gtk.Button)]
    if said != ["Discard", "Save", "Apply both"]:
        raise RuntimeError("the bar for changes offers %s" % said)
    win.select_scope(node)
    win.host_stack.set_visible_child_name("settings")
    win.discard_changes()
    win.fleet_info["changed"] = []
    win.update_changes()
    if win.doc.dirty or win.changes.get_visible() or win.doc.get(node, ("hostname",)) != named:
        raise RuntimeError("Discard left the change, or the bar")
    win.undo_discard()                          # its toast's Undo: the change is back, and the bar with it
    if not win.doc.dirty or win.doc.get(node, ("hostname",)) != "walk.example" or not win.changes.get_visible():
        raise RuntimeError("Undo after Discard did not bring the change back")
    win.discard_changes()
    if win.doc.dirty or win.doc.get(node, ("hostname",)) != named:
        raise RuntimeError("Discard after Undo left the change")
    yield from settled(400)
    win.host_stack.set_visible_child_name("overview")

    # Apply is a call to action only when the machine has something not applied (the owner, 8 Dec 2026: "WHY
    # ALWAYS APPLY?"): a suggested Apply in its Actions then; Apply again under its ⋮ always, with the rarer actions
    if not FRESH:
        at("Apply only when something is not applied")
        for changed in ([], [node]):
            # As for the bar above: no poll between setting up the change and reading the machine's Actions.
            win.fleet_info["changed"] = changed
            win.update_changes()
            win.select_scope(":machines")
            win.select_scope(node)
            rows = [x.get_title() for x in walk(win.host_columns["overview"].widget) if isinstance(x, Adw.ActionRow)]
            applies = [x for x in walk(win) if isinstance(x, Gtk.Button) and x.get_mapped()
                       and (x.get_label() or "").startswith("Apply") and x.get_label() != "Apply profile"]
            suggested = [x.get_label() for x in applies if "suggested-action" in x.get_css_classes()]
            menu = [e[1] for e in win.machine_menu() if e]
            waits = ("Not applied", "Not applied yet")     # (what waits is the row's title; its button Apply)
            want = (any(r in waits for r in rows), "Apply again" in rows, suggested)
            if want != ((True, False, ["Apply"]) if changed else (False, False, [])):
                raise RuntimeError("Apply with %s not applied: Apply %s, Apply again %s, suggested Apply buttons %s"
                                   % (changed or "nothing", *want))
            # in sight: Check now, Preview, Settings (and Apply when it waits); the rarer ones under ⋮, in the page's order
            # (each action once, the row its button; Settings is its tab: the UX review of 8 Dec 2026)
            disks = {r["title"] for r in gui.uimod.disks_group(madeup.PAPAYA_DRIVES)["rows"]}      # (its Disks group: rows of their own)
            if [r for r in rows if r not in waits + ("Install firmware updates…",) and r not in disks] != ["Check now", "Preview"]:
                raise RuntimeError("a machine's Actions are %s" % rows)
            rented = bool((win.status.get(node) or {}).get("provider"))     # (Restart at provider: a rented machine's only)
            rarer = [n for k, n, _l, _s in gui.areasmod.MACHINE_MENU
                     if (k != "mtu" or win.value_of(node, "role", "") == "node") and (k not in ("vps-restart", "vps-server") or rented) and k not in ("luks", "luks-new", "in-use", "standby")]
            if [n for n in menu if n in rarer] != rarer or menu[-1] != "Remove…":
                raise RuntimeError("a machine's ⋮ offers %s" % menu)
        win.fleet_info["changed"] = []
        win.update_changes()
        yield 200

    # an action that names its machine is that machine's, wherever one is (backlog 578: while a machine was open, Find's
    # "Reboot papaya" asked "Reboot sorbet?" and did it; from Overview it was not there, nor a problem row's Reboot…)
    ran, spawn = [], win.spawn
    win.spawn = lambda args, *_a, **_kw: ran.append([str(x) for x in args]) or True

    def asked_of(dlg):
        """What the open dialog says: its title or heading, and every text in it."""
        got = [dlg.get_title() or ""] + ([dlg.get_heading() or "", dlg.get_body() or ""] if isinstance(dlg, Adw.AlertDialog) else [])
        return " ".join(got + [x.get_label() for x in walk(dlg) if isinstance(x, Gtk.Label) and x.get_label()])
    try:
        for place in (gui.FLEET, ":machines", master):
            for verb, does in (("Reboot", "restart"), ("Power off", "off")) if win.ui_machine(node)["ok"] else ():
                at("%s: Find, %s %s" % (place, verb, node))
                win.select_scope(place)
                yield 200
                win.find.set_text("%s %s" % (verb, node))
                win.find_changed()
                rows = [x.get_child().get_first_child().get_label() for x in walk(win.found)
                        if isinstance(x, Gtk.ListBoxRow) and isinstance(x.get_child(), Gtk.Box)]
                if "%s %s" % (verb, node) not in rows:
                    raise RuntimeError("Find does not offer it: %s" % rows[:5])
                win.find_go(rows.index("%s %s" % (verb, node)))
                yield from until(win.get_visible_dialog, "the power question")
                dlg = win.get_visible_dialog()
                if dlg is None or dlg.get_heading() != "%s %s?" % (verb, node):
                    raise RuntimeError("it asks %r" % (dlg and dlg.get_heading()))
                dlg.emit("response", "go")
                dlg.force_close()
                yield 100
                if [x[2:4] for x in ran] != [[node, does]]:
                    raise RuntimeError("it would run %s" % ran)
                ran.clear()
            for key, _label, _line, _sec in gui.uimod.machine_menu(win.ui_machine(node)):
                at("%s: machine:%s:%s" % (place, key, node))
                win.select_scope(place)
                yield 100
                then, own = win.ui_action("machine:%s:%s" % (key, node)), win.machine_ways(win.ui_machine(node))[key]
                if (then is None) != (own is None):
                    raise RuntimeError("%s has %s here" % (key, "no way" if then is None else "a way its machine has not"))
                if then is None:
                    continue
                then()
                yield from settled(300)
                yield from until(lambda: win.get_visible_dialog() or ran, "a question or a command for %s" % key)
                dlg = win.get_visible_dialog()
                said = asked_of(dlg) if dlg is not None else " ".join(" ".join(x) for x in ran)
                if node not in said:
                    raise RuntimeError("it does not name %s: %s" % (node, said[:300]))
                ran.clear()
                close_dialogs(win)
                yield 100
    finally:
        win.spawn = spawn
    win.select_scope(node)
    yield 200

    at("a shared row's switch does what it says")   # (until 22 Dec 2026 it did nothing: its handler was gone by the click)
    did, real = [], win.ui_action
    win.ui_action = lambda do, *_a, **_kw: (lambda: did.append(do))
    try:
        row = win.ui_row({"title": "A switch", "switch": {"on": False, "do": "nothing:on"}})
    finally:
        win.ui_action = real
    next(x for x in walk(row) if isinstance(x, Gtk.Switch)).set_active(True)
    if did != ["nothing:on"]:
        raise RuntimeError("a row's switch did %s" % did)

    if FRESH:           # Access rules with something to switch (the made-up network's file cannot be read by the real command)
        at("Access rules: a change, and the window's bar")
        win.select_scope(":access")
        yield from rules_read(win)
        area = win.area_bins["access"].get_child()
        switches = [x for x in walk(area) if isinstance(x, Adw.SwitchRow)]
        own = [x for x in walk(area) if isinstance(x, Gtk.Button) and x.get_label() == "Save" and x.get_visible()]
        if not switches or own:
            raise RuntimeError("Access rules: %d switches, its own Save shown: %s" % (len(switches), bool(own)))
        switches[0].set_active(not switches[0].get_active())
        said = [x.get_label() for x in walk(win.changes) if isinstance(x, (Gtk.Button, Gtk.Label))]
        if "access" not in win.area_dirty or "Access rules: changes are not saved yet." not in said or "Save" not in said:
            raise RuntimeError("a changed access rule does not show in the bar: %s" % said)
        said = []                                   # settings changed meanwhile are saved before the area is
        real_save, real_area = win.save, area.save
        win.save = lambda: said.append("settings") or True
        area.save = lambda: said.append("area")
        win.doc.dirty = True
        try:
            win.area_save(area)
        finally:
            win.save, area.save, win.doc.dirty = real_save, real_area, False
        if said != ["settings", "area"]:
            raise RuntimeError("the bar's Save for an area with unsaved settings beside it did %s" % said)
        win.select_scope(gui.FLEET)                 # away and back: the change is still there
        yield from settled(300)
        win.select_scope(":access")
        yield from settled(300)
        if win.area_bins["access"].get_child() is not area:
            raise RuntimeError("Access rules lost a change that was not saved when one looked elsewhere")
        win.area_discard("access")
        yield from settled(900)
        if win.area_dirty or win.changes.get_visible() or win.area_bins["access"].get_child() is area:
            raise RuntimeError("Discard left the changed access rules, or the bar")
        at("Access rules: saved from the bar")      # the real command writes the rule into the network's file
        yield from rules_read(win)
        area = win.area_bins["access"].get_child()
        first = [x for x in walk(area) if isinstance(x, Adw.SwitchRow)][0]
        want = not first.get_active()
        first.set_active(want)
        win.area_dirty["access"].save()
        waited = 0
        while "access" in win.area_dirty and waited < 40000:
            yield 500
            waited += 500
        yield from settled(1500)
        if "access" in win.area_dirty or win.current_scope != ":access":
            raise RuntimeError("after saving the access rules: still not saved, or one is at %r" % win.current_scope)
        yield from rules_read(win, area)
        again = [x for x in walk(win.area_bins["access"].get_child()) if isinstance(x, Adw.SwitchRow)]
        if not again or again[0].get_active() != want:
            raise RuntimeError("the access rule that was saved is not what the page shows afterwards")
    else:               # the made-up rules: a machine's row says what its group's switches give it, as they stand
        at("Access rules: what a machine's row says")
        win.select_scope(":access")
        yield from rules_read(win)
        area = win.area_bins["access"].get_child()
        if not gui.CLASSIC_UI:          # (from kiwiserver.ui: the switches by the names the page's form sends)
            by = {x.ks_field: x for x in walk(area) if isinstance(getattr(x, "ks_field", None), str)}
            folds = {x.get_title(): x.ks_fold for x in walk(area) if isinstance(x, Adw.PreferencesGroup) and getattr(x, "ks_fold", None)}
            area.rows = {n: {"apps": by["apps." + n], "all": by["all." + n], "fold": folds.get(n)} for n in ("family", "guests")}
        r = area.rows["family"]                 # Every app is on there (madeup.py), and family is the first group
        if r["apps"].get_mapped() or not area.rows["guests"].get("fold"):   # five to choose from: each folded to its line
            raise RuntimeError("Access rules with five groups and networks: a group's switches stand open")
        r["fold"].set_active(True)
        yield from until(r["apps"].get_mapped, "family's switches to open")
        if not r["apps"].get_mapped() or area.rows["guests"]["apps"].get_mapped():
            raise RuntimeError("Access rules: opening family shows its switches %s, guests' %s"
                               % (r["apps"].get_mapped(), area.rows["guests"]["apps"].get_mapped()))
        row = next(x for x in walk(area) if isinstance(x, Adw.ExpanderRow) and x.get_title() == node
                   and getattr(x, "ks_machine", "family.").startswith("family."))
        said = [row.get_subtitle()]
        r["apps"].set_active(False)
        said.append(row.get_subtitle())
        r["all"].set_active(True)
        said.append(row.get_subtitle())
        if said != ["its services, with Every app", "nothing", "all of it, with Everything on the VPN"]:
            raise RuntimeError("Access rules: %s's row said %s" % (node, said))
        win.area_discard("access")
        yield from settled(900)
        if win.area_dirty or win.changes.get_visible():
            raise RuntimeError("Discard left the changed access rules, or the bar")

    at("a machine's settings: only what it sets itself")
    win.open_settings(node, "")
    yield from page_read(win)
    form = win.form

    def fields():
        return [x for x in walk(win.form.page) if hasattr(x, "ks_field")]
    every = fields()
    own = [x for x in every if form.sets(x)]
    if form.only is None or not own or len(own) == len(every):
        raise RuntimeError("%s's settings: %d rows, %d set by itself" % (node, len(every), len(own)))
    zone = next(x for x in every if tuple(x.ks_field["path"]) == ("timezone",))
    if form.sets(zone):
        raise RuntimeError("the walk wants a machine that takes its time zone from every machine's settings")
    win.doc.set(node, ("timezone",), "Europe/Berlin")       # set a moment ago, as typing does: it counts at once
    win.mark_dirty()
    form.only.set_active(True)
    yield from settled(300)
    hidden = [x for x in fields() if not form.sets(x) and x.get_visible()]
    lost = [x for x in fields() if form.sets(x) and not x.get_visible()]
    sides = {s.ks_name: s.get_visible() for s in sections(form.side)}
    picked = form.side.get_selected_row()
    if hidden or lost or not zone.get_visible() or not any(sides.values()) or all(sides.values()) \
            or picked is None or not picked.get_visible():
        raise RuntimeError("only what %s sets itself: %d other rows shown, %d of its own hidden, the time zone set just now %s, "
                           "sections %s, a section chosen that shows: %s"
                           % (node, len(hidden), len(lost), "shown" if zone.get_visible() else "hidden", sides,
                              picked is not None and picked.get_visible()))
    # "Add or remove…" stays when the machine has a list of parts of its own (the fresh network's first machine
    # at home has: it serves the ring), and goes when it takes every machine's
    has_own = win.doc.get(node, (form.role_name(), "modules")) is not None
    if sides.get("parts") != has_own:
        raise RuntimeError("only what %s sets itself: Add or remove… is %s, its own list of parts: %s"
                           % (node, "shown" if sides.get("parts") else "hidden", has_own))
    win.select_scope(master)                    # the choice holds for the next machine
    win.host_stack.set_visible_child_name("settings")
    yield from page_read(win)
    if not win.form.only.get_active() and any(win.form.sets(x) for x in fields()):
        raise RuntimeError("only what it sets itself did not hold for the next machine")
    win.open_settings(node, "base:LAN")     # a jump to a section shows it: the filter is off for it
    yield from page_read(win)
    picked = win.form.side.get_selected_row()
    if win.form.only.get_active() or picked is None or picked.ks_name != "base:LAN" or not picked.get_visible() \
            or [x for x in fields() if not x.get_visible()]:
        raise RuntimeError("a jump to %s's LAN with the filter on: filter %s, section %r, rows hidden: %d"
                           % (node, win.form.only.get_active(), getattr(picked, "ks_name", None),
                              len([x for x in fields() if not x.get_visible()])))
    win.discard_changes()                       # (the time zone set for the look)
    if not FRESH:
        at("the controller invites from elsewhere")     # (the act opened a dialog that was gone: a NameError)
        win.select_scope(gui.FLEET)
        yield from settled(400)
        win.ui_action("invites")()
        yield from settled(600)
        if win.pages.get_visible_child_name() != "controllers":
            raise RuntimeError("the act invites leads to %r" % win.pages.get_visible_child_name())
    yield from settled(400)
    win.host_stack.set_visible_child_name("overview")

    at("what the audit of 1 Dec found")         # each of these did nothing, or something else than it said
    from kiwiserver import facts as factsmod
    for name in sorted({a["app"] for todo in factsmod.ACTIONS.values() for a in todo if a.get("app")}):
        if win.lookup_action(name) is None:     # a button under Problems (Recovery plan, Disk unlock, Backups)
            raise RuntimeError("Needs attention offers the action %r, which the window does not have" % name)
    for label, lands in () if FRESH else (("Recovery plan", ":recovery"), ("Backups", ":backups")):
        win.select_scope(gui.FLEET)             # Overview ▸ Problems: the button leads to its area
        yield from settled(500)
        button = [x for x in walk(win.fleet_column.widget) if isinstance(x, Gtk.Button) and x.get_label() == label]
        if not button:
            raise RuntimeError("Needs attention has no button %s" % label)
        button[0].emit("clicked")
        yield from settled(500)
        if win.current_scope != lands:
            raise RuntimeError("Needs attention ▸ %s leads to %r" % (label, win.current_scope))
    if not win.b_add.get_visible():
        raise RuntimeError("no + in the sidebar's header to add a machine with one click")
    # the + is one menu of what to add, in the page's order and words (areas.ADD); App leads to a machine's apps
    added = win.add_menu()
    if [e[1] for e in added if e] != [name for _k, name, _l, _p in gui.areasmod.ADD]:      # (None: a line between sections)
        raise RuntimeError("the + offers %s" % [e[1] for e in added if e])
    if added.count(None) != 2:
        raise RuntimeError("the + menu's sections: %d lines" % added.count(None))
    win.b_add.popup()
    yield 300
    win.b_add.get_popover().show_page("App")
    yield 300
    machines = [r.ks_name for r in walk(win.b_add.get_popover()) if isinstance(r, Gtk.ListBoxRow) and getattr(r, "ks_name", "") in hosts]
    win.b_add.popdown()
    if sorted(machines) != sorted(hosts):
        raise RuntimeError("the + menu's App offers the machines %s" % machines)
    app_entry = dict((e[1], e[3]) for e in added if e)["App"]
    next(e for e in app_entry[1:] if e[1] == node)[3]()     # a machine of App: its Settings, at Add or remove
    yield from settled(700)
    if win.current_scope != node or win.host_stack.get_visible_child_name() != "settings" or win.settings_section != "parts":
        raise RuntimeError("the + menu's App for %s leads to %r, %r" % (node, win.current_scope, win.host_stack.get_visible_child_name()))
    win.host_stack.set_visible_child_name("overview")
    if not FRESH:           # Home's tiles lead to where their numbers come from
        win.select_scope(gui.FLEET)
        yield from settled(500)
        if gui.CLASSIC_UI:
            tiles = {next((c.get_label() for c in walk(b) if isinstance(c, Gtk.Label) and "dim-label" in c.get_css_classes()), ""): b
                     for b in walk(win.fleet_column.widget) if isinstance(b, Gtk.Button) and "ks-tile-button" in b.get_css_classes()}
            # (the third tile counts the machines that are critical or have warnings, by their state as every count does: the
            # UX review of 8 Dec 2026; its words say which: "with warnings", "critical", "1 critical · 2 with warnings")
            worry = next((w for w in tiles if "warning" in w or "critical" in w), "warnings")
            if not {"machines reachable", "containers running", worry} <= set(tiles):
                raise RuntimeError("Home's tiles to click: %s" % sorted(tiles))
            tiles[worry].emit("clicked")
        else:
            # the counts as chips, and the first line leads to the machines it counts (521 B1: the tile "with warnings" before)
            chips = {next((c.get_label() for c in walk(b) if isinstance(c, Gtk.Label) and "ks-chip-value" not in c.get_css_classes()), ""): b
                     for b in walk(win.fleet_column.widget) if isinstance(b, Gtk.Button) and "ks-chip" in b.get_css_classes()}
            if not {"machines reachable", "containers running"} <= set(chips):
                raise RuntimeError("Home's chips to click: %s" % sorted(chips))
            first = next((r for r in walk(win.fleet_column.widget) if getattr(r, "ks_summary", None)), None)
            if first is None or not first.get_activatable():
                raise RuntimeError("Home's first line leads nowhere")
            first.emit("activated")
        yield from settled(500)
        shown = [x.get_label() for x in walk(win.m_body.widget) if isinstance(x, Gtk.Label) and "heading" in x.get_css_classes()]
        # (the filter is made from the states the counted machines are in: quince is critical (kn-vault kept on its new
        # version, #761), lime and lychee want a look, medlar is down; the first line counts all of them, the classic tile
        # the ones that answer)
        want, there, away = ("state:down state:warn", "medlar", "papaya") if gui.CLASSIC_UI else ("state:bad state:down state:warn", "medlar", "papaya")
        if win.current_scope != ":machines" or win.m_filter.get_text() != want or there not in shown or away in shown:
            raise RuntimeError("Home's first line (classic: the tile 'warnings') leads to %r, filter %r, machines %s"
                               % (win.current_scope, win.m_filter.get_text(), shown))
        win.m_filter.set_text("")
        yield 300
        lines = [b for b in walk(win.side_counts) if isinstance(b, Gtk.Button)]     # the sidebar's counts by state lead there too
        word = next(many for key, _one, many, _lvl in gui.machtable.STATES if key == "down")    # the word the app shows
        down = [b for b in lines if any(isinstance(c, Gtk.Label) and c.get_label() == word for c in walk(b))]
        if not down:
            raise RuntimeError("the sidebar's foot has no line for the machine that is not reachable (%d lines)" % len(lines))
        win.select_scope(gui.FLEET)
        down[0].emit("clicked")
        yield from settled(500)
        if win.current_scope != ":machines" or win.m_filter.get_text() != "state:down":
            raise RuntimeError("the sidebar's count 'not reachable' leads to %r, filter %r" % (win.current_scope, win.m_filter.get_text()))
        win.m_filter.set_text("")
        yield 300
    found = {title for _kind, title, _where, _then in win.find_index()}
    # (a machine nobody has installed yet has no logins, snapshots or parts to move; Preview it has)
    for want in ("Preview %s" % node,) + (() if FRESH else ("Logins of %s…" % node, "Restore %s…" % node,
                                                           "Move app from %s…" % node)):
        if want not in found:
            raise RuntimeError("Find does not know %r" % want)
    real_locked = win.locked
    win.locked = lambda: True
    try:
        groups = win.sshca_groups()
    finally:
        win.locked = real_locked
    said = [x for g in groups for x in words(g)]
    if [g.get_title() for g in groups] != ["SSH CA"] or "Open store" not in said:
        raise RuntimeError("Controllers with the secret store closed: SSH CA shows %s" % said)
    if not FRESH:           # Ctrl+S saves an area's changes too (it said Saved and left a changed access rule)
        win.select_scope(":access")
        yield from rules_read(win)
        area = win.area_bins["access"].get_child()
        (area.rows["family"]["apps"] if gui.CLASSIC_UI else      # (from kiwiserver.ui: the switch by the name the page sends)
         next(x for x in walk(area) if getattr(x, "ks_field", None) == "apps.family")).set_active(False)
        saved, real_save, real_area = [], win.save, area.save
        win.save, area.save = (lambda: saved.append("settings") or True), (lambda: saved.append("access"))
        win.busy = True
        win.update_changes()
        grey = [x.get_label() for x in walk(win.changes) if isinstance(x, Gtk.Button) and not x.get_sensitive()]
        win.busy = False
        try:
            win.save_all()
        finally:
            win.save, area.save = real_save, real_area
        if saved != ["access"] or grey:
            raise RuntimeError("Ctrl+S with a changed access rule saved %s; greyed while a job runs: %s" % (saved, grey))
        win.select_scope(gui.FLEET)             # and for real, from Home: saved, and one is still on Home
        yield from settled(400)
        win.save_all()
        waited = 0
        while "access" in win.area_dirty and waited < 30000:
            yield 500
            waited += 500
        yield from settled(900)
        if "access" in win.area_dirty or win.current_scope != gui.FLEET:
            raise RuntimeError("Ctrl+S on Home with a changed access rule: still changed %s, one is at %r"
                               % (sorted(win.area_dirty), win.current_scope))
        adding = win.write_begins("adding walk-laptop")     # one of the app's own commands writes the file: no save over it
        win.write_ends(win.write_begins("saving the access rules"))    # (two at once: the first to end does not let the app save)
        quiet = list(win.doc.get("lime", ("quiet",)) or [])
        try:
            kept = win.save()
            win.leave_out("lime", "disk-plain")     # (Leave it out saves by itself: the same)
        finally:
            win.write_ends(adding)
        if win.writing():
            raise RuntimeError("the app still thinks something writes the network's file: %s" % win.writing())
        if kept is not False or list(win.doc.get("lime", ("quiet",)) or []) != quiet:
            raise RuntimeError("the app saved while one of its commands was writing the network's file (Save: %r, Leave it out: %s)"
                               % (kept, win.doc.get("lime", ("quiet",))))
        win.doc.set(node, ("hostname",), "walk.example")    # Discard's Undo ends with a save: it would undo that too
        win.mark_dirty()
        win.discard_changes()
        undo = win.undo_discard
        saved_now = win.save()
        if not saved_now or win.undo_discard is not None:
            raise RuntimeError("after a save, Discard's Undo is still offered (saved: %s)" % saved_now)
        undo()
        if win.doc.dirty or win.doc.get(node, ("hostname",)) == "walk.example":
            raise RuntimeError("Undo after a save brought the discarded change back")
        yield from settled(900)
        win.last_seen["ghost"] = 1              # the same network read again forgets a machine that is gone from its file
        win.open_path(FLEET, sync=False)
        yield from until(lambda: not win.polling, "the new look at the machines")
        if "ghost" in win.last_seen or not win.status:
            raise RuntimeError("the network read again: a machine that is gone is still known (%s), or nothing is (%d)"
                               % ("ghost" in win.last_seen, len(win.status)))
    if FRESH:               # a person's computer, for real: into the network's file and out again (no VPN: no master runs)
        at("Devices: a computer added and removed")
        win.select_scope(":devices")
        yield from settled(700)
        area = win.area_bins["devices"].get_child()
        area.add_computer("walk-laptop", False, False, None)
        waited = 0
        while "walk-laptop" not in (win.doc.data.get("clients") or {}) and waited < 30000:
            yield 500
            waited += 500
        yield from settled(900)
        area = win.area_bins["devices"].get_child()
        yield from desktops_read(area)
        rows = {x.ks_desktop: said_by(x) for x in walk(area) if getattr(x, "ks_desktop", None)}
        if "walk-laptop" not in rows or "control node" not in rows["walk-laptop"]:
            raise RuntimeError("a computer added: the file has %s, Devices shows %s" % (win.doc.data.get("clients"), rows))
        area.remove_computer("walk-laptop")
        waited = 0
        while "walk-laptop" in (win.doc.data.get("clients") or {}) and waited < 30000:
            yield 500
            waited += 500
        yield from settled(900)
        if "walk-laptop" in (win.doc.data.get("clients") or {}):
            raise RuntimeError("a computer removed is still in the network's file")

    at("install media without the tools")       # offered where it fails, not left in an output nobody has open
    win.after_spawn(1, "error: xorriso is not installed and the toolchain image x is missing — run: kiwi-server toolchain build\n",
                    ["build", FLEET, node])
    yield from settled(400)
    d = win.get_visible_dialog()
    if d is None or "build tools" not in (d.get_heading() if hasattr(d, "get_heading") else "").lower():
        raise RuntimeError("install media failed for lack of the tools: no offer to build them (%r)" % d)
    close_dialogs(win)
    yield 300
    ran, real = [], win.spawn                   # the tools' build failed: the media are NOT tried again (they were, in a loop)
    win.spawn = lambda args, msg: ran.append(list(args))
    try:
        win._media_after_tools = ["build", FLEET, node]
        win.after_spawn(1, "error: no podman\n", ["toolchain", "build"])
        failed = list(ran)
        win._media_after_tools = ["build", FLEET, node]
        win.after_spawn(0, "", ["toolchain", "build"])
    finally:
        win.spawn = real
    if failed or ran != [["build", FLEET, node]] or getattr(win, "_media_after_tools", None):
        raise RuntimeError("after the tools' build: a failed one started %s, a good one %s" % (failed, ran))
    yield from settled(400)

    at("a job while another runs")              # said, not dropped without a word
    said = []
    win.toasts.add_toast = lambda toast: said.append(toast.get_title())     # (on the object, in front of its class's)
    win.busy, win._busy_msg = True, "Applying %s…" % node
    try:
        win.spawn(["status", FLEET], "Checking…")
    finally:
        win.busy, win._busy_msg = False, ""
        del win.toasts.add_toast
    if said != ["Applying %s is still running. Press this again when it is done." % node]:
        raise RuntimeError("a job started while another runs said %s" % said)

    at("the first set-up: what the app runs")   # never a command that could make media or install at a hoster
    ran, real = [], win.spawn
    win.spawn = lambda args, msg: ran.append(list(args))
    try:
        win.first_setup(node, "192.168.1.50")
    finally:
        win.spawn = real
    if ran != [["next", FLEET, node, "--yes", "--set-up", "--at", "192.168.1.50"]]:
        raise RuntimeError("Set up runs %s" % ran)

    at("Machines: the table")
    win.select_scope(":machines")
    yield from settled()
    rows = [x for x in walk(win.m_body.widget) if getattr(x, "ks_host", None)]
    # (the machines of the network, and a master's standby under it, as the control page lists them)
    standbys = [h for h, st in win.status.items() if st.get("standby_of") and h not in hosts]
    if sorted(r.ks_host for r in rows) != sorted(list(hosts) + standbys):
        raise RuntimeError("the table lists %s, the network has %s" % (sorted(r.ks_host for r in rows), sorted(hosts)))
    for text in ("state:down", "site:home part:dns", "role:node pap", "nothing-of-that-name", ""):
        at("Machines: filtered by %r" % text)
        win.m_filter.set_text(text)
        win.render_machines()
        yield 250
    at("Machines: ticked")
    for box in [x for x in walk(win.m_body.widget) if isinstance(x, Gtk.CheckButton) and x.get_sensitive()][:3]:
        box.set_active(True)
    yield from settled(300)
    if not FRESH:                       # a site's tick queues render_machines at idle
        yield from until(lambda: win.ticked and win.m_first.get_sensitive(), "the ticked machines' action")
    if FRESH:                                   # nothing to tick: a machine that is not set up is not applied from the table
        if win.ticked:
            raise RuntimeError("a machine that is not set up yet could be ticked: %s" % sorted(win.ticked))
    elif not win.ticked or not win.m_first.get_sensitive() or not win.ticked_menu():
        raise RuntimeError("ticking machines does not offer Apply and a menu for them (%s)" % sorted(win.ticked))
    # the same buttons as the control page's bar, each with a way here (22 Dec 2026: Update and a desktop's Restart were the page's alone)
    bar = gui.uimod.ticked_bar()
    menu = [e[1].replace("Apply again", "Apply") for e in win.ticked_menu() if e] + [
        win.ticked_button(win.m_first_do)["label"].replace("Apply again", "Apply")] if win.ticked or win.ticked_desks else []   # (else no bar)
    for what, mine in (("machines", win.ticked), ("desktops", win.ticked_desks)):
        want = sorted(b["label"] for b in bar[what]) if mine else []
        have = sorted(x for x in menu if x in [b["label"] for b in bar[what]])
        if have != want:
            raise RuntimeError("the bar for ticked %s has %s, the control page's %s" % (what, have, want))
        for b in bar[what]:
            if win.ui_then(b["do"], b["label"], b.get("ask")) is None:
                raise RuntimeError("the bar's %s has no way in the app" % b["label"])
    if not FRESH:
        for x in bar["machines"]:
            if x["label"] not in ("Update", "Reboot"):
                continue
            next(e[3] for e in win.ticked_menu() if e and e[1] == x["label"])()
            yield from until(win.get_visible_dialog, "the question for the ticked machines")
            asked = win.get_visible_dialog()        # (its own question, with the machines' names; not the page's before it)
            if asked is None or not asked.get_heading().startswith(x["label"] + " ") or asked.get_heading() == x["ask"][0]:
                raise RuntimeError("%s for the ticked machines asks %r" % (x["label"], asked and asked.get_heading()))
            asked.force_close()
            yield from settled(300)
    win.ticked.clear()
    win.render_machines()
    yield 200

    at("Machines: the desktops")
    # people's computers are machines of the network too: listed under the others as Desktop or Managed
    # desktop (the owner, 2 Dec 2026: "where are desktop clients listed"; they were under Devices only)
    raw = win.doc.data.get("clients") if isinstance(win.doc.data.get("clients"), dict) else {}
    yield from settled(600)

    def desks():
        return [x for x in walk(win.m_body.widget) if getattr(x, "ks_computer", None)]
    if sorted(r.ks_computer for r in desks()) != sorted(raw):
        raise RuntimeError("the table's desktops are %s, the network's computers %s" % (sorted(r.ks_computer for r in desks()), sorted(raw)))
    if raw:
        said = {r.ks_computer: [x.get_label() for x in walk(r) if isinstance(x, Gtk.Label)] for r in desks()}
        # each one under the site it reports from (the made-up network: annas-laptop at home, the stick at the
        # friend's, office-pc nowhere yet), and a machine carried to another site listed there (lychee)
        at_site = {}
        for fold in [x for x in walk(win.m_body.widget) if isinstance(x, Gtk.Expander)]:
            site = fold.get_label_widget().get_first_child().get_label()
            for x in walk(fold.get_child()):
                if getattr(x, "ks_computer", None) or getattr(x, "ks_host", None):
                    at_site[getattr(x, "ks_computer", None) or x.ks_host] = site
        if not FRESH:
            want = {"annas-laptop": "home", "pentest-stick": "friend", "office-pc": "elsewhere", "lychee": "friend", "quince": "home"}
            if {k: at_site.get(k) for k in want} != want:
                raise RuntimeError("the table puts them at %s, not %s" % ({k: at_site.get(k) for k in want}, want))
            lychee = next(x for x in walk(win.m_body.widget) if getattr(x, "ks_host", None) == "lychee")
            if not any("moved here" in (x.get_label() or "") for x in walk(lychee) if isinstance(x, Gtk.Label)):
                raise RuntimeError("lychee reports from the friend's and its settings say home: its row does not say it moved")
        if not FRESH and not ("Managed desktop" in said["office-pc"] and "Not enrolled" in said["office-pc"]
                              and "Desktop" in said["annas-laptop"] and "Bluefin 43" in said["annas-laptop"] and "Reporting" in said["annas-laptop"]):
            raise RuntimeError("the desktops' rows say %s" % said)
        first = sorted(raw)[0]
        for text, want in (("state:down", []), ("role:node", []), (first, [first]), ("role:desktop", sorted(raw)), ("", sorted(raw))):
            win.m_filter.set_text(text)
            win.render_machines()
            yield 200
            if sorted(r.ks_computer for r in desks()) != want:
                raise RuntimeError("filtered by %r the desktops are %s, not %s" % (text, sorted(r.ks_computer for r in desks()), want))
        at("Machines: a desktop ticked")
        win.m_filter.set_text("")
        win.render_machines()
        yield 200

        def desktop_tick():
            return next(x for x in walk(next(r for r in desks() if r.ks_computer == first)) if isinstance(x, Gtk.CheckButton))
        desktop_tick().set_active(True)
        yield 200
        if win.m_first_do != "ticked:desk-update" or not win.ticked_menu() or "1 desktop ticked" not in win.m_bar_label.get_label():
            raise RuntimeError("a ticked desktop does not offer Update and Apply profile (%r)" % win.m_bar_label.get_label())
        desktop_tick().set_active(False)
        yield 100
        if win.ticked_desks or win.m_first_do == "ticked:desk-update" and win.ticked:
            raise RuntimeError("Update and Apply profile stay with no desktop ticked")
        at("Machines: a desktop's own page")
        win.show_computer(first)
        yield from settled(900)
        if win.current_scope != "@" + first or win.pages.get_visible_child_name() != "desktop":
            raise RuntimeError("a click on the desktop %s leads to %s" % (first, win.current_scope))
        stack = next((x for x in walk(win.desk_bin.get_child()) if isinstance(x, Adw.ViewStack)), None)
        tabs = [stack.get_page(c).get_name() for c in walk(stack) if c.get_parent() is stack] if stack else []
        if sorted(tabs) != ["history", "overview", "settings"]:
            raise RuntimeError("a desktop's page has the tabs %s" % tabs)
        for tab in ("settings", "history", "overview"):
            at("Machines: a desktop's page, %s" % tab)
            win.desk_stack.set_visible_child_name(tab)
            yield from settled(500 if tab == "history" else 250)
            yield from desktop_tab(win, first, tab)
        page = win.desk_bin.get_child()
        said = [x.get_title() for x in walk(page) if isinstance(x, Adw.ActionRow)]
        if not FRESH and "Operating system" not in said:
            raise RuntimeError("a desktop's Overview says %s" % said)
        # its Settings: one form from the model (kiwiserver.ui.desktop_settings), Save at its foot
        if not any(isinstance(x, Adw.SwitchRow) and x.get_title() == "Managed desktop" for x in walk(page)) \
                or not any(isinstance(x, Gtk.Button) and x.get_label() == "Save" for x in walk(page)):
            raise RuntimeError("a desktop's Settings has no Managed desktop switch or no Save")
        at("Machines: a desktop's enrolment code")
        win.desk_join()
        yield from join_read(win)
        close_dialogs(win)
        at("Machines: a desktop's install media")
        win.desk_media()                       # (its file chooser is never opened in a walk)
        yield from settled(400)
        d = win.get_visible_dialog()
        if d is None or "Install media" not in (d.get_heading() or ""):
            raise RuntimeError("Install media… opens %r" % (d.get_heading() if d else None))
        close_dialogs(win)
        at("Machines: a desktop's ⋮")             # the control page's desktop page has the same entries
        more = next((x for x in walk(win.desk_bin.get_child()) if getattr(x, "ks_for", "") == "desktop-page"), None)
        entries = more.get_popover().fill() if more else []
        if [e[1] for e in entries if e] != ["Enrolment code…", "Make install media…", "Install settings", "Show LUKS password…", "New LUKS password…", "Remove…"] \
                or entries[-2] is not None:         # (Remove… last, after a line)
            raise RuntimeError("a desktop's ⋮ offers %s" % [e and e[1] for e in entries])
        entries[3][3]()                         # (from the network's secrets here, as a machine's)
        yield 200
        d = win.get_visible_dialog()
        if d is None or "LUKS password" not in (d.get_heading() or ""):
            raise RuntimeError("Show LUKS password… opens %r" % (d.get_heading() if d else None))
        close_dialogs(win)
        entries[2][3]()
        yield from desktop_tab(win, first, "settings")
        win.render_current()                    # a look just afterwards must leave Settings on show too
        if win.desk_stack.get_visible_child_name() != "settings":
            raise RuntimeError("Install settings under a desktop's ⋮ shows %s" % win.desk_stack.get_visible_child_name())
        win.desk_stack.set_visible_child_name("overview")
        win.select_scope(":machines")
        yield from settled(300)
    at("Machines: Add machine, a desktop")
    win.select_scope(":machines")
    yield from settled(300)
    win.add_desktop()
    yield from settled(600)
    area = win.area_bins["devices"].get_child()
    form = area.nav.get_visible_page()
    if form.get_title() != "Desktop":
        raise RuntimeError("Add machine, A desktop… opens %r" % form.get_title())
    area.nav.pop()
    yield 300

    at("the main menu")
    mb = next((x for x in walk(win) if isinstance(x, Gtk.MenuButton) and x.get_icon_name() == "open-menu-symbolic"), None)
    if mb is None:
        raise RuntimeError("no main menu button")
    mb.popup()
    yield 500
    mb.popdown()
    at("the bell")
    win.b_bell.popup()
    yield 500
    win.b_bell.popdown()
    yield 200
    at("an ⓘ: its text is not marked when it opens")
    info = gui.info_button("What this is.", None)
    hold = Gtk.Window(child=info)
    hold.present()
    yield from until(lambda: info.get_mapped() and info.get_width() > 0, "the ⓘ button")
    info.popup()
    text = next(x for x in walk(info.get_popover()) if isinstance(x, Gtk.Label))
    yield from until(text.get_focusable, "the ⓘ text to become focusable")
    if not text.get_selectable() or not text.get_focusable() or text.get_selection_bounds()[0] or text.has_focus():
        raise RuntimeError("the text of an ⓘ marks itself when it opens, has a text cursor, or cannot be selected any more")
    info.popdown()
    hold.destroy()
    yield 200

    for host in hosts:                          # every machine: fine, wants a look, down, asleep
        at("%s (%s): its page" % (host, states[host]))
        win.select_scope(host)
        win.host_stack.set_visible_child_name("overview")
        yield from settled()
        yield from page_read(win)
        for fold in [x for x in walk(win.host_stack.get_visible_child()) if isinstance(x, Gtk.Expander)]:
            at("%s (%s): its page, details open" % (host, states[host]))
            fold.set_expanded(True)
            yield from settled(250)
        for tab in ("services", "backups", "history"):          # the tabs that draw what the look knows, and its History
            at("%s (%s): its tab %s" % (host, states[host], tab))
            win.host_stack.set_visible_child_name(tab)
            yield from settled(500)
            yield from page_read(win)
        at("%s (%s): its menu" % (host, states[host]))
        win.b_more.popup()
        yield 400
        win.b_more.popdown()
        at("%s (%s): its settings" % (host, states[host]))
        win.host_stack.set_visible_child_name("settings")
        yield from page_read(win)
        if host in (node, master):              # a node and the master: every section of the settings
            for row in sections(win.form.side):
                at("%s: its settings, %s" % (host, row.ks_name))
                win.form.select(row.ks_name)
                yield from settled(250)
            names = [r.ks_name for r in sections(win.form.side)]
            if names[0] != "base:Machine" or "parts" not in names or [n for n in names[names.index("parts"):] if n.startswith("base:")]:
                raise RuntimeError("%s: its settings are not the machine first and its parts after, with the way to add one: %s"
                                   % (host, names))
            at("%s: its settings, a part looked for" % host)
            win.form.select("parts")
            win.form.parts_find.set_text("backup")
            yield from until(lambda: getattr(win.form, "parts_query", "") == "backup", "the parts filter")
            fits = [r for r, _g in win.form.parts_rows if r.get_visible()]
            if not fits or len(fits) == len(win.form.parts_rows):
                raise RuntimeError("%s: looking for a part named backup shows %d of %d" % (host, len(fits), len(win.form.parts_rows)))
            win.form.parts_find.set_text("")
        win.host_stack.set_visible_child_name("overview")

    at("the defaults")
    win.select_scope("defaults")
    yield from page_read(win)
    box = win.defaults_bin.get_child()
    side = next((x for x in walk(box) if isinstance(x, Gtk.ListBox)), None)
    for row in sections(side):
        at("the defaults, %s" % row.ks_name)
        side.select_row(row)
        yield from settled(250)

    win.select_scope(gui.FLEET)
    yield 300
    at("Preferences")
    prefs = gui.PreferencesDialog(win)
    prefs.present(win)
    yield from settled(500)
    # (its own pages only: the dialog keeps one more inside, for what its search finds, which it
    # refuses to show with a warning)
    for page in [x for x in walk(prefs) if isinstance(x, Adw.PreferencesPage) and isinstance(x.get_parent(), Adw.ViewStack)]:
        at("Preferences, %s" % page.get_title())
        prefs.set_visible_page(page)
        yield from settled(250)
    prefs.force_close()
    yield 300

    dialogs = [
        ("Adopt a machine", win.take_in_dialog),
        ("Add machine", win.add_machine_flow),
        ("Add machine, a bare one", win.add_host_dialog),
        ("Compare network data", lambda: win.activate_action("win.diff", None)),
        ("About (the kit's)", lambda: win.get_application().show_about()),
        ("Back up the network to a file", lambda: gui.CopyDialog(win).present(win)),
        ("Restore network", lambda: gui.CopyDialog(win, restore=True).present(win)),
        ("Join as controller", lambda: gui.JoinDialog(win).present(win)),
        ("The control node's setup", lambda: gui.ControlSetupDialog(win).present(win)),
        ("Secret store", lambda: gui.LockDialog(win).present(win)),
        ("Rotate keys", win.rotate_dialog),
        ("Another controller", win.move_dialog),
        ("Connect this controller", win.connect_dialog),
        ("Move an app", lambda: gui.MoveDialog(win, node).present(win)),
        ("Logins of a node", lambda: gui.LoginsDialog(win, node).present(win)),
        ("Audit log of a node", lambda: gui.ActivityDialog(win, node).present(win)),
        ("Audit log of a suspended machine", lambda: gui.ActivityDialog(win, asleep).present(win)),
        ("Rebuild", lambda: gui.RebuildDialog(win, node).present(win)),
        ("Make its install media, asked first", lambda: win.confirm_build(master)),
        ("The first set-up of a machine", lambda: win.first_apply(node)),
        ("Update network", win.update_all),
        ("The network's folder", lambda: gui.FolderDialog(win).present(win)),
        ("Apply, asked first", lambda: win.confirm_apply(node)),
    ]
    # Add a machine: its kinds and each kind's ways, as the control page offers them (addflow); the
    # forms of the ways that the app fills itself (nothing is added: no button is pressed)
    add = gui.AddMachineDialog(win)
    add.present(win)
    yield from settled(500)
    from kiwiserver import addflow
    for kind, title, _text in addflow.KINDS:
        at("Add a machine, %s" % title)
        if kind == "desktop":                 # (Add device's)
            continue
        add.step(kind)
        yield from settled(300)
        for w in addflow.ways(kind, not add.master, add.master):
            at("Add a machine, %s, %s" % (title, w["title"]))
            add.step(kind, w["key"])
            yield from settled(300)
            add.nav.pop()
            yield 100
        add.nav.pop()
        yield 100
    add.force_close()
    yield 300
    nothing = []
    for name, opener in dialogs:
        at("the dialog %s" % name)
        opener()
        yield from settled(500)
        d = win.get_visible_dialog()
        if d is None:                               # (this passed with nothing opened: the review of this walk)
            nothing.append(name)
        if isinstance(d, gui.LoginsDialog):
            yield from until(lambda: d.stack.get_visible_child_name() == "shared", "the logins")
        if d is not None and isinstance(d.get_child(), gui.ActivityDialog):   # a machine's History: each of its filters
            yield from until(lambda: hasattr(d.get_child(), "items"), "the audit log")
            for label in [x.get_label() for x in walk(d) if isinstance(x, Gtk.ToggleButton)]:
                chip = next(x for x in walk(d) if isinstance(x, Gtk.ToggleButton) and x.get_label() == label)   # (drawn anew)
                at("the dialog %s, filtered by %s" % (name, label))
                chip.set_active(True)
                yield from settled(200)
        close_dialogs(win)
        yield 250

    at("the dialogs: each one opened")
    if set(nothing) != NO_DIALOG:
        raise RuntimeError("opened nothing: %s; expected to open nothing: %s" % (sorted(nothing), sorted(NO_DIALOG)))

    at("a sync that brought something")         # what follows it still runs (it did not: the app stopped following the control node)
    real_run, real_joined = gui.run_cli, win.joined

    def pulled(cli, args, *more, **kw):
        if args[:1] == ["control"]:
            os.utime(FLEET)                     # the file is another now, as after a pull that brought something
            return 0, "", ""
        return real_run(cli, args, *more, **kw)
    gui.run_cli, win.joined, win.following = pulled, (lambda: True), False
    try:
        win.follow_there()
        waited = 0
        while win.following and waited < 15000:
            yield 300
            waited += 300
    finally:
        gui.run_cli, win.joined = real_run, real_joined
    if win.following:
        raise RuntimeError("after a pull that brought something the app still waits for it: it follows the control node no more")
    yield from settled(900)

    at("the setup wizard")
    win.new_dialog()
    yield from settled(900)
    wz = win.get_visible_dialog()
    if not isinstance(wz, gui.SetupWizard):
        raise RuntimeError("New network did not open the setup wizard but %r" % wz)
    yield from until(lambda: wz.pages or wz.closed, "the setup wizard's questions")
    if wz.closed or not wz.pages:
        raise RuntimeError("the setup wizard closed without its questions")
    for i, page in enumerate(wz.pages):
        at("the setup wizard, step %d" % (i + 1))
        if i:
            wz.nav.push(page)
        yield from settled(350)
    at("the setup wizard, a machine added")
    wz.add_machine(wz.machine_group)
    yield from settled(350)
    close_dialogs(win)
    yield 300

    # A smaller window: what the app does when it gets one (a window without a screen keeps the size
    # it started with, so the two sizes are said to it; tests/drills/app-shots.py draws a narrow one).
    def shown(text):        # (is_visible: the label and the cells it is in; the load's words stand in a cell of their own)
        return [x for x in walk(win.m_body.widget) if isinstance(x, Gtk.Label) and x.get_label() == text and x.is_visible()]
    win.select_scope(":machines")
    yield from settled()
    for size, medium, compact, columns in (("medium", True, False, {"APPS": False, "RAM": True}),
                                           ("narrow", True, True, {"APPS": False, "RAM": False}),
                                           ("wide", False, False, {"APPS": True, "RAM": True})):
        at("a %s window: the table's columns" % size)
        win.set_medium(medium)
        win.set_compact(compact)
        yield from settled(300)
        for text, there in columns.items():
            if bool(shown(text)) != there:
                raise RuntimeError("a %s window: the column %s is %s" % (size, text, "shown" if shown(text) else "not shown"))
        if compact:
            # every place fits the narrowest window the app asks for (480): a page wider than that is cut
            # on the right, its buttons with it (one wide page once cut all of them: the stack of pages
            # was as wide as its widest)
            places = [gui.FLEET if key == "home" else "defaults" if key == "settings" else ":" + key
                      for key, _t, _p, _g in gui.areasmod.keys()] + [node, master]
            for scope in places:
                for tab in ("overview", "services", "settings", "backups", "history") if scope in (node, master) else (None,):
                    at("a narrow window, %s%s" % (scope, " " + tab if tab else ""))
                    win.select_scope(scope)
                    if tab:
                        win.host_stack.set_visible_child_name(tab)
                    yield from settled()
                    yield from page_read(win)
                    # (the page beside the sidebar: in a window that narrow the sidebar is folded away,
                    # which this window, said to be narrow, is not)
                    least = win.content_page.measure(Gtk.Orientation.HORIZONTAL, -1)[0]
                    if least > 480:
                        raise RuntimeError("a narrow window: %s%s needs %d px, the window may be 480. Too wide: %s"
                                           % (scope, " " + tab if tab else "", least, "; ".join(widest(win.content_page, 440)[:5])))
            win.host_stack.set_visible_child_name("overview")
            win.select_scope(":machines")
            yield from settled()


def main():
    app = gui.Application()
    state = {}

    def finish(code=None):
        win = state.get("win")
        if win is not None:                     # no "unsaved changes" question on the way out
            win.doc.dirty = False
            win.busy = False
        if os.environ.get("KIWI_WALK_PLACES"):      # each place by name: to see what a change to the walk added
            print("\n".join("  " + s for s in SEEN))
        print("app-walk: %d places" % len(SEEN))
        for e in ERRORS:
            print("\nERROR %s" % e)
        print("app-walk: %s" % ("%d error(s)" % len(ERRORS) if ERRORS else "nothing broke"), flush=True)
        os._exit((1 if ERRORS else 0) if code is None else code)

    def drive(gen):
        try:
            wait = next(gen)
        except StopIteration:
            finish()
            return False
        except Exception:  # noqa: BLE001 — the walk itself could not go on: said as an error of that place
            caught(*sys.exc_info())
            finish()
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

    def too_long():
        ERRORS.append("at %s: the walk did not end in 8 minutes" % WHERE[0])
        finish()
    GLib.timeout_add(300, started)
    GLib.timeout_add_seconds(480, too_long)
    app.run([sys.argv[0]])
    finish(2)                                   # the app ended by itself before the walk did


if __name__ == "__main__":
    main()
