#!/usr/bin/env python3
"""Kiwi Server against the control node of join-login-kanidm.sh: a shared computer, its people one after the other, Lock and Switch user,
a yes given there, then an own computer that joins by its person's login. Started by that script, in a container without a network: the
control page is the socket /lab/door.sock, and the browser runs beside it (join-login-kanidm.py browse). Everything is made up."""
import json
import os
import runpy
import shutil
import socket
import sys
import threading
import time

LAB, SITE, HOME = "/lab/", "https://control.lab.test:8443", os.environ["HOME"]
ROOT = sys.argv[1]
os.environ["KIWI_SERVER_CLI"] = ROOT + "/bin/kiwi-server"       # the real one: nothing of the made-up network
shutil.rmtree(HOME + "/kiwi", ignore_errors=True)
TOOLS = HOME + "/bin"
os.makedirs(TOOLS)
with open(TOOLS + "/secret-tool", "w") as fh:                   # a keyring: a folder of files, one per set of attributes
    fh.write("""#!/usr/bin/env python3
import os, sys
what, args = sys.argv[1], [a for a in sys.argv[2:]]
label = [a for a in args if a.startswith("--label")]
args = [a for a in args if not a.startswith("--")]
if what == "store" and "--label" in label:
    args = args[1:]
at = os.path.join(%r, "-".join(args).replace("/", "_"))
if what == "store":
    open(at, "w").write(sys.stdin.read())
elif what == "clear":
    os.path.exists(at) and os.remove(at)
elif os.path.exists(at):
    sys.stdout.write(open(at).read())
else:
    sys.exit(1)
""" % (HOME + "/keyring"))
os.makedirs(HOME + "/keyring")
os.chmod(TOOLS + "/secret-tool", 0o755)
os.environ["PATH"] = TOOLS + ":" + os.environ["PATH"]


def pump(a, b):
    try:
        while data := a.recv(65536):
            b.sendall(data)
    except OSError:
        pass
    for s in (a, b):
        try:
            s.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass


def door():
    here = socket.create_server(("127.0.0.1", 8443))
    while True:
        a, _ = here.accept()
        b = socket.socket(socket.AF_UNIX)
        b.connect(LAB + "door.sock")
        for x, y in ((a, b), (b, a)):
            threading.Thread(target=pump, args=(x, y), daemon=True).start()


threading.Thread(target=door, daemon=True).start()
SHOTS = runpy.run_path(os.path.join(os.path.dirname(os.path.abspath(__file__)), "app-shots.py"), run_name="app_shots")
gui, shot, settled, walk, Gtk = SHOTS["gui"], SHOTS["shot"], SHOTS["settled"], SHOTS["walk"], SHOTS["Gtk"]
BAD, OPENED = [], []


class Browser:
    """Gtk.UriLauncher: what the app opens is given to the browser, with who sits there."""
    person = ""

    def __init__(self, page):
        self.page = page

    @classmethod
    def new(cls, page):
        return cls(page)

    def launch(self, *_):
        name = "%d" % (len(OPENED) + 1)
        OPENED.append(self.page)
        with open(LAB + "open/%s.new" % name, "w") as fh:
            json.dump({"page": self.page, "person": Browser.person}, fh)
        os.rename(LAB + "open/%s.new" % name, LAB + "open/%s.json" % name)


gui.Gtk.UriLauncher = Browser


def say(ok, what):
    print("PASS " if ok else "FAIL ", what, flush=True)
    BAD.extend([] if ok else [what])


def words(widget):
    return " ".join(x.get_label() for x in walk(widget) if isinstance(x, Gtk.Label) and x.get_label())


def until(what, that, ms=60000):
    for _ in range(ms // 300):
        if that():
            return
        yield 300
    say(False, "waited for: " + what)


def asked(name, *more):
    """A device's own call (join-login-kanidm.py device), made on the machine the drill runs on."""
    at = LAB + "q/app%d" % time.monotonic_ns()
    with open(at + ".new", "w") as fh:
        fh.write(" ".join(("device", name) + more) + "\n")
    os.rename(at + ".new", at + ".ask")
    yield from until("the device's answer", lambda: os.path.exists(at + ".out"))
    with open(at + ".out") as fh:
        return json.load(fh)


def answers(api, token):
    """What the control page says to a login's cookie."""
    conn = api._connection()
    try:
        conn.request("GET", "/api/me", headers={"Host": api.u.netloc, "Accept": "application/json", "Cookie": "kiwi_session=" + token})
        return conn.getresponse().status
    finally:
        conn.close()


def on_disk(*secrets):
    """The files Kiwi Server left in this computer's home, and which of them hold one of `secrets` or a key."""
    names, bad = [], []
    for top in (HOME, os.environ["XDG_RUNTIME_DIR"], "/tmp", "/var/tmp"):
        for d, dirs, files in os.walk(top):
            dirs[:] = [x for x in dirs if os.path.join(d, x) not in (TOOLS, HOME + "/.cache")]
            for f in files:
                at = os.path.join(d, f)
                try:
                    with open(at, "rb") as fh:
                        data = fh.read(2_000_000)
                except OSError:
                    continue
                if top == HOME:
                    names.append(os.path.relpath(at, HOME))
                if b"AGE-SECRET-KEY-" in data or any(s.encode() in data for s in secrets):
                    bad.append(at)
    return sorted(names), bad


def again(button):
    """Open page again, while the login is waited for: the same page. (After a wrong password Kanidm forgets where the login came from.)"""
    seen, launch = [], Browser.launch
    Browser.launch = lambda self, *_: seen.append(self.page)
    try:
        there = button.get_visible()
        button.emit("clicked")
    finally:
        Browser.launch = launch
    say(there and seen == OPENED[-1:], "Open page again is there and opens the same page")


def log_in(win, person):
    Browser.person = person
    n = len(OPENED)
    page = win.get_content().get_child()
    page.log_in()
    yield from until("the browser", lambda: len(OPENED) > n)
    again(page.anew)
    yield from until(person + "'s login", lambda: win.node_view is not None)
    yield from settled(1500)


def shared(win):
    print("--- a shared computer")
    dlg = gui.JoinDialog(win)
    dlg.present(win)
    yield from settled()
    dlg.where.set_text(SITE)
    dlg.everybody.set_active(True)
    dlg.join()
    yield from until("the login", lambda: win.covered == "start")
    yield from settled()
    yield from shot("20-shared-start", win)
    yield from log_in(win, "mira")
    view = win.node_view
    first, api = view.login._token, view.login.api
    say((view.login.person, view.login.role) == ("mira", "admin") and OPENED[-1].startswith(SITE + "/join/"), "mira is logged in, as an admin")
    say(view.title.get_title() == "Overview", "the control page's Overview is drawn")
    yield from shot("21-shared-mira", win)

    print("--- the control page itself")
    with open(LAB + "open/page.new", "w") as fh:
        json.dump({"page": SITE + "/login/account", "person": "mira", "corner": "28-page-corner"}, fh)
    os.rename(LAB + "open/page.new", LAB + "open/page.json")
    yield from until("the page's corner", lambda: os.path.exists(LAB + "open/page.done"))
    with open(LAB + "open/page.done") as fh:
        wide, narrow = json.load(fh)["corner"]
    menu = [e[1] for e in view.entries()]
    say(wide == narrow and wide[1] and wide[0][1:3] == ["mira", "Admin"] and wide[0][3::2] == menu, "mira, Admin and the same menu at the foot of its sidebar (%s)" % wide)

    print("--- Lock")
    win.lock_window()
    yield from settled(1500)
    say(win.covered == "view-lock" and "mira" in words(win.get_content()) and not words(view.column.widget), "locked: her name, and nothing of the network")
    say(answers(api, first) == 423, "the control node answers that login nothing (423)")
    yield from shot("22-shared-locked", win)
    Browser.person = "mira"
    win.get_content().get_child().with_account()
    yield from until("her login again", lambda: win.node_view is not None)
    yield from settled(1500)
    second = win.node_view.login._token
    yield from until("the locked login's end", lambda: answers(api, first) == 401, 10000)
    say(win.node_view.login.person == "mira" and second != first and answers(api, second) == 200, "she goes on with a new login, the locked one is over")

    print("--- Switch user")
    win.switch_user()
    yield from until("the login page", lambda: win.covered == "start" and "mira" in words(win.get_content()))
    yield from settled()
    say(answers(api, second) == 401, "her login is over at the control node before the next one starts (401)")
    yield from shot("23-shared-switch", win)
    yield from log_in(win, "omar")
    view = win.node_view
    third = view.login._token
    say(view.login.person == "omar" and "mira" not in words(view.split), "omar is logged in, nothing of mira on the screen")

    print("--- a yes given there")
    got = yield from asked("asks", "tablet")
    yield from asked("elsewhere", "tablet")
    view.open("/controllers")
    yield from until("his Controllers", lambda: "Waiting devices" in words(view.column.widget), 20000)
    say("Nobody logged in yet" in words(view.column.widget) and got["fingerprint"] in words(view.column.widget), "his Controllers show the device that waits")
    yield from shot("24-shared-elsewhere", win)
    view.do({"post": "/join-request/allow", "fields": {"name": got["name"], "fingerprint": got["fingerprint"], "back": "/controllers"}}, {})
    yield from settled(2500)
    said = yield from asked("state", "tablet")
    say(said["state"] == "in" and said["me"]["person"] == "omar", "Allow there lets it in, as his (%s)" % (said.get("me") or said))

    print("--- Log out")
    win.log_out()
    yield from until("the login page", lambda: win.covered == "start" and "Logging out" not in words(win.get_content()))
    yield from settled()
    say(answers(api, third) == 401, "his login is over (401)")
    names, bad = on_disk(first, second, third)
    print("on the disk:", names)
    say(not bad, "no login and no key in a file of this computer (%s)" % bad)
    say(not [n for n in names if "fleet" in n or n.endswith(".age") or "secrets" in n], "no network data either")
    win.end_shared()
    yield from settled()


def own(win):
    print("--- an own computer")
    Browser.person = "omar"
    dlg = gui.JoinDialog(win)
    dlg.present(win)
    yield from settled()
    dlg.where.set_text(SITE)
    dlg.everybody.set_active(False)
    n = len(OPENED)
    dlg.join()
    yield from until("the browser (%s)" % dlg.note.get_label(), lambda: len(OPENED) > n or dlg.asking is None and dlg.note.get_label())
    again(dlg.anew)
    yield from until("the network", lambda: win.doc.path and win.me.get("person"), 90000)
    yield from settled(2500)
    say(win.doc.path and win.me.get("person") == "omar" and win.me.get("kind") == "accounts", "it joined by his login, with a copy of the network (%s; %s)" % (
        win.me, dlg.note.get_label()))
    if not win.doc.path:
        return
    yield from shot("25-own", win)
    win.lock_window()
    yield from settled()
    say(win.covered == "lock" and "omar" in words(win.get_content()), "locked, with his name")
    yield from shot("26-own-locked", win)
    n, page = len(OPENED), win.get_content().get_child()
    page.with_account()
    yield from until("the browser", lambda: len(OPENED) > n)
    again(page.anew)
    yield from until("his own login", lambda: win.covered != "lock")
    yield from settled(1500)
    say(win.node_view is None and win.doc.path is not None, "his login brings his own window back")
    win.switch_user()
    yield from settled(1500)
    yield from log_in(win, "mira")
    say(win.node_view is not None and win.node_view.login.person == "mira", "Switch user: mira works there with her own login")
    yield from shot("27-own-switch", win)
    win.log_out()
    yield from until("the login page", lambda: win.covered == "start" and win.node_view is None)
    yield from settled()


def script(win):
    yield 1200
    SHOTS["BASE"][0] = threading.active_count()
    try:
        yield from shared(win)
        yield from own(win)
    except Exception:       # noqa: BLE001 -- said, then the end
        import traceback
        BAD.append(traceback.format_exc())
        print(BAD[-1], flush=True)
        yield from shot("99-broken", win)
    print("join-login-app: %s" % ("FAILED: %d" % len(BAD) if BAD else "all passed"), flush=True)
    os._exit(1 if BAD else 0)


SHOTS["main"].__globals__["script"] = script
SHOTS["main"]()
