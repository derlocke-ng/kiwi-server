"""The parts of three-networks.sh, run on the VM's host: a person's browser (Chromium, Playwright) and a person's devices (controlsync's own
calls) at a network that starts from nothing in a QEMU VM. One step after another: three-networks.py WORKDIR PORT STEP[:ARG,ARG]...; what a step needs of the one
before is in WORKDIR/net.json (test values, made here, 0600, never printed)."""
import base64
import contextlib
import hashlib
import hmac
import json
import os
import re
import secrets
import socket
import struct
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "lib"))
os.environ.setdefault("KIWI_SERVER_HOME", os.path.join(HERE, "..", ".."))
os.umask(0o077)
NODE = "mango"
FIRST, SITE = "https://kiwi.local", "https://control.home"
IDM = "https://id.%s.home" % NODE
bad, BODY = [], "body"


def say(ok, what):
    print("%s %s" % ("PASS" if ok else "FAIL", what), flush=True)
    bad.extend([] if ok else [what])
    return ok


def totp(secret):
    h = hmac.new(base64.b64decode(secret), struct.pack(">Q", int(time.time()) // 30), hashlib.sha256).digest()
    o = h[-1] & 15
    return str((struct.unpack(">I", h[o:o + 4])[0] & 0x7fffffff) % 10 ** 6).zfill(6)


class Net:
    """One network of the walk: its machine, its page, its people and their devices."""

    def __init__(self, work, port):
        self.work, self.port = os.path.abspath(work), int(port)
        self.at = os.path.join(self.work, "net.json")
        self.s = json.load(open(self.at)) if os.path.exists(self.at) else {"people": {}, "devices": {}}
        os.makedirs(os.path.join(self.work, "shots"), exist_ok=True)
        self.n = len(os.listdir(os.path.join(self.work, "shots")))
        plain = socket.create_connection

        def connect(address, *a, **kw):         # every name of the network is this machine's loopback port
            host, p = address[:2]
            if host.endswith(".home"):
                address = ("127.0.0.1", self.port + 3)
            return plain(address, *a, **kw)
        socket.create_connection = connect
        self.p = self.browser = None

    def keep(self):
        with open(self.at + ".new", "w") as fh:
            json.dump(self.s, fh)
        os.replace(self.at + ".new", self.at)

    def vm(self, command):
        """What a command says in the installed system's debug shell (starter-vm.sh build: the VM's second serial port)."""
        c = socket.socket(socket.AF_UNIX)
        c.connect(os.path.join(self.work, "debug.sock"))
        c.settimeout(1)

        def hear(seconds, until=b"\0"):
            got, end = b"", time.time() + seconds
            while time.time() < end and until not in got:
                with contextlib.suppress(socket.timeout):
                    got += c.recv(65536)
            return got
        mark = secrets.token_hex(4)
        c.sendall(b"\nstty -echo; PS1=; bind 'set enable-bracketed-paste off' 2>/dev/null\n")
        hear(2)                 # what the shell says before is not the command's output
        c.sendall(("echo B%s; %s; echo E%s\n" % (mark, command, mark)).encode())
        out = hear(330, ("E" + mark).encode()).decode(errors="replace")
        c.close()
        return re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", out.split("B" + mark)[-1].split("E" + mark)[0]).replace("\r", "").strip()

    # ---- the browser
    def start(self):
        from playwright.sync_api import sync_playwright
        self.p = sync_playwright().start()
        self.browser = self.p.chromium.launch(args=["--no-sandbox", "--host-resolver-rules=MAP kiwi.local:443 127.0.0.1:%d, MAP *.home:443 127.0.0.1:%d"
                                                    % (self.port + 2, self.port + 3)])

    def seat(self, who, phone=False):
        """The browser of somebody's computer (or phone), with its cookies from the step before."""
        if not self.browser:
            self.start()
        at = os.path.join(self.work, "seat-%s.json" % who)
        size = {"width": 390, "height": 780} if phone else {"width": 1180, "height": 860}
        ctx = self.browser.new_context(ignore_https_errors=True, viewport=size, storage_state=at if os.path.exists(at) else None)
        ctx.seat_file = at
        ctx.set_default_timeout(20000)
        return ctx

    def leave(self, ctx):
        ctx.storage_state(path=ctx.seat_file)
        ctx.close()

    def shot(self, pg, name, full=False):
        self.n += 1
        pg.screenshot(path=os.path.join(self.work, "shots", "%03d-%s.png" % (self.n, name)), full_page=full)


def text(pg):
    return pg.inner_text(BODY)


# ---- a network's first start
def first(n, *apps):
    """The first-run page as a person fills it in: no master yet, this machine alone, the preset VPN only and the apps given here."""
    for _ in range(60):
        code = re.findall(r"Setup code: ([0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4})", open(os.path.join(n.work, "serial-install.log"), errors="replace").read())
        if code:
            break
        time.sleep(2)
    n.s["password"] = secrets.token_urlsafe(12)
    ctx = n.seat("mira")
    pg = ctx.new_page()
    pg.goto(FIRST + "/")
    say(pg.url == FIRST + "/setup", "the first page is the first-run setup")
    pg.select_option("select[name=master_where]", "none")
    pg.select_option('select[name="nodes.0.preset"]', "minimal")
    pg.wait_for_timeout(500)
    for app in apps:
        box = pg.locator('input[name="nodes.0.apps"][value="%s"]' % app)
        for d in pg.locator("details:has(input[name='nodes.0.apps'][value='%s'])" % app).all():
            d.evaluate("d => d.open = true")
        box.check()
    ticked = pg.evaluate("""() => [...document.querySelectorAll('input[name="nodes.0.apps"]:checked')].map(e => e.value)""")
    print("     ticked:", ticked)
    pg.evaluate("document.querySelectorAll('form[action=\"/setup\"] details').forEach(d => d.open = true)")
    pg.fill('input[name="nodes.0.name"]', NODE)
    if "accounts" in apps:
        pg.fill("input[name=admin_account]", "mira")
    pg.locator("input[name=code]:visible").last.fill(code[-1])
    n.shot(pg, "setup-filled", True)
    pg.locator("input[name=password]:visible").last.fill(n.s["password"])
    pg.locator("input[name=again]:visible").last.fill(n.s["password"])
    pg.get_by_role("button", name="Start network").click()
    pg.wait_for_load_state("load", timeout=120000)
    key = re.search(r"AGE-SECRET-KEY-[A-Z0-9-]+", pg.content())
    if not say(bool(key), "a network is made, its recovery key is shown"):
        n.shot(pg, "setup-no", True)
        print(text(pg)[:1500])
    else:
        n.s["recovery"] = key.group(0)
        pg.evaluate("""() => document.querySelectorAll('*').forEach(e => { for (const c of e.childNodes) if (c.nodeType == 3) c.data = c.data.replace(/AGE-SECRET-KEY-[A-Z0-9-]+/g, 'AGE-SECRET-KEY-…'); })""")
        n.shot(pg, "recovery-key", True)
        print(text(pg)[:1500])
    n.keep()
    n.leave(ctx)


def takes(n):
    """Set up on the first machine's card; the page moves to its own name."""
    ctx = n.seat("mira")
    pg = ctx.new_page()
    pg.goto(FIRST + "/")
    asked = []
    pg.on("dialog", lambda d: (asked.append(d.message), d.accept()))
    n.shot(pg, "set-up", True)
    pg.get_by_role("button", name="Set up").first.click()
    pg.wait_for_timeout(1500)
    say(asked and "/jobs/" in pg.url, "Set up asks once: %s" % asked)
    end, last = time.time() + 1500, ""
    while time.time() < end:
        out = n.vm("systemctl is-active kiwi-self-apply.service; test -e /usr/local/bin/kiwi-starter-done && echo starter || echo node").split()
        if out != last:
            print("     %s %s" % (time.strftime("%H:%M:%S"), out), flush=True)
            last = out
        if out == ["inactive", "node"] or "failed" in out:
            break
        time.sleep(10)
    say(out == ["inactive", "node"], "the machine took its role")
    ctx.close()
    ctx = n.seat("mira")
    pg = ctx.new_page()
    for _ in range(30):
        with contextlib.suppress(Exception):
            if pg.goto(SITE + "/").status == 200:
                break
        time.sleep(4)
    say(pg.url.startswith(SITE + "/login") and pg.locator("input[name=password]:visible, a[href='/login/account']").count() > 0,
        "the control page opens at its new address (%s)" % pg.url)
    n.shot(pg, "login")
    print(text(pg)[:900])
    n.leave(ctx)


# ---- a person at the control page
def answered(pg, ms=1200):
    pg.wait_for_load_state("load")
    pg.wait_for_timeout(ms)


def asks(pg, path, method="GET", form=None):
    """What this browser's login gets without the page's script (which holds a request back while the page is locked): the status."""
    import http.client
    import ssl
    import urllib.parse
    c = http.client.HTTPSConnection("control.home", timeout=60, context=ssl._create_unverified_context())
    cookie = "; ".join("%s=%s" % (k["name"], k["value"]) for k in pg.context.cookies() if "control" in k["domain"])
    c.request(method, path, urllib.parse.urlencode(form) if form else None,
              dict({"Cookie": cookie}, **({"Content-Type": "application/x-www-form-urlencoded"} if form else {})))
    return c.getresponse().status


def presses(pg, what, asked=None, ms=60000):
    """A button that leads somewhere, its question on the page answered with yes; what the question said is kept in `asked`."""
    with pg.expect_navigation(timeout=ms):
        (pg.locator(what) if isinstance(what, str) else what).first.click()
        with contextlib.suppress(Exception):
            pg.locator("#adw-alert .verb:visible").wait_for(timeout=1500)
            if asked is not None:
                asked.append(" / ".join(x for x in pg.locator("#adw-alert").inner_text().split("\n") if x.strip()))
            pg.locator("#adw-alert .verb:visible").click()
    answered(pg, 600)


def said(pg, n=700):
    """What the page shows beside its sidebar, in one line."""
    t = text(pg)
    at = t.find("Secret store")
    return " / ".join(x.strip() for x in (t[at:] if at >= 0 else t).split("\n") if x.strip())[:int(n)]


def types(pg, field, value):
    pg.locator("input[name=%s]:visible" % field).last.fill(value)


def in_by_password(n, who="mira"):
    ctx = n.seat(who)
    pg = ctx.new_page()
    pg.goto(SITE + "/login")
    if not pg.locator("input[name=password]:visible").count():      # (with accounts it is folded under them)
        pg.click("summary:has-text('Network password')")
    types(pg, "password", n.s["password"])
    pg.keyboard.press("Enter")
    answered(pg)
    say(pg.url == SITE + "/", "logs in with the one password (%s)" % pg.url)
    return ctx, pg


def lock(n):
    """Lock now, a wrong password, the right one; Log out."""
    ctx, pg = in_by_password(n)
    pg.click("details.adw-me > summary")
    pg.click("text=Lock now")
    answered(pg)
    say("Logged in as admin" in text(pg) and "account" not in text(pg).lower(), "Lock now: the lock screen asks for the one password and names no account")
    say(asks(pg, "/api/status") == 423, "a locked login gets nothing")
    types(pg, "password", "not-this-one-12")
    pg.keyboard.press("Enter")
    answered(pg)
    say("Wrong password." in text(pg), "a wrong password is said")
    types(pg, "password", n.s["password"])
    pg.keyboard.press("Enter")
    answered(pg)
    say("Locked" not in pg.title() and pg.url == SITE + "/", "the right one opens it")
    pg.goto(SITE + "/")
    pg.click("details.adw-me > summary")
    pg.locator("details.adw-me button:has-text('Log out')").click()
    answered(pg)
    say("/login" in pg.url and asks(pg, "/api/status") in (401, 403), "Log out ends it")
    n.leave(ctx)


# ---- a person's devices, with the calls Kiwi and Kiwi Server make
def api(n, name=""):
    """The control node as that device sees it, logged in with its key when it has one."""
    from kiwiserver import controlsync
    if not os.path.exists(os.path.join(n.work, "ca.pem")):
        with open(os.path.join(n.work, "ca.pem"), "w") as fh:
            fh.write(controlsync.Api(SITE, verify=False).call("GET", "/api/ca")[1]["ca"])
    a = controlsync.Api(SITE, os.path.join(n.work, "ca.pem"))
    if name:
        a.login(name, n.s["devices"][name]["key"], os.path.join(n.work, "scratch"))
    return a


def invite(n, pg):
    pg.goto(SITE + "/controllers")
    pg.click("text=Add controller…")
    answered(pg)
    return re.search(r"https://[^\s<\"']+#join=[a-z0-9.]+", pg.content()).group(0)


def computer(n, name="laptop"):
    """A second computer of the same person: Add controller… on the page, Join as controller in Kiwi Server; it has the network's data."""
    from kiwiserver import controlsync
    ctx, pg = in_by_password(n)
    link = invite(n, pg)
    at = os.path.join(n.work, "pc-" + name)
    key = os.path.join(n.work, "key-" + name)
    got = controlsync.join(at, link, name, key_file=key)
    with open(key) as fh:
        n.s["devices"][got] = {"key": fh.read().strip(), "kind": "pc"}
    say(os.path.exists(os.path.join(at, "fleet.yaml")) or os.path.exists(os.path.join(at, "fleet.yaml.age")), "%s joined and holds the network (%s)" % (got, sorted(os.listdir(at))))
    status, me = api(n, got).call("GET", "/api/me")
    say(status == 200, "%s's own login: %s" % (got, me))
    pg.goto(SITE + "/controllers")
    say(got in text(pg), "it stands under Controllers")
    n.shot(pg, "controllers-with-" + got, True)
    n.leave(ctx)


def phone(n, name="pixel"):
    """A phone: the QR code's invite, taken as Kiwi takes it."""
    from kiwiserver import controlsync, store
    ctx, pg = in_by_password(n)
    link = invite(n, pg)
    a = api(n)
    about = a.call("GET", "/api/ca")[1]
    key, public = store.keygen(bool(about.get("pq")))
    status, got = a.call("POST", "/api/join", {"code": controlsync.parse_invite(link)[1], "name": name, "key": public, "client": "kiwi-app"})
    say(status == 200 and got.get("name") == name and not got.get("waits"), "%s joined by the code (%s)" % (name, got))
    n.s["devices"][name] = {"key": key, "kind": "phone"}
    a = api(n, name)
    for path in ("/api/me", "/api/status", "/api/controllers", "/api/controllers/accounts", "/api/emergency-logins"):
        status, out = a.call("GET", path)
        print("     GET %s %s %s" % (path, status, json.dumps(out)[:420]))
        say(status == 200, "Kiwi reads %s" % path)
    n.leave(ctx)


def store_closed(n, by="page"):
    """Close the secret store on the page; every way that opened it on 2.449.0 opens it: the page's login, Kiwi, Kiwi Server."""
    ctx, pg = in_by_password(n)
    pg.locator("form[action='/lock'] button").first.click()
    pg.wait_for_timeout(500)
    if pg.locator("#adw-alert .verb:visible").count():
        n.shot(pg, "close-asked")
        print("    ", pg.locator("#adw-alert").inner_text().replace("\n", " / "))
        pg.locator("#adw-alert .verb").click()
    answered(pg)
    n.shot(pg, "store-closed")
    print("     the page:", text(pg).replace("\n", " / ")[:300])
    say("/login" in pg.url or "Network password" in text(pg), "Close leads to the login page (%s)" % pg.url)
    a = api(n, "pixel") if "pixel" in n.s["devices"] else None
    if by == "page":
        types(pg, "password", n.s["password"])
        pg.keyboard.press("Enter")
        answered(pg)
        say("Secret store open" in text(pg), "the page's login opens the store")
    else:
        print("     /api/me:", a.call("GET", "/api/me"), "/api/status:", json.dumps(a.call("GET", "/api/status")[1])[:300])
        say(a.call("POST", "/api/store/open", {"password": "not-this-one-12"})[0] == 403, "Kiwi with a wrong password: 403")
        status, out = a.call("POST", "/api/store/open", {"password": n.s["password"]})
        say((status, out) == (200, {"open": True}), "Kiwi opens the store with the password (%s %s)" % (status, out))
    n.leave(ctx)


def forgotten(n):
    """Can't log in? with the recovery key: a new password, the old one is refused, the devices go on."""
    ctx = n.seat("elsewhere")
    pg = ctx.new_page()
    pg.goto(SITE + "/login")
    pg.click("text=Can't log in?")
    answered(pg)
    n.shot(pg, "forgot")
    pg.click("a[href='/recover']")
    answered(pg)
    n.shot(pg, "forgotten")
    print("    ", pg.url, text(pg).replace("\n", " / ")[:700])
    old, n.s["password"] = n.s["password"], secrets.token_urlsafe(12)
    types(pg, "recovery", n.s["recovery"])
    types(pg, "password", n.s["password"])
    types(pg, "again", n.s["password"])
    pg.keyboard.press("Enter")
    answered(pg, 3000)
    ok = say("The new password is set" in text(pg) and pg.url.startswith(SITE + "/?"), "the recovery key sets a new password and logs in (%s)" % pg.url)
    n.shot(pg, "forgotten-in")
    print("    ", text(pg)[-900:].replace("\n", " / "))
    if not ok:
        n.s["password"] = old
        return
    n.keep()
    other = n.browser.new_context(ignore_https_errors=True)
    pg = other.new_page()
    pg.goto(SITE + "/login")
    types(pg, "password", old)
    pg.keyboard.press("Enter")
    answered(pg)
    say("Wrong password" in text(pg), "the old password is refused")
    for name in n.s["devices"]:
        say(api(n, name).call("GET", "/api/status")[0] == 200, "%s goes on" % name)
    other.close()
    ctx.close()


def restart(n):
    """The control node starts anew."""
    n.vm("systemctl restart kn-control.service")
    ctx = n.seat("fresh")
    pg = ctx.new_page()
    for _ in range(40):
        with contextlib.suppress(Exception):
            if pg.goto(SITE + "/login").status == 200:
                break
        time.sleep(2)
    n.shot(pg, "after-restart")
    print("     the login page says:", text(pg).replace("\n", " / ")[:400])
    ctx.close()
    ctx, pg = in_by_password(n)
    say("Secret store open" in text(pg), "after the login the store is open")
    for name in n.s["devices"]:
        say(api(n, name).call("GET", "/api/status")[0] == 200, "%s goes on" % name)
    n.leave(ctx)


# ---- people with accounts
def credentials(n, name, second=True):
    """What a person does behind their reset link: a new password, and a second factor (Kanidm's own calls, as its page makes them)."""
    import ssl
    import urllib.request
    ctx = ssl._create_unverified_context()

    def ask(path, body):
        q = urllib.request.Request(IDM + "/v1/credential/" + path, json.dumps(body).encode(), {"Content-Type": "application/json"})
        with urllib.request.urlopen(q, context=ctx, timeout=60) as r:
            return json.load(r)
    who = n.s["people"][name]
    session = ask("_exchange_intent", re.search(r"token=([A-Za-z0-9-]+)", who.pop("reset")).group(1))[0]
    pw = base64.b32encode(os.urandom(15)).decode().lower()
    ask("_update", [{"password": pw}, session])
    who.pop("totp", None)
    if second:
        made = next(iter(ask("_update", ["totpgenerate", session])["mfaregstate"].values()))
        who["totp"] = base64.b64encode(bytes(made["secret"])).decode()
        ask("_update", [{"totpverify": [int(totp(who["totp"])), "drill"]}, session])
    ask("_commit", session)
    who["pw"] = pw
    n.keep()
    print("     %s has a password%s" % (name, " and a second factor" if second else " alone"))


LAST = {}


def gives(pg, who, name, until=""):
    """The accounts' page filled in as it asks, until it is ours again (or says `until`): what it asked."""
    steps = []
    for _ in range(8):
        try:
            pg.wait_for_load_state("load")
        except Exception:               # noqa: BLE001 -- the tab closed itself
            return steps + ["closed"]
        if not pg.url.startswith(IDM) or until and until in text(pg):
            return steps
        if pg.locator("#username:visible").count():
            steps.append("name")
            pg.fill("#username", name)
        elif pg.locator("#totp:visible").count():
            steps.append("totp")
            while LAST.get(name) == int(time.time()) // 30:         # (each code counts once)
                time.sleep(1)
            LAST[name] = int(time.time()) // 30
            pg.fill("#totp", totp(who["totp"]))
        elif pg.locator("#password:visible").count():
            steps.append("password")
            pg.fill("#password", who["pw"])
        else:
            steps.append(pg.inner_text(BODY)[:60].replace("\n", " "))
            button = pg.locator("form button[type=submit], form input[type=submit]")
            if not button.count():
                return steps
            button.first.click()
            pg.wait_for_timeout(1500)
            continue
        pg.keyboard.press("Enter")
        with contextlib.suppress(Exception):
            pg.wait_for_timeout(1500)
    return steps


def in_by_account(n, name, seat="", lands=True):
    """Log in with account at the control page, in the browser of `seat`."""
    ctx = n.seat(seat or name)
    pg = ctx.new_page()
    pg.goto(SITE + "/login")
    if "/login" in pg.url:
        pg.click("text=Log in with account")
        steps = gives(pg, n.s["people"][name], name)
        answered(pg)
        if lands:
            say(pg.url.startswith(SITE + "/") and "/login" not in pg.url, "%s logs in with the account (%s, %s)" % (name, steps, pg.url.split("?")[0]))
        else:
            print("     %s: %s at %s" % (name, steps, pg.url.split("?")[0]))
    return ctx, pg


def applied(n, pg, ms=900):
    """The page's bar (Applying) comes and goes: the machine took what was saved. How long it took."""
    begun, seen, clear = time.time(), False, 0
    while time.time() - begun < ms and clear < 3:
        with contextlib.suppress(Exception):        # (the control node may start anew meanwhile)
            bar = pg.evaluate("fetch('/api/applying').then(r => r.json())")["html"]
            seen, clear = seen or bool(bar), 0 if bar or not seen and time.time() - begun < 40 else clear + 1
        time.sleep(2)
    say(clear >= 3 and seen, "the machine applied it in %d s" % (time.time() - begun))


def app_later(n):
    """The Accounts app on a network that runs: Controllers, Add app…, its machine, Save and apply. The devices from before go on."""
    ctx, pg = in_by_password(n)
    pg.goto(SITE + "/controllers")
    say("Needs the Accounts app" in text(pg), "Controllers offers the Accounts app")
    pg.click("text=Add app…")
    answered(pg)
    presses(pg, pg.locator("details[data-menu=add-app] a").filter(has_text=NODE))
    box = pg.locator("input[name='f:node.modules'][value=accounts]")
    box.check()
    presses(pg, pg.get_by_role("button", name="Save and apply"))
    n.shot(pg, "accounts-app-applying")
    applied(n, pg)
    n.leave(ctx)
    for name in n.s["devices"]:
        say(api(n, name).call("GET", "/api/status")[0] == 200, "%s goes on" % name)


def in_some_way(n, by=""):
    """An admin at the page: with the account `by`, or with the one password while there is one."""
    return in_by_account(n, by) if by else in_by_password(n)


def person(n, name, role="", second="yes", by=""):
    """New account… for somebody, their password (and second factor) by the link, then their role on the control page: admin, operator, viewer."""
    ctx, pg = in_some_way(n, by)
    pg.goto(SITE + "/accounts/new")
    types(pg, "name", name)
    presses(pg, pg.get_by_role("button", name="Create account"))
    if "exists already" in text(pg):         # (made in a run before)
        pg.goto(SITE + "/accounts")
        pg.wait_for_timeout(1000)
        presses(pg, "a[href='/accounts/link/%s']" % name)
        presses(pg, pg.get_by_role("button", name="Make link"))
    link = re.search(r"https://id\.[^\s<\"']+reset[^\s<\"']*", pg.content())
    if not say(bool(link), "%s has an account and a reset link" % name):
        print("    ", said(pg))
        return n.leave(ctx)
    if "pw" not in n.s["people"].get(name, {}):         # (a run that was cut off did it)
        n.s["people"][name] = {"reset": link.group(0).replace("&amp;", "&")}
        credentials(n, name, second == "yes")
        n.keep()
    if role:
        q = []
        if role == "admin":
            pg.goto(SITE + "/controllers/admins")
            make = pg.locator("form:has(input[value='%s'])" % name).get_by_role("button", name="Make admin")
            if make.count():            # (else a run that was cut off did it)
                presses(pg, make, q)
        else:
            pg.goto(SITE + "/accounts")
            form = pg.locator("form[action='/accounts/role']:has(input[name=name][value='%s']):has([value='%s'])" % (name, role)).first
            with pg.expect_navigation(timeout=60000):
                form.evaluate("f => f.submit()")
            answered(pg, 600)
        print("     asked: %s; it says: %s" % (q, said(pg, 260)))
        pg.goto(SITE + "/accounts")
        say(role in text(pg).lower(), "%s is %s" % (name, role))
    n.leave(ctx)


def account_login(n, by=""):
    """Controllers, Account login, Turn on…"""
    ctx, pg = in_some_way(n, by)
    pg.goto(SITE + "/controllers")
    q = []
    if pg.locator("text=Turn on…").count():
        presses(pg, "text=Turn on…", q)
    say("Account login on" in text(pg), "account login is on (%s)" % q)
    n.shot(pg, "account-login-on")
    n.leave(ctx)


def whose(n, device, name):
    """Set person… of a device that joined before there were accounts."""
    ctx, pg = in_by_account(n, name)
    pg.goto(SITE + "/controllers/%s/person" % device)
    pg.select_option("form[action='/controllers/person'] select", label=name)
    presses(pg, pg.get_by_role("button", name="Save"))
    say("%s: %s's from now on." % (device, name) in text(pg), "%s is %s's" % (device, name))
    me = api(n, device).call("GET", "/api/me")[1]
    say((me["person"], me["role"]) == (name, "admin"), "and logs in as such (%s, %s)" % (me["person"], me["role"]))
    n.leave(ctx)


def second_factors(n, by):
    """Use accounts for admins: Second factor leads to Require 2FA; On, Save and apply."""
    ctx, pg = in_by_account(n, by)
    pg.goto(SITE + "/controllers/accounts")
    pg.locator("text=Require 2FA…").wait_for(timeout=30000)
    n.shot(pg, "use-accounts-missing", True)
    print("    ", said(pg, 900))
    pg.click("text=Require 2FA…")
    answered(pg)
    pg.select_option("select[name='f:node.accounts.second_factor']", "yes")
    n.shot(pg, "require-2fa")
    presses(pg, pg.get_by_role("button", name="Save and apply"))
    applied(n, pg)
    n.leave(ctx)


def use_accounts(n, by, device):
    """Use accounts for admins, to its end: the recovery key typed, the button, the job, then what is there."""
    api(n, device).call("GET", "/api/status")       # (an admin's device that logged in just now)
    ctx, pg = in_by_account(n, by)
    pg.goto(SITE + "/controllers/accounts")
    types(pg, "recovery", "AGE-SECRET-KEY-PQ-1NOTTHISONE")
    pg.click("text=Check key")
    pg.wait_for_timeout(2500)
    say("Check the recovery key" in text(pg), "a wrong recovery key is not taken")
    types(pg, "recovery", n.s["recovery"])
    pg.click("text=Check key")
    go = pg.locator("#admin-switch button")
    for _ in range(30):
        if go.is_enabled():
            break
        pg.wait_for_timeout(1000)
    n.shot(pg, "use-accounts-ready", True)
    print("    ", said(pg, 900))
    if not say(go.is_enabled(), "nothing is missing"):
        return n.leave(ctx)
    q = []
    presses(pg, go, q)
    print("     asked:", q, pg.url.split("?")[0])
    for _ in range(40):
        if "Under way" not in text(pg) and "Waiting" not in text(pg):
            break
        pg.wait_for_timeout(1500)
    n.shot(pg, "use-accounts-done", True)
    print("    ", said(pg, 600))
    say("Admins log in with accounts now" in text(pg), "Admins log in with accounts now")
    pg.goto(SITE + "/controllers")
    n.shot(pg, "controllers-with-accounts", True)
    print("    ", said(pg, 900))
    say("Network password" not in text(pg), "Controllers speaks of no network password")
    n.leave(ctx)


def close_store(n, pg):
    pg.goto(SITE + "/")
    with contextlib.suppress(Exception):
        with pg.expect_navigation(timeout=20000):
            pg.locator("form[action='/lock'] button").first.click()
            pg.locator("#adw-alert .verb:visible").wait_for(timeout=1200)
            pg.locator("#adw-alert .verb:visible").click()
    answered(pg)


def open_there(n, device):
    """An admin's own device opens the closed store with its key, as Kiwi's and Kiwi Server's *Open secret store*: (status, None) or an error."""
    a = api(n, device)
    store_id = a.call("GET", "/api/ca")[1]["store"]
    try:
        return a.open_store(n.s["devices"][device]["key"], store_id)
    except Exception as e:              # noqa: BLE001 -- a KiwiError's sentence is the answer
        return "%s: %s" % (type(e).__name__, e)


def no_password(n, device):
    """Admins log in with accounts: no way takes the network password of before any more, nor offers it."""
    import http.client
    import ssl
    import urllib.parse
    old = n.s["password"]
    ctx = n.seat("nobody")
    pg = ctx.new_page()
    for path in ("/login", "/login/help", "/recover", "/setup"):
        r = pg.goto(SITE + path)
        pg.wait_for_timeout(300)
        print("     GET %s %s: %s" % (path, r.status, text(pg).replace("\n", " / ")[:400]))
        say("etwork password" not in text(pg) and not (path != "/recover" and pg.locator("input[type=password]:visible").count()), "%s offers no password" % path)
        n.shot(pg, "no-password" + path.replace("/", "-"))
    pg.goto(SITE + "/login")

    def post(path, form):
        c = http.client.HTTPSConnection("control.home", timeout=60, context=ssl._create_unverified_context())
        c.request("POST", path, urllib.parse.urlencode(form), {"Content-Type": "application/x-www-form-urlencoded"})
        r = c.getresponse()
        return r.status, r.getheader("Set-Cookie") or "", r.read().decode(errors="replace")
    for path, form in (("/login", {"password": old}), ("/recover", {"recovery": n.s["recovery"], "password": old, "again": old})):
        status, cookie, _body = post(path, form)
        say("kiwi_session=" not in cookie or "Max-Age=0" in cookie, "POST %s with it: no login (%s)" % (path, status))
    a = api(n, device)
    for path, body in (("/api/store/open", {"password": old}), ("/api/control/password", {"password": old, "new": old, "again": old}),
                       ("/api/recover", {"recovery": n.s["recovery"], "password": old}), ("/api/controllers/password", {"emergency": False})):
        status, out = a.call("POST", path, body)
        say(status >= 400, "%s's POST %s: %s %s" % (device, path, status, json.dumps(out)[:160]))
    ctx.close()
    say(api(n, device).call("GET", "/api/status")[0] == 200, "%s goes on" % device)


def store_by_device(n, by, device):
    """An admin closes the store; the page then says who opens it; the admin's own device does, and the page goes on with a login."""
    ctx, pg = in_by_account(n, by)
    close_store(n, pg)
    n.shot(pg, "closed-with-accounts")
    print("     the page:", text(pg).replace("\n", " / ")[:500])
    say("The secret store is closed" in text(pg) and not pg.locator("input[name=password]:visible").count(), "the store is closed, and no password is asked")
    got = open_there(n, device)
    say(got is True, "%s opens it (%s)" % (device, got))
    for _ in range(20):
        if "The secret store is closed" not in text(pg):
            break
        pg.wait_for_timeout(1000)
    n.shot(pg, "went-on")
    say("The secret store is closed" not in text(pg), "the page goes on (%s: %s)" % (pg.url, said(pg, 120)))
    ctx.close()
    ctx, pg = in_by_account(n, by)
    say("Secret store open" in text(pg), "the page has it open")
    pg.goto(SITE + "/activity")
    print("     activity:", said(pg, 420))
    n.leave(ctx)


def by_recovery(n, by, close="yes"):
    """No admin's device at hand: Can't log in?, the recovery key, Who are you?; the others are told, and an admin confirms it later."""
    if close == "yes":
        ctx, pg = in_by_account(n, by)
        close_store(n, pg)
        n.leave(ctx)
    ctx = n.seat("emergency")
    pg = ctx.new_page()
    pg.goto(SITE + "/login")
    n.shot(pg, "login-closed" if close == "yes" else "login-with-accounts")
    pg.locator("a[href='/login/help'], a[href='/login/recovery']").first.click()
    answered(pg)
    n.shot(pg, "cant-log-in")
    print("    ", pg.url, text(pg).replace("\n", " / ")[:500])
    if not pg.url.endswith("/login/recovery"):
        pg.click("text=Recovery key")
        pg.wait_for_url(SITE + "/login/recovery")
        answered(pg)
    types(pg, "recovery", n.s["recovery"])
    n.shot(pg, "recovery-key-asked")
    pg.keyboard.press("Enter")
    answered(pg, 1500)
    n.shot(pg, "who-are-you")
    print("    ", pg.url, text(pg).replace("\n", " / ")[:400])
    say(by in text(pg) and "Who are you" in text(pg), "it asks who it is and names the admins")
    pg.locator("button:has-text('%s'), label:has-text('%s')" % (by, by)).first.click()
    answered(pg, 2500)
    if pg.locator("button:has-text('Continue'), button:has-text('Log in')").count() and "Who are you" in text(pg):
        pg.locator("button:has-text('Continue'), button:has-text('Log in')").first.click()
        answered(pg, 2500)
    n.shot(pg, "emergency-in", True)
    print("    ", pg.url, said(pg, 700))
    say("Secret store open" in text(pg), "the recovery key opened the store and logged in")
    for name in n.s["devices"]:
        out = api(n, name).call("GET", "/api/emergency-logins")
        print("     %s hears: %s" % (name, json.dumps(out)[:400]))
    n.leave(ctx)


def joins(n, name, device, second="yes", kind="phone"):
    """A new phone (or computer) joins by its person's login alone: the page /join/ID, the accounts' login, Add."""
    from kiwiserver import controlsync
    a = api(n)
    got = controlsync.join_login(a, device, client="kiwi-app" if kind == "phone" else "kiwi-server")
    say(controlsync.join_state(a, got["name"], got["id"])["state"] == "login", "%s asks and waits for a login" % device)
    ctx = n.browser and n.browser.new_context(ignore_https_errors=True, viewport={"width": 390, "height": 780}, device_scale_factor=2)
    if ctx is None:
        n.start()
        ctx = n.browser.new_context(ignore_https_errors=True, viewport={"width": 390, "height": 780}, device_scale_factor=2)
    ctx.set_default_timeout(20000)
    pg = ctx.new_page()
    pg.goto(got["page"])
    steps = gives(pg, n.s["people"][name], name)
    answered(pg)
    n.shot(pg, "join-" + device)
    print("     %s: %s / %s" % (steps, pg.url.split("?")[0], text(pg).replace("\n", " / ")[:300]))
    if pg.locator("button.primary:visible").count():
        pg.locator("button.primary:visible").first.click()
        answered(pg)
    said_ = controlsync.join_state(a, got["name"], got["id"])
    n.shot(pg, "joined-" + device)
    print("     state: %s; the page: %s" % ({k: said_[k] for k in ("state", "by", "reason", "yours")}, text(pg).replace("\n", " / ")[:300]))
    if said_["state"] == "in":
        n.s["devices"][got["name"]] = {"key": got["key"], "kind": kind, "person": name}
        n.keep()
        me = api(n, got["name"]).call("GET", "/api/me")[1]
        say(me["person"] == name, "%s is in, as %s's, %s" % (got["name"], name, me["role"]))
    say(said_["state"] == ("in" if second == "yes" else "yes"), "joined by the login alone" if second == "yes" else "a password alone waits for a yes")
    ctx.close()
    return got


def back(n, by):
    """The way back: Admins log in with accounts, Use a password…"""
    ctx, pg = in_by_account(n, by)
    pg.goto(SITE + "/controllers/accounts")
    answered(pg)
    n.shot(pg, "admins-with-accounts")
    print("    ", said(pg, 500))
    pg.click("text=Use a password…")
    answered(pg)
    n.shot(pg, "use-a-password")
    print("    ", said(pg, 500))
    n.s["password"] = secrets.token_urlsafe(12)
    n.keep()
    types(pg, "password", n.s["password"])
    types(pg, "again", n.s["password"])
    q = []
    presses(pg, pg.locator("form:has(input[name=again]) button").last, q)
    for _ in range(40):
        if "Under way" not in text(pg) and "Waiting" not in text(pg):
            break
        pg.wait_for_timeout(1500)
    n.shot(pg, "password-again")
    print("     asked %s; %s" % (q, said(pg, 500)))
    say("Admins can use a password now" in text(pg), "Admins can use a password now")
    n.leave(ctx)
    os.remove(ctx.seat_file)


def confirms(n, by, mine="yes"):
    """The named admin says on Overview that the emergency login was theirs (or not)."""
    ctx, pg = in_by_account(n, by)
    pg.goto(SITE + "/")
    answered(pg)
    n.shot(pg, "emergency-to-confirm")
    row = pg.locator("form[action*='emergency-login'] button, button:has-text('It was me'), button:has-text('Not me')")
    print("     Overview: %s; buttons %s" % (said(pg, 420), [b.inner_text() for b in row.all()]))
    q = []
    presses(pg, row.filter(has_text=re.compile("^(It was me|Confirm|Yes|That was me)")).first if mine == "yes" else row.filter(has_text=re.compile("ot me")).first, q)
    print("     asked %s; %s" % (q, said(pg, 300)))
    if mine == "yes":
        say("Not confirmed yet" not in text(pg), "nothing is left to confirm")
    else:
        say("Denied, the other admins" in text(pg), "it is denied")
        other = n.seat("emergency")
        page = other.new_page()
        page.goto(SITE + "/")
        answered(page)
        say(page.url.endswith("/login"), "that login ended (%s)" % text(page).replace("\n", " / ")[:60])
        other.close()
    n.leave(ctx)


def restarts(n, by, device):
    """The control node starts anew where admins log in with accounts: the store opens by itself, or an admin's device opens it."""
    n.vm("systemctl restart kn-control.service")
    ctx = n.seat("fresh")
    pg = ctx.new_page()
    for _ in range(40):
        with contextlib.suppress(Exception):
            if pg.goto(SITE + "/login").status == 200:
                break
        time.sleep(2)
    n.shot(pg, "after-restart")
    print("     the page:", text(pg).replace("\n", " / ")[:300])
    if "The secret store is closed" in text(pg):
        got = open_there(n, device)
        say(got is True, "%s opens it after the restart (%s)" % (device, got))
    else:
        say(True, "the store opened by itself")
    ctx.close()
    ctx, pg = in_by_account(n, by)
    say("Secret store open" in text(pg), "%s is in" % by)
    for name in n.s["devices"]:
        say(api(n, name).call("GET", "/api/status")[0] == 200, "%s goes on" % name)
    n.leave(ctx)


def after_back(n, by):
    """One password again: it logs in and opens the store; the account still logs in; every device goes on."""
    ctx, pg = in_by_password(n, "again")
    print("    ", said(pg, 200))
    pg.goto(SITE + "/controllers")
    print("    ", said(pg, 500))
    n.leave(ctx)
    ctx, pg = in_by_account(n, by)
    n.leave(ctx)
    for name in n.s["devices"]:
        a = api(n, name)
        say(a.call("GET", "/api/status")[0] == 200, "%s goes on (%s)" % (name, a.call("GET", "/api/me")[1]["role"]))


# ---- a company: several admins, an operator, a viewer, somebody without a role
def first_admin(n, name):
    """The admin account named in the first-run setup: Controllers lists it; its reset link makes the password."""
    ctx, pg = in_by_password(n)
    pg.goto(SITE + "/controllers")
    n.shot(pg, "first-admin", True)
    print("    ", said(pg, 420))
    say(name in text(pg), "Controllers lists %s, named in the setup" % name)
    link = re.search(r"https://id\.[^\s<\"']+reset[^\s<\"']*", pg.content())
    if say(bool(link), "a link to set the password"):
        n.s["people"][name] = {"reset": link.group(0).replace("&amp;", "&")}
        credentials(n, name)
    else:
        print("    ", pg.url, said(pg))
    n.leave(ctx)


def locks(n, name):
    """Lock now as a person with an account: Unlock with account in a tab of its own, what was typed is there again."""
    ctx, pg = in_by_account(n, name)
    pg.goto(SITE + "/machines/add?kind=home&way=bare")
    pg.fill("main input[name=name]", "quince")
    pg.click("details.adw-me > summary")
    pg.click("text=Lock now")
    pg.wait_for_timeout(1200)
    n.shot(pg, "locked-account")
    print("     the lock:", text(pg).replace("\n", " / ")[-200:])
    say("Logged in as %s" % name in text(pg) and not pg.locator("input[type=password]:visible").count(), "the lock names %s and asks for no password here" % name)
    say(asks(pg, "/api/status") == 423, "a locked login gets nothing")
    with ctx.expect_page() as opened:
        pg.click("text=Unlock with account")
    steps = gives(opened.value, n.s["people"][name], name)
    pg.wait_for_timeout(2500)
    say("name" not in steps, "the accounts ask %s again, by name (%s)" % (name, steps))
    say("Locked" not in pg.title() and pg.input_value("main input[name=name]") == "quince", "the page goes on with what was typed")
    n.leave(ctx)


def switches(n, one, other):
    """A computer that two people share: the first locks, Switch user, the other logs in and is nobody but themselves."""
    ctx, pg = in_by_account(n, one, seat="shared")
    pg.click("details.adw-me > summary")
    pg.click("text=Lock now")
    pg.wait_for_timeout(1200)
    pg.click("text=Switch user")
    answered(pg, 1500)
    n.shot(pg, "switched")
    say("/login" in pg.url and asks(pg, "/api/status") in (401, 403), "Switch user ends the login and shows the login page (%s)" % text(pg).replace("\n", " / ")[:160])
    if pg.locator("text=Log out there").count():       # (the accounts' name is of another domain than the page's: they keep their sign-in)
        with ctx.expect_page() as opened:
            pg.click("text=Log out there")
        answered(opened.value, 1500)
        n.shot(opened.value, "accounts-logged-out")
        opened.value.close()
    pg.click("text=Log in with account")
    steps = gives(pg, n.s["people"][other], other)
    answered(pg, 1500)
    me = pg.evaluate("fetch('/api/me').then(r => r.json())")
    say(steps[:1] == ["name"] and me.get("person") == other, "%s is asked for the name and is in as %s (%s)" % (other, me.get("person"), me.get("role")))
    n.leave(ctx)
    os.remove(ctx.seat_file)


def role(n, name, want, may=""):
    """What a person of a role sees and may do at the page; `may`: whether an update of a machine is taken."""
    ctx, pg = in_by_account(n, name, lands=want != "none")
    n.shot(pg, "as-" + name)
    if want == "none":
        say(asks(pg, "/api/status") in (401, 403), "%s, without a role, has no login (%s: %s)" % (name, pg.url.split("?")[0], text(pg).replace("\n", " / ")[:200]))
        ctx.close()
        return
    me = pg.evaluate("fetch('/api/me').then(r => r.json())")
    say(me["role"] == want, "%s is %s: %s" % (name, me["role"], me["may"]))
    print("    ", said(pg, 260))
    csrf = pg.locator("input[name=csrf]").first.get_attribute("value")
    for what, path, form in (("Update network", "/run", {"action": "check", "host": NODE}), ("Close", "/lock", {}), ("New account", "/accounts/create", {"name": "x-" + name}),
                             ("Add controller", "/controllers/invite", {}), ("Use a password", "/controllers/accounts", {"mode": "password", "password": "a" * 14, "again": "a" * 14})):
        status = asks(pg, path, "POST", dict(form, csrf=csrf))
        print("     %s: %s %s" % (name, what, status))
        if what != "Update network" or may != "yes":
            say(status in (401, 403) or status == 303 and path != "/accounts/create", "%s: %s is refused (%s)" % (name, what, status))
    say("Secret store open" in text(pg) and api_open(n), "and the store is still open")
    n.leave(ctx)


def api_open(n):
    """Whether the store is open: what the login page of somebody new says."""
    ctx = n.browser.new_context(ignore_https_errors=True)
    pg = ctx.new_page()
    pg.goto(SITE + "/login")
    closed = "is closed" in text(pg)
    ctx.close()
    return not closed


def shared_pc(n, name, pc="office-pc"):
    """A shared computer in Kiwi Server: a login of the page's kind for one person, no controller, no key to the store."""
    from kiwiserver import controlsync
    a = api(n)
    got = controlsync.join_login(a, pc, session=True)
    ctx = n.browser.new_context(ignore_https_errors=True, viewport={"width": 1180, "height": 860}) if n.browser else n.seat("shared-pc")
    ctx.set_default_timeout(20000)
    pg = ctx.new_page()
    pg.goto(got["page"])
    gives(pg, n.s["people"][name], name)
    answered(pg)
    n.shot(pg, "shared-pc")
    print("    ", text(pg).replace("\n", " / ")[:200])
    if pg.locator("button.primary:visible").count():
        pg.locator("button.primary:visible").first.click()
        answered(pg)
    now = controlsync.join_state(a, got["name"], got["id"], got["key"])
    say(now["state"] == "in" and bool(now.get("token")), "%s has %s's login" % (pc, name))
    say(pc not in [c["name"] for c in api(n, next(d for d, v in n.s["devices"].items() if v.get("person"))).call("GET", "/api/controllers")[1]["controllers"]],
        "and is no controller")
    ctx.close()


def account_button(n, by, name, what, last="", stays=""):
    """A button of somebody's row under Accounts (disable, enable, delete), with its question."""
    ctx, pg = in_by_account(n, by)
    pg.goto(SITE + "/accounts")
    pg.wait_for_timeout(1500)
    form = pg.locator("form[action='/accounts/%s']:has(input[name=name][value='%s'])" % (what, name)).first
    for d in pg.locator("details:has(form[action='/accounts/%s'] input[name=name][value='%s'])" % (what, name)).all():
        d.evaluate("d => d.open = true")
    q = []
    if not form.count():
        say(False, "no button %s for %s" % (what, name))
        return n.leave(ctx)
    presses(pg, form.locator("button"), q)
    n.shot(pg, "%s-%s" % (what, name))
    print("     asked: %s" % q)
    print("     says: %s" % said(pg, 330))
    if last:
        say(any(last in x for x in q) or last in text(pg), "the question says: %s" % last)
    n.leave(ctx)


def out(n, name, device=""):
    """Somebody whose account ended: no login, their open login and their device stopped."""
    at = os.path.join(n.work, "seat-%s.json" % name)
    ctx = n.seat(name)
    pg = ctx.new_page()
    if os.path.exists(at):
        pg.goto(SITE + "/")
        say("/login" in pg.url or "Log in" in text(pg)[:40], "%s's open login ended (%s)" % (name, text(pg).replace("\n", " / ")[:80]))
    pg.goto(SITE + "/login")
    if pg.locator("text=Log in with account").count():
        pg.click("text=Log in with account")
        steps = gives(pg, n.s["people"][name], name)
        n.shot(pg, "out-" + name)
        say(asks(pg, "/api/status") in (401, 403), "%s does not get in (%s, %s: %s)" % (name, steps, pg.url.split("?")[0], text(pg).replace("\n", " / ")[:120]))
    ctx.close()
    if device:
        try:
            status, got = api(n, device).call("GET", "/api/status")
        except Exception as e:          # noqa: BLE001 -- the refusal of its login is an answer
            status, got = 0, str(e)
        say(status != 200, "%s stopped (%s %s)" % (device, status, str(got)[:140]))
        try:
            print("     it opens the store:", api(n, device).call("GET", "/api/store/open")[0])
        except Exception as e:          # noqa: BLE001
            print("     it opens the store: no (%s)" % str(e)[:100])


def offboards(n, by, name):
    """Accounts, somebody's row, Offboard: every step of the page, in its order."""
    ctx, pg = in_by_account(n, by)
    pg.goto(SITE + "/accounts/offboard/" + name)
    pg.wait_for_timeout(2000)
    n.shot(pg, "offboard-" + name, True)
    print("    ", said(pg, 900))
    forms = pg.evaluate("() => [...document.querySelectorAll('main form, .adw-main form, form')].filter(f => (f.getAttribute('action')||'').includes('/offboard/')).map(f => f.getAttribute('action') + ' | ' + f.innerText.trim().replace(/\\n/g, ' '))")
    print("     buttons:", forms)
    q = []
    presses(pg, pg.locator("form[action='/accounts/offboard/%s'] button" % name).last, q)
    pg.wait_for_timeout(4000)
    n.shot(pg, "offboarded-" + name, True)
    print("     asked: %s; %s: %s" % (q, pg.url, said(pg, 900)))
    n.leave(ctx)


def last_admin(n, name):
    """What each button that would take the last admin asks first. Nothing is confirmed here."""
    ctx, pg = in_by_account(n, name)
    for where in ("/accounts/admins", "/accounts/role", "/accounts/disable", "/accounts/delete", "/accounts/offboard/" + name):
        pg.goto(SITE + (where if "offboard" in where else "/accounts"))
        pg.wait_for_timeout(1500)
        form = pg.locator("form[action='%s']" % where + ("" if "offboard" in where else ":has(input[value='%s'])" % name)).first
        form.evaluate("f => { for (let p = f; p; p = p.parentElement) if (p.tagName == 'DETAILS') p.open = true }")
        form.locator("button").last.click()
        pg.wait_for_timeout(900)
        q = pg.locator("#adw-alert").inner_text().replace("\n", " / ")
        say("only known way back in is the recovery key" in q, "%s asks: %s" % (where, q[:420]))
        n.shot(pg, "last-admin" + where.replace("/", "-"))
        pg.locator("#adw-alert button:has-text('Cancel')").first.click()
    n.leave(ctx)


def nobody_left(n, name):
    """The last admin disables their own account all the same: the recovery key is the way back, and it enables them again."""
    account_button(n, name, name, "disable", "only known way back in is the recovery key")
    hers = [d for d, v in n.s["devices"].items() if v.get("person") == name]
    say(all(api(n, d).call("GET", "/api/status")[0] == 403 for d in hers), "their devices stopped: %s" % ", ".join(hers))
    ctx = n.seat("nobody-left")
    pg = ctx.new_page()
    pg.goto(SITE + "/login/recovery")
    types(pg, "recovery", n.s["recovery"])
    pg.keyboard.press("Enter")
    answered(pg, 1500)
    say("Who are you" in text(pg) and not pg.locator("button:has-text('%s')" % name).count(), "it asks for a name and offers nobody who is disabled")
    pg.fill("#who", name)
    pg.click("button.primary")
    answered(pg, 2500)
    pg.goto(SITE + "/accounts")
    pg.wait_for_timeout(1500)
    presses(pg, "form[action='/accounts/enable']:has(input[value='%s']) button" % name)
    n.shot(pg, "enabled-again")
    say("The account %s is enabled." % name in text(pg), "the emergency login enables them")
    ctx.close()
    ctx, pg = in_by_account(n, name)
    n.leave(ctx)
    say(all(api(n, d).call("GET", "/api/status")[0] == 200 for d in hers), "their devices go on")


def directory(n, device, last):
    """A directory (SCIM) with this network's token: it makes a person, and takes nobody's last admin, by none of its three ways."""
    import http.client
    import ssl
    status, got = api(n, device).call("POST", "/api/scim/token", {})
    token = got.get("token") or ""
    if not say(status == 200 and token, "%s makes the directory's token (%s)" % (device, status)):
        return
    patch = "urn:ietf:params:scim:api:messages:2.0:PatchOp"

    def scim(method, path, body=None):
        c = http.client.HTTPSConnection("control.home", context=ssl._create_unverified_context(), timeout=120)
        c.request(method, "/scim/v2" + path, json.dumps(body) if body is not None else None,
                  {"Authorization": "Bearer " + token, "Content-Type": "application/scim+json"})
        r = c.getresponse()
        raw = r.read()
        return r.status, json.loads(raw) if raw[:1] == b"{" else raw.decode(errors="replace")[:200]
    status, made = scim("POST", "/Users", {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"], "userName": "dirk", "active": True,
                                           "displayName": "Dirk", "emails": [{"primary": True, "value": "dirk@example.org"}]})
    say(status == 201, "the directory makes dirk (%s)" % status)
    status, found = scim("GET", "/Groups?filter=displayName%20eq%20%22admins%22")
    group = ((found.get("Resources") if isinstance(found, dict) else None) or [{}])[0]
    print("     the group admins:", status, json.dumps(group)[:260])
    ways = [("disable", "PATCH", "/Users/" + last, {"schemas": [patch], "Operations": [{"op": "replace", "path": "active", "value": False}]}),
            ("delete", "DELETE", "/Users/" + last, None)]
    if group.get("id"):
        ways.append(("take from admins", "PATCH", "/Groups/" + group["id"], {"schemas": [patch], "Operations": [
            {"op": "remove", "path": 'members[value eq "%s"]' % last}]}))
        ways.append(("empty admins", "PUT", "/Groups/" + group["id"], {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
                                                                       "displayName": "admins", "members": []}))
    for what, method, path, body in ways:
        status, got = scim(method, path, body)
        say(status >= 400, "the directory cannot %s %s: %s %s" % (what, last, status, json.dumps(got)[:240]))
    status, _got = scim("DELETE", "/Users/dirk")
    say(status in (200, 204), "it takes dirk away again (%s)" % status)
    ctx, pg = in_by_account(n, last)
    say(pg.evaluate("fetch('/api/me').then(r => r.json())")["role"] == "admin", "%s is still an admin" % last)
    n.leave(ctx)


def wrong_first(n, name, device="desk"):
    """A device's join where the password is wrong the first time: Kanidm forgets where the login came from (Return to Login ends at its
    list of apps); its entry for the control page leads to our login page, and that goes on with the device."""
    from kiwiserver import controlsync
    a, who = api(n), n.s["people"][name]
    got = controlsync.join_login(a, device, client="kiwi-server")
    ctx = n.seat("wrong-first")
    pg = ctx.new_page()
    pg.goto(got["page"])
    pg.locator("#username:visible").wait_for()
    steps = gives(pg, dict(who, pw="wrong-" + who["pw"]), name, until="Login Failed")
    say("Login Failed" in text(pg), "a wrong password at the accounts (%s)" % steps)
    n.shot(pg, "wrong-password")
    pg.locator("a:has-text('Return to Login'), button:has-text('Return to Login')").first.click()
    pg.wait_for_timeout(1500)
    steps = gives(pg, who, name, until="Applications")
    say(pg.url.startswith(IDM + "/ui/apps"), "then the right one: Kanidm shows its list of apps and nothing goes on (%s)" % steps)
    with ctx.expect_page() as opened:       # (a tab of its own)
        pg.locator("a[href*='control.home']").first.click()
    pg = opened.value
    answered(pg)
    n.shot(pg, "goes-on")
    print("    ", pg.url, text(pg).replace("\n", " / ")[:300])
    say("The login for %s did not finish." % got["name"] in text(pg), "the control page offers to go on with %s" % got["name"])
    pg.click("text=Continue")
    print("    ", gives(pg, who, name))
    answered(pg)
    pg.locator("button.primary:visible").first.click()
    answered(pg)
    now = controlsync.join_state(a, got["name"], got["id"])
    say(now["state"] == "in", "%s is in (%s)" % (got["name"], now["state"]))
    if now["state"] == "in":
        n.s["devices"][got["name"]] = {"key": got["key"], "kind": "pc", "person": name}
        api(n, got["name"])
    ctx.close()
    os.path.exists(ctx.seat_file) and os.remove(ctx.seat_file)


def short(kind, e, tb):
    """An error in one line, without what a page or a request held."""
    import traceback
    ours = [x for x in traceback.extract_tb(tb) if "site-packages" not in x.filename][-3:]
    print("ERROR %s %s" % (kind.__name__, str(e).split("Call log")[0][:500]), [(x.lineno, x.line) for x in ours], flush=True)


def relay(at, to):
    """Every connection to `at` goes on to `to`: a path is a Unix socket, a number a port of this loopback."""
    def ends(where):
        return (socket.AF_UNIX, where) if isinstance(where, str) else (socket.AF_INET, ("127.0.0.1", where))

    def pump(a, b):
        with contextlib.suppress(OSError):
            while data := a.recv(65536):
                b.sendall(data)
        for s, how in ((b, socket.SHUT_WR), (a, socket.SHUT_RD)):
            with contextlib.suppress(OSError):
                s.shutdown(how)

    def serve():
        while True:
            a = door.accept()[0]
            b = socket.socket(ends(to)[0])
            try:
                b.connect(ends(to)[1])
            except OSError:
                a.close()
                continue
            for pair in ((a, b), (b, a)):
                threading.Thread(target=pump, args=pair, daemon=True).start()
    door = socket.socket(ends(at)[0])
    door.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if isinstance(at, str) and os.path.exists(at):
        os.remove(at)
    door.bind(ends(at)[1])
    door.listen(64)
    threading.Thread(target=serve, daemon=True).start()


def work():
    """The walk runs in a network namespace that holds the VM's two pages and nothing else: whenever another VM or container of this host
    starts or ends, its interfaces change, and Chromium gives up what it is loading (NETWORK_CHANGED)."""
    sys.excepthook = short
    pages = [(int(sys.argv[2]) + k, os.path.join(os.path.abspath(sys.argv[1]), "page-%d.sock" % k)) for k in (2, 3)]
    if "KIWI_WALK_INSIDE" not in os.environ:
        for port, path in pages:
            relay(path, port)
        sys.exit(subprocess.run(["unshare", "-rn", sys.executable, os.path.abspath(__file__)] + sys.argv[1:], env=dict(os.environ, KIWI_WALK_INSIDE="1")).returncode)
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    for port, path in pages:
        relay(port, path)
    n = Net(sys.argv[1], sys.argv[2])
    for step in sys.argv[3:]:
        name, _, more = step.partition(":")
        print("--- %s %s" % (time.strftime("%H:%M:%S"), step), flush=True)
        globals()[name](n, *[x for x in more.split(",") if x])
        n.keep()
    if n.browser:
        n.browser.close()
        n.p.stop()
    print("three-networks: %s" % ("FAILED: %d" % len(bad) if bad else "all passed"))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    work()
