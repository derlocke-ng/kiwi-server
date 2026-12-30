"""The three parts of page-lock-kanidm.sh, each in a container of its own: people (their passwords and TOTP), serve (the control page), walk
(the browser)."""
import asyncio
import base64
import hashlib
import hmac
import json
import os
import re
import ssl
import struct
import sys
import time
import urllib.request

LAB, IDM, SITES = "/lab/", "https://id.lab.test:18443", ("https://control.lab.test:8443", "https://control.other.test:8443")


def totp(secret):
    h = hmac.new(base64.b64decode(secret), struct.pack(">Q", int(time.time()) // 30), hashlib.sha256).digest()
    o = h[-1] & 15
    return str((struct.unpack(">I", h[o:o + 4])[0] & 0x7fffffff) % 10 ** 6).zfill(6)


def credentials(link, password=False, second=False):
    """What the page behind a reset link saves: a password, a TOTP or both."""
    ctx, out = ssl.create_default_context(cafile=LAB + "ca.pem"), {}

    def api(path, body):
        q = urllib.request.Request(IDM + "/v1/credential/" + path, json.dumps(body).encode(), {"Content-Type": "application/json"})
        with urllib.request.urlopen(q, context=ctx) as r:
            return json.load(r)
    session = api("_exchange_intent", link)[0]
    if password:
        out["pw"] = base64.b32encode(os.urandom(15)).decode().lower()
        api("_update", [{"password": out["pw"]}, session])
    if second:
        made = next(iter(api("_update", ["totpgenerate", session])["mfaregstate"].values()))
        out["totp"] = base64.b64encode(bytes(made["secret"])).decode()
        api("_update", [{"totpverify": [int(totp(out["totp"])), "drill"]}, session])
    api("_commit", session)
    return out


def ask(what, name):
    """The shell script beside us asks the accounts as an admin: `status` NAME (its credentials), `reset` NAME (a link's token),
    `rule` (from now on nobody saves a password alone)."""
    path = LAB + "ask/%s.%s.%d" % (what, name, time.time_ns())
    with open(path, "w"):
        pass
    for _ in range(150):
        if os.path.exists(path + ".said"):
            with open(path + ".said") as fh:
                return fh.read()
        time.sleep(0.2)
    raise OSError("the accounts did not answer")


def people():
    out = {}
    for n in ("mira", "omar", "ava"):               # (ava's account is older than the rule: a password, nothing else)
        with open(LAB + n + ".reset") as fh:
            out[n] = credentials(fh.read().strip(), password=True, second=n != "ava")
    with open(LAB + "people.json", "w") as fh:
        json.dump(out, fh)


def serve():
    os.environ["KIWI_UI"] = "shared"
    import test_page_lock as t
    t.WebBase.PORT = 8751
    case = t.LoginPageTest("test_the_network_password_is_there_while_it_would_be_taken")
    case.setUp()
    c = case.c
    c.clock = time.time
    with open(LAB + "client.json") as fh:
        client = json.load(fh)
    c.admin_client, c.play_ca = (lambda: client), (lambda: LAB + "ca.pem")
    c.lock_after = lambda: float(open(LAB + "minutes").read()) if os.path.exists(LAB + "minutes") else 5

    rule = lambda: os.path.exists(LAB + "factor")           # noqa: E731

    def accounts(what, name="", *_more, **_how):        # as modules/accounts/accounts.sh answers `login` (tried against the same Kanidm on its own)
        if what != "login":
            raise t.util.KiwiError("the drill's accounts answer `login` alone")
        return {"name": name, "required": rule(), "second_factor": "totp" in ask("status", name).lower(), "credential": "password"}
    c.has_accounts, c.accounts, policy = rule, accounts, c.factor_policy        # (without the rule the page has no accounts to ask, as before)
    c.factor_policy = lambda: (("fig", rule()),) + policy()[1:]
    asked = ["lab"]
    c.admin_back = lambda: "https://control.%s.test:8443/login/back" % asked[0]

    async def pipe(reader, writer, first=b""):          # TLS before the page, as nginx has it; which name was asked is the way back
        writer.write(first)
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
        writer.close()

    async def door(reader, writer):
        first = await reader.read(65536)
        name = re.search(rb"(?i)\r\nhost: control\.(lab|other)\.test", first)
        if name:
            asked[0] = name.group(1).decode()
        r, w = await asyncio.open_connection("127.0.0.1", 8751)
        await asyncio.gather(pipe(reader, w, first), pipe(r, writer), return_exceptions=True)

    async def main():
        ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        ctx.load_cert_chain(LAB + "page.crt", LAB + "page.key")
        async with await asyncio.start_server(door, "127.0.0.1", 8443, ssl=ctx) as s:
            await s.serve_forever()
    asyncio.run(main())


def second_factor(browser, who, gives, say):
    """The network requires a second factor since today, and ava has a password alone."""
    site = SITES[0]
    print("--- second factor")
    ctx = browser.new_context(ignore_https_errors=True, viewport={"width": 900, "height": 640})
    pg = ctx.new_page()
    me = lambda: pg.evaluate("fetch('/api/me').then(async r=>[r.status, await r.text()])")          # noqa: E731
    pg.goto(site + "/login")
    pg.click("text=Log in with account")
    gives(pg, "ava")
    say(pg.url == site + "/" and me()[0] == 200, "without the rule ava logs in with a password alone (%s)" % pg.url)
    ask("rule", "all")
    with open(LAB + "factor", "w"):
        pass
    pg.goto(site + "/machines")
    say(pg.url == site + "/second-factor", "the rule reaches the login that is open (%s)" % pg.url)
    pg.screenshot(path=LAB + "shots/second-factor.png")
    status, body = me()
    say(status == 403 and "second-factor-required" in body, "programs get the refusal by its name (%d)" % status)
    pg.click("text=Done")
    pg.wait_for_load_state("load")
    say("still needs a second factor" in pg.inner_text("body"), "Done without one says so")
    pg.screenshot(path=LAB + "shots/second-factor-still.png")
    pg.click("text=Log out")
    pg.wait_for_load_state("load")
    say("Log in with account" in pg.inner_text("body"), "Log out works there")
    pg.goto(site + "/login")
    pg.click("text=Log in with account")
    steps = gives(pg, "ava")
    say(pg.url == site + "/second-factor" and "totp" not in steps, "a new login lands there too (%s, %s)" % (steps, pg.url))
    who["ava"].update(credentials(ask("reset", "ava").strip(), second=True))
    pg.click("text=Done")
    pg.wait_for_load_state("load")
    say(pg.url.split("?")[0] == site + "/" and me()[0] == 200, "with a second factor Done opens the page (%s)" % pg.url)
    pg.screenshot(path=LAB + "shots/second-factor-done.png")
    ctx.close()
    ctx = browser.new_context(ignore_https_errors=True, viewport={"width": 900, "height": 640})
    pg = ctx.new_page()
    pg.goto(site + "/login")
    pg.click("text=Log in with account")
    steps = gives(pg, "ava")
    say("totp" in steps and pg.url == site + "/", "the next login asks for it and is in (%s)" % steps)
    ctx.close()
    os.remove(LAB + "factor")


def walk():
    from playwright.sync_api import sync_playwright
    who, bad, last = json.load(open(LAB + "people.json")), [], {}

    def say(ok, what):
        print("PASS " if ok else "FAIL ", what, flush=True)
        bad.extend([] if ok else [what])

    def gives(pg, name):
        """The accounts' page filled in as it asks: the name if it asks for one, the TOTP (each code counts once), the password."""
        steps = []
        for _ in range(6):
            pg.wait_for_load_state("load")
            if "id.lab.test" not in pg.url:
                return steps
            if pg.locator("#username:visible").count():
                steps.append("name")
                pg.fill("#username", name)
            elif pg.locator("#totp:visible").count():
                steps.append("totp")
                while last.get(name) == int(time.time()) // 30:
                    time.sleep(1)
                last[name] = int(time.time()) // 30
                pg.fill("#totp", totp(who[name]["totp"]))
            elif pg.locator("#password:visible").count():
                steps.append("password")
                pg.fill("#password", who[name]["pw"])
            else:                               # (what the page may know, asked once)
                steps.append("consent")
                try:
                    pg.locator("button[type=submit], input[type=submit]").first.click()
                except Exception:               # noqa: BLE001
                    return steps + [pg.inner_text("body")[:200]]
                pg.wait_for_timeout(1500)
                continue
            pg.keyboard.press("Enter")
            try:
                pg.wait_for_timeout(1500)
            except Exception:                   # noqa: BLE001 -- the tab closed itself
                return steps + ["closed"]
        return steps

    with sync_playwright() as p:
        browser = p.chromium.launch()
        print("Chromium", browser.version)
        for site in SITES:
            other = "other" in site
            ctx = browser.new_context(ignore_https_errors=True, viewport={"width": 900, "height": 640})
            pg = ctx.new_page()
            text = lambda q=None: (q or pg).inner_text("body")                                       # noqa: E731
            print("---", site)
            pg.goto(site + "/login")
            pg.screenshot(path=LAB + "shots/login.png")
            pg.click("text=Log in with account")
            steps = gives(pg, "mira")
            say(pg.url == site + "/" and "Log in" not in pg.title(), "logs in with the account and lands on the page (%s, %s)" % (steps, pg.url))
            pg.goto(site + "/machines/add?kind=home&way=bare")
            pg.fill("main input[name=name]", "quince")
            second = ctx.new_page()
            second.goto(site + "/controllers")
            pg.evaluate("document.querySelector('form[action=\"/lock-page\"]').requestSubmit()")
            pg.wait_for_timeout(1000)
            say("Logged in as mira" in text() and "Unsaved input is kept" in text() and "quince" not in pg.content(), "Lock now covers the page")
            say("Logged in as mira" in text(second), "and the second tab")
            pg.screenshot(path=LAB + "shots/locked-account.png")
            fresh = ctx.new_page()
            r = fresh.goto(site + "/controllers")
            say(r.status == 423 and "Recovery" not in text(fresh), "a new tab gets the lock screen (%d)" % r.status)
            # still signed in at the accounts: with prompt=login taken out of the address they let the browser through, the page does not
            with ctx.expect_event("request", lambda q: "/ui/oauth2?" in q.url) as asked:
                fresh.goto(site + "/login/account")
            url = asked.value.url
            say("prompt=login" in url and "Reauthenticating as mira" in text(fresh), "the accounts ask mira again")
            fresh.goto(url.replace("&prompt=login", ""))
            fresh.wait_for_load_state("load")
            say("did not ask for your password" in text(fresh), "without prompt=login: refused")
            say(fresh.goto(site + "/controllers").status == 423, "and still locked")
            fresh.close()
            with ctx.expect_page() as opened:
                pg.click("text=Unlock with account")
            tab = opened.value
            steps = gives(tab, "mira")
            pg.wait_for_timeout(2000)
            say(steps[:2] == ["totp", "password"], "Unlock with account asks for TOTP and password, no name (%s)" % steps)
            say(tab.is_closed(), "its tab closed itself" + ("" if tab.is_closed() else ": it says %r" % text(tab)))
            say("Locked" not in pg.title() and pg.input_value("main input[name=name]") == "quince", "the page goes on, with what was typed")
            say("Locked" not in second.title(), "and the second tab")
            # Switch user
            pg.evaluate("document.querySelector('form[action=\"/lock-page\"]').requestSubmit()")
            pg.wait_for_timeout(1000)
            pg.click("text=Switch user")
            pg.wait_for_load_state("load")
            pg.wait_for_timeout(1500)
            pg.screenshot(path=LAB + "shots/switched-%s.png" % ("other" if other else "same"))
            say(pg.url.startswith(site + "/login") and "Log in with account" in text(), "Switch user shows the login page")
            say(second.url.startswith(site + "/login"), "in the second tab too (%s)" % second.url)
            pg.go_back()
            pg.wait_for_load_state("load")
            pg.wait_for_timeout(1000)
            say("quince" not in pg.content() and "Log in" in text(), "Back shows nothing of mira's page")
            pg.goto(site + "/login?out=1") if other else pg.goto(site + "/login")
            if other:
                say("Asked for another account?" in text(), "another site: the accounts keep the sign-in, the page has the link")
                with ctx.expect_page() as opened:
                    pg.click("text=Log out there")
                opened.value.wait_for_load_state("load")
                opened.value.close()
            pg.click("text=Log in with account")
            steps = gives(pg, "omar")
            say(steps[:1] == ["name"], "omar is asked for his own name (%s)" % steps)
            pg.goto(site + "/")
            say(pg.evaluate("fetch('/api/me').then(r=>r.json()).then(j=>JSON.stringify(j))").find("omar") >= 0, "and is in as himself")
            if not other:                       # the lock by time, with nobody at the page
                with open(LAB + "minutes", "w") as fh:
                    fh.write("0.25")
                pg.goto(site + "/controllers")
                pg.wait_for_timeout(18000)
                say("Logged in as omar" in text(), "after its time the page covers itself")
                os.remove(LAB + "minutes")
            ctx.close()
        second_factor(browser, who, gives, say)
        browser.close()
    print("page-lock-kanidm: %s" % ("FAILED: %d" % len(bad) if bad else "all passed"))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    {"people": people, "serve": serve, "walk": walk}[sys.argv[1]]()
