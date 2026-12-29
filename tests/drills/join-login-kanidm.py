"""The parts of join-login-kanidm.sh, each in a container of its own: people (their passwords and TOTP), serve (the control page), device (what
Kiwi or Kiwi Server does, with controlsync's own calls), walk (the browser)."""
import asyncio
import importlib.util
import json
import os
import secrets
import ssl
import sys
import time

spec = importlib.util.spec_from_file_location("lock_drill", os.path.join(os.path.dirname(os.path.abspath(__file__)), "page-lock-kanidm.py"))
lock = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lock)
LAB, SITE = "/lab/", "https://control.lab.test:8443"


def ask(*words, fails=False):
    """Something done on the machine the drill runs on (the loop in join-login-kanidm.sh)."""
    at = LAB + "q/" + secrets.token_hex(6)
    with open(at + ".new", "w") as fh:
        fh.write(" ".join(words) + "\n")
    os.rename(at + ".new", at + ".ask")
    for _ in range(600):
        if os.path.exists(at + ".out"):
            with open(at + ".rc") as fh:
                rc = int(fh.read())
            with open(at + ".out") as fh:
                out = fh.read()
            if rc and not fails:
                raise RuntimeError("%s: %d" % (words[0], rc))
            return out
        time.sleep(0.1)
    raise RuntimeError("%s: no answer" % words[0])


def people(*names):
    """A password for each reset link; TOTP too where the first run gives it. A new password alone keeps nothing of the old one."""
    import base64
    import urllib.request
    ctx = ssl.create_default_context(cafile=LAB + "ca.pem")

    def api(path, body):
        q = urllib.request.Request(lock.IDM + "/v1/credential/" + path, json.dumps(body).encode(), {"Content-Type": "application/json"})
        with urllib.request.urlopen(q, context=ctx) as r:
            return json.load(r)
    out = json.load(open(LAB + "people.json")) if names else {}
    for n in names or ("mira", "omar", "kim"):
        with open(LAB + n + ".reset") as fh:
            session = api("_exchange_intent", fh.read().strip())[0]
        pw = base64.b32encode(os.urandom(15)).decode().lower()
        api("_update", [{"password": pw}, session])
        out[n] = {"pw": pw}
        if n == "omar":                 # (mira has her password alone until the second half)
            made = next(iter(api("_update", ["totpgenerate", session])["mfaregstate"].values()))
            out[n]["totp"] = base64.b64encode(bytes(made["secret"])).decode()
            api("_update", [{"totpverify": [int(lock.totp(out[n]["totp"])), "drill"]}, session])
        api("_commit", session)
    with open(LAB + "people.json", "w") as fh:
        json.dump(out, fh)


def serve():
    os.environ["KIWI_UI"] = "shared"
    import test_join_login as t
    from kiwiserver import util
    t.Joins.PORT = 8751

    class Lab(t.Joins):
        def runTest(self):
            pass

        def accounts(self):
            with open(LAB + "oauth.pw") as fh:
                got = json.loads(fh.read().strip().splitlines()[-1])
            client = {"client": got["client"], "secret": got["secret"], "issuer": lock.IDM + "/oauth2/openid/" + got["client"]}
            self.c.admin_client, self.c.play_ca = (lambda: client), (lambda: LAB + "ca.pem")
            self.c.admin_back = lambda: SITE + "/login/back"

        def asked_accounts(self, *argv, user="admin"):
            try:
                return json.loads(ask("accounts", *argv))
            except (RuntimeError, ValueError) as e:
                raise util.KiwiError(str(e))
    case = Lab()
    case.setUp()
    case.c.clock = time.time
    case.network()
    case.c.accounts = case.asked_accounts
    with open(LAB + "page.crt") as fh:
        pem = fh.read()
    case.c.ca_pem = lambda: pem
    with open(LAB + "laptop.pw", "w") as fh:
        fh.write(case.keys["laptop"])
    with open(LAB + "omar.pw", "w") as fh:
        fh.write(case.c.login_person("omar", groups=["admins"]))

    async def pipe(reader, writer):
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
        writer.close()

    async def door(reader, writer):         # TLS before the page, as nginx has it
        r, w = await asyncio.open_connection("127.0.0.1", 8751)
        await asyncio.gather(pipe(reader, w), pipe(r, writer), return_exceptions=True)

    async def main():
        ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        ctx.load_cert_chain(LAB + "page.crt", LAB + "page.key")
        async with await asyncio.start_server(door, "127.0.0.1", 8443, ssl=ctx) as s:
            await s.serve_forever()
    asyncio.run(main())


def device(what, name, *more):
    """One call of a device, as Kiwi Server makes it. Its key stays in the lab's folder; nothing of it is printed."""
    from kiwiserver import controlsync, store
    api, kept = controlsync.Api(SITE, LAB + "page.crt"), LAB + "device-%s.pw" % name
    if what == "laptop":                    # the device of hers that is in: its yes, or Not me
        with open(LAB + "laptop.pw") as fh:
            key = fh.read()
        api.login("laptop", key, LAB + "scratch")
        status, got = api.call("GET", "/api/controllers/waiting") if name == "list" else \
            api.call("POST", "/api/controllers/waiting/" + name, {"allow": more[0] == "allow"}) if more[0] != "not-me" else \
            api.call("POST", "/api/controllers/joined/" + name, {"mine": False})
        print(json.dumps([status, got]))
        return
    if what == "asks":
        session = "session" in more
        got = controlsync.join_login(api, name, session=session, client="kiwi-server" if session else "kiwi-app")
        with open(kept, "w") as fh:
            json.dump(got, fh)
        print(json.dumps({k: got[k] for k in ("name", "id", "page", "fingerprint")}))
        return
    with open(kept) as fh:
        got = json.load(fh)
    said = controlsync.join_state(api, got["name"], got["id"], got["key"])
    if said["state"] == "in" and "token" not in said:
        api.login(got["name"], got["key"], LAB + "scratch")
        said["me"] = api.call("GET", "/api/me")[1]
    elif "token" in said:
        with open(kept + ".session", "w") as fh:
            fh.write(said.pop("token"))
        said["session"] = True
    assert store.public_of(got["key"])
    print(json.dumps(said))


def walk():
    from playwright.sync_api import sync_playwright
    bad, last = [], {}

    def say(ok, what):
        print("PASS " if ok else "FAIL ", what, flush=True)
        bad.extend([] if ok else [what])

    def call(*words):
        return json.loads(ask("device", *words))

    def gives(pg, name):
        """The accounts' page filled in as it asks."""
        who, steps = json.load(open(LAB + "people.json"))[name], []
        for _ in range(7):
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
                pg.fill("#totp", lock.totp(who["totp"]))
            elif pg.locator("#password:visible").count():
                steps.append("password")
                pg.fill("#password", who["pw"])
            else:
                steps.append(pg.inner_text("body")[:160].replace("\n", " "))
                button = pg.locator("form button[type=submit], form input[type=submit]")
                if not button.count():
                    return steps
                button.first.click()
                pg.wait_for_timeout(1500)
                continue
            pg.keyboard.press("Enter")
            pg.wait_for_timeout(1500)
        return steps

    with sync_playwright() as p:
        browser = p.chromium.launch()
        print("Chromium", browser.version)
        shot = lambda pg, name: pg.screenshot(path=LAB + "shots/%s.png" % name)                      # noqa: E731
        text = lambda pg: pg.inner_text("body")                                                      # noqa: E731

        def phone(name, person, *more):
            """Asks, opens its page and logs in there: (its context, page, request, what the accounts asked)."""
            got = call("asks", name, *more)
            ctx = browser.new_context(ignore_https_errors=True, viewport={"width": 390, "height": 780}, device_scale_factor=2)
            pg = ctx.new_page()
            pg.goto(got["page"])
            say("id.lab.test" in pg.url and "prompt=login" in pg.url or pg.locator("#username:visible").count() == 1, "%s: the page leads to the accounts" % name)
            return ctx, pg, got, gives(pg, person)

        print("--- a password only")
        ctx, pg, got, steps = phone("pixel", "mira")
        say(steps[:2] == ["name", "password"], "mira logs in with name and password (%s)" % steps)
        say("Add this phone?" in text(pg) and "Logged in as mira." in text(pg) and got["fingerprint"] in text(pg), "Add this phone? with its fingerprint")
        shot(pg, "1-add")
        say(call("state", "pixel")["state"] == "login", "nothing before Add")
        say(not [c for c in ctx.cookies() if c["name"] == "kiwi_session"], "the phone's browser has no login of the control page")
        pg.click("button.primary")
        pg.wait_for_load_state("load")
        said = call("state", "pixel")
        say(said["state"] == "yes" and said["by"] == ["laptop", "admin", "recovery"], "it waits for a yes (%s)" % said)
        say("Waits for a yes" in text(pg) and "laptop" in text(pg) and "omar" not in text(pg), "the page names her own devices alone")
        shot(pg, "2-waits")
        desk = browser.new_context(ignore_https_errors=True, viewport={"width": 1180, "height": 820})
        with open(LAB + "omar.pw") as fh:
            desk.add_cookies([{"name": "kiwi_session", "value": fh.read(), "url": SITE, "secure": True}])
        big = desk.new_page()
        big.goto(SITE + "/controllers")
        say("Waiting devices" in text(big) and "pixel" in text(big) and got["fingerprint"] in text(big), "the other admin sees it on Controllers")
        shot(big, "3-waiting-list")
        say(call("laptop", "pixel", "allow")[0] == 200, "her laptop says yes")
        said = call("state", "pixel")
        say(said["state"] == "in" and said["me"]["person"] == "mira" and said["me"]["role"] == "admin", "pixel is in, as mira's, an admin (%s)" % said.get("me"))
        pg.wait_for_timeout(6000)
        say("Added" in text(pg), "its page says so")
        shot(pg, "4-added")
        big.goto(SITE + "/controllers")
        big.locator("text=Not theirs").last.scroll_into_view_if_needed()
        shot(big, "5-new-devices")
        ctx.close()

        print("--- a no, a wrong id")
        ctx, pg, got, steps = phone("tab", "mira")
        pg.click("button.primary")
        pg.wait_for_load_state("load")
        say(call("laptop", "tab", "refuse")[0] == 200 and call("state", "tab") == dict(call("state", "tab"), state="refused", reason="not-allowed"), "refused: not-allowed")
        pg.wait_for_timeout(6000)
        say("Not added" in text(pg), "its page says so")
        shot(pg, "6-refused")
        r = pg.goto(SITE + "/join/" + "A" * 43)
        say(r.status == 404 and "Request over" in text(pg) and "mira" not in text(pg), "a wrong id tells nothing")
        shot(pg, "7-wrong-id")
        ctx.close()

        print("--- no role")
        ctx, pg, got, steps = phone("kims", "kim")
        print("the accounts said:", steps)
        shot(pg, "8-no-role")
        said = call("state", "kims")
        say(said["state"] in ("login", "refused"), "kim, who has no role, adds nothing (state %s, page %s)" % (said, pg.url.split("?")[0]))
        ctx.close()

        print("--- Not me, and a new password")
        say(call("laptop", "pixel", "not-me")[0] == 200, "not me")
        ctx, pg, got, steps = phone("pad", "mira")
        said = call("state", "pad")
        say((said["state"], said["reason"]) == ("refused", "account-blocked"), "no other device by this login (%s)" % said)
        shot(pg, "9-blocked")
        ctx.close()
        say(call("state", "pixel")["state"] == "over", "pixel is out")
        ask("newpw", "mira")
        ctx, pg, got, steps = phone("fresh", "mira")
        say("Add this phone?" in text(pg), "after a new password it goes on (%s)" % steps)
        ctx.close()

        print("--- a shared computer")
        ctx, pg, got, steps = phone("office-pc", "omar", "session")
        say("Log in on this computer?" in text(pg) and "office-pc" in text(pg), "Log in on this computer? (%s)" % steps)
        shot(pg, "10-shared")
        pg.click("button.primary")
        pg.wait_for_load_state("load")
        said = call("state", "office-pc")
        say(said["state"] == "in" and said.get("session"), "it has omar's login")
        say(call("state", "office-pc")["state"] == "over", "once")
        with open(LAB + "device-office-pc.pw.session") as fh:
            token = fh.read()
        other = browser.new_context(ignore_https_errors=True)
        other.add_cookies([{"name": "kiwi_session", "value": token, "url": SITE, "secure": True}])
        page = other.new_page()
        page.goto(SITE + "/")
        me = page.evaluate("fetch('/api/me').then(r=>r.json())")
        say((me["person"], me["login"]["by"]) == ("omar", "account"), "a login of the page (%s)" % me)
        other.close()
        ctx.close()

        print("--- Require 2FA")
        ask("policy", "mfa")
        ctx, pg, got, steps = phone("omars", "omar")
        say("totp" in steps and "Add this phone?" in text(pg), "omar gives his second factor (%s)" % steps)
        pg.click("button.primary")
        pg.wait_for_load_state("load")
        said = call("state", "omars")
        say(said["state"] == "in" and said["me"]["person"] == "omar", "and is in, without another yes (%s)" % said["state"])
        say("Added" in text(pg), "his page says so")
        ctx.close()
        ctx, pg, got, steps = phone("miras", "mira")
        say(steps[:2] == ["name", "password"] and "Add this phone?" in text(pg), "Kanidm lets mira in with a password alone all the same (%s)" % steps[:2])
        pg.click("button.primary")
        pg.wait_for_load_state("load")
        said = call("state", "miras")
        say(said["state"] == "yes", "so her phone waits for a yes (%s)" % said["state"])
        ctx.close()
        browser.close()
    print("join-login-kanidm: %s" % ("FAILED: %d" % len(bad) if bad else "all passed"))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    {"people": people, "serve": serve, "device": device, "walk": walk}[sys.argv[1]](*sys.argv[2:])
