#!/usr/bin/env python3
"""The control page's lock (pagelock.py), to click through in a real browser: the page with a made-up network, and a stand-in for the
accounts (Kanidm's way of 28 December 2026: a page of another site, cut off from the tab that opened it by COOP, its login cookie Lax).

    podman run --rm --network host -v "$PWD":/src:ro,z -w /src --entrypoint python3 -e PYTHONPATH=/src/lib \\
        ghcr.io/derlocke-ng/kiwi-server-control:2 tests/drills/page-lock-preview.py [port [seconds [emergency]]]

Open http://localhost:PORT (8751); the accounts are at http://127.0.0.1:PORT+1: any name, any password. The page locks after `seconds`
(20). Network password: printed. Walk: type into a form, wait, unlock both ways, a second tab, Switch user, Back.
With `emergency`: Emergency only is on, mira and omar are its admins, and the accounts are down until http://127.0.0.1:PORT+1/up is
opened (/down: again). Walk: the password, Who are you?, the Overview as mira and as omar.
"""
import http.server
import os
import sys
import threading
import time
import urllib.parse
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "..", "lib"), os.path.join(HERE, "..")]
os.environ.setdefault("KIWI_UI", "shared")
import test_page_lock as t                                   # noqa: E402

port, seconds = int(sys.argv[1]) if len(sys.argv) > 1 else 8751, int(sys.argv[2]) if len(sys.argv) > 2 else 20
emergency, codes, up = "emergency" in sys.argv[3:], {}, []


class Accounts(http.server.BaseHTTPRequestHandler):
    def log_message(self, form, *args):
        print("accounts:", self.command, self.path.split("?")[0], "cookie" if self.headers.get("cookie") else "no cookie", flush=True)

    def answer(self, status, body="", **headers):
        self.send_response(status)
        for k, v in dict({"Content-Type": "text/html", "Cross-Origin-Opener-Policy": "same-origin", "Referrer-Policy": "origin"}, **headers).items():
            self.send_header(k.replace("_", "-"), v)
        self.end_headers()
        self.wfile.write(body.encode())

    def person(self):
        return next((c.split("=")[1] for c in (self.headers.get("cookie") or "").split("; ") if c.startswith("bearer=")), "")

    def do_GET(self):
        at = urllib.parse.urlsplit(self.path)
        q = dict(urllib.parse.parse_qsl(at.query))
        if at.path in ("/up", "/down"):
            up[:] = [1] if at.path == "/up" else []
            return self.answer(200, "accounts: " + at.path[1:])
        if at.path == "/ui/logout":
            return self.answer(303, Location="/ui/login", Set_Cookie="bearer=; Max-Age=0; Path=/")
        if at.path == "/ui/oauth2":
            who = self.person()
            if who and q.get("prompt") != "login":
                return self.back(q, who, 0)
            return self.answer(200, "<h1>Accounts</h1><form method=post>%s<input name=password type=password placeholder=password autofocus><button>Go</button></form>"
                               % ("Reauthenticating as %s<input type=hidden name=name value=%s>" % (who, who) if who else "<input name=name placeholder=name>"))
        return self.answer(200, "<h1>Accounts</h1><p>Login</p>")

    def do_POST(self):
        got = dict(urllib.parse.parse_qsl(self.rfile.read(int(self.headers["content-length"])).decode()))
        self.back(dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(self.path).query)), got.get("name") or "mira", time.time())

    def back(self, q, who, when):
        codes[q["state"]] = (who, when or time.time() - 3600)
        self.answer(303, Location="%s?code=%s&state=%s" % (q["redirect_uri"], q["state"], q["state"]), Set_Cookie="bearer=%s; Path=/; SameSite=Lax" % who)


def main():
    t.WebBase.PORT = port
    case = t.LoginPageTest("test_the_network_password_is_there_while_it_would_be_taken")
    case.setUp()
    case.accounts()
    real = t.play._get

    def get(url, ca, headers=None, data=None, opener=None):
        if data:                        # (the code says who it was; one drill, one browser)
            code = dict(urllib.parse.parse_qsl(data.decode()))["code"]
            case.at["person"], case.at["auth"] = codes[code]
        return real(url, ca, headers, data, opener)
    c = case.c
    c.clock = time.time
    c.admin_back = lambda: "http://localhost:%d/login/back" % port
    c.play_conf = lambda issuer: dict(t.CONF, authorization_endpoint="http://127.0.0.1:%d/ui/oauth2" % (port + 1))
    c.lock_after = lambda: seconds / 60
    if emergency:
        c.accounts_answer, c.roles_read, c.tell_all = lambda: bool(up), lambda: True, lambda title, text: print("told:", title, "/", text, flush=True)
        for person in ("mira", "omar"):
            c.login_person(person, "10.0.0.2", ["admins@x"])
        c.set_password_emergency(True)
    threading.Thread(target=http.server.ThreadingHTTPServer(("127.0.0.1", port + 1), Accounts).serve_forever, daemon=True).start()
    print("http://localhost:%d   password: %s" % (port, case.PW), flush=True)
    with mock.patch.object(t.play, "_get", get):
        while True:
            time.sleep(3600)


if __name__ == "__main__":
    main()
