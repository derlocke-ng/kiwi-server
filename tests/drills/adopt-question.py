#!/usr/bin/env python3
"""The fingerprint question of Add machine, clicked in a real browser: adopt-question.py FORM.html [OUTDIR].
FORM.html is the page /machines/add?kind=home&way=debian. A small server stands in for the control node. Needs playwright with Chromium."""
import http.server, json, re, sys, threading, urllib.parse
from playwright.sync_api import sync_playwright

KEYS = ["SHA256:5p1vTn7cJ0eW3uQkZ8mR2xYbL9dHsA4fGtKwNqE6oUi (ED25519)", "SHA256:Qe9ZrB3yMhV7tLkXw2CsJf8NpUa5DgRo1iHmTbK4xWc (ECDSA)",
        "SHA256:tY7uLp0aXs3DcVf6GbHn9JmKq2WeRz5TxUiOo8PlAsE (RSA)"]
FORM, OUT = open(sys.argv[1], encoding="utf-8").read(), sys.argv[2] if len(sys.argv) > 2 else ""
posts, why, no = [], [""], []


class Node(http.server.BaseHTTPRequestHandler):
    def answer(self, body, kind="text/html; charset=utf-8", status=200, **headers):
        self.send_response(status)
        for k, v in dict(headers, **{"Content-Type": kind, "Content-Length": str(len(body.encode()))}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body.encode())

    def do_POST(self):
        raw = self.rfile.read(int(self.headers["Content-Length"])).decode(errors="replace")
        if self.path != "/machines/adopt":
            return self.answer("")
        if no:
            status, said = no.pop()
            return self.answer(json.dumps({"error": said}), "application/json", status if "json" in self.headers["Accept"] else 303)
        posts.append(dict(re.findall(r'name="([^"]+)"\r\n\r\n(.*?)\r\n', raw)))
        self.answer("", status=303, Location="/jobs/J%d" % len(posts))

    def do_GET(self):
        path = urllib.parse.urlsplit(self.path).path
        if path.startswith("/api/jobs/"):
            said = posts[int(path[len("/api/jobs/J"):]) - 1]
            return self.answer(json.dumps(dict(state="ok") if said.get("fingerprint") == KEYS[1].split()[0] else dict(
                state="failed", reason="host-key-new", fingerprints=KEYS,
                error="%sCompare the SSH host key %s and send it again." % (why[0], KEYS[0].split()[0]))), "application/json")
        self.answer(FORM if path == "/machines/add" else "<title>job</title>job page")

    def log_message(self, *a):
        pass


def check(what, ok):
    print("PASS" if ok else "FAIL", what, flush=True)
    bad.append(what) if not ok else None


bad = []
node = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Node)
threading.Thread(target=node.serve_forever, daemon=True).start()
at = "http://127.0.0.1:%d" % node.server_address[1]
with sync_playwright() as pw:
    page = pw.chromium.launch(args=["--no-sandbox"]).new_page(viewport=dict(width=1100, height=760))
    page.goto(at + "/machines/add?kind=home&way=debian")
    for name, value in (("address", "192.168.1.34"), ("password", "made-up"), ("name", "lime")):
        page.fill("form [name=%s]" % name, value)
    adopt = page.locator(".adw-sbar [name=then]", has_text="Adopt")
    ask = page.locator("#adw-alert")

    no.append((400, "192.168.1.340 is no IP address."))
    adopt.click()
    said = page.locator("#adopt-said", has_text="192.168.1.340 is no IP address.")
    said.wait_for(state="visible")
    check("a refusal is said, and the form keeps what was typed", said.evaluate("e => {const b = e.getBoundingClientRect(); return b.top >= 0 && b.bottom <= innerHeight}")
          and page.input_value("form [name=password]") == "made-up" and not posts)
    if OUT:
        page.screenshot(path=OUT + "/ask-refused.png")

    def press():
        adopt.click()
        ask.wait_for(state="visible")
        page.wait_for_timeout(300)
    press()
    words = ask.inner_text()
    check("the key and what to do with it", all(w in words for w in ("SSH host key", "Compare it with the one on the machine.", KEYS[0], "ssh-keygen -lf", "Continue")))
    check("the password went to the job alone", posts == [dict(posts[0], password="made-up")] and "made-up" not in words)
    if OUT:
        page.screenshot(path=OUT + "/ask.png")
    ask.locator(".cancel").click()
    check("Cancel keeps the form and its password", page.input_value("form [name=password]") == "made-up" and len(posts) == 1)
    why[0] = "Kiwi knew another key at this address. "
    press()
    check("another key was known", "on the machine. Kiwi knew another key at this address." in ask.inner_text())
    if OUT:
        page.screenshot(path=OUT + "/ask-other.png")
    ask.locator("summary").click()
    ask.locator("label", has_text="ECDSA").click()
    check("another key type is shown whole", KEYS[1] in ask.locator("code").inner_text())
    if OUT:
        page.screenshot(path=OUT + "/ask-types.png")
    ask.locator(".verb").click()
    page.wait_for_url(at + "/jobs/J3")
    check("Continue sends the chosen key and the password", (posts[-1].get("fingerprint"), posts[-1].get("password")) == (KEYS[1].split()[0], "made-up"))
    check("nothing is sent twice", len(posts) == 3)
    page.goto(at + "/machines/add?kind=home&way=debian")
    page.fill("form [name=address]", "192.168.1.34")
    page.fill("form [name=password]", "made-up")
    press()
    no.append((400, "Another job runs."))
    ask.locator(".verb").click()
    page.locator("#adopt-said", has_text="Another job runs.").wait_for(state="visible")
    page.fill("form [name=password]", "made-up too")
    check("the confirmed key stays for the same machine", page.locator("form [name=fingerprint]").count() == 1)
    page.fill("form [name=address]", "192.168.1.35")
    press()
    check("another address is asked about anew", (posts[-1].get("address"), posts[-1].get("fingerprint")) == ("192.168.1.35", None) and len(posts) == 5)
    page.goto(at + "/machines/add?kind=home&way=debian")
    page.fill("form [name=address]", "192.168.1.34")
    page.fill("form [name=password]", "made-up")
    no.append((423, "locked"))
    with page.expect_navigation():
        adopt.click()
    check("a locked page asks for the login", page.url.endswith("way=debian") and page.input_value("form [name=password]") == "" and len(posts) == 5)
print("%d wrong" % len(bad))
sys.exit(bool(bad))
