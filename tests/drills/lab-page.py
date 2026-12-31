"""The control page as a person uses it, for the labs in tests/drills: run inside kn-control, the network password on stdin.

  lab-page.py run ACTION [at=TEXT] [module=NAME] [only=1] [MACHINE...]   a task, waited for: its log's end, then "state: ok" or "state: failed"
  lab-page.py post PATH [FIELD=VALUE...]                                a form of the page: where it leads, or what it says; a task is waited for
  lab-page.py jobs [N]                                                  the last N tasks: when, what, for which machines, how it ended
  lab-page.py say PATH                                                  the page's words
  lab-page.py find PATH REGEX                                           a form with nothing in it, and only what matches in the answer (a one-time code)
"""
import glob
import html
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

B = "http://127.0.0.1:8740"


class Stay(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw):
        return None


def ask(path, form=None, cookie=""):
    req = urllib.request.Request(B + path, data=urllib.parse.urlencode(form).encode() if form is not None else None,
                                 headers={"Origin": "null", "Cookie": cookie})
    try:
        r = urllib.request.build_opener(Stay).open(req, timeout=300)
        return r.status, r.headers, r.read().decode(errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read().decode(errors="replace")


def plain(text):
    text = re.sub(r"<(script|style|template)[^>]*>.*?</\1>", "", text, flags=re.S)
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", text))).strip()


def meta(jid):
    for p in glob.glob("/run/kiwi/*/jobs/%s.json" % jid):
        with open(p) as f:
            return json.load(f)
    return {}


def ended(where):
    """A task's end: the last lines of its log and its state. 1 where it failed."""
    jid = where.rsplit("/", 1)[1].split("?")[0]
    for _ in range(720):
        m = meta(jid)
        if m.get("state") in ("ok", "failed", "stopped"):
            break
        time.sleep(3)
    for p in glob.glob("/run/kiwi/*/jobs/%s.log" % jid):
        with open(p, errors="replace") as f:
            print(f.read()[-int(os.environ.get("MOST", "6000")):].rstrip())
    print("state: %s" % m.get("state"))
    return 0 if m.get("state") == "ok" else 1


pw = sys.stdin.readline().rstrip("\n")
what, rest = sys.argv[1], sys.argv[2:]
if what == "jobs":
    rows = sorted((json.load(open(p)) for p in glob.glob("/run/kiwi/*/jobs/*.json")), key=lambda m: m.get("started") or 0)
    for m in rows[-int(rest[0] if rest else 5):]:
        print(time.strftime("%H:%M:%S", time.localtime(m.get("started") or 0)), m.get("action"), ",".join(m.get("hosts") or []), m.get("user"), m.get("state"))
    sys.exit(0)
_s, h, _b = ask("/login", {"password": pw})
cookie = (h.get("set-cookie") or "").split(";")[0]
if not cookie:
    sys.exit("not logged in: %s %s" % (_s, plain(_b)[:300]))
if what == "say":
    print(plain(ask(rest[0], cookie=cookie)[2]))
    sys.exit(0)
csrf = re.search(r'name="csrf" value="([^"]+)"', ask("/machines", cookie=cookie)[2]).group(1)
form = [("csrf", csrf)]
if what == "run":
    form += [("action", rest[0])] + [tuple(x.split("=", 1)) if "=" in x else ("host", x) for x in rest[1:]]
    path = "/run"
else:
    form += [tuple(x.split("=", 1)) for x in rest[1:] if what != "find"]
    path = rest[0]
s, h, body = ask(path, form, cookie)
where = h.get("location") or ""
if "/jobs/" in where:
    sys.exit(ended(where))
if s in (302, 303):
    s, h, body = ask(where, cookie=cookie)
if what == "find":
    got = re.search(rest[1], plain(body))
    print(got.group(0) if got else "", end="")
    sys.exit(0 if got else 1)
said = [plain(x) for x in re.findall(r'class="[^"]*(?:err|bad|warn|alert|toast)[^"]*"[^>]*>(.*?)</(?:div|p|section)', body, flags=re.S)]
print("page %s %s: %s" % (s, where, " | ".join(x for x in said if x)[:900] or plain(body)[:600]))
