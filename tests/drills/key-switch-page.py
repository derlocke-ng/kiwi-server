"""The control page as a person uses it, for tests/drills/key-switch-lab.sh: run inside kn-control, the network password on stdin.

  page.py look MASTER            what its row under Rotate keys says, and what its buttons ask
  page.py press AT MASTER        that row's button (announce, switch, back, cancel, finish): the task's number, or why the page refuses.
                                 switch: as the page sends it, with the names it asked about; bare-switch: a page that knew of nobody
"""
import html
import json
import re
import sys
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
        r = urllib.request.build_opener(Stay).open(req, timeout=120)
        return r.status, r.headers, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read()


def plain(text):
    return " ".join(html.unescape(re.sub(r"<[^>]+>", " ", re.sub(r"<(script|style)[^>]*>.*?</\1>", "", text, flags=re.S))).split())


what, master = sys.argv[1], sys.argv[-1]
_s, h, _b = ask("/login", {"password": sys.stdin.readline().rstrip("\n")})
cookie = (h.get("set-cookie") or "").split(";")[0]
page = ask("/controllers/lost", cookie=cookie)[2].decode(errors="replace")
at = page.find('<span class="title">%s</span>' % master, page.find("rotate-wireguard") - 3000)
row = re.split(r'<div class="adw-row|</section>', page[at:], maxsplit=1)[0] if at >= 0 else ""
if what == "look":
    print("PAGE:", plain(row)[:500] or "no row for %s" % master)
    for q in re.findall(r'data-ask="([^"]*)"', row):
        print("ASKS:", " / ".join(str(x) for x in json.loads(html.unescape(q))[:3])[:400])
    sys.exit(0)
step = {"announce": "", "bare-switch": "switch"}.get(sys.argv[2], sys.argv[2])
if sys.argv[2] == "switch":
    step = html.unescape((re.findall(r'name="at" value="(switch[^"]*)"', row) or ["switch"])[0])
csrf = re.search(r'name="csrf" value="([^"]+)"', page).group(1)
s, h, body = ask("/run", {"csrf": csrf, "action": "rotate-wireguard", "at": step, "module": master}, cookie)
m = re.search(r"/jobs/([0-9a-f-]+)", h.get("location") or "")
if m:
    print("TASK", m.group(1))
    sys.exit(0)
text = body.decode(errors="replace")
said = re.findall(r'class="[^"]*(?:err|bad|warn|alert)[^"]*"[^>]*>(.*?)</', text, flags=re.S)
print("REFUSED %s %s" % (s, " | ".join(plain(x) for x in said if plain(x))[:400] or plain(text)[:400]))
sys.exit(1)
