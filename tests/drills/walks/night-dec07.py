# Lab walk, 7/8 Dec 2026 (run by engine-lab.sh walk): what came on 7 Dec, clicked on the lab's own control page.
T0 = time.time()
def check(what, ok, more=""):
    print("%4ds %s %s%s" % (time.time() - T0, "ok  " if ok else "FAIL", what, (": " + more) if more and not ok else ""), flush=True)
# no command in the login's help
body = ask("/login")[2]
check("login: no command", "kiwi-server serve" not in body and "The control node" in body)
def bad(body):
    m = re.search(r'class="banner bad">(.*?)</', body, re.S)
    return m.group(1).strip()[:300] if m else ""
# Devices: a phone on both masters from the page, its Change, then gone again (one left by an earlier walk goes first)
tok = csrf("/devices")
if "<b>walkphone</b>" in ask("/devices", cookie=cookie)[2]:
    ask("/devices/remove", {"name": "walkphone", "csrf": tok}, cookie)
st, h, body = ask("/devices/add", {"name": "walkphone", "group": "", "split": "yes", "csrf": tok}, cookie)
check("devices: add on both masters", "walkphone is ready" in body, bad(body))
st, h, body = ask("/devices", cookie=cookie)
check("devices: Change offered", 'formaction="/devices/through"' in body)
st, h, body = ask("/devices/through", {"name": "walkphone", "csrf": tok}, cookie)
check("devices: Change to everything", "Everything of walkphone goes through the VPN now" in body, bad(body))
try:
    conf = open("/fleet/secrets/devices/walkphone.conf").read()
except OSError:
    conf = ""
check("devices: both masters in one config", conf.count("[Peer]") == 2, "peers: %d" % conf.count("[Peer]"))
check("devices: the Internet through the first", "0.0.0.0/0" in conf)
st, h, body = ask("/devices/remove", {"name": "walkphone", "csrf": tok}, cookie)
check("devices: removed", "walkphone is off the VPN" in body)
# Disks it has, from a machine's settings
body = ask("/hosts/deb2/settings", cookie=cookie)[2]
check("settings: Disks it has", 'href="/hosts/deb2/disks"' in body)
st, h, body = ask("/hosts/deb2/disks", cookie=cookie)
check("disks: deb2's own", st == 200 and "<h1>Disks of deb2</h1>" in body and "<td>" in body, bad(body))
# a move from a machine that answers, as if dead: refused, said why
st, h, body = ask("/hosts/deb2/move?part=pastebin&to=core1&gone=1", cookie=cookie)
check("move: dead-machine plan", st == 200 and "dead: from its newest backup" in body)
# Recovery: no terminal
st, h, body = ask("/recovery", cookie=cookie)
check("recovery: no In a terminal", st == 200 and "In a terminal" not in body and not re.search(r"kiwi-server (?!app\b)[a-z-]+ ", body),
      (re.search(r"kiwi-server (?!app\b)[a-z-]+ [^<]{0,80}", body) or [""])[0])
