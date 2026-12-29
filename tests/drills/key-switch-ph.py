#!/usr/bin/env python3
"""The stand-in for a phone with Kiwi of tests/drills/key-switch-lab.sh, as root on the lab's ctl. It does what docs/design/phone-vpn.md
says of Kiwi and nothing else: it joins with a controller invite, makes its own WireGuard key, fetches its config from the control node
through its own tunnel when it is opened, keeps `vpn_next`, and takes the other key when a master is silent for 150 s.

  ph.py join LINK, ph.py place   joins with a controller invite; makes its own key and gets its place on the VPN
  ph.py up | down             its network namespace `ph` with the tunnel, or none (the phone is off)
  ph.py run                   Kiwi in the background, in the namespace: open while DIR/open exists
  ph.py fetch                 opened once: what the control node says (vpn_next), or why it does not answer
  ph.py home ADDRESS          the same on the home Wi-Fi, where the control node answers at ADDRESS
  ph.py keys                  the keys its tunnel names, a master a line
"""
import json
import os
import re
import subprocess
import sys
import time

sys.path.insert(0, "/opt/kiwi/lib")
DIR = "/run/lk/ph"
SILENT, LOOK = 150, 20


def sh(*argv, **kw):
    return subprocess.run(argv, capture_output=True, text=True, **kw)


def read(name, other=""):
    p = os.path.join(DIR, name)
    return open(p).read() if os.path.exists(p) else other


def write(name, text):
    p = os.path.join(DIR, name)
    with open(os.open(p + ".new", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as fh:
        fh.write(text)
    os.replace(p + ".new", p)


def say(what):
    with open(DIR + "/log", "a") as fh:
        fh.write("%s %s\n" % (time.strftime("%H:%M:%S"), what))


def api(address=None):
    from kiwiserver import controlsync
    r = json.loads(read("remote"))
    a = controlsync.Api(r["url"], DIR + "/ca.pem", address)
    a.timeout = 8
    a.login(r["name"], read("key").strip(), DIR)
    return a, r


def field(name, conf):
    m = re.search(r"(?m)^%s\s*=\s*(.+)$" % name, conf)
    return [x.strip() for x in m.group(1).split(",")] if m else []


def peers(conf):
    return re.findall(r"(?m)^PublicKey\s*=\s*(\S+)", conf)


def its_page(url):
    import urllib.parse
    return names(urllib.parse.urlsplit(url).hostname)


def names(host):
    """The control node's address, as its resolver would find it: the config's DNS servers one after the other."""
    for d in field("DNS", read("wg.conf")):
        if re.fullmatch(r"[0-9.]+", d):
            got = [x for x in sh("dig", "+short", "+time=2", "+tries=1", "@" + d, host).stdout.split() if re.fullmatch(r"[0-9.]+", x)]
            if got:
                return got[-1]
    return None


def fetch(at=None, whole=False):
    at = at or its_page(json.loads(read("remote"))["url"])
    if not at:
        raise OSError("no name server answers")
    a, r = api(at)
    status, got = a.call("GET", "/api/devices/" + r["name"])
    if status != 200:
        raise OSError("%s %s" % (status, got))
    write("next", json.dumps(got.get("vpn_next") or []))
    # (Kiwi lays the announced key over its config: once nothing announces the key it has, the config's own counts again)
    known = peers(got["config"]) + [k for x in got.get("vpn_next") or [] for k in (x["old"], x["new"])]
    if whole and got.get("sum") != read("sum") or [k for k in peers(read("wg.conf")) if k not in known]:
        private = field("PrivateKey", read("wg.conf"))[0]
        was, conf = peers(read("wg.conf")), re.sub(r"(?m)^PrivateKey\s*=.*$", lambda m: "PrivateKey = " + private, got["config"])
        write("wg.conf", conf)
        write("sum", got["sum"])
        if peers(conf) != was:
            say("Kiwi: its config names another key: taken")
    return got.get("vpn_next") or []


def up():
    down()
    conf = read("wg.conf")
    sh("ip", "netns", "add", "ph", check=True)
    sh("ip", "link", "add", "phwg", "type", "wireguard", check=True)
    sh("ip", "link", "set", "phwg", "netns", "ph", check=True)
    keep = "\n".join(x for x in conf.splitlines() if not re.match(r"\s*(Address|DNS|MTU|Table|PostUp|PreDown)\b", x))
    r = sh("ip", "netns", "exec", "ph", "wg", "setconf", "phwg", "/dev/stdin", input=keep + "\n")
    if r.returncode:
        sys.exit("wg: " + r.stderr)
    for x in field("Address", conf):
        sh("ip", "-n", "ph", "addr", "add", x, "dev", "phwg")
    sh("ip", "-n", "ph", "link", "set", "lo", "up")
    sh("ip", "-n", "ph", "link", "set", "phwg", "mtu", "1280", "up")
    for m in re.findall(r"(?m)^AllowedIPs\s*=\s*(.+)$", conf):
        for x in m.split(","):
            sh("ip", "-n", "ph", *(["-6"] if ":" in x else []), "route", "replace", x.strip(), "dev", "phwg")
    subprocess.Popen(["ip", "netns", "exec", "ph", "python3", os.path.abspath(__file__), "run"], stdin=subprocess.DEVNULL,
                     stdout=open(DIR + "/run.log", "a"), stderr=subprocess.STDOUT, start_new_session=True)


def down():
    for p in sh("ip", "netns", "pids", "ph").stdout.split():
        sh("kill", p)
    sh("ip", "netns", "del", "ph")


def tunnel():
    keep = "\n".join(y for y in read("wg.conf").splitlines() if not re.match(r"\s*(Address|DNS|MTU|Table|PostUp|PreDown)\b", y))
    sh("ip", "netns", "exec", "ph", "wg", "syncconf", "phwg", "/dev/stdin", input=keep + "\n")


def run():
    """Opened, and every half hour while it is: its whole config (GET /api/devices/NAME, `sum`). In between only what is announced."""
    silent, looked = {}, 0
    while True:
        if not os.path.exists(DIR + "/open"):
            looked = 0
        else:
            try:
                before = read("wg.conf")
                fetch(whole=time.time() - looked > 1800)
                looked = looked if time.time() - looked <= 1800 else time.time()
                if read("wg.conf") != before:
                    tunnel()
            except Exception as e:      # noqa: BLE001 -- (a stand-in: whatever it is, the next look tries again)
                say("Kiwi: the control node does not answer: %s" % str(e)[:160])
        conf, announced = read("wg.conf"), {x["address"]: x for x in json.loads(read("next", "[]"))}
        for address, x in announced.items():
            k = next((k for k in peers(conf) if k in (x["old"], x["new"])), None)
            if k is None:
                continue
            if sh("ping", "-c", "2", "-W", "2", address).returncode == 0:
                silent.pop(address, None)
                continue
            if time.time() - silent.setdefault(address, time.time()) < SILENT:
                continue
            silent[address], other = time.time(), x["new"] if k == x["old"] else x["old"]
            conf = conf.replace(k, other)
            write("wg.conf", conf)
            tunnel()
            say("Kiwi: the master at %s was silent for %d s: its %s key now" % (address, SILENT, "new" if other == x["new"] else "old"))
        time.sleep(LOOK)


def join(link, address=None):
    from kiwiserver import controlsync, store
    url, code = controlsync.parse_invite(link)
    address = address or its_page(url)
    first = controlsync.Api(url, address=address, verify=False)
    _s, out = first.call("GET", "/api/ca")
    os.makedirs(DIR, mode=0o700, exist_ok=True)
    write("ca.pem", out["ca"])
    a = controlsync.Api(url, DIR + "/ca.pem", address)
    secret, public = store.keygen(bool(out.get("pq")))
    s, got = a.call("POST", "/api/join", {"code": code, "name": "ph", "key": public, "client": "kiwi-app"})
    if s != 200:
        sys.exit("join: %s %s" % (s, got.get("error")))
    write("key", secret + "\n")
    write("remote", json.dumps({"url": url, "name": got["name"]}))
    print("joined as", got["name"], "waits for a yes" if got.get("waits") else "")


def place(address=None):
    a, r = api(address or its_page(json.loads(read("remote"))["url"]))
    private = sh("wg", "genkey").stdout.strip()
    public = sh("wg", "pubkey", input=private).stdout.strip()
    a.timeout = 170
    s, got = a.call("POST", "/api/devices", {"name": r["name"], "group": "devices", "split": True, "public_key": public})
    if s != 200:
        sys.exit("place: %s %s" % (s, got.get("error")))
    write("wg.conf", re.sub(r"(?m)^PrivateKey\s*=.*$", "PrivateKey = " + private, got["config"]))
    print("on the VPN; masters:", json.dumps(got.get("masters")))


what, more = (sys.argv + [""])[1], sys.argv[2:]
if what == "join":
    join(*more)
elif what == "place":
    place(*more)
elif what == "fetch":
    r = sh("ip", "netns", "exec", "ph", "python3", os.path.abspath(__file__), "fetch-inside")
    print((r.stdout or r.stderr).strip()[-300:])
    sys.exit(r.returncode)
elif what == "fetch-inside":
    print(json.dumps(fetch()))
elif what == "home":
    print(json.dumps(fetch(more[0], whole=True)))
    tunnel()
elif what == "keys":
    print("\n".join(peers(read("wg.conf"))))
elif what in ("up", "down", "run"):
    {"up": up, "down": down, "run": run}[what]()
else:
    sys.exit(__doc__)
