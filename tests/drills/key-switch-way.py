#!/usr/bin/env python3
"""How long a way through the VPN was gone (tests/drills/key-switch-lab.sh): each way is tried once a second, apart from the others.

  way.py watch FILE LABEL=ping:ADDRESS | LABEL=web:HOST[@ADDRESS] | LABEL=dns:NAME@SERVER ...
                         until it is killed: a line for each change in FILE ("TIME LABEL ok" or "TIME LABEL gone")
  way.py gaps FILE [SINCE]   for each label: how often and how long it was gone since then (seconds since the epoch), and whether it is now
"""
import subprocess
import sys
import threading
import time


def works(kind, arg):
    if kind == "ping":
        argv = ["ping", "-n", "-c", "1", "-W", "1", arg]
    elif kind == "dns":
        name, server = arg.split("@")
        argv = ["dig", "+short", "+time=1", "+tries=1", "@" + server, name]
    else:
        host, _, at = arg.partition("@")
        argv = ["curl", "-sk", "-m", "3", "-o", "/dev/null", "-w", "%{http_code}"] + (["--resolve", "%s:443:%s" % (host, at)] if at else []) + [
            "https://%s/" % host]
    r = subprocess.run(argv, capture_output=True, text=True)
    if kind == "ping":
        return r.returncode == 0
    return bool(r.stdout.strip()) and not r.stdout.startswith((";", "000")) and r.returncode == 0


def watch(path, ways):
    lock = threading.Lock()

    def one(label, kind, arg):
        was = None
        while True:
            t = time.time()
            now = works(kind, arg)
            if now != was:
                with lock, open(path, "a") as fh:
                    fh.write("%.1f %s %s\n" % (t, label, "ok" if now else "gone"))
                was = now
            time.sleep(max(0, 1 - (time.time() - t)))
    for w in ways:
        label, _, rest = w.partition("=")
        kind, _, arg = rest.partition(":")
        threading.Thread(target=one, args=(label, kind, arg), daemon=True).start()
    while True:
        time.sleep(3600)


def gaps(path, since=0.0):
    seen = {}
    for line in open(path):
        t, label, what = line.split()
        seen.setdefault(label, []).append((float(t), what))
    for label, all_ in sorted(seen.items()):
        before = [x for x in all_ if x[0] < since]
        rows = ([(since, before[-1][1])] if before else []) + [x for x in all_ if x[0] >= since]
        out, start = [], None
        for t, what in rows:
            if what == "gone" and start is None:
                start = t
            elif what == "ok" and start is not None:
                out.append((start, t - start))
                start = None
        said = ", ".join("%d s at %s" % (round(d), time.strftime("%H:%M:%S", time.localtime(s))) for s, d in out) or "never gone"
        print("%-14s %s%s" % (label, said, "" if start is None else "; GONE since %s (%d s)" % (
            time.strftime("%H:%M:%S", time.localtime(start)), time.time() - start)))


if sys.argv[1:2] == ["watch"]:
    watch(sys.argv[2], sys.argv[3:])
elif sys.argv[1:2] == ["gaps"]:
    gaps(sys.argv[2], float((sys.argv[3:] or ["0"])[0]))
else:
    sys.exit(__doc__)
