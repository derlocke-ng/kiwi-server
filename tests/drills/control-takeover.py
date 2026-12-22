#!/usr/bin/env python3
"""The spare control node takes over, and the control node before comes back (docs/design/control-twice.md).

    tests/drills/control-takeover.py FLEET CONTROL SPARE                          # both run: a planned handover
    tests/drills/control-takeover.py FLEET CONTROL SPARE --down CMD --up CMD      # CONTROL is off, and comes back afterwards
    tests/drills/control-takeover.py FLEET CONTROL SPARE --cut 4 --reset CMD      # SPARE loses its power 4 s into it

CMD is a shell command that switches the machine off or on from outside, for a VM for example
`ssh sh3 sudo virsh destroy NAME`, `… start NAME`, `… reset NAME`. Asks for the control page's password (or reads one line).
Both machines are asked every 2 s which of them is the control node and which one starts automatic jobs: never both, and
at the end exactly one. Then SPARE, CONTROL and the masters are applied, so that every name leads to the new one.
`--back` hands over to CONTROL again at the end. One PASS or FAIL line per check.
"""
import argparse
import getpass
import json
import os
import subprocess
import sys
import threading
import time

from drill import ROOT, kiwi, say, setup, wait
from kiwiserver import charge, config, controlsync, machineagent, modules as modmod, spare

LONGEST = charge.LEASE + charge.MARGIN + 180        # until the new one starts automatic jobs when nobody confirms it


def acting(said):
    """The names of the machines that start automatic jobs, of {name: what it says or None}."""
    return sorted(n for n, s in said.items() if s and s["role"] == charge.ACTING and s.get("acts"))


def in_charge(said):
    """The machine with the highest number that says it is the control node; "" for none."""
    return max(((s["number"], s["name"]) for s in said.values() if s and s["role"] == charge.ACTING), default=(0, ""))[1]


class Watch(threading.Thread):
    """Both machines' own word, every 2 s, with the time of each change."""

    def __init__(self, ask, names):
        super().__init__(daemon=True)
        self.ask, self.names, self.now, self.both, self.t0, self.over = ask, names, {}, [], time.time(), threading.Event()

    def look(self):
        said = {n: self.ask(n) for n in self.names}
        for n, s in said.items():
            words = "silent" if s is None else "%s, number %d%s" % (s["role"], s["number"], ", automatic jobs" if s.get("acts") else "")
            if words != self.now.get(n):
                self.now[n] = words
                say("  %5.0f s  %s: %s" % (time.time() - self.t0, n, words))
        if len(acting(said)) > 1:
            self.both.append(round(time.time() - self.t0))
        return said

    def run(self):
        while not self.over.wait(2):
            self.look()


class Drill:
    def __init__(self, path, old, new, others, password, places):
        self.path, self.old, self.new, self.others, self.password, self.fails = path, old, new, others, password, 0
        self.ask = lambda name: charge.ask(places["urls"], places[name], os.path.join(os.path.dirname(os.path.abspath(path)), controlsync.CA), timeout=4)

    def check(self, ok, what):
        say("%s %s" % ("PASS" if ok else "FAIL", what))
        self.fails += 0 if ok else 1
        return ok

    def take(self):
        """`control take-over` in the background, the password on its stdin; it says each step."""
        p = subprocess.Popen([os.path.join(ROOT, "bin", "kiwi-server"), "control", "take-over", self.path], stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, start_new_session=True)
        p.stdin.write(self.password + "\n")
        p.stdin.close()
        threading.Thread(target=lambda: [say("  " + line.rstrip()) for line in p.stdout], daemon=True).start()
        return p

    def outside(self, command, what):
        say(what)
        return self.check(subprocess.run(command, shell=True, stdout=subprocess.DEVNULL, timeout=300).returncode == 0, "the command for it worked")

    def fresh(self):
        rc, out = kiwi("control", "spare", self.path, "--porcelain")
        try:
            got = json.loads("\n".join(out)) if rc == 0 else {}
        except ValueError:
            got = {}
        return got.get("machine") == self.new and got.get("level") == "ok"

    def run(self, down="", up="", cut=None, reset=""):
        self.check(self.fresh(), "%s is the spare and has the newest network data" % self.new)
        watch = Watch(self.ask, (self.old, self.new))
        self.check(in_charge(watch.look()) == self.old, "%s is the control node" % self.old)
        if down:
            self.outside(down, "%s is switched off" % self.old)
            self.check(wait(lambda: self.ask(self.old) is None, 120) is not None, "%s is silent" % self.old)
        watch.start()
        t0, p = time.time(), self.take()
        if cut is not None:
            time.sleep(cut)
            self.outside(reset, "%s loses its power %d s into it" % (self.new, cut))
            p.wait(400)
            self.check(wait(lambda: in_charge(watch.look()) != "", 1200) is not None, "one of the two is the control node after it")
            who = in_charge(watch.look())
            say("  it is %s" % who)
            if who != self.new:
                self.check(wait(self.fresh, 600) is not None, "%s runs as the spare again" % self.new)
                p = self.take()
        self.check(p.wait(600) == 0, "the takeover ends well")
        self.check(wait(lambda: in_charge(watch.look()) == self.new, 180) is not None, "%s is the control node after %d s" % (self.new, time.time() - t0))
        self.check(wait(lambda: acting(watch.look()) == [self.new], LONGEST) is not None,
                   "it starts automatic jobs after %d s" % (time.time() - t0))
        if up:
            self.outside(up, "%s is switched on again" % self.old)
        took = wait(lambda: (self.ask(self.old) or {}).get("role") == charge.SPARE, 1200)
        self.check(took is not None, "%s runs as the spare (%s s)" % (self.old, took))
        rc, _out = kiwi("control", "pull", self.path)
        self.check(rc == 0, "a controller gets the network data from %s" % self.new)
        rc, out = kiwi("control", "run", self.path, "apply", self.new, self.old, *self.others)
        self.check(rc == 0, "the machines and the masters are applied by %s" % self.new)
        if rc:
            say("  " + "\n  ".join(out[-5:]))
        rc, _out = kiwi("control", "spare", self.path, "--porcelain")
        self.check(rc == 0, "the control page answers by its own name")
        time.sleep(4)
        watch.over.set()
        watch.join(30)
        self.check(not watch.both, "never both at once%s" % (": both at %s s" % watch.both[:5] if watch.both else ""))
        self.check(acting(watch.look()) == [self.new], "%s alone acts at the end" % self.new)


def main():
    extra = argparse.ArgumentParser(add_help=False)
    extra.add_argument("--down", default="")
    extra.add_argument("--up", default="")
    extra.add_argument("--cut", type=float)
    extra.add_argument("--reset", default="")
    extra.add_argument("--back", action="store_true")
    opts, rest = extra.parse_known_args()
    if bool(opts.down) != bool(opts.up) or (opts.cut is not None) != bool(opts.reset):
        sys.exit("drill: --down goes with --up, and --cut with --reset")
    if opts.back and opts.down:
        sys.exit("drill: --back is a handover while both run: without --down")
    sys.argv = [sys.argv[0]] + rest
    args, fleet, m = setup(__doc__.splitlines()[0], roles=("control", "spare"))
    here = machineagent.control_host(fleet)
    if here is None or here.name != args.control or (spare.machine(fleet) or here).name != args.spare:
        sys.exit("drill: %s has to be the control node and %s its spare" % (args.control, args.spare))
    ms = modmod.discover()
    places = {"urls": [u for u in (machineagent.url(fleet, ms), spare.url(fleet, ms)) if u]}
    places.update({x.name: machineagent.places(x.host) for x in m.values()})
    masters = [h.name for h in fleet.hosts.values() if h.role == "master"]
    password = getpass.getpass("control page's password: ") if sys.stdin.isatty() else sys.stdin.readline().rstrip("\n")
    d = Drill(args.fleet, args.control, args.spare, masters, password, places)
    d.run(opts.down, opts.up, opts.cut, opts.reset)
    if opts.back and not d.fails:
        say("and back to %s" % args.control)
        config.Fleet.load(args.fleet)           # (the pulled copy names the new one: it has to load)
        d.old, d.new = d.new, d.old
        d.check(wait(d.fresh, 900) is not None, "%s has the network data" % d.new)
        d.run()
    say("all passed" if not d.fails else "%d failed" % d.fails)
    sys.exit(1 if d.fails else 0)


if __name__ == "__main__":
    main()
