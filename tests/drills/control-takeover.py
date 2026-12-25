#!/usr/bin/env python3
"""The spare control node takes over, and the control node before comes back (docs/design/control-twice.md).

    tests/drills/control-takeover.py FLEET CONTROL SPARE                          # both run: a planned handover
    tests/drills/control-takeover.py FLEET CONTROL SPARE --down CMD --up CMD      # CONTROL is off, and comes back afterwards
    tests/drills/control-takeover.py FLEET CONTROL SPARE --down CMD               # CONTROL is off for good
    tests/drills/control-takeover.py FLEET CONTROL SPARE --cut 4 --reset CMD      # SPARE loses its power 4 s into it

CMD is a shell command that switches the machine off or on from outside, for a VM for example
`ssh sh3 sudo virsh destroy NAME`, `… start NAME`, `… reset NAME`. With `… domif-setlink NAME IF down` and `… up` CONTROL runs
on while nobody reaches it, and comes back believing that it is the control node. Asks for the network password (or reads one line).
Both machines are asked every 2 s which of them is the control node and which one starts automatic jobs: never both, and
at the end exactly one. A SPARE that lost its power after the deciding step has its store closed: the drill logs in there.
CONTROL, back as the spare, must refuse a read and a change by name (409 not-in-charge), get the network data from SPARE, and have
started no job since SPARE took over (both machines' own records of their jobs, over SSH).
The control page's name has to lead to SPARE before anything is applied; then SPARE, CONTROL and the masters are applied by it.
What the network has is compared from before to after: the secrets, the settings, the audit log's last lines, who logs in.
`--back` hands over to CONTROL again at the end. `--job` starts an apply of the masters just before the takeover: CONTROL does not hand
over while it runs and names it, and SPARE takes over once it has ended; with `--force` it takes over in the middle of it. The job's end
has to be on record either way. `--also FOLDER` is another controller's copy of the network (`control join … --identity FOLDER/key`), a phone's
stand-in: it logs in afterwards too. One PASS or FAIL line per check.
"""
import argparse
import getpass
import hashlib
import json
import os
import shlex
import socket
import subprocess
import sys
import threading
import time
import urllib.parse

from drill import ROOT, kiwi, say, setup, wait
from kiwiserver import charge, config, controlsync, machineagent, modules as modmod, spare, util
from kiwiserver.util import KiwiError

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
        # (asked one after the other, and a silent address costs seconds: both count when both still say so afterwards)
        if len(acting(said)) > 1 and len(acting({n: self.ask(n) for n in self.names})) > 1:
            self.both.append(round(time.time() - self.t0))
        return said

    def run(self):
        while not self.over.wait(2):
            self.look()


class Drill:
    def __init__(self, path, old, new, others, password, places, machines=None, also=""):
        self.path, self.old, self.new, self.others, self.password, self.fails = path, old, new, others, password, 0
        self.folder, self.urls = os.path.dirname(os.path.abspath(path)), places["urls"]
        self.ca = os.path.join(self.folder, controlsync.CA)
        self.places, self.machines, self.also = places, machines or {}, also
        self.unread = ""            # why a machine's records could not be read (jobs)
        self.ask = lambda name: charge.ask(places["urls"], places[name], self.ca, timeout=4)

    def check(self, ok, what):
        say("%s %s" % ("PASS" if ok else "FAIL", what))
        self.fails += 0 if ok else 1
        return ok

    def take(self, force=False):
        """`control take-over` in the background, the password on its stdin; it says each step (p.said: its lines)."""
        p = subprocess.Popen([os.path.join(ROOT, "bin", "kiwi-server"), "control", "take-over", self.path] + ["--force"] * force,
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, start_new_session=True)
        p.stdin.write(self.password + "\n")
        p.stdin.close()
        p.said = []
        threading.Thread(target=lambda: [(p.said.append(line), say("  " + line.rstrip())) for line in p.stdout], daemon=True).start()
        return p

    def after_the_job(self, p, job, watch):
        """While `job` runs the control node does not hand over, names it, and stays in charge. Once it has ended: taken over again."""
        if self.ended(p, 600) == 0:         # (it ended first: nothing to wait for)
            return p
        time.sleep(1)
        self.check(any("does not hand over: apply" in x for x in p.said), "%s does not hand over while the job runs, and names it" % self.old)
        self.check(in_charge(watch.look()) == self.old, "%s stays the control node" % self.old)
        took = wait(lambda: ((self.jobs(self.old) or {}).get(job) or {}).get("state") not in (None, "", "waiting", "running"), 900)
        self.check(took is not None, "the job has ended (%s s)" % took)
        self.check(wait(self.fresh, 180) is not None, "%s has the newest network data" % self.new)
        return self.take()

    def outside(self, command, what):
        say(what)
        return self.check(subprocess.run(command, shell=True, stdout=subprocess.DEVNULL, timeout=300).returncode == 0, "the command for it worked")

    def fresh(self, name=""):
        """`name` (SPARE) is the spare and has the newest network data, as the control node says."""
        rc, out = kiwi("control", "spare", self.path, "--porcelain")
        try:
            got = json.loads(next(x for x in out if x.startswith("{"))) if rc == 0 else {}       # (its notes are lines too)
        except (ValueError, StopIteration):
            got = {}
        return got.get("machine") == (name or self.new) and bool(got.get("sent")) and got.get("level") == ""

    def ended(self, p, limit):
        """The takeover command's exit code; it is ended after `limit` seconds."""
        try:
            return p.wait(limit)
        except subprocess.TimeoutExpired:
            p.kill()
            return None

    def log_in(self):
        """After a power cut the store of the new control node is closed until someone logs in, and nothing starts there."""
        try:
            api, _key = controlsync.api_for(self.folder)
            return api.call("POST", "/api/store/open", {"password": self.password}, timeout=120)[0] == 200
        except KiwiError as e:
            say("  %s" % e)
            return False

    def answers(self):
        """This controller logs in at the control node and is known there: nothing is opened for it."""
        try:
            api, _key = controlsync.api_for(self.folder)
            return api.call("GET", "/api/me")[0] == 200
        except KiwiError:
            return False

    def refuses(self, name):
        """Who still reaches `name` can read and change nothing there: it says which machine is in charge."""
        def one(method, path, url, at):
            try:
                controlsync.Api(url, self.ca, at).call(method, path, None if method == "GET" else {}, timeout=20)
            except KiwiError as e:
                return util.named(e, "not-in-charge")
            return False
        return all(any(one(method, path, url, at) for url in self.urls for at in self.places[name])
                   for method, path in (("GET", "/api/status"), ("POST", "/api/jobs")))

    def clock(self, name):
        """What the clock of the machine `name` is ahead of this computer's, in seconds; None when it does not answer."""
        said = self.machines[name].out("date +%s", 30).split()[-1:]
        return int(said[0]) - time.time() if said and said[0].isdigit() else None

    def jobs(self, name):
        """{id: its record} of the jobs the machine `name` has had, ended (on its disk) or not (in its RAM); None when it does
        not answer."""
        rc, out = self.machines[name].run(
            'for f in %s/control/jobs/*.json /dev/shm/kn-control/jobs/*.json; do [ -f "$f" ] && { cat "$f"; echo; }; done; echo end'
            % shlex.quote(controlsync.remote_dir(self.machines[name].host)), 60)
        lines = [x for x in out.splitlines() if x.strip()]
        if rc or "end" not in lines:        # (what ssh says of itself comes after it)
            self.unread = "%s: ssh ended with %s: %s" % (name, rc, " | ".join(lines[-3:])[-300:])
            return None
        got = {}
        for line in lines:
            try:
                job = json.loads(line)
            except ValueError:              # (a note of ssh's)
                continue
            if isinstance(job, dict) and job.get("id"):
                got[job["id"]] = job
        return got

    def record(self, name):
        """jobs(), asked again for a while: an apply of the master's restarts the VPN server, and SSH to the machine is away."""
        got = []
        wait(lambda: got.append(self.jobs(name)) or got[-1] is not None, 120)
        if got[-1] is None:
            say("  " + self.unread)
        return got[-1]

    def once(self, since, ahead):
        """Nothing was done twice: `old` started no job after `new` took over (`since`, by this computer's clock), and `new` did
        the drill's own apply. `ahead`: what the clock of `old` is ahead (clock)."""
        old, new = self.record(self.old), self.record(self.new)
        if not self.check(old is not None and new is not None and ahead is not None, "both machines' records of their jobs can be read"):
            return
        late = sorted(j["id"] for j in old.values() if (j.get("started") or 0) - ahead > since)
        self.check(not late, "%s started no job after that%s" % (self.old, ": " + ", ".join(late[:5]) if late else ""))
        self.check(any(j.get("action") == "apply" and j.get("state") == "ok" and j["id"] not in old for j in new.values()),
                   "%s ran the apply, and %s has no record of it" % (self.new, self.old))

    def by_name(self, limit=0):
        """The control page's own name leads to the new one, after `limit` seconds at most. A computer that does not resolve the
        name cannot tell."""
        host = urllib.parse.urlsplit(self.urls[0]).hostname if self.urls else ""
        try:
            socket.getaddrinfo(host, 443)
        except OSError:
            return say("SKIP %s does not resolve on this computer: open it from a device on the VPN" % (host or "the name"))

        def leads():
            said = charge.ask(self.urls[:1], [None], self.ca) or {}
            return (said.get("role"), said.get("name")) == (charge.ACTING, self.new)
        t0 = time.time()
        took = 0 if leads() else wait(leads, limit)
        self.check(took is not None, "%s leads to %s%s" % (host, self.new, ", nothing applied yet (%d s)" % (time.time() - t0) if limit else ""))

    def data(self):
        """What the network has, as this controller gets it: {what: its value}. A file of the secret store counts by its
        content, one with a line or a name for each thing by those: a takeover may add some."""
        rc, out = kiwi("control", "pull", self.path)
        if not self.check(rc == 0, "a controller gets the network data"):
            say("  " + "\n  ".join(out[-3:]))
            return {}
        got, top = {}, os.path.realpath(os.path.join(self.folder, "secrets"))
        for base, _dirs, names in os.walk(top):
            for n in names:
                if n == ".kiwi-lock":       # (a lock of a command that ran here, nothing of the network's)
                    continue
                path = os.path.join(base, n)
                rel = os.path.relpath(path, top).split(os.sep)
                # a machine's TLS certificate is issued anew for the names a takeover moves (control-spare.DOMAIN): its key stays
                if rel in (["ca", "kiwiCA.srl"],) or (rel[:2] == ["ca", "hosts"] and n in ("cert.pem", "fullchain.pem")):
                    continue
                raw = util.read_bytes(path)
                rel = os.path.relpath(path, top)
                try:
                    # (macs.json: `seen` is the time of the machine's last apply)
                    parts = {str(k): json.dumps({x: y for x, y in v.items() if x != "seen"} if n == "macs.json" else v, sort_keys=True)
                             for k, v in json.loads(raw).items()} if n.endswith(".json") else \
                        {line: "" for line in raw.decode().splitlines() if line.strip()} if n == "known_hosts" else {}
                except (ValueError, AttributeError):
                    parts = {}
                got.update({(rel, k): v for k, v in parts.items()} if parts else {(rel, ""): hashlib.sha256(raw).hexdigest()})
        raw = config.Fleet.load(self.path).raw
        for name, block in (raw.get("hosts") or {}).items():
            own = block.get(block.get("role") or "") or {}
            got["machine", name] = json.dumps([{k: v for k, v in block.items() if k != block.get("role")},
                                               {k: v for k, v in own.items() if k not in ("modules", "control", "control-spare")},
                                               sorted(m for m in own.get("modules") or [] if m not in ("control", "control-spare"))], sort_keys=True)
        for part in ("clients", "devices", "accounts", "federation"):
            got.update({(part, k): json.dumps(v, sort_keys=True) for k, v in (raw.get(part) or {}).items()} if isinstance(raw.get(part), dict) else {})
        try:
            log = controlsync.activity_api(self.folder).get("entries") or []
        except KiwiError as e:
            say("  %s" % e)
            log = []
        got.update({("audit log", json.dumps([e.get("at") or e.get("time"), e.get("what")])): "" for e in log})
        return got

    def kept(self, before):
        """Nothing of `before` (data) is gone or another. The audit log's page has its last lines only: the newest five count."""
        after = self.data()
        # (an SSH login's line is one with the later ones of that hour, and has the last one's time)
        log = [k for k in before if k[0] == "audit log" and '"ssh login"' not in k[1]][:5]
        gone = [k for k in before if (k in log or k[0] != "audit log") and after.get(k) != before[k]]
        self.check(bool(before) and not gone, "nothing of the network's data is gone: %d things compared%s" % (
            len(before), "".join("\n    %s: %s" % (k[0], str(k[1])[:100]) for k in gone[:10])))

    def logins(self):
        """This controller and the other one (--also) log in, at the address each of them has."""
        for folder in [self.folder] + [self.also] * bool(self.also):
            key = os.path.join(folder, "key")
            try:
                api, _key = controlsync.api_for(folder, util.read_text(key).strip() if os.path.isfile(key) else None)
                status, me = api.call("GET", "/api/me")
            except KiwiError as e:
                status, me = 0, {"name": str(e)}
            self.check(status == 200 and bool(me.get("may")), "the controller %s logs in (%s)" % (me.get("name"), me.get("role")))

    def begin(self):
        """An apply of the masters on the control node, begun and not waited for: its id."""
        api, _key = controlsync.api_for(self.folder)
        status, out = api.call("POST", "/api/jobs", {"action": "apply", "hosts": self.others})
        self.check(status in (200, 201, 202) and bool(out.get("job")), "a job begins on %s: %s" % (self.old, out.get("job") or out))
        return out.get("job") or ""

    def named(self, job):
        """How the job that ran at the takeover ended, by the record of the machine it ran on. One that a takeover cut has no
        record left (it was in that machine's memory): then its end in the audit log, as the new one wrote it."""
        got = (self.record(self.old) or {}).get(job) or {}
        if got.get("state") not in (None, "", "waiting", "running"):
            return self.check(True, "the job that ran is on record on %s: %s%s" % (
                self.old, got["state"], ", " + str(got.get("error")) if got.get("error") else ""))
        try:
            log = controlsync.activity_api(self.folder).get("entries") or []
        except KiwiError as e:
            log = [{"what": str(e)}]
        end = next((e for e in log if e.get("job") == job and e.get("result")), {})
        self.check(bool(end), "the job that ran has its end in the audit log: %s%s" % (
            end.get("result") or "nothing", ", not reached: " + ", ".join(end.get("left") or []) if end.get("left") else ""))

    def run(self, down="", up="", cut=None, reset="", job=False, force=False):
        before = self.data()
        self.check(wait(self.fresh, 90) is not None, "%s is the spare and has the newest network data" % self.new)
        self.logins()
        watch = Watch(self.ask, (self.old, self.new))
        self.check(in_charge(watch.look()) == self.old, "%s is the control node" % self.old)
        ahead = self.clock(self.old)
        ran = self.begin() if job else ""
        if down:
            self.outside(down, "%s is switched off" % self.old)
            self.check(wait(lambda: self.ask(self.old) is None, 120) is not None, "%s is silent" % self.old)
        watch.start()
        t0, p = time.time(), self.take(force)
        if ran and cut is None and not down and not force:
            p = self.after_the_job(p, ran, watch)
        if cut is not None:
            time.sleep(cut)
            self.outside(reset, "%s loses its power %d s into it" % (self.new, cut))
            self.ended(p, 400)          # (it says that it did not hear the end, or that it did)
            self.check(wait(lambda: in_charge(watch.look()) != "", 1200) is not None, "one of the two is the control node after it")
            who = in_charge(watch.look())
            say("  it is %s" % who)
            if who != self.new:
                self.check(wait(self.fresh, 600) is not None, "%s runs as the spare again" % self.new)
                p, cut = self.take(), None
            else:
                self.check(wait(self.log_in, 300) is not None, "a login opens its store")
        if cut is None:
            self.check(self.ended(p, 600) == 0, "the takeover ends well")
        self.check(wait(lambda: in_charge(watch.look()) == self.new, 180) is not None, "%s is the control node after %d s" % (self.new, time.time() - t0))
        self.check(wait(lambda: acting(watch.look()) == [self.new], LONGEST) is not None,
                   "it starts automatic jobs after %d s" % (time.time() - t0))
        since = time.time()
        self.by_name(300)
        self.logins()
        self.kept(before)
        if up:
            self.outside(up, "%s is switched on again" % self.old)
        off = bool(down) and not up         # (for good: a person looked, and says so)
        if off:
            rc, out = kiwi("control", "spare", self.path, "off")
            self.check(rc == 0, "%s is no spare any more" % self.old)
        else:
            took = wait(lambda: (self.ask(self.old) or {}).get("role") == charge.SPARE, 1200)
            self.check(took is not None, "%s runs as the spare (%s s)" % (self.old, took))
            self.check(self.refuses(self.old), "%s refuses a read and a change: it is not in charge" % self.old)
        if ran and not off:
            self.named(ran)
        rc, out = kiwi("control", "run", self.path, "apply", self.new, *([] if off else [self.old]), *self.others)
        self.check(rc == 0, "the machines and the masters are applied by %s" % self.new)
        if rc:
            say("  " + "\n  ".join(out[-5:]))
        # (its own apply, detached, may restart its page: until its store is open again a login is refused)
        wait(lambda: acting(watch.look()) == [self.new] and self.answers(), 300)
        if not off:
            self.check(wait(lambda: self.fresh(self.old), 600) is not None, "%s, the spare now, has the newest network data" % self.old)
            self.once(since, ahead)
        self.by_name()
        self.kept(before)
        time.sleep(4)
        watch.over.set()
        watch.join(30)
        self.check(not watch.both, "never both at once%s" % (": both at %s s" % watch.both[:5] if watch.both else ""))
        # (its own apply, detached, may restart its page once more: waited for)
        self.check(wait(lambda: acting(watch.look()) == [self.new], 300) is not None, "%s alone acts at the end" % self.new)


def main():
    extra = argparse.ArgumentParser(add_help=False)
    extra.add_argument("--down", default="")
    extra.add_argument("--up", default="")
    extra.add_argument("--cut", type=float)
    extra.add_argument("--reset", default="")
    extra.add_argument("--back", action="store_true")
    extra.add_argument("--job", action="store_true")
    extra.add_argument("--force", action="store_true")
    extra.add_argument("--also", default="")
    opts, rest = extra.parse_known_args()
    if (opts.up and not opts.down) or (opts.cut is not None) != bool(opts.reset):
        sys.exit("drill: --up goes with --down, and --cut with --reset")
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
    password = getpass.getpass("network password: ") if sys.stdin.isatty() else sys.stdin.readline().rstrip("\n")
    d = Drill(args.fleet, args.control, args.spare, masters, password, places, {x.name: x for x in m.values()}, opts.also)
    d.run(opts.down, opts.up, opts.cut, opts.reset, opts.job, opts.force)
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
