"""The machines' own WireGuard keys made new (docs/design/rotate-machine-keys.md).

Each machine makes its next key itself (`kiwi-stack wg-key make`); only the public half travels. One master after the
other: the master and its standby masters take the next key beside the one the machine has (WireGuard gives the
machine's address to the one that sent something last: vpn-server's run.sh), then the machine's config names it, and
when the master has heard from it the old one goes. The machine keeps both configs until its master answers, and takes
the other one after 150 s of silence (kiwi-stack's wg-key.sh).

Every step can be done twice, and what is under way is in secrets/rotation.json ("machine_key"), written to the disk
(`keep`) before the machine is told anything: a run that is cut off is finished by the next one.

A machine that was installed anew holds none of its keys any more: it gets one made here, as at its first install, the
same way (`here`).
"""
import os
import shlex
import time

from . import remote, util, wgeasy, wgplain
from .util import KiwiError

WHAT = "machine_key"
PAIRED = 40         # seconds a master may take until its VPN server has a pair (run.sh looks every 10 s)
ANSWERED = 60       # seconds after an apply until the machine's tunnel is expected with its next key
LOOK = 3
SPARE_ASK = "KIWI_SPARE_ASK"        # a folder of the control node's while it runs this as a job: spare_knows
SPARE_WAIT = 75     # seconds until its answer at most (Control.spare_first takes 60)
SPARE_BEHIND = "the spare control node does not have the new keys and passwords yet (%s): until it does, do not take over with it"

HAS = "test -x /usr/local/bin/kiwi-stack && /usr/local/bin/kiwi-stack wg-key has %s >/dev/null 2>&1 && echo yes || echo no"
MAKE = "/usr/local/bin/kiwi-stack wg-key make"
TIDY = "/usr/local/bin/kiwi-stack wg-key tidy"
# the pairs a master's VPN server has: "OLD NEW ADDRESS old|new" a line (vpn-server's run.sh)
PAIRS = ('[ -f /etc/kiwi-server/stack.env ] && . /etc/kiwi-server/stack.env\n'
         '"${STACK_RUNTIME:-podman}" exec "${STACK_PREFIX:-km}-vpn-server" cat /run/kiwi-next')


def spare_knows(wait=SPARE_WAIT):
    """The control node that runs this as a job gives its spare what is on the disk by now, and answers when the spare has
    it: a spare that takes over in the middle knows both keys of a machine. "" (also without a spare), else why it has it not."""
    folder = os.environ.get(SPARE_ASK)
    if not folder:
        return ""
    ask = "%d.%d" % (os.getpid(), time.monotonic_ns())
    try:
        util.write_text(os.path.join(folder, "ask"), ask, 0o600)
        end = time.monotonic() + wait
        while time.monotonic() < end:
            try:
                got = util.read_text(os.path.join(folder, "said")).split("\n", 1)
            except OSError:
                got = [""]
            if got[0] == ask:
                return got[1].strip()
            time.sleep(0.2)
    except OSError as e:
        return str(e)
    return "the control node did not say"


def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%S%z")


# ---- what the network's data says -----------------------------------------------------------------
def _conf(fleet, master, host):
    from . import cli
    return fleet.resolve_path("secrets/%s.conf" % cli.conf_stem(fleet, master, host.hostname))


def _client(peers, host):
    return next((c for c in peers.state["clients"].values() if c.get("name") == host.hostname), None)


def _reads(fleet, host, path):
    """Does the machine take this config, and not one the fleet file names in its place? With the mesh app its first tunnel is
    the mesh app's `config_a`: the VPN client's setting is another VPN's then. A further master's (`@`) is never named there."""
    raw = getattr(host, "role_settings_raw", None) or {}
    named = (raw.get("mesh") or {}).get("config_a") or (
        "" if "mesh" in (getattr(host, "modules", None) or []) else (raw.get("vpn-client") or {}).get("wireguard_config"))
    return not named or os.path.realpath(fleet.resolve_path(str(named))) == os.path.realpath(path) or "@" in os.path.basename(path)


def tunnels(fleet, host):
    """The masters this machine has a tunnel to with a key of its own there: a config, and a peer on a master with plain
    WireGuard. [] for a machine in RAM: it forgets its key at each boot, and its boot medium brings the one it has."""
    from . import unlock
    if unlock._way(host) == "in RAM":
        return []
    out = []
    for m in fleet.masters():
        if m.name != host.name and wgplain.plain(m) and os.path.isfile(_conf(fleet, m, host)) \
                and _reads(fleet, host, _conf(fleet, m, host)) and _client(wgplain.Peers(fleet, m), host):
            out.append(m)
    return out


def under_way(state):
    """{machine: {begun, why, at: {master: {old, new, here, given}}}}: the machines whose key is being rotated."""
    return dict((state.get(WHAT) or {}).get("pending") or {})


def pending(fleet, state):
    return [n for n in under_way(state) if n in fleet.hosts]


def on_master(state, master):
    """The machines with two keys on this master just now: its own key is not rotated meanwhile."""
    return sorted(n for n, e in under_way(state).items() if master in (e.get("at") or {}))


class Rotation:
    """One run. `keep` writes the open secret store to the disk; `reach(host)` gives the SSH target."""

    def __init__(self, fleet, keep=lambda: None, reach=None, say=util.say, sleep=time.sleep, clock=time.time):
        from . import rotate
        self.fleet, self.say, self.sleep, self.clock = fleet, say, sleep, clock
        self.reach = reach or remote.reach
        self._keep, self._rotate = keep, rotate
        self.state = rotate.load(fleet)
        self._spare = ""

    def tell_spare(self):
        """Before a machine gets its next key: the spare control node has both. One that is off does not stop it; it is said."""
        why = spare_knows()
        if bool(why) != bool(self._spare):
            self.say("the spare control node does not have the new WireGuard keys yet (%s): until it does, do not take over with it" % why
                     if why else "the spare control node has the new WireGuard keys")
        self._spare = why

    def save(self):
        self._rotate._save(self.fleet, self.state)
        self._keep()

    # ---- who ----
    def begin(self, names=(), why=""):
        """The named machines, or every machine with such a tunnel when none waits yet, are to get new keys."""
        fleet = self.fleet
        for n in names:
            if n not in fleet.hosts:
                raise KiwiError("no such machine: %s" % n)
            if not tunnels(fleet, fleet.hosts[n]):
                raise KiwiError("%s has no WireGuard key to rotate here: it has no tunnel to a master with plain WireGuard, "
                                "or it runs in RAM and its boot medium brings the key" % n)
        book = self.state.setdefault(WHAT, {}).setdefault("pending", {})
        for n in [n for n in book if n not in fleet.hosts]:
            del book[n]                 # (removed from the network: its peers went with it)
        if not names and not book:
            names = [n for n in sorted(fleet.hosts) if tunnels(fleet, fleet.hosts[n])]
            if not names:
                raise KiwiError("no machine has a tunnel to a master with plain WireGuard")
        for n in names:
            book.setdefault(n, {"begun": _now(), "why": why, "at": {}, "done": []})
        self.save()
        return list(names) or list(book)

    def skip(self, name):
        """This machine stays as it is. Not told of its next key yet: that key is forgotten. Told: nobody knows here which
        of the two it runs with, so its masters keep both, and the next rotation goes on from there."""
        entry = under_way(self.state).get(name)
        if entry is None:
            return
        for m, e in list((entry.get("at") or {}).items()):
            master = self.fleet.hosts.get(m)
            if e.get("given") or master is None or name not in self.fleet.hosts:
                continue
            peers = wgplain.Peers(self.fleet, master)
            if peers.next_key(self.fleet.hosts[name].hostname, None):
                wgplain.push_all(self.fleet, master)
            del entry["at"][m]
        kept = {m: e for m, e in (entry.get("at") or {}).items() if e.get("given")}
        del self.state[WHAT]["pending"][name]
        if kept:
            self.state[WHAT].setdefault("both", {})[name] = kept
        self.save()
        self.say("%s: skipped%s" % (name, " (its masters keep both of its WireGuard keys)" if kept else ""))

    # ---- one machine ----
    def _carriers(self, master):
        return [master] + list(self.fleet.standbys(master.name))

    def _pairs(self, host):
        """{(old, new): "old" or "new"} on a master or standby master, None when its VPN server does not say."""
        try:
            out = remote.run(self.reach(host), PAIRS).decode(errors="replace")
        except KiwiError:
            return None
        return {(p[0], p[1]): p[3] for p in (line.split() for line in out.splitlines()) if len(p) == 4}

    def _until(self, seconds, look):
        end = self.clock() + seconds
        while True:
            got = look()
            if got or self.clock() >= end:
                return got
            self.sleep(LOOK)

    def _make(self, host, here):
        if here:
            private, public = wgplain.new_key()
            return private, public
        try:
            said = remote.run(self.reach(host), MAKE).decode(errors="replace").split()
        except KiwiError as e:
            raise KiwiError("%s made no WireGuard key: %s" % (host.name, str(e).splitlines()[-1][:160]))
        if not said or not wgeasy.is_public_key(said[-1]):
            raise KiwiError("%s made no WireGuard key: what came back is none" % host.name)
        return "", said[-1]

    def _holds(self, host, public):
        return remote.run(self.reach(host), HAS % shlex.quote(public)).decode(errors="replace").split()[-1:] == ["yes"]

    def prepare(self, host, master, here=False):
        """The next key made, on the master and its standby masters beside the one it has, and in the machine's config
        here. Nothing on the machine's tunnel has changed after it; its next apply brings the config."""
        entry = self.state[WHAT]["pending"][host.name]
        at = entry["at"]
        both = (self.state[WHAT].get("both") or {})
        if master.name not in at and master.name in (both.get(host.name) or {}):    # skipped before, its masters have both
            at[master.name] = both[host.name].pop(master.name)
            if not both[host.name]:
                del both[host.name]
        if self._rotate.wireguard_under_way(self.fleet, self.state).get(master.name):
            raise KiwiError("the WireGuard key of the master %s is being rotated: finish that first" % master.name)
        peers = wgplain.Peers(self.fleet, master)
        client = _client(peers, host)
        e = at.get(master.name)
        if e and client["publicKey"] == e["new"]:
            if not here:
                return                  # only what comes after its end is left
            e = None                    # (installed anew right after its end: that key is gone with its disk)
        if e and client["publicKey"] != e["old"]:
            e = None                    # (put on the VPN anew meanwhile)
        if e and not e["here"] and (here or not self._holds(host, e["new"])):
            if e.get("given"):          # it was told of that key: installed anew meanwhile, or only the key's file is gone
                here = True
                self._keep_heard(host, master, peers, e)
                client = _client(peers, host)
            e = None
        if not e:
            private, public = self._make(host, here)
            e = at[master.name] = {"old": client["publicKey"], "new": public, "here": bool(here), "given": None}
            if private:
                e["private"] = private
            self.save()
        if ((client.get("next") or {}).get("publicKey")) != e["new"]:
            peers.next_key(host.hostname, e["new"])
        psk = _client(peers, host)["next"]["preSharedKey"]
        for m in self._carriers(master):
            wgplain.push(m, self.reach(m))
            pair = (e["old"], e["new"])
            if not self._until(PAIRED, lambda m=m: pair in (self._pairs(m) or {})):
                raise KiwiError("%s's VPN server does not have the next WireGuard key of %s yet: nothing changes on %s"
                                % (m.name, host.name, host.name))
            self._gate(m)
        path = _conf(self.fleet, master, host)
        text = util.read_text(path)
        if wgeasy.config_public(text) != e["new"]:
            util.write_text(path, wgeasy.with_own_key(text, e["new"], psk, e.get("private") or ""), 0o600)
            self.state[WHAT].setdefault("named", {})[host.name] = _now()    # (install media from before: rotate.media_outdated)
        if not e.get("given"):
            e["given"] = _now()
        self.save()                     # on the disk before the machine hears of it: its masters' next pieces come from there

    def _keep_heard(self, host, master, peers, e):
        """Before the next key of a machine is replaced by another one: when its tunnel runs with it, it stays as the
        machine's key until the other one is heard, and the one from before goes."""
        if (_client(peers, host).get("next") or {}).get("publicKey") != e["new"]:
            return
        pairs = self._pairs(master)
        if pairs is None:
            raise KiwiError("%s's VPN server does not say which WireGuard key %s runs with: nothing changes" % (master.name, host.name))
        if pairs.get((e["old"], e["new"])) == "new":
            peers.take_next(host.hostname)
            self._keep()

    def _gate(self, master):
        """The unlock tunnels' gate on this master (bootrelay) knows a machine by its WireGuard key: both, meanwhile."""
        from . import bootrelay
        if master.name in bootrelay._record(self.fleet)["masters"]:
            bootrelay.setup_master(master, self.reach(master))

    def settle(self, host, master, wait=0):
        """The master heard from the next key: the old one goes. "" when it is done, else why it waits."""
        entry = self.state[WHAT]["pending"][host.name]
        e = entry["at"].get(master.name)
        peers = wgplain.Peers(self.fleet, master)
        if _client(peers, host)["publicKey"] != e["new"]:
            pair = (e["old"], e["new"])
            if self._until(wait, lambda: (self._pairs(master) or {}).get(pair) == "new") is not True:
                return "%s has not heard its next WireGuard key yet" % master.name
            peers.take_next(host.hostname)
            self._keep()
        wgplain.push_all(self.fleet, master)
        try:
            self._gate(master)
        except KiwiError as err:        # (it has both: the machine gets in; the master's next apply takes the old one out)
            util.warn(str(err))
        del entry["at"][master.name]
        if master.name not in entry["done"]:
            entry["done"].append(master.name)
        self.save()
        return ""

    def one(self, host, apply, here=False):
        """The machine's keys, one master after the other. "" when all are new, else why it waits."""
        for m in tunnels(self.fleet, host):
            entry = under_way(self.state).get(host.name)
            if entry is None:
                return ""               # (its apply ended it: heard)
            if m.name in entry["done"]:
                continue
            self.prepare(host, m, here)
            if self.settle(host, m) == "":      # (an earlier run came this far)
                continue
            self.tell_spare()
            if apply(host.name) != 0:
                return "its update did not finish"
            self.state = self._rotate.load(self.fleet)      # (an apply notes things of its own)
            if m.name not in (under_way(self.state).get(host.name) or {}).get("at", {}):
                continue
            why = self.settle(host, m, ANSWERED)
            if why:
                return why
        return self.ended(host)

    def ended(self, host):
        """Every master done: the machine leaves the list, and keys no config names go from it."""
        if host.name in under_way(self.state):
            del self.state[WHAT]["pending"][host.name]
            last = self.state.setdefault("last", {})
            last["machine-key:" + host.name] = last["machine-key"] = _now()
            self.save()
        try:
            remote.run(self.reach(host), TIDY)
        except KiwiError:               # (a key file nobody uses: the next run takes it out)
            pass
        return ""


def heard(fleet, names, keep=lambda: None, reach=None, say=util.say):
    """After an apply of these machines: the ones whose master heard their next key are done. Their names."""
    r = Rotation(fleet, keep, reach, say)
    out = []
    for n in [n for n in pending(fleet, r.state) if n in names]:
        h, entry = fleet.hosts[n], under_way(r.state)[n]
        for m in list(entry["at"]):
            try:
                if entry["at"][m].get("given") and m in fleet.hosts and r.settle(h, fleet.hosts[m]) == "":
                    say("%s: its new WireGuard key works on %s, the old one is gone there" % (n, m))
            except KiwiError as e:      # (both keys work: the next apply or the control node ends it)
                util.warn("%s: the rotation of its WireGuard key goes on later: %s" % (n, e))
        if not entry["at"] and {m.name for m in tunnels(fleet, h)} <= set(entry["done"]):
            r.ended(h)
            out.append(n)
    return out


def lost(fleet, hosts, reach=None):
    """[(machine, master)]: the machines whose config names a key that was made on them and that they do not hold: they
    were installed anew. One that is not reached now is not among them (its apply says so)."""
    import concurrent.futures
    ask = [(h, m) for h in hosts for m in tunnels(fleet, h) if wgeasy.own_key(util.read_text(_conf(fleet, m, h)))]
    if not ask:
        return []
    r = Rotation(fleet, reach=reach)

    def gone(pair):
        try:
            return not r._holds(pair[0], wgeasy.config_public(util.read_text(_conf(fleet, pair[1], pair[0]))))
        except KiwiError:
            return False
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(16, len(ask))) as pool:
        return [p for p, no in zip(ask, pool.map(gone, ask)) if no]


def again(fleet, host, master, keep=lambda: None, reach=None, say=util.say):
    """A machine that does not hold the key it made any more gets one made here, as at its first install: before its role
    is made. The key from before works until the master hears the new one."""
    r = Rotation(fleet, keep, reach, say)
    entry = r.state.setdefault(WHAT, {}).setdefault("pending", {}).setdefault(
        host.name, {"begun": _now(), "why": "installed anew", "at": {}, "done": []})
    if master.name in entry["done"]:
        entry["done"].remove(master.name)
    r.prepare(host, master, here=True)
    say("%s: a new WireGuard key for %s, made here: the ones made on the machine do not outlive an install"
        % (host.name, master.name))


def for_media(fleet, host, keep=lambda: None, reach=None, say=util.say):
    """Install media wipe the machine and the keys it made: they bring one made here. The machine runs meanwhile, maybe
    with a key it is just getting: not before its master heard that one."""
    for m in tunnels(fleet, host):
        if not wgeasy.own_key(util.read_text(_conf(fleet, m, host))):
            continue
        r = Rotation(fleet, keep, reach, say)
        e = ((under_way(r.state).get(host.name) or {}).get("at") or {}).get(m.name)
        if e and e.get("given") and r.settle(host, m):
            raise KiwiError("%s is getting a new WireGuard key and %s has not heard it yet: make its install media after that"
                            % (host.name, m.name))
        again(fleet, host, m, keep, reach, say)


def rotate(fleet, apply, names=(), waive=(), why="", keep=lambda: None, reach=None, say=util.say):
    """New WireGuard keys on the named machines (all that wait, or all, when none is named). The ones that still wait."""
    r = Rotation(fleet, keep, reach, say)
    for n in waive:
        if n not in fleet.hosts:
            raise KiwiError("no such machine: %s" % n)
        r.skip(n)
    if waive and not names and not under_way(r.state):
        return []
    todo = [n for n in r.begin(names, why) if n not in waive]
    me = os.environ.get("KIWI_CONTROL_HOST")        # this node last: its apply may restart what runs this
    for n in [x for x in todo if x != me] + [x for x in todo if x == me]:
        try:
            left = r.one(fleet.hosts[n], apply)
        except KiwiError as e:
            left = str(e)
        say("%s: %s" % (n, "waits: " + left if left else "new WireGuard keys, made on it; the old ones are gone"))
    left = pending(fleet, r.state)
    if left:
        say("still on their old WireGuard keys: %s. Run this again when they are reachable; both keys work until then"
            % ", ".join(left))
    else:
        say("make a network backup now, and install media you have not used yet again: the ones from before have the old "
            "keys, and a machine does not get onto the VPN with them")
    return left


def told_own(text):
    """The public keys a machine's tunnels run with and its masters answered (its agent's report: kiwi-engine own KEY...)."""
    for line in str(text or "").splitlines():
        parts = line.split()
        if parts[:2] == ["kiwi-engine", "own"]:
            return parts[2:22]
    return []


def answered(fleet, state, machines):
    """The machines the control node goes on with: their agents say that a next key works, or one master is done (an apply
    ended its part, `heard`) and the next one not begun."""
    out = []
    for n in pending(fleet, state):
        entry = under_way(state)[n]
        new = {e["new"] for e in entry["at"].values() if e.get("given")}
        if new & set(told_own(machines.get(n))) or (entry.get("done") and not entry["at"] and machines.get(n)):
            out.append(n)
    return out

