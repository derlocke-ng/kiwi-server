"""Which of two machines is the control node (docs/design/control-twice.md): the control node and its spare never both act.

Each keeps control/charge: its role (acting or spare), a number and the name of the machine the number stands for. Taking
over raises the number, and the higher one counts (of two equal ones, the name later in the alphabet). A person takes over
(takeover.py); nothing here ever does.

A control node whose data lies on a spare acts by itself only while it is confirmed: the spare says that it is one, or every
master says that it knows no higher number, within the last LEASE seconds. The machine that took over is asked the same of
the one before, and waits first until that one cannot act any more: it stood down, or a master has the new number and its
LEASE is over. Where neither can be confirmed (a network cut in two, a dead machine and a master that is off), no job starts
by itself on either, until a person says that the other machine is off (gone).
What a person starts runs on both, except on one that a higher number replaced.

A network without a spare has no such file, and nothing here asks anybody."""
import json
import os
import re
import shlex
import threading
import time
import urllib.parse

from . import controlsync, util
from .util import KiwiError

FILE = os.path.join("control", "charge")
HOLDERS = os.path.join("control", "spares.json")    # {machine: {urls, at, dropped}}: who has this control node's data
LEASE = 300             # seconds a confirmation counts
SETTLED = 90            # seconds the masters' agreement stands before it confirms: the other one asks them each minute too
MARGIN = 60             # more for the one that took over: a last confirmation under way, two clocks' drift
ACTING, SPARE = "acting", "spare"
NUMBER = re.compile(r"(\d{1,9}) ([A-Za-z0-9][A-Za-z0-9._-]{0,62})")
# On a master, as root: the number it knows, and "- -" for none; then the one given, when that is higher
REGISTER = r'''umask 077; d=/var/lib/kiwi-server/control; mkdir -p "$d" && exec 9>"$d/lock" && flock -w 20 9 || exit 1
was=$(cat "$d/charge" 2>/dev/null); set -- $was; n=${1:-0}; who=${2:-}
case $n in ""|*[!0-9]*) n=0; who=;; esac
if [ %(number)d -gt "$n" ] || { [ %(number)d -eq "$n" ] && [ "$(printf '%%s\n%%s\n' "$who" %(name)s | LC_ALL=C sort | tail -n 1)" != "$who" ]; }; then
    printf '%%s %%s\n' %(number)d %(name)s > "$d/charge.new" && sync "$d/charge.new" && mv -f "$d/charge.new" "$d/charge" && sync "$d" || exit 1
fi
echo "${was:-- -}"; cat "$d/charge" 2>/dev/null || echo "- -"'''
LOOK = -1               # as the number: nothing is written, only said
FAR = 1000              # a master that says a number this far above is not believed (they are rented machines)


def read(fleet_dir, me="", spare=None):
    """{role, number, name, before, free, since}. Without the file: number 0, the spare where the container is one
    (`spare`, else KIWI_CONTROL_SPARE)."""
    try:
        got = json.loads(util.read_text(os.path.join(fleet_dir, FILE)))
        if got["role"] not in (ACTING, SPARE) or not NUMBER.fullmatch("%d %s" % (got["number"], got["name"])):
            raise ValueError(got)
        return dict({"before": "", "free": True, "since": 0}, **got)
    except FileNotFoundError:
        spare = bool(os.environ.get("KIWI_CONTROL_SPARE")) if spare is None else spare
        return {"role": SPARE if spare else ACTING, "number": 0, "name": me or os.environ.get("KIWI_CONTROL_HOST") or "control",
                "before": "", "free": True, "since": 0}
    except (OSError, ValueError, KeyError, TypeError):
        # there and not readable (a damaged disk): the control node where the network's data lies in its place, which asks
        # before it does anything by itself; else the spare
        whole = os.path.isfile(os.path.join(fleet_dir, "fleet.yaml.age")) and not os.environ.get("KIWI_CONTROL_SPARE")
        return {"role": ACTING if whole else SPARE, "number": 0, "name": me or os.environ.get("KIWI_CONTROL_HOST") or "control",
                "before": "", "free": False, "since": 0, "damaged": True}


def _settled(path, data):
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    tmp = util.tmp_name(path)
    util.write_text(tmp, json.dumps(data, sort_keys=True) + "\n", 0o600)
    util.settle(tmp, path)


def write(fleet_dir, role, number, name, **more):
    """The one step that decides: the file is whole or as before, also after a power cut (util.settle). ValueError: read()
    would not take it."""
    got = dict({"role": role, "number": int(number), "name": name}, **more)
    if role not in (ACTING, SPARE) or not NUMBER.fullmatch("%d %s" % (got["number"], name)):
        raise ValueError("not a number of a control node: %d %s" % (got["number"], name))
    got.pop("damaged", None)
    _settled(os.path.join(fleet_dir, FILE), got)
    return got


def above(mine, numbers):
    """One more than every number known. A master's own that is far above `mine` (this machine's and the control node's) is
    not believed: they are rented machines, and a number out of reach would leave nobody one to take."""
    return 1 + max([mine] + [n for n in numbers if n - mine < FAR])


def rank(charge):
    return int(charge["number"]), str(charge["name"])


def holders(fleet_dir):
    try:
        got = json.loads(util.read_text(os.path.join(fleet_dir, HOLDERS)))
        return {str(k): v for k, v in got.items() if isinstance(v, dict)}
    except FileNotFoundError:
        return {}
    except (OSError, ValueError, AttributeError):
        return {"?": {"urls": [], "at": []}}        # (there and not readable: somebody has it, nobody can be asked)


def note_holder(fleet_dir, name, urls=(), at=(), dropped=False):
    """`name` gets this control node's data: written before it does."""
    got = holders(fleet_dir)
    now = {"urls": [u for u in urls if u], "at": list(at), "dropped": bool(dropped)}
    if got.get(name) != now:
        got[name] = now
        got.pop("?", None)
        _settled(os.path.join(fleet_dir, HOLDERS), got)


def forget_holder(fleet_dir, name):
    got = holders(fleet_dir)
    if got.pop(name, None) is not None:
        _settled(os.path.join(fleet_dir, HOLDERS), got)


def pages(fleet_dir):
    """(the control page's address, the spare's page's) as this control node noted them for its spare (note_holder: the
    spare's first); "" for one that is not known."""
    urls = max((v.get("urls") or [] for v in holders(fleet_dir).values()), key=len, default=[])
    return (urls[1], urls[0]) if len(urls) > 1 else (urls[0] if urls else "", "")


# What the agents of machines and computers ask of the control node (web.py). One that is not in charge answers 421, and they
# go on to their next address (machineagent.WAYS)
AGENTS = re.compile(r"/api/(report|machines/report|client-report|client/report|desktops/report|client/(ca|first-key|agent|profile|disk|near)|device/near|client/(join|code)/.*"
                    r"|desktops/enrol/.*|(pieces|bundle|netboot|agent)/.*)")


def refusal(name, known, host):
    """What a machine that is not in charge answers a person's program, with status 409. `name`: the one that is; `known`:
    pages(); `host`: the name it was asked at. Of the two names one leads to each machine, and both change in the same
    moment (the network's zone): so the one in charge answers at the other name than this one was asked at. No `url`
    where nobody here knows it."""
    return with_url({"error": "not-in-charge", "charge": name}, other(known, host))


def with_url(said, url):
    return dict(said, url=url) if url else said


def other(known, host):
    """"" where it is not known: never the name that this machine was asked at."""
    page, spare = known
    asked = urllib.parse.urlsplit("//" + (host or "")).hostname
    return spare if page and asked == urllib.parse.urlsplit(page).hostname else page


def ask(urls, at, ca_file, timeout=8):
    """What the machine at `at` says of itself (GET /api/charge), over HTTPS with the network's CA: {role, number, name,
    acts, unsent, url, version}, or None when it says nothing that can be trusted. `urls`: the names its certificate may have. One that
    was replaced and whose last jobs still end counts as what it still is (`ending`): it has not stood down yet. Without the
    CA file nothing counts: the system's CAs would let anybody with a certificate for the name say a higher number."""
    for url in urls:
        if url.startswith("https:") and not (ca_file and os.path.isfile(ca_file)):
            continue
        for address in list(at) or [None]:
            try:
                status, got = controlsync.Api(url, ca_file, address).call(
                    "GET", "/api/charge", timeout=timeout)
                if status == 200 and "ending" in got:
                    got = dict(got, **got["ending"])
                if status == 200 and got.get("role") in (ACTING, SPARE) and NUMBER.fullmatch("%d %s" % (got["number"], got["name"])):
                    return {"role": got["role"], "number": int(got["number"]), "name": got["name"], "acts": got.get("acts") is True,
                            "unsent": [int(x) for x in got.get("unsent") or []][:20], "url": str(got.get("url") or ""),
                            "version": str(got.get("version") or "")[:20]}
            except (KiwiError, OSError, ValueError, KeyError, TypeError, AttributeError):
                continue
    return None


def register(run, targets, number, name):
    """Each master is told the number, and says which it knew: {master: (number, name) or None for none yet}; one that did
    not answer is not in it. `targets`: {master: SSH target}."""
    said, lock = {}, threading.Lock()

    def one(master, tgt):
        try:
            lines = run(tgt, REGISTER % {"number": number, "name": shlex.quote(name)}, None, timeout=40).decode().splitlines()
        except (KiwiError, OSError, ValueError):
            return
        m = NUMBER.fullmatch(lines[0].strip()) if len(lines) == 2 else None
        if len(lines) == 2:
            with lock:
                said[master] = (int(m.group(1)), m.group(2)) if m else None
    todo = [threading.Thread(target=one, args=x, daemon=True) for x in targets.items()]
    for t in todo:
        t.start()
    for t in todo:
        t.join(60)
    with lock:
        return dict(said)


class Charge:
    """This process's side. `masters(number, name)`: register() over SSH, None while the store is closed; `replaced(charge)`:
    called once a higher number is certain."""

    def __init__(self, fleet_dir, me, masters, replaced, clock=time.time, ticks=None, ask=ask):
        self.dir, self.me, self.masters, self.replaced, self.clock = fleet_dir, me, masters, replaced, clock
        self.ticks = ticks or _ticks
        self.ask = ask
        self._confirmed = None          # (ticks, clock) of the last confirmation; none yet in this process
        self._agreed = None             # the ticks since when every master agrees, without a gap
        self._told = None               # the ticks when a master took this number (or when there was none to tell)
        self._said = {}                 # what the holders of the data said last
        self.over = None                # a higher number a master knows: (number, name)
        self.lock = threading.Lock()

    def now(self):
        return read(self.dir, self.me, spare=False)

    def _others(self):
        """holders(), without this machine: right after a takeover the network's settings still name it as the spare, and it
        never confirms itself."""
        return {n: v for n, v in holders(self.dir).items() if n != self.me}

    def asks(self):
        """Is there anybody else who could act?"""
        return bool([1 for v in self._others().values() if not v.get("dropped")]) or not self.now()["free"] or self.over is not None

    def said(self, name):
        return self._said.get(name)

    def _is_confirmed(self):
        if self._confirmed is None:
            return False
        t, c = self._confirmed          # both clocks: a paused machine's own stands still, the other may be set
        return 0 <= self.ticks() - t < LEASE and -LEASE < self.clock() - c < LEASE

    def holds(self):
        """Why this control node does nothing by itself now, for people; "" when it acts."""
        charge = self.now()
        if self.over is not None:
            return "%s is the control node now" % self.over[1]
        if charge["role"] != ACTING:
            return "this is the spare control node"
        if not charge["free"]:
            if self._told is None:
                return "no master knows yet that %s is the control node" % self.me
            left = LEASE + MARGIN - (self.ticks() - self._told)
            return "%s may still run: automatic jobs start in %d min" % (charge["before"] or "the control node before", max(1, -(-left // 60)))
        if not self.asks() or self._is_confirmed():
            return ""
        return "%s, the other control node, does not answer, and not every master does" % ", ".join(
            n for n, v in sorted(self._others().items()) if not v.get("dropped"))

    def tick(self, ca_file):
        """Once a minute, and at the start. True when something was asked."""
        with self.lock:
            return self._tick(ca_file)

    def glance(self, ca_file):
        """Between two ticks: did a machine that has the data take over? Only that; what confirms this node is tick()'s."""
        with self.lock:
            charge, data = self.now(), self._others()
            if charge["role"] != ACTING or charge.get("restored"):
                return
            heard = [self.ask(v.get("urls") or [], v.get("at") or [], ca_file, timeout=2) for v in data.values()]
            higher = [h for h in heard if h and h["role"] == ACTING and rank(h) > rank(charge)]
            if higher:
                self.replaced(max(higher, key=rank))

    def _tick(self, ca_file):
        charge, data = self.now(), self._others()
        if charge["role"] != ACTING or not (data or not charge["free"] or self.over is not None):
            return False
        mine = rank(charge)
        restored = charge.get("restored")           # (a person brought the network back here: this one counts)
        begun = (self.ticks(), self.clock())        # (a confirmation counts from before it was asked for)
        heard = {n: self.ask(v.get("urls") or [], v.get("at") or [], ca_file) for n, v in data.items()}
        self._said = heard
        higher = [h for h in heard.values() if h and h["role"] == ACTING and rank(h) > mine]
        if higher:
            top = max(higher, key=rank)
            if restored:
                self._raise(rank(top), charge)
            else:
                self.replaced(top)
            return True
        # nobody who has this node's data holds a higher number: none of them took over. One that says "spare" confirms this
        # node; a lower one that still acts does not yet: it stands down when it asks here, within a minute
        for n, h in heard.items():
            if h is not None and data[n].get("dropped"):        # it is there after all: its word is needed again
                note_holder(self.dir, n, data[n].get("urls") or [], data[n].get("at") or [])
                data[n]["dropped"] = False
        asked = [h for n, h in heard.items() if not data[n].get("dropped")]
        stood_down = bool(asked) and all(h is not None and h["role"] == SPARE for h in asked)
        if stood_down and charge["free"]:
            self._confirmed, self.over, self._agreed = begun, None, None
            return True
        known = self.masters(*mine)
        if known is None:
            self._agreed = None
        else:
            above = [k for k in known["said"].values() if k and mine < k and k[0] - mine[0] < FAR]
            if above and restored:
                self._raise(max(above), charge)
                return True
            # a higher number heard before stays while no master says it any more: one in RAM forgot it at a reboot, the one
            # that held it may not answer (review of 25 Dec 2026). It goes when the spare says "spare" (above), when this
            # one's number is higher, or when a person says the other one is off
            if self.over is not None and mine < self.over:
                above.append(self.over)
            self.over = max(above) if above else None
            if above:
                self._confirmed = self._agreed = None
                return True
            if charge["free"]:
                if known["all"] and all(known["said"].get(m) == mine for m in known["all"]):
                    self._agreed = begun[0] if self._agreed is None else self._agreed
                    if begun[0] - self._agreed >= SETTLED:
                        self._confirmed = begun
                else:
                    self._agreed = None
            elif known["said"] or not known["all"]:
                self._told = self.ticks() if self._told is None else self._told
        if not charge["free"] and (stood_down or (self._told is not None and self.ticks() - self._told >= LEASE + MARGIN)):
            write(self.dir, **dict({k: v for k, v in charge.items() if k != "restored"}, free=True))
            if stood_down or (known and known["all"] and all(known["said"].get(m) == mine for m in known["all"])):
                self._confirmed = begun         # (else its first word, or the masters', at the next minute)
        return True

    def _raise(self, top, charge):
        """A number above `top`, and the wait of one that took over."""
        more = {"restored": True} if charge.get("restored") else {}
        write(self.dir, ACTING, top[0] + 1, self.me, before=top[1] if top[1] != self.me else "", free=False, since=int(self.clock()), **more)
        self.over = self._told = self._confirmed = None

    def gone(self):
        """A person says that the other machine is off, and that this is the control node: nobody waits for its word until it
        answers again. With a higher number known somewhere, a number above it, and the wait of one that took over."""
        with self.lock:
            charge = self.now()
            for n, v in self._others().items():
                if n != "?" and (self._said.get(n) or {}).get("role") != SPARE:
                    note_holder(self.dir, n, v.get("urls") or [], v.get("at") or [], dropped=True)
            if self.over is not None:
                self._raise(max(rank(charge), self.over), charge)
            elif not charge["free"]:
                write(self.dir, **dict({k: v for k, v in charge.items() if k != "restored"}, free=True))


def _ticks():
    """Seconds that go on while the machine sleeps."""
    return time.clock_gettime(getattr(time, "CLOCK_BOOTTIME", time.CLOCK_MONOTONIC))
