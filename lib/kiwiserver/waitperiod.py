"""A waiting period on the control node: a controller asks for something that takes effect only after 24 hours, and anybody
who is told can stop it (docs/design/controllers.md, Credential reset; the family recovery of backlog 365 is to use it too).

Kept in one file on the disk, without a secret. Time is what this node ran, counted and written down, never the difference
of two clock times: a clock that is moved ends no waiting period, and while the node is off, when nobody can stop it, none
passes. A restart loses the last minute at most, and with a full disk what was counted since: it waits longer then.
"""
import contextlib
import hashlib
import json
import os
import threading
import time

from . import util
from .util import KiwiError

HOUR = 3600


class WaitPeriod:
    HOURS = 24              # so long it waits
    OPEN_DAYS = 7           # so long it can be finished after that, then it ends
    KNOWN_DAYS = 7          # so long a second controller must have been an admin's when it was asked for, to confirm it
    REMIND = (6, 21)        # hours after it was asked for: everybody is told once more
    SAVE = (60, HOUR)       # seconds between two writes of the time that ran: while one is under way, and else

    def __init__(self, path, clock=time.monotonic, now=time.time):
        self.path, self.clock, self.now = path, clock, now
        self.lock = threading.RLock()       # held by who finishes it, too: a stop comes before that or after it
        self._last, self._saved, self._behind = None, 0, False
        self.load()

    def load(self):
        with self.lock:
            try:
                got = json.loads(util.read_text(self.path))
                self.ran, self.known = float(got["ran"]), {str(k): float(v) for k, v in got["known"].items()}
                self.request, self.last = got.get("request") or None, got.get("last") or None
                self.out = {str(n): [str(k), str(by)] for n, (k, by) in (got.get("out") or {}).items()}
            except (OSError, ValueError, KeyError, TypeError, AttributeError):
                self.ran, self.known, self.request, self.last, self.out = 0.0, {}, None, None, {}
            self._last, self._saved = self.clock(), self.ran

    def _text(self, **other):
        return json.dumps(dict({"ran": round(self.ran, 1), "known": self.known, "request": self.request, "last": self.last,
                                "out": self.out}, **other),
                          sort_keys=True) + "\n"

    def _save(self):
        util.write_text(self.path, self._text(), 0o600)
        self._saved, self._behind = self.ran, False

    def _keep(self):
        """Written down when the disk takes it. When not, it counts on in memory, and the next minute tries again: who only
        looks gets an answer from a full disk, too."""
        try:
            self._save()
        except OSError as e:
            if not self._behind:
                util.warn("control: %s could not be written (%s): its time counts on in memory" % (os.path.basename(self.path), e))
            self._saved, self._behind = self.ran, True

    def _count(self):
        now = self.clock()
        self.ran, self._last = self.ran + max(0.0, now - self._last), now

    def pause(self):
        """The time until now does not count: another machine is the control node, and nobody can stop it here."""
        with self.lock:
            self._last = self.clock()

    @staticmethod
    def _sum(name, key):
        return hashlib.sha256(("%s|%s" % (name, key)).encode()).hexdigest()

    def left(self):
        """Seconds until it can be finished; 0: now. None: nothing is asked."""
        with self.lock:
            self._count()
            r = self.request
            return None if r is None else 0 if r.get("confirmed") else max(0, self.HOURS * HOUR - (self.ran - r["ran"]))

    def tick(self, who, may=None):
        """The time counted, and what became of the request: "remind" (REMIND, once each), "ready" once, or why it ended: "gone"
        (the controller that asked is none any more, or has another key), "over". (what, the request) or None. `who`:
        {controller: its key}; `may`: the ones of them that may confirm, noted from when on (None: not known now)."""
        with self.lock:
            self._count()
            known = self.known
            if may is not None:
                now = {self._sum(n, who[n]) for n in may if n in who}
                known = dict({k: v for k, v in known.items() if k in now}, **{k: self.ran for k in now - set(known)})
            r, said = self.request, None
            ran = self.ran - r["ran"] if r else 0
            due = sum(ran >= h * HOUR for h in self.REMIND)
            if r and who.get(r["name"]) != r["key"]:
                said = "gone"
            elif r and ran > (self.HOURS + self.OPEN_DAYS * 24) * HOUR:
                said = "over"
            elif r and not r.get("ready") and not self.left():
                said, self.request = "ready", dict(r, ready=True, said=int(self.now()))
            elif r and not r.get("ready") and due > r.get("reminded", 0):
                said, self.request = "remind", dict(r, reminded=due, said=int(self.now()))
            if said in ("gone", "over"):
                self.request, self.last = None, self._ended(r, said, "")
            if said or known != self.known or self.ran - self._saved >= self.SAVE[0 if r or self._behind else 1]:
                self.known = known
                self._keep()
            return (said, r) if said else None

    def ask(self, name, key):
        with self.lock:
            if self.request:
                raise util.NamedError("wait-asked", "%s asked already" % self.request["name"])
            self._count()
            at, before = int(self.now()), (self.last or {}).get("asked", 0)
            if 0 <= before - at < 60:       # (with the name it says which request is meant: never the one before)
                at = before + 1
            self.request = {"name": name, "key": key, "ran": self.ran, "at": at}
            try:
                self._save()                # (not on the disk: not asked)
            except OSError as e:
                self.request = None
                raise KiwiError("it could not be written down (%s): nothing was asked" % e)
            return self.request

    def _ended(self, r, how, by):
        return {"name": r["name"], "asked": r["at"], "how": how, "by": by, "at": int(self.now())}

    def _meant(self, which):
        """`which`: (who asked, when) as it was shown to who answers now. Another request is under way: KiwiError."""
        r = self.request
        if r is not None and which is not None and tuple(which) != (r["name"], r["at"]):
            raise util.NamedError("wait-other", "%s asked meanwhile: look again" % r["name"])

    def stop(self, by, how="stopped", which=None):
        """The request that ends with it, or None: there was none. The next one waits anew."""
        with self.lock:
            self._meant(which)
            r = self.request
            if r is None:
                return None
            self._count()
            self.request, self.last = None, self._ended(r, how, by)
            try:
                self._save()
            except OSError:                 # (a full disk: without the file nothing is asked after a restart either; what it
                self._behind = True         # knows of the controllers is written again with the next minute)
                with contextlib.suppress(FileNotFoundError):
                    os.remove(self.path)
            return r

    def may_confirm(self, name, key):
        """Why this controller may not confirm the request; "" when it may."""
        with self.lock:
            r = self.request
            if r is None:
                return "nothing was asked"
            if name == r["name"] or key == r["key"]:
                return "another controller confirms it, not the one that asked"
            if r["ran"] - self.known.get(self._sum(name, key), r["ran"]) < self.KNOWN_DAYS * 24 * HOUR:
                return "%s has not been an admin's controller for %d days yet, as counted here" % (name, self.KNOWN_DAYS)
            return ""

    def confirm(self, name, key, which):
        with self.lock:
            self._meant(which)
            why = self.may_confirm(name, key)
            if why:
                raise KiwiError(why)
            was, self.request = self.request, dict(self.request, confirmed=name)
            try:
                self._save()                # (not on the disk: not confirmed)
            except OSError as e:
                self.request = was
                raise KiwiError("it could not be written down (%s): nothing was confirmed" % e)
            return self.request

    def put_out(self, name, key, by):
        """A controller that cannot be removed now: noted, until `back`. It has no say here from then on (the caller's
        `who`), which ends its request with the next look."""
        with self.lock:
            self.out = dict(self.out, **{name: [key, by]})
            self._keep()

    def back(self, name):
        with self.lock:
            self.out = {n: x for n, x in self.out.items() if n != name}
            self._keep()

    def done_text(self, by):
        """The file as it is once the request is done: put in place together with what was asked for, then load()."""
        with self.lock:
            self._count()
            return self._text(request=None, last=self._ended(self.request, "done", by))
