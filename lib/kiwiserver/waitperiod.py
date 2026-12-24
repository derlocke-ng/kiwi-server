"""A waiting period on the control node: a controller asks for something that takes effect only after 24 hours, and anybody
who is told can stop it (docs/design/controllers.md, Credential reset; the family recovery of backlog 365 is to use it too).

Kept in one file on the disk, without a secret. Time is what this node ran, counted and written down, never the difference
of two clock times: a clock that is moved ends no waiting period, and while the node is off, when nobody can stop it, none
passes. A restart loses the last minute at most.
"""
import hashlib
import json
import threading
import time

from . import util
from .util import KiwiError

HOUR = 3600


class WaitPeriod:
    HOURS = 24              # so long it waits
    OPEN_DAYS = 7           # so long it can be finished after that, then it ends
    KNOWN_DAYS = 7          # so long a second controller must have been one when it was asked for, to confirm it
    SAVE = (60, HOUR)       # seconds between two writes of the time that ran: while one is under way, and else

    def __init__(self, path, clock=time.monotonic, now=time.time):
        self.path, self.clock, self.now = path, clock, now
        self.lock = threading.RLock()       # held by who finishes it, too: a stop comes before that or after it
        self._last, self._saved = None, 0
        self.load()

    def load(self):
        with self.lock:
            try:
                got = json.loads(util.read_text(self.path))
                self.ran, self.known = float(got["ran"]), {str(k): float(v) for k, v in got["known"].items()}
                self.request, self.last = got.get("request") or None, got.get("last") or None
            except (OSError, ValueError, KeyError, TypeError, AttributeError):
                self.ran, self.known, self.request, self.last = 0.0, {}, None, None
            self._last, self._saved = self.clock(), self.ran

    def _text(self, **other):
        return json.dumps(dict({"ran": round(self.ran, 1), "known": self.known, "request": self.request, "last": self.last}, **other),
                          sort_keys=True) + "\n"

    def _save(self):
        util.write_text(self.path, self._text(), 0o600)
        self._saved = self.ran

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

    def tick(self, who):
        """The time counted, `who` ({controller: its key}) noted, and what became of the request: "ready" once, or why it
        ended: "gone" (the controller that asked is none any more, or has another key), "over". (what, the request) or None."""
        with self.lock:
            self._count()
            now = {self._sum(n, k) for n, k in who.items()}
            known = dict({k: v for k, v in self.known.items() if k in now}, **{k: self.ran for k in now - set(self.known)})
            r, said = self.request, None
            if r and who.get(r["name"]) != r["key"]:
                said = "gone"
            elif r and self.ran - r["ran"] > (self.HOURS + self.OPEN_DAYS * 24) * HOUR:
                said = "over"
            elif r and not r.get("ready") and not self.left():
                said, self.request = "ready", dict(r, ready=True)
            if said in ("gone", "over"):
                self.request, self.last = None, self._ended(r, said, "")
            if said or known != self.known or self.ran - self._saved >= self.SAVE[0 if r else 1]:
                self.known = known
                self._save()
            return (said, r) if said else None

    def ask(self, name, key):
        with self.lock:
            if self.request:
                raise util.NamedError("wait-asked", "%s asked already" % self.request["name"])
            self._count()
            self.request = {"name": name, "key": key, "ran": self.ran, "at": int(self.now())}
            try:
                self._save()                # (not on the disk: not asked)
            except OSError as e:
                self.request = None
                raise KiwiError("it could not be written down (%s): nothing was asked" % e)
            return self.request

    def _ended(self, r, how, by):
        return {"name": r["name"], "asked": r["at"], "how": how, "by": by, "at": int(self.now())}

    def stop(self, by, how="stopped"):
        """The request that ends with it, or None: there was none. The next one waits anew."""
        with self.lock:
            r = self.request
            if r is None:
                return None
            self._count()
            self.request, self.last = None, self._ended(r, how, by)
            self._save()                    # (a full disk: an error, and stopped until the next start all the same)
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
                return "%s has been a controller for less than %d days" % (name, self.KNOWN_DAYS)
            return ""

    def confirm(self, name, key):
        with self.lock:
            why = self.may_confirm(name, key)
            if why:
                raise KiwiError(why)
            self.request = dict(self.request, confirmed=name)
            self._save()
            return self.request

    def note(self, **more):
        with self.lock:
            if self.request:
                self.request = dict(self.request, **more)
                self._save()

    def done_text(self, by):
        """The file as it is once the request is done: put in place together with what was asked for, then load()."""
        with self.lock:
            self._count()
            return self._text(request=None, last=self._ended(self.request, "done", by))
