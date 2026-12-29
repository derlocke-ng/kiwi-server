"""One form, one fresh account login. Only random references travel through the browser."""
import hashlib
import secrets
import threading
from dataclasses import dataclass

from . import may
from .util import KiwiError

SECONDS = 300
MAX_AGE = 60
EXPIRED = "Start again. The confirmation has ended."


@dataclass
class Action:
    login: str
    user: str
    what: str
    typed: str
    key_id: bytes
    started: float
    confirmed: float = None
    proof: str = ""

    def valid(self, control):
        now = control.clock()
        return (0 <= now - self.started < SECONDS and
                (self.confirmed is None or 0 <= now - self.confirmed < MAX_AGE))

    def check(self, control, what, user, key):
        """Under the store lock, even if a job held it while the page waited."""
        got = control._logins.get(self.login)
        if (self.confirmed is None or not self.valid(control) or self.what != what or self.user != user
                or not got or got[0] != user or control._state(got)[0] != "open" or control.role_of(user) != "admin"
                or user[8:] in control.barred()[1] or self.key_id != hashlib.sha256(key.encode()).digest()):
            raise KiwiError(EXPIRED)
        self.confirmed = None


class FreshLogins:
    def __init__(self, control):
        self.control = control
        self._lock = threading.Lock()
        self._forms = {}

    def begin(self, token, what, typed, key):
        c = self.control
        user, login = c.page_login(token)
        if not login or not user.startswith("account:") or c.session(token) != user or c.role_of(user) != "admin":
            raise KiwiError("Log in with your admin account first.")
        if not key:
            raise KiwiError("Show a new recovery key first.")
        typed = "".join(typed.split())
        if len(typed) != 8:
            raise KiwiError("Type the last 8 characters of the new recovery key.")
        action = Action(login, user, what, typed, hashlib.sha256(key.encode()).digest(), c.clock())
        ref = secrets.token_urlsafe(24)
        # Drop the fields even when the browser never returns. An old timer cannot drop a later form.
        timer = threading.Timer(SECONDS, self._expire, args=(login, ref))
        timer.daemon = True
        with self._lock:
            self._discard(login)
            self._forms[login] = ref, action, timer
        timer.start()
        return ref

    def _discard(self, login):
        entry = self._forms.pop(login, None)
        if entry:
            entry[2].cancel()

    def _expire(self, login, ref):
        with self._lock:
            if login in self._forms and self._forms[login][0] == ref:
                del self._forms[login]

    def confirm(self, ref, person, groups):
        """The callback lacks the Strict session cookie. Issue a new proof for a same-origin POST."""
        with self._lock:
            for login, (start, action, _) in self._forms.items():
                if start == ref and action.confirmed is None:
                    if not action.valid(self.control) or action.user != "account:" + person or may.role_of_groups(groups) != "admin":
                        self._discard(login)
                        return None
                    action.confirmed = self.control.clock()
                    action.proof = secrets.token_urlsafe(24)
                    return action.proof
        return None

    def take(self, token, proof):
        c = self.control
        user, login = c.page_login(token)
        with self._lock:
            _, action, _ = self._forms.get(login, (None, None, None))
            if not action or action.confirmed is None or not proof.isascii() or not secrets.compare_digest(action.proof, proof):
                return None
            self._discard(login)
        if action.valid(c) and c.session(token) == user == action.user and c.network_mode() == "accounts":
            return action
        return None
