"""A phone or computer joins by its person's login (docs/design/controllers.md, "Joining is logging in").

The device sends its public key and gets the address of a page. There its person logs in with the network's accounts. With a second
factor required for that person the login is the yes. Without the rule it can count after a day with only strong ways in.
Otherwise the request waits for a yes from a device of theirs, another admin, or the
recovery key. A request is an entry in memory for fifteen minutes. Only its id, which that device alone knows, says how it stands.
"Log in on another device" (`elsewhere`): the request stands under Controllers for whoever may let controllers in, and becomes a device
of the person who allows it there. A taken name gets a number, and the device that has it stays. After the login the new one hears that
its person has one of that name already (`yours`). Asked with `replace` it puts that one's key out, once its own was used.
A shared computer asks for a login instead (`session`): a login of the control page, sealed to its key, and no controller.

What joined within the last seven days ("That was not me") and whose joins are stopped is in joins.json beside the audit log."""
import base64
import contextlib
import json
import os
import re
import secrets
import threading
import time
from dataclasses import dataclass, field

from . import emergencylogin, pagelock, store as storemod, util
from .util import KiwiError

SECONDS, SESSION_SECONDS = 900, 300
EACH, ALL = 3, 200              # open requests of one address, and of all
KEPT = 7 * 86400                # how long "That was not me" is offered
FACTOR_SUM = re.compile(r"[0-9a-f]{64}")
NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,27}")
OPEN = ("login", "yes")
FULL = "Three requests from here wait already. Cancel one, or try again in 15 minutes."


def check_fingerprint(name, expected, fingerprint):
    """Check a person's Allow against the device still waiting under this name."""
    if not fingerprint:
        raise util.NamedError("fingerprint-missing", "Compare the fingerprint first: %s." % expected)
    if fingerprint != expected:
        raise KiwiError("%s asks with another key now, with the fingerprint %s: compare it again" % (name, expected))


def factor_warning(person, error):
    util.warn("control: whether %s needs a second factor could not be read: %s" % (person, error))


@dataclass
class Ask:
    id: str
    name: str
    key: str
    client: str
    address: str
    since: float
    until: float
    session: bool = False
    state: str = "login"        # login, yes, in, refused
    reason: str = ""            # of a refusal: no-role, not-allowed, account-blocked
    person: str = ""
    factor: bool = False        # this login can let the device in
    factors: str = ""           # which optional factors it relied on
    credential: str = ""        # which password it was, as the accounts number them
    proof: str = field(default="", repr=False)
    key_yes: bool = False       # the recovery key said yes
    asked: str = ""             # the name it asked with: a taken one got a number
    replace: bool = False       # its person chose that it takes the place of their device of that name
    old: dict | None = None     # that device, {name: sum of its key}, from the moment they were told of it; {}: there was none
    elsewhere: bool = False     # its person logs in on another device
    there: bool = False         # and did
    emergency: str = ""         # its emergency login, which has no name before the login
    token: str = field(default="", repr=False)

    @property
    def new_factor(self):
        return self.state == "yes" and not self.factor and bool(self.factors)

    @property
    def fingerprint(self):
        return storemod.fingerprint(self.key)

    @property
    def kind(self):
        return "computer" if self.client == "kiwi-server" else "phone"


class JoinLogins:
    def __init__(self, control):
        self.c, self.path = control, os.path.join(control.dir, "joins.json")
        self._lock, self._asks, self._going = threading.RLock(), {}, threading.Lock()
        self._unsaved, self._odd_keys, self._looked = None, {}, -1e9
        self._factors_path = os.path.join(control.dir, "factors.json")
        self._factors_looked, self._factors_new, self.ticks = -1e9, {}, time.monotonic
        self._know(self.kept())

    def _know(self, got):
        self.out = frozenset(r["name"] for r in got["joined"] if r.get("out"))      # put out, their keys not gone yet
        self.again_in = any(r.get("instead") for r in got["joined"])                # replaced, their old keys not gone yet
        self.unknown = sorted(n for n, s in got["stopped"].items() if s.get("credential") is None)      # stopped, their password not known yet

    # ---- what stays on the disk ----
    def kept(self):
        if self._unsaved is not None:
            return json.loads(self._unsaved)
        try:
            got = json.loads(util.read_text(self.path))
            joined, stopped = got["joined"], got["stopped"]
            if isinstance(joined, list) and all(isinstance(r, dict) and isinstance(r.get("name"), str) for r in joined) \
                    and isinstance(stopped, dict) and all(isinstance(s, dict) for s in stopped.values()):
                return {"joined": joined, "stopped": stopped}
        except FileNotFoundError:
            pass
        except (OSError, ValueError, KeyError, TypeError) as e:
            util.warn("control: %s cannot be read: %s" % (self.path, e))
        return {"joined": [], "stopped": {}}

    def _keep(self, change, anyway=False):
        """`anyway`: it counts from now on also when the disk takes nothing. The tick writes it then."""
        with self._lock:
            got = self.kept()
            change(got)
            old = self.c.clock() - KEPT
            got["joined"] = [r for r in got["joined"] if r.get("out") or float(r.get("at") or 0) > old]
            text = json.dumps(got, sort_keys=True) + "\n"
            try:
                util.write_text(self.path, text, 0o600)
                self._unsaved = None
            except OSError as e:
                if not anyway:
                    raise
                self._unsaved = text
                util.warn("control: %s counts, and is written later: %s" % (self.path, e))
            self._know(got)

    def factors_due(self):
        c, now = self.c, self.c.clock()
        with self._lock:
            if 0 <= now - self._factors_looked < 3600 or c.page_settings()[2][1] or c.charge.holds():
                return False
            self._factors_looked = now
        return not c.accounts_wait() and c.accounts_answer()

    def known_factors(self):
        """Only complete observations count. A clock set back can make an old observation unusable."""
        now = self.c.clock()
        try:
            rows = json.loads(util.read_text(self._factors_path))
            if isinstance(rows, dict) and all(FACTOR_SUM.fullmatch(r["sum"]) and type(r["since"]) in (int, float)
                                              and 0 < r["since"] <= now for r in rows.values()):
                return rows
        except (OSError, ValueError, KeyError, TypeError):
            pass
        return {}

    def note_factors(self, sums, groups=None):
        """The hourly report starts and prunes the list. A login can also see a change between reports."""
        if not isinstance(sums, dict) or groups is not None and not groups.keys() <= sums.keys():
            return {}
        with self._lock:
            before, now = self.known_factors(), self.c.clock()
            names = before if groups is None else groups
            rows = {n: before[n] for n in names if n in before}
            for name in sums.keys() & names.keys():
                value = sums[name]
                if value == "":              # the accounts could not say
                    continue
                if not isinstance(value, str) or not FACTOR_SUM.fullmatch(value):
                    return {}
                if rows.get(name, {}).get("sum") != value:
                    rows[name] = {"sum": value, "since": now}
                    self._factors_new[name] = value, self.ticks()
            if rows != before:
                util.write_text(self._factors_path, json.dumps(rows, sort_keys=True) + "\n", 0o600)
            return rows

    # ---- the requests ----
    def _sweep(self):
        now = self.c.clock()
        for ident, a in list(self._asks.items()):
            if a.until < now and a.token:       # (a login nobody fetched)
                self._end(a)
            if a.until < now and a.state == "yes" and not a.reason:
                a.state = "over"
                self.c.audit("control", "join request not answered", host=a.name, hosts=[a.name], fingerprint=a.fingerprint)
            if a.until + SECONDS < now:         # (until then its device still hears that it is over)
                self._asks.pop(ident, None)

    def _end(self, a):
        got = self.c._parts(a.token)
        if got:
            self.c.end_login(got[3])
        a.token = ""

    def _open(self, a):
        return a.state in OPEN and a.until >= self.c.clock()

    def names(self):
        """The names that requests hold: nobody else joins with one meanwhile."""
        with self._lock:
            return {a.name for a in self._asks.values() if self._open(a) and not a.session}

    def begin(self, name, key, address, client="", session=False, replace=False):
        """The request of a device, or None. NamedError "too-many": three of that address are open."""
        from .control import OWN_USERS
        c = self.c
        if not c.ready() or not NAME.fullmatch(name or "") or not storemod.is_public(key):
            return None
        other = storemod.kind_error(key, c.store.pq())
        if other:
            with self._lock:            # (nobody logged in: one line for each address, never one for each try)
                now = c.clock()
                self._odd_keys = {a: t for a, t in self._odd_keys.items() if 0 <= now - t < SECONDS}
                said = address in self._odd_keys or len(self._odd_keys) >= ALL
                if not said:
                    self._odd_keys[address] = now
            if not said:
                c.audit("?", "join refused: a controller key of the other kind", address=address)
            raise storemod.KindError(other)
        taken = dict(c.controllers())
        if key in taken.values():
            return None
        with self._lock:
            self._sweep()
            for a in [a for a in self._asks.values() if a.key == key]:
                self._drop(a)
            there = [a for a in self._asks.values() if self._open(a)]
            if len(there) >= ALL or sum(a.address == address for a in there) >= EACH:
                raise util.NamedError("too-many", FULL)
            base, n = name, 2
            while not session and (name in taken or name in c._waiting or name in self.names() or name in OWN_USERS):
                name, n = "%s-%d" % (base[:24], n), n + 1
            now = c.clock()
            a = Ask(secrets.token_urlsafe(32), name, key, client, address, now, now + (SESSION_SECONDS if session else SECONDS), session is True,
                    asked=base, replace=replace is True and not session)
            self._asks[a.id] = a
            return a

    def _drop(self, a):
        self._asks.pop(a.id, None)
        if a.token:
            self._end(a)
        if a.state == "yes" and a.until >= self.c.clock():
            self.c.audit(a.person or "?", "took back the request to manage the network", host=a.name, fingerprint=a.fingerprint)

    def _is_in(self, a):
        """Is its key a controller's already? Then nobody can refuse it any more or take it back."""
        return not a.session and (a.state == "in" or a.key in dict(self.c.controllers()).values())

    def cancel(self, ident):
        """Its device gives up. False: there is no such request, or the device is in already."""
        with self._lock:
            a = self._asks.get(ident)
            if a is None or self._is_in(a):
                return False
            self._drop(a)
            return True

    def elsewhere(self, ident):
        """Its person logs in on another device (a passkey works there only): the request stands under Controllers from now on, and its own
        page goes on working. Its state then, or None: there is no such request."""
        with self._lock:
            self._sweep()
            a = self._asks.get(ident)
            if a is None or a.session or not self._open(a):
                return None
            a.elsewhere = True
        return self.shown(a)["state"]

    def at(self, ident, address):
        """The request of this id for the page at that address, else None: the page is for the device that asked, and nobody else logs in there."""
        with self._lock:
            self._sweep()
            a = self._asks.get(ident)
            return a if a is not None and a.address == address else None

    def by(self, a):
        """Who can say yes: the person's own devices by name, then "admin" and "recovery" without a name."""
        c = self.c
        whose, barred = c.controller_persons(), c.barred()[0]
        own = sorted(n for n, p in whose.items() if a.person and p == a.person and n not in barred and n not in storemod.OWN_WAYS)
        admin = bool(set(c.admin_accounts()) - {a.person} - c.barred()[1]) or any(
            n not in own and n not in barred and n not in storemod.OWN_WAYS and n != storemod.EMERGENCY and whose.get(n) != c.SHARED
            and c.role_of(n, controller=True, kept=True) == "admin" for n, _k in c.controllers())
        return own + (["admin"] if admin else []) + (["recovery"] if "recovery" in dict(c.store.ways()) else [])

    def shown(self, a):
        """{state, until, by, reason, name, yours} of a request, as its device is told."""
        out = {"state": "over" if a.until < self.c.clock() else a.state, "until": int(a.until)}
        if out["state"] in OPEN and self.c.locked():
            out["state"] = "closed"
        if out["state"] == "login" and a.elsewhere:
            out["state"] = "elsewhere"
        if out["state"] == "yes":
            out.update(self.named(a), by=self.by(a))
            if a.new_factor:
                out["reason"] = "new-factor"
        if out["state"] == "refused":
            out["reason"] = a.reason
        return out

    def named(self, a):
        """For a device whose person logged in, never before: the name it got, and which device of theirs has the name it asked with:
        {"name", "last": when it last came, 0: never}, or None. Several (two of one model): the one that has not come for longest."""
        logins, same = self.c.controller_logins(), self._same(a)
        if a.old is not None:           # (this one goes: never another in its place, whatever came in meanwhile)
            same = {n: k for n, k in same.items() if {n: self.c._key_sum(k)} == a.old}
        yours = min(({"name": n, "last": int(logins.get(n, {}).get("at", 0))} for n in same), key=lambda x: (x["last"], x["name"]), default=None)
        if a.replace and a.old is None and a.person:
            a.old = {yours["name"]: self.c._key_sum(same[yours["name"]])} if yours else {}
        return {"name": a.name, "yours": yours}

    def came_in(self, ident, name):
        """`named` for the right id of a device that is in, else None."""
        with self._lock:
            a = self._asks.get(ident)
        return self.named(a) if a is not None and a.name == name and a.state == "in" and not a.session else None

    def hello(self, ident, name, address):
        """What hello says to the right id beside its answer: `shown` with the fingerprint, or {"challenge"} once, a shared computer's login sealed
        to its key. None: no such request, or one that is in."""
        with self._lock:
            self._sweep()
            a = self._asks.get(ident)
            if a is None or a.name != name or (a.session and a.address != address):
                return None
            if a.state == "in" and not a.session:
                return None
            if a.state != "in" or a.until < self.c.clock():
                return dict(self.shown(a), fingerprint=a.fingerprint)
            self._asks.pop(a.id)                # (once: the answer that got lost is a new login)
        if self._account(a) or not self.c.session(a.token):         # (its role ended meanwhile, or its logins were)
            self._end(a)
            return {"state": "refused", "until": int(a.until), "reason": "no-role", "fingerprint": a.fingerprint}
        return {"challenge": base64.b64encode(storemod.encrypt_to(a.key, a.token.encode())).decode(), "session": True}

    def standing(self, name):
        """For hello without the id, as every request that waits: ("waits", fingerprint), ("refused", None) or None."""
        with self._lock:
            self._sweep()
            for a in reversed(list(self._asks.values())):
                if a.name == name and not a.session and a.until >= self.c.clock() and a.state in (*OPEN, "refused"):
                    return ("waits", a.fingerprint) if a.state in OPEN else ("refused", None)
        return None

    # ---- the login ----
    def factor(self, person):
        """Whether the login suffices, the password id, and the sum for a voluntary second factor."""
        try:
            got = self.c.accounts("login", person)
            if got.get("name") != person or not isinstance(got.get("credential"), str):
                return False, "", ""
            credential = got["credential"]
            if got.get("second_factor") is True and got.get("required") is True:
                return True, credential, ""
            value = got.get("factors")
            if got.get("required") is False and got.get("second_factor") is False and isinstance(got.get("strong"), bool) \
                    and value and not self.c.page_settings()[2][1]:
                known = self.note_factors({person: value}).get(person)
                if got["strong"] and known and known["sum"] == value:
                    seen, at = self._factors_new.get(person, ("", 0))       # (a clock set forward makes nothing a day older)
                    day = self.c.clock() - known["since"] >= 86400 and (seen != value or self.ticks() - at >= 86400)
                    return day, credential, value
            return False, credential, ""
        except (KiwiError, OSError, ValueError, AttributeError, TypeError) as e:
            factor_warning(person, e)
            return False, "", ""

    def _refuse(self, a, reason):
        a.state, a.reason, a.proof = "refused", reason, ""

    def _account(self, a):
        """Why this account lets no device in now: "" when it may."""
        if a.person in self.c.barred()[1]:
            return "account-blocked"
        if a.person and not self.c.account_role(a.person):
            return "no-role"
        return "" if a.key_yes or not self.stops(a.person) else "account-blocked"

    def stops(self, person):
        return bool(person) and person in self.kept()["stopped"]

    def _password_seen(self, person, credential):
        """The password this account has now (None: nobody knows). Its joins go on when it is another one than at "Not me". A stop from a
        moment when the accounts did not answer keeps the first one they name: that may be a new one already (`late`)."""
        with self._lock:
            stop = self.kept()["stopped"].get(person)
            if not stop or credential is None:
                return
            if stop.get("credential") is None:
                self._keep(lambda got: got["stopped"][person].update(credential=credential, late=True), anyway=True)
            elif credential and stop["credential"] != credential:
                self._lift(person)
                self.c.audit_later("control", "joins by login of %s go on: the password was changed" % person)

    def ends(self, person):
        """What ends a stop: "password", a new one; "again", one more (`late`); "admin": an account without a password, or
        the accounts have not said which it has."""
        stop = self.kept()["stopped"].get(person) or {}
        return "admin" if not stop.get("credential") else "again" if stop.get("late") else "password"

    def may_bring(self, user, ask=True):
        """An account that is stopped since "Not me" brings no device in by another way either: no controller invite, no controller's
        person. KiwiError says what ends it. `ask`: the accounts are asked first whether its password is a new one."""
        person = str(user)[8:] if str(user).startswith("account:") else self.c.person_of(user)
        if ask and self.stops(person):
            self._password_seen(person, self._credential(person))
        if self.stops(person):
            raise util.NamedError("devices-stopped", STOPPED[self.ends(person)] % person)

    def _credential(self, person):
        """Which password this account has now, as the accounts number them: "" for none, None without an answer."""
        try:
            got = self.c.accounts("login", person)["credential"]
            return got if isinstance(got, str) else None
        except (KiwiError, OSError, ValueError, KeyError, TypeError) as e:
            util.warn("control: which password %s has could not be read: %s" % (person, e))
            return None

    def login(self, ident, address, person, groups):
        """Its person logged in on its page. They still press Add there: `proof` of the request is for that form."""
        c, a = self.c, self.at(ident, address)
        if a is None or a.state != "login" or not self._open(a) or c.locked():
            return a
        may = c._person_may(person, address, groups)
        if not may and c.locked():
            return a
        factor = self.factor(person) if may and (not a.session or person in self.kept()["stopped"]) else (False, "", "")
        with self._lock:
            if a.state != "login" or not self._open(a):
                return a
            a.person, (a.factor, a.credential, a.factors) = person, factor
            if not may:
                self._refuse(a, "account-blocked" if person in c.barred()[1] else "no-role")
                return a
            self._password_seen(person, a.credential or None)
            why = self._account(a)
            if why:
                self._refuse(a, why)
                c.audit("account:" + person, "join refused: joins by login are stopped", host=a.name, address=address)
                return a
            a.proof = secrets.token_urlsafe(24)
        return a

    def confirm(self, ident, address, proof):
        """Add, pressed by the person who logged in there. Returns the request."""
        c, a = self.c, self.at(ident, address)
        with self._lock:
            if a is None or not self._open(a) or a.state != "login" or not a.proof or not util.same_mark(a.proof, proof or "") or c.locked():
                return a
            a.proof = ""
            why = self._account(a)
            if why:
                self._refuse(a, why)
                return a
            if a.session:
                a.token, a.state = c.person_session(a.person, address, on=a.name), "in"
                return a
            a.state = "yes"
        if a.emergency:
            with contextlib.suppress(KiwiError, OSError):
                c.emergency_logins.give_name(a.emergency, a.person, "", address)
        if a.factor or a.key_yes:
            try:
                self._let_in(a, "its login" if a.factor else "the recovery key", a.name, by_login=True)
            except (KiwiError, OSError):        # (a job holds the store, a full disk: Add can be pressed again)
                with self._lock:
                    if a.state == "yes":
                        a.state, a.proof = "login", secrets.token_urlsafe(24)
                raise
        if a.state == "yes":
            c.audit("account:" + a.person, "asks to manage the network, by a login", host=a.name, hosts=[a.name], address=a.address, fingerprint=a.fingerprint)
        return a

    def password(self, ident, address, typed):
        """The network password on the page of a request, in a network where it logs in. "" when it was taken, else why not. It opens a
        closed store, and says yes where no accounts are, or for an admin whom nobody else can let in."""
        c, a = self.c, self.at(ident, address)
        if a is None or not self._open(a):
            return ""
        alone = self.password_says_yes(a)
        if not c.locked() and not alone:
            return "Log in with your account."
        token = c.login(typed, address, look=True)
        if not token:
            return c.login_why or "Wrong password. After five tries, wait ten minutes."
        told = token.startswith(emergencylogin.PENDING)
        if told:                        # (an emergency: named after the device, and the person once they log in)
            token = c.emergency_logins.enter(token, a.person or a.name, address)
            if not token:
                return "That took too long. Try again."
        yes = self.password_says_yes(a)
        with self._lock:
            yes = yes and self._open(a)
            if yes and a.session:
                a.token, a.state = token, "in"
                return ""
            if yes:
                a.state = "yes"
        c.end_login(c._parts(token)[3])                 # (it was for this request, not for the page)
        if yes:
            if a.person and not told:
                c.emergency_logins.add("new-device", a.person, address)
            self._let_in(a, "the network password", a.name)
        return ""

    def password_says_yes(self, a):
        """Does the network password count as the yes here? Without accounts it is the login. With them only for an admin who logged in,
        when no other device or admin could say it (the owner, 29 Dec 2026)."""
        c = self.c
        if c.network_mode() != "password":
            return False
        if not c.account_login():
            return not c.locked()
        return a.state == "yes" and not c.locked() and c.account_role(a.person) == "admin" and not set(self.by(a)) - {"recovery"} and bool(c.password_now())

    def recovery(self, ident, key, address):
        """The recovery key as the yes: None without such a request, False for a wrong key. It opens a closed store, and says
        nothing of who asks: the login still does."""
        c = self.c
        with self._lock:
            self._sweep()
            a = self._asks.get(ident)
            if a is None or a.session or not self._open(a):
                return None
        if not c.open_with_recovery(key, address):
            return False
        with self._lock:
            if not self._open(a):
                return None
            first, a.key_yes = not a.key_yes, True
        if first:
            a.emergency = c.emergency_logins.add("recovery-key", a.person if a.state == "yes" else "", address)["id"]
        if a.state == "yes":
            self._let_in(a, "the recovery key", a.name)
        return True

    # ---- the yes ----
    def _let_in(self, a, how, user, by_login=False):
        """The key becomes a controller's, with its person, under the locks of every join. Whatever changed since the login counts."""
        c = self.c
        with c.lock.turn(c._join_lock):
            with self._lock:
                if a.state != "yes" or not self._open(a) or self._asks.get(a.id) is not a:
                    raise KiwiError("nobody asks as %s now" % a.name)
                why = self._account(a)
                if why:
                    self._refuse(a, why)
                    return
                if dict(c.controllers()).get(a.name, a.key) != a.key or a.name in c._waiting:
                    a.until = c.clock() - 1             # (another device has the name now: it asks again)
                    return
            old = self._instead_of(a, user)
            with c.lock:     # A job can hold the store for minutes. Ask again after that wait, without blocking cancellations.
                checked = self.factor(a.person) if by_login and a.factor and a.factors and not a.key_yes else None
                with self._lock:
                    if a.state != "yes" or self._asks.get(a.id) is not a:
                        raise KiwiError("nobody asks as %s now" % a.name)
                    why = self._account(a)
                    if why:
                        self._refuse(a, why)
                        return
                    if checked and checked != (True, a.credential, a.factors) and not a.key_yes:
                        a.factor, a.factors = False, checked[2] if not checked[0] else ""
                        return
                    row = {"name": a.name, "sum": c._key_sum(a.key), "person": a.person, "at": int(c.clock()), "from": a.address, "kind": a.kind,
                           "credential": a.credential, "how": how, **({"instead": old, "since": a.since} if old else {})}
                    # first what Not me needs, then the key. After a cut in between the row is of a device that is not there (_here)
                    self._keep(lambda got: got.update(joined=[r for r in got["joined"] if (r["name"], r.get("sum")) != (a.name, row["sum"])] + [row]))
                    c._let_in(a.name, a.key, person=a.person, asked=a.asked)
                    a.state = "in"
            try:
                c.note_kind(a.name, a.kind)
            except (KiwiError, OSError) as e:
                util.warn("control: %s joined, and what it is could not be kept: %s" % (a.name, e))
        c.audit_later(user, "allowed %s to manage the network" % a.name if user != a.name else "joined as controller by a login", host=a.name,
                      hosts=[a.name], address=a.address, fingerprint=a.fingerprint, how=how)
        if user != a.name:
            c.audit_later(a.name, "joined as controller by a login", host=a.name, hosts=[a.name], address=a.address, how=how)
        c._follow_now()

    def _same(self, a):
        """The same person's controllers that joined by a login too, under the name this one asked with: {name: its key}."""
        keys = dict(self.c.controllers())
        return {n: keys[n] for n, (p, e) in self.c._persons_kept().items() if a.person and p == a.person and n in keys
                and e.get("login") is True and (e.get("asked") or n) == a.asked and n != a.name}

    def _instead_of(self, a, user):
        """What this one takes the place of: {name: sum of its key}, the one that its person was told about (`named`) and only when they chose
        so. Never the one that said yes. It goes once the new key was used (_remove_old)."""
        old = self.named(a)["yours"] if a.replace else None
        return {old["name"]: self.c._key_sum(self._same(a)[old["name"]])} if old and old["name"] != user else {}

    def _can(self, a, who, controller, person):
        """What `who` can do about this request: allow and refuse, refuse alone, or nothing. `person`: whose word it is by their own
        account or device. A shared controller's person is only what it says, and a login of the page with the same password is no
        second yes. One that nobody logged in to (`elsewhere`) becomes theirs: only for somebody who is known, and an admin."""
        c, own = self.c, bool(a.person) and person == a.person
        if controller and who == a.name:
            return []
        if a.state == "login":
            may = person and c.role_of(who, controller=controller) == "admin" and c.account_role(person) == "admin"
            return ["allow", "refuse"] if may else []
        if own:
            return ["allow", "refuse"] if controller else ["refuse"]
        said = c.person_of(who) if controller else ""
        if c.role_of(who, controller=controller) == "admin" and (not a.person or said != a.person):
            return ["allow", "refuse"]
        return []

    def _asks_others(self, a):
        """Does it wait for somebody at another device? Before a login only once its own device said so (`elsewhere`)."""
        return self._open(a) and (a.state == "yes" or a.elsewhere and not a.session)

    def waiting(self, who, controller, person):
        """The requests that wait for a yes and that `who` can do something about, oldest first. `elsewhere`: nobody logged in to it yet, and
        nobody is notified of it."""
        with self._lock:
            self._sweep()
            asks = sorted((a for a in self._asks.values() if self._asks_others(a)), key=lambda a: a.since)
        out = []
        for a in asks:
            can = self._can(a, who, controller, person)
            if can:
                out.append({"name": a.name, "fingerprint": a.fingerprint, "invite": None, "since": int(a.since), "until": int(a.until),
                            "from": a.address, "again": False, "person": a.person if a.state == "yes" else "", "kind": a.kind, "can": can,
                            **({"elsewhere": True} if a.state == "login" else {})})
        return out

    def asked(self, name):
        with self._lock:
            self._sweep()
            return next((a for a in self._asks.values() if a.name == name and self._asks_others(a)), None)

    def answer(self, name, allow, who, controller, person, fingerprint=""):
        """Allow or Refuse. `fingerprint`: of the key that was shown there. False: it waits for another yes now (_theirs)."""
        c, a = self.c, self.asked(name)
        can = self._can(a, who, controller, person) if a else []
        if not can:
            raise KiwiError("nobody asks as %s now" % name)
        if c.locked():
            raise KiwiError("the secret store is closed: log in")
        if ("allow" if allow else "refuse") not in can:
            raise util.NamedError("not-yours", "Allow it on a device of yours, or ask an admin.")
        if allow:
            check_fingerprint(name, a.fingerprint, fingerprint)
            if a.state == "login":
                if not self._theirs(a, who, controller, person):
                    return False
            else:
                self._let_in(a, "a yes", who)
            if a.state != "in":
                raise KiwiError("%s was not let in: its account may not manage the network now." % name)
            return True
        with self._lock:
            if not self._open(a) or self._is_in(a):
                raise KiwiError("nobody asks as %s now" % name)
            self._refuse(a, "not-allowed")
        c.audit(who, "refused %s, who asked to manage the network" % name, host=name, fingerprint=a.fingerprint)
        return True

    def _theirs(self, a, who, controller, person):
        """Allow for a request nobody logged in to: whoever allows it logs in for it, so it is their device, with their role. On a device of
        theirs that is enough. A login of the page counts as one on the request's own page: with a second factor it lets the device in,
        with a password alone the request waits for a yes (False)."""
        factor = (False, "", "") if controller else self.factor(person)
        with self._lock:
            if a.state != "login" or not self._open(a):
                raise KiwiError("nobody asks as %s now" % a.name)
            a.person, (a.factor, a.credential, a.factors) = person, factor
            self._password_seen(person, a.credential or None)
            why = self._account(a)
            if why:                             # (another admin may still allow it, and its own page goes on)
                a.person, a.factor, a.credential, a.factors = "", False, "", ""
                raise KiwiError(self.refusal(person, why))
            a.proof, a.state, a.there = "", "yes", True
        if a.emergency:
            with contextlib.suppress(KiwiError, OSError):
                self.c.emergency_logins.give_name(a.emergency, person, "", a.address)
        try:
            if controller or a.factor or a.key_yes:
                self._let_in(a, "a login on another device", who, by_login=True)
        except (KiwiError, OSError):            # (a job holds the store, a full disk: Allow can be pressed again)
            with self._lock:
                if a.state == "yes":
                    a.state, a.there, a.person, a.factor, a.credential, a.factors = "login", False, "", False, "", ""
            raise
        if a.state == "yes":
            self.c.audit(who, "asks to manage the network, by a login", host=a.name, hosts=[a.name], address=a.address, fingerprint=a.fingerprint)
            return False
        return True

    # ---- afterwards: "That was not me" ----
    def _here(self, r, keys):
        return r["name"] in keys and self.c._key_sum(keys[r["name"]]) == r.get("sum") and not r.get("out")

    def joined(self, who, controller, person, admin):
        """What joined by a login in the last seven days and is still in, newest first: for its person, and for an admin."""
        rows = self.kept()["joined"]
        keys = dict(self.c.controllers()) if rows else {}
        old = self.c.clock() - KEPT
        return [dict({k: r.get(k) for k in ("name", "person", "at", "from", "kind")}, mine=bool(person) and r.get("person") == person)
                for r in reversed(rows) if self._here(r, keys) and float(r.get("at") or 0) > old and r.get("person")
                and not (controller and r["name"] == who) and (admin or (person and r["person"] == person))]

    def stopped(self, person, admin):
        """Whose joins by a login are stopped: {name, at, ends, can}. `can`: another admin lets them go on."""
        return [{"name": n, "at": s.get("at") or 0, "ends": self.ends(n), "can": ["again"] if admin and n != person else []}
                for n, s in sorted(self.kept()["stopped"].items()) if admin or n == person]

    def not_me(self, name, who, controller, person, admin, address="?"):
        """The device goes out, and no other one joins by a login of this account until its password changed or another admin allows
        it. First what stops the next one, then the key: a cut in between is finished by the tick. Nothing here waits for a job, for
        the accounts or for the disk."""
        c = self.c
        r = next((r for r in self.joined(who, controller, person, admin) if r["name"] == name), None)
        if r is None:
            raise util.NamedError("not-yours", "%s did not join by a login in the last seven days." % name)
        whose = r["person"]
        with self._lock:
            kept = next((x for x in self.kept()["joined"] if x["name"] == name and self._here(x, dict(c.controllers()))), None)
        if kept is None:                        # (it went meanwhile)
            raise util.NamedError("not-yours", "%s is no controller any more." % name)

        def change(got):
            got["stopped"][whose] = {"at": int(c.clock()), "by": who, "credential": kept.get("credential") or None}
            for x in got["joined"]:
                if x["name"] == name and x.get("sum") == kept["sum"]:
                    x["out"] = True
        self._keep(change, anyway=True)
        with self._lock:
            for a in self._asks.values():
                if a.person == whose and (self._open(a) or a.token):
                    self._end(a)
                    self._refuse(a, "account-blocked")
        # (whoever has the password may be logged in too, on a shared computer or a page. The invites count no more: Control._join)
        c.sessions_end(whose, "not me: %s" % name, invites=False)
        c.audit_later(who, "put out %s: its person did not add it" % name, host=name, hosts=[name], address=address)
        # refused from this moment (barred). Its key goes after a job that runs: nobody waits here for that
        threading.Thread(target=self._after, args=(name, whose), daemon=True).start()
        return whose

    def _after(self, name, whose):
        try:
            self.c.withdraw_invites_of("account:" + whose, whose)
            self.tick(now=True)
            self.c.tell_all("A device was put out", "%s joined with the login of %s, who says: not me. Change that password, then rotate the keys." % (name, whose))
        except Exception as e:          # noqa: BLE001 -- the device is out whether or not a message went
            util.warn("control: nobody was told that %s was put out: %s" % (name, e))

    def tick(self, now=False):
        """The keys of what was put out, and the old ones of what joined again, once the store is open and no job runs. What the disk did
        not take. And which password a stopped account has, once a minute until the accounts say it (`now`: at once)."""
        c = self.c
        if self._unsaved is not None:
            self._keep(lambda got: None, anyway=True)
        if not (self.out or self.again_in or self.unknown) or c.locked() or not self._going.acquire(blocking=False):
            return
        try:
            if self.out:
                self._remove_out(c)
            if self.again_in and not c.cred_reset().waits():    # (whoever could stop the reset stays until it is over, as with every removal)
                self._remove_old(c)
            if self.unknown and (now or not 0 <= c.clock() - self._looked < 60):
                self._looked = c.clock()
                for person in self.unknown:
                    self._password_seen(person, self._credential(person))
        finally:
            self._going.release()

    def _remove_old(self, c):
        """The old key of a device that was replaced, once the new one was used: until then the old one is what its person has. One used
        since the new one asked is another device of that name, and stays."""
        logins = c.controller_logins()
        with self._lock:                # (never between the row of a new one and its key, _let_in)
            rows = [r for r in self.kept()["joined"] if r.get("instead") and not r.get("out")]
        for r in rows:
            keys, whose = dict(c.controllers()), c.controller_persons()
            here = self._here(r, keys) and whose.get(r["name"]) == r.get("person")
            if here and r["name"] not in logins:
                continue
            left = {}
            for n, was in r["instead"].items() if here else ():
                if n not in keys or c._key_sum(keys[n]) != was or whose.get(n) != r["person"] or logins.get(n, {}).get("at", 0) >= r["since"]:
                    continue
                try:
                    c.remove(n, r["name"])
                except (KiwiError, OSError) as e:
                    util.warn("control: the old key of %s goes later: %s" % (n, e))
                    left[n] = was

            def change(got, r=r, left=left):
                for x in got["joined"]:
                    if (x["name"], x.get("sum")) == (r["name"], r.get("sum")):
                        x["instead"] = left
            self._keep(change)

    def _remove_out(self, c):
        for r in [r for r in self.kept()["joined"] if r.get("out")]:
            keys = dict(c.controllers())
            if r["name"] in keys and c._key_sum(keys[r["name"]]) == r.get("sum"):
                try:
                    c.remove(r["name"], "control")
                except (KiwiError, OSError) as e:
                    util.warn("control: %s stays refused, its key goes later: %s" % (r["name"], e))
                    continue
            self._keep(lambda got, r=r: got.update(joined=[x for x in got["joined"] if (x["name"], x.get("sum")) != (r["name"], r.get("sum"))]), anyway=True)

    def _lift(self, person):
        self._keep(lambda got: got["stopped"].pop(person, None), anyway=True)

    def refusal(self, person, why):
        """In words, why no device joins by this account's login (`why`: _account's)."""
        return NO_ROLE % person if why == "no-role" else STOPPED[self.ends(person)] % person if self.stops(person) else BLOCKED % person

    def again(self, person, who, by, admin):
        """Another admin lets this account's logins add devices again. `by`: the account of who asks; a shared controller names its person."""
        if person not in self.kept()["stopped"]:
            raise KiwiError("Joins by login of %s are not stopped." % person)
        if not admin or person in (by, self.c.person_of(who)):
            raise util.NamedError("not-yours", "Another admin allows it, or a new password.")
        self._lift(person)
        self.c.audit(who, "allowed joins by login of %s again" % person)


# ---- the page of a request ----
JOIN = """{% extends "base.html" %}{% block main %}<div class="lk"><div class="lk-h">""" + pagelock.PERSON_ICON + """<h1>{{ title }}</h1>
{% if name %}<p class="muted"><b>{{ name }}</b></p>{% endif %}</div>
{% if refresh %}<meta http-equiv="refresh" content="5;url=/join/{{ id }}">{% endif %}
{% if lines or fingerprint or error or proof or password or account %}<div class="card">{% for line in lines %}<p>{{ line }}</p>{% endfor %}
{% if fingerprint %}<p><span class="muted">Fingerprint</span><br><code>{{ fingerprint }}</code></p>{% endif %}
{% if error %}<p class="bad" role="alert">{{ error }}</p>{% endif %}
{% if proof %}<form method="post" action="/join/{{ id }}/add"><input type="hidden" name="proof" value="{{ proof }}">
<div class="actions ends"><a href="/join/{{ id }}">Another account</a><button class="primary">{{ go }}</button></div></form>{% endif %}
{% if password %}<form method="post" action="/join/{{ id }}/password"><label for="pw">Network password</label>
<input id="pw" type="password" name="password" autocomplete="current-password" required>
<div class="actions"><button class="primary">{{ go }}</button></div></form>{% endif %}
{% if account %}<a class="btn primary wide" href="/join/{{ id }}">Log in with account</a>{% endif %}</div>{% endif %}</div>{% endblock %}"""
TEMPLATES = {"join.html": JOIN}

OVER = {"title": "Request over", "lines": ["This page is for the device that asked, for 15 minutes. Start again there."]}
NO_ROLE, BLOCKED = "%s has no role in this network. Ask an admin.", "No device joins by the login of %s now. Ask an admin."
STOPPED = {"password": "Devices of %s are stopped since Not me. Change the password first.",
           "again": "Devices of %s are stopped since Not me. Change the password once more, or ask another admin.",
           "admin": "Devices of %s are stopped since Not me. Another admin allows them again, or the recovery key lets one in."}


def page_of(joins, a, error=""):
    """What the page of a request shows now: the values of join.html."""
    if a is None:
        return dict(OVER)
    c, said = joins.c, joins.shown(a)
    state, app = said["state"], "Kiwi Server" if a.kind == "computer" else "Kiwi"
    about = {"id": a.id, "name": a.name, "error": error}
    if state == "over":
        return dict(OVER)
    if state == "refused":
        words = "Somebody refused this device." if a.reason == "not-allowed" else joins.refusal(a.person, a.reason)
        return dict(about, title="Not added", lines=[words])
    if state == "in":
        if a.there:             # (let in on another device: this page did nothing)
            return dict(OVER)
        # (Kiwi shows this page in its own window and closes it, Kiwi Server opened a browser)
        return dict(about, title="Logged in" if a.session else "Added", lines=["Go back to Kiwi Server."] if a.kind == "computer" else [])
    if state == "closed":
        if c.network_mode() == "password":
            return dict(about, title="Secret store closed", lines=["The network password opens it."], password=True, go="Open")
        return dict(about, title="Secret store closed", refresh=True, lines=["An admin's phone or computer opens it." if a.session else
                                                                             "An admin's phone or computer opens it. Or type the recovery key in %s." % app])
    if state == "yes":
        by = [n for n in said["by"] if n not in ("admin", "recovery")]
        lines = ["Allow it on %s." % " or ".join(by)] if by else []
        if "admin" in said["by"]:
            lines.append("Another admin can allow it too." if by else "An admin can allow it.")
        if "recovery" in said["by"] and c.account_role(a.person) == "admin":
            lines.append("Or type the recovery key in %s." % app)
        mine = joins.password_says_yes(a)
        lines = lines or ["Ask an admin."]
        if a.new_factor:
            from . import ui
            lines.insert(0, ui.NEW_FACTOR)
        return dict(about, title="Waits for a yes", lines=lines, fingerprint=a.fingerprint, password=mine, go="Allow", refresh=not mine)
    if a.proof:
        lines = ["Logged in as %s." % a.person] + (["At %s." % a.address] if a.session else [])
        return dict(about, title="Log in on this computer?" if a.session else "Add this %s?" % a.kind, lines=lines, proof=a.proof,
                    go="Log in" if a.session else "Add", fingerprint="" if a.session else a.fingerprint)
    if joins.password_says_yes(a):
        return dict(about, title="Log in on this computer?" if a.session else "Add this %s?" % a.kind, lines=["At %s." % a.address] if a.session else [],
                    password=True, go="Log in" if a.session else "Add", fingerprint="" if a.session else a.fingerprint)
    if not c.account_login():
        return dict(about, title="No account login", lines=["The accounts are not connected. Use Add controller on the control page."])
    return dict(about, title="Log in", lines=[], account=True)
