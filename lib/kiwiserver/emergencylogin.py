"""An emergency login belongs to a person (docs/design/page-lock.md, "An emergency login belongs to a person").

With Emergency only on, the network password logs in while the secret store is closed, the accounts are down or no admin has an account
yet (Control.login). Several people know it, so the page then asks who it is, and everything done in that login stands in the audit log as
"emergency (mira)". The name is only that person's word until they confirm the login with their own account: That was me, or That was
not me. A name that is no known admin is taken as well, and marked: nobody is locked out.

emergency-logins.json beside the audit log: the ones nobody has confirmed yet (names, times, addresses; no secret).
"""
import json
import os
import re
import secrets
import threading

from . import util
from .util import KiwiError

PENDING = "who|"                # what Control.login gives in place of a login: the password was right, the name is missing
PENDING_SECONDS = 600
NO_NAME = "no name"
MOST = 100                      # kept at most; the audit log has every one
# why the password was taken: (in the audit log, on the page)
WHY = {"store-closed": ("the store was closed", "Store closed"), "accounts-down": ("the accounts were down", "Accounts down"),
       "no-admin": ("no admin with an account", "No admin account"), "recovery-key": ("with the recovery key", "Recovery key")}
SAID = "emergency login: "      # the audit log's sentence, then the reason
TOLD = "Emergency login with the network password"
DENIED = "denied an emergency login: "
ANSWERS = ("mine", "not-mine", "dismiss")            # That was me, Not me, and another admin's Dismiss


def user(name):
    """Whom the audit log names for what is done in an emergency login."""
    return "emergency (%s)" % (name or NO_NAME)


def is_one(who):
    return bool(re.fullmatch(r"emergency \(.+\)", str(who or "")))


def by_password(who):
    """Is this a login of the page by the network password, a daily one or an emergency?"""
    return who == "admin" or is_one(who)


def clean(typed):
    """A name as somebody typed it: letters, digits and what names have besides, 40 characters. "" when nothing is left."""
    return " ".join("".join(ch if ch.isalnum() or ch in "._-@'" else " " for ch in str(typed or "")).split())[:40].strip()


class EmergencyLogins:
    def __init__(self, control):
        self.control, self.path = control, os.path.join(control.dir, "emergency-logins.json")
        self._lock, self._pending = threading.RLock(), {}

    def rows(self):
        try:
            got = json.loads(util.read_text(self.path))
        except (OSError, ValueError):
            return []
        return [r for r in got if isinstance(r, dict) and r.get("id")] if isinstance(got, list) else []

    def _put(self, rows):
        util.write_text(self.path, json.dumps(rows[-MOST:]) + "\n", 0o600)

    def known(self):
        """The admins this node knows: who the accounts said has that role, however long ago, and logged in here once."""
        from . import may
        c = self.control
        admins = {n for n, groups in c.role_groups().items() if may.role_of_groups(groups) == "admin"}
        return sorted(admins & c.accounts_been() or admins)

    # ---- the page: first the password, then the name ----
    def begin(self, why, address):
        """The network password was right: what the page sends along with the name."""
        c, now = self.control, self.control.clock()
        with self._lock:
            self._pending = {k: p for k, p in self._pending.items() if p["until"] > now}
            mark = secrets.token_hex(16)
            self._pending[mark] = {"until": now + PENDING_SECONDS, "why": why, "ends": c._login_ends("admin")}
        c.audit("admin", "the network password was right: asked for a name", address=address)
        return PENDING + mark

    def waits(self, token):
        """The name is still missing, and the password was not changed meanwhile."""
        p = self._pending.get(str(token or "")[len(PENDING):]) if str(token or "").startswith(PENDING) else None
        return bool(p) and p["until"] > self.control.clock() and p["ends"] == self.control._login_ends("admin") and not self.control.locked()

    def why_of(self, token):
        return WHY.get((self._pending.get(str(token or "")[len(PENDING):]) or {}).get("why"), ("", "Network password"))[1]

    def enter(self, token, typed, address):
        """The login of who says to be `typed`: its token, or None when it took too long."""
        name = clean(typed)
        with self._lock:
            if not self.waits(token):
                return None
            if not name:
                raise KiwiError("Type your name.")
            why = self._pending.pop(token[len(PENDING):])["why"]
        row = self.add(why, name, address)
        return self.control._token(user(row["name"]), int(self.control.clock()))

    def add(self, why, name, address, controller=""):
        """One emergency login: kept until it is confirmed, in the audit log, and the others are told. `controller`: through which."""
        name = clean(name)
        name = name.lower() if name.lower() in self.known() else name
        row = {"id": secrets.token_hex(8), "name": name, "known": name in self.known(), "why": why, "at": int(self.control.clock()),
               "address": address, "controller": controller, "state": "open"}
        try:
            with self._lock:
                self._put(self.rows() + [row])
        except OSError as e:            # (a full disk: nobody is locked out for it, and the audit log and the others know)
            util.warn("an emergency login is not kept for the Overview: %s" % e)
        self._said(row)
        self.control.tell_all(TOLD, "%s. Who it was: Overview." % WHY[why][1])
        return row

    def _said(self, row):
        said = WHY[row["why"]][0] + ("" if row["known"] else ", unknown name" if row["name"] else ", no name") + (
            ", on " + row["controller"] if row["controller"] else "")
        self.control.audit(user(row["name"]), "emergency login: %s" % said, address=row["address"])

    def give_name(self, ident, typed, controller, address="?"):
        """The name of one that a controller without a person made: by that controller only, once."""
        name = clean(typed)
        if not name:
            raise util.NamedError("person-missing", "Type a name.")
        with self._lock:
            rows = self.rows()
            row = next((r for r in rows if r["id"] == ident and r.get("controller") == controller and not r["name"]), None)
            if row is None:
                raise util.NamedError("login-named", "This emergency login has a name already.")
            name = name.lower() if name.lower() in self.known() else name
            row.update(name=name, known=name in self.known())
            self._put(rows)
        self._said(dict(row, address=address))
        return row

    # ---- afterwards ----
    def seen_by(self, person="", admin=False, controller=""):
        """The ones nobody confirmed, newest first, as who looks sees them: `person`, an account ("": none), `admin`: with that role by an
        account or a controller, never by the network password. `can`: mine, not-mine for the person it names; dismiss for another
        admin once it was denied, or when nobody of that name can answer; name for the `controller` that opened the store without one."""
        known = self.known()
        out = []
        for r in reversed(self.rows()):
            mine = bool(person) and r["name"].lower() == person.lower() and r["state"] == "open"        # (typed before there was an account, too)
            own = bool(controller) and r.get("controller") == controller
            can = ["mine", "not-mine"] if mine else ["name"] if own and not r["name"] else \
                ["dismiss"] if admin and not own and (r["state"] == "not-me" or r["name"].lower() not in known) else []
            out.append(dict(r, text=WHY.get(r["why"], ("", ""))[1], can=can))
        return out

    def answer(self, ident, what, by, person="", admin=False, controller="", address="?"):
        """That was me, That was not me, or Dismiss."""
        with self._lock:
            row = next((r for r in self.seen_by(person, admin, controller) if r["id"] == ident), None)
            if row is None:
                raise util.NamedError("login-confirmed", "This emergency login is confirmed already.")
            if what not in row["can"]:
                raise util.NamedError("not-yours", "Only %s can confirm it, with their own account." % row["name"] if row["name"] in self.known()
                                      else "Another admin has to dismiss it.")
            self._put([dict(r, state="not-me") if r["id"] == ident else r for r in self.rows() if r["id"] != ident or what == "not-mine"])
        which = "%s, %s" % (row["name"] or NO_NAME, util.at(row["at"], "%d %b %H:%M"))
        self.control.audit(by, "confirmed an emergency login: %s" % which if what == "mine" else "denied an emergency login: %s" % which if what == "not-mine"
                           else "dismissed an emergency login: %s" % which, address=address)
        if what == "not-mine":
            self.control.tell_all("Emergency login denied", "The person it names says: not me. Change the network password.")
        return row
