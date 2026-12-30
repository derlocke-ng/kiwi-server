"""An emergency login belongs to a person (docs/design/page-lock.md, "An emergency login belongs to a person").

With Emergency only on, the network password logs in while the secret store is closed, the accounts are down or no admin has an account
yet (Control.login). Several people know it, so the page then asks who it is, and everything done in that login stands in the audit log as
"emergency (mira)". The name is only that person's word until they confirm the login with their own account: That was me, or That was
not me. A name that is no known admin is taken as well, and marked: nobody is locked out.

emergency-logins.json beside the audit log: unconfirmed logins and any still owed an audit entry or a notification.
"""
import copy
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
TRIES = 300                     # of a notification, one a minute: a channel that is dead for good is not asked for ever
# why the password was taken: (in the audit log, on the page)
WHY = {"store-closed": ("the store was closed", "Store closed"), "accounts-down": ("the accounts were down", "Accounts down"),
       "no-admin": ("no admin with an account", "No admin account"), "recovery-key": ("with the recovery key", "Recovery key"),
       "new-device": ("to let a device in", "New device"), "own-device": ("the accounts were silent for 7 days", "Admin device")}
SAID = "emergency login: "      # the audit log's sentence, then the reason
TOLD = "Emergency login with the network password"
TOLD_KEY = "Emergency login with the recovery key"
TOLD_DEVICE = "Emergency login with an admin's device"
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
    """A name as somebody typed it: letters, digits and what names have besides, 40 characters. "" when nothing is left, and for a key pasted
    into the wrong field: it must never stand in a file or in Activity."""
    if "AGE-SECRET-KEY" in "".join(str(typed or "").split()).upper():
        return ""
    name = " ".join("".join(ch if ch.isalnum() or ch in "._-@'" else " " for ch in str(typed or "")).split())[:40].strip()
    return "" if name.lower() == NO_NAME else name


class EmergencyLogins:
    def __init__(self, control):
        self.control, self.path = control, os.path.join(control.dir, "emergency-logins.json")
        self._lock, self._pending, self._tokens = threading.RLock(), {}, {}          # (tokens: entry -> its login of the page)
        self._unsaved = None
        self._running = {}       # one worker each for audit and notification, True when another pass is needed
        self._warned = False

    @staticmethod
    def _valid(r):
        if not (isinstance(r, dict) and all(isinstance(r.get(k), str) for k in ("id", "name", "controller", "address", "why"))
                and r["id"] and r["why"] in WHY and r.get("state") in ("open", "not-me", "mine", "dismiss")
                and isinstance(r.get("known"), bool) and type(r.get("at")) is int and 0 <= r["at"] < 253402214400):
            return False
        for key in ("named", "denied", "resolved"):
            if key in r:
                event = r[key]
                if not (isinstance(event, dict) and isinstance(event.get("by"), str) and isinstance(event.get("address"), str)
                        and isinstance(event.get("audited"), bool)):
                    return False
        for event in (r, r.get("denied", {})):
            if not all(isinstance(event.get(k, True), bool) for k in ("audited", "told")):
                return False
            ways = event.get("ways", [])
            if not isinstance(ways, list) or not all(isinstance(w, str) for w in ways):
                return False
        return True

    def rows(self):
        with self._lock:
            if self._unsaved is not None:
                return copy.deepcopy(self._unsaved)
        try:
            got = json.loads(util.read_text(self.path))
        except FileNotFoundError:
            return []
        except ValueError:
            got = None
        rows = [r for r in got if self._valid(r)] if isinstance(got, list) else []
        with self._lock:
            damaged = not isinstance(got, list) or len(rows) != len(got)
            if damaged and not self._warned:
                util.warn("control: skipped damaged emergency login data in %s" % self.path)
            self._warned = damaged
        return rows

    def _put(self, rows):
        util.write_text(self.path, json.dumps(rows) + "\n", 0o600)

    def _save(self, rows):
        # Keep the whole list, including work already done, until the atomic write succeeds.
        try:
            self._put(rows)
            self._unsaved = None
        except OSError as e:
            self._unsaved = rows
            util.warn("control: emergency logins kept in memory: %s" % e)

    @staticmethod
    def _due(row, field):
        # Older records predate the flags. Do not announce them all again on upgrade.
        if not row.get(field, True):
            yield "login", row
        for key in (("named", "denied", "resolved") if field == "audited" else ("denied",)):
            if not row.get(key, {}).get(field, True):
                yield key, row[key]

    def retry(self, rows=None):
        """At each change and on the control node's timer, including its first tick after a restart."""
        with self._lock:
            if rows is None:
                rows = self.rows()
                if self._unsaved is not None:
                    self._save(rows)
            for field in ("audited", "told"):
                if field in self._running:
                    self._running[field] = True
                elif any(event for r in rows for event in self._due(r, field)):
                    self._running[field] = False
                    threading.Thread(target=self._work, args=(field, rows), daemon=True).start()

    def _work(self, field, rows):
        while True:
            for row in rows:
                for key, event in self._due(row, field):
                    try:
                        if field == "audited":
                            self._audit(row, key, event)
                            self._finish(row["id"], key, audited=True)
                        else:
                            failed, tries = self._tell(row, key, event), int(event.get("tries") or 0) + 1
                            self._finish(row["id"], key, told=not failed or tries >= TRIES, ways=failed or [], tries=tries)
                    except Exception as e:      # noqa: BLE001 -- left outstanding for the next tick
                        util.warn("control: emergency login %s not %s: %s" % (row["id"], field, e))
            with self._lock:
                if not self._running.pop(field):
                    return
                rows = self.rows()
                self._running[field] = False

    def _finish(self, ident, key, **change):
        """Neither worker holds the lock while it works. Keep any answer or other result that came meanwhile."""
        with self._lock:
            rows = self.rows()
            row = next((r for r in rows if r["id"] == ident), None)
            if row is None:
                return
            (row if key == "login" else row[key]).update(change)
            if "resolved" in row and not any(self._due(row, "told")) and not any(self._due(row, "audited")):
                rows.remove(row)
            self._save(rows)

    def _tell(self, row, key, event):
        if row.get("by_key"):
            args = ("Emergency login denied", "The person it names says: not me. Change the recovery key.") if key == "denied" else (
                TOLD_KEY, "See Overview for the name and address.")
        elif row["why"] == "own-device":
            args = ("Emergency login denied", "The person it names says: not me. Remove the controller %s." % row["controller"]) if key == "denied" else (
                TOLD_DEVICE, "%s, while Accounts has not answered for 7 days." % row["controller"])
        else:
            args = ("Emergency login denied", "The person it names says: not me. Change the network password.") if key == "denied" else (
                TOLD, "%s. Who it was: Overview." % WHY[row["why"]][1])
        return self.control.tell_all(*args, **({"only": event["ways"]} if event.get("ways") else {}))

    def _audit(self, row, key, event):
        details = {"address": event["address"], "emergency_id": row["id"], **({"by_key": True} if row.get("by_key") else {})}
        if key == "login":
            name = "" if "named" in row else row["name"]       # the opening, even if the name came before the retry
            mark = ", no name" if not name else "" if row["known"] else ", unknown name"
            said = WHY[row["why"]][0] + mark + (", on " + row["controller"] if row["controller"] else "")
            self.control.audit(user(name), "emergency login: %s" % said, **details)
        elif key == "named" and row.get("by_key"):
            self.control.audit(user(row["name"]), "named the emergency login with the recovery key", **details)
        elif key == "named":
            self.control.audit(user(row["name"]), "named the emergency login on %s" % (row["controller"] or event["address"]), **details)
        else:
            which = "%s, %s" % (row["name"] or NO_NAME, util.at(row["at"], "%d %b %H:%M"))
            self.control.audit(event["by"], "denied an emergency login: %s" % which if key == "denied" else
                               "confirmed an emergency login: %s" % which if row["state"] == "mine" else
                               "dismissed an emergency login: %s" % which, **details)

    def known(self):
        """Known admins. A password network prefers those who previously logged in on this page."""
        from . import may
        c = self.control
        admins = {n for n, groups in c.role_groups().items() if may.role_of_groups(groups) == "admin"}
        if admins and c.network_mode() == "accounts":
            return sorted(admins - c.barred()[1])
        return sorted(admins & c.accounts_been() or admins) if admins else []

    # ---- the page: first the password, then the name ----
    def begin(self, why, address, key_only=False):
        """The password or recovery key was right. The page sends this along with the name."""
        c, now = self.control, self.control.clock()
        with self._lock:
            self._pending = {k: p for k, p in self._pending.items() if p["until"] > now}
            mark = secrets.token_hex(16)
            self._pending[mark] = {"until": now + PENDING_SECONDS, "why": why, "ends": c._login_ends("admin")}
            if why in ("store-closed", "recovery-key"):
                self._pending[mark]["id"] = self.add(why, "", address)["id"]
        c.audit("admin", "the recovery key was right: asked for a name" if key_only else
                "the network password was right: asked for a name", address=address)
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
            pending = self._pending.pop(token[len(PENDING):])
            ident = pending.get("id")
            if ident:
                try:
                    name = self.give_name(ident, name, "", address)["name"]
                except (util.NamedError, OSError):
                    pass  # already dismissed or unreadable: the password still counts
            else:
                row = self.add(pending["why"], name, address)
                ident, name = row["id"], row["name"]
            login = self._tokens[ident] = self.control._token(user(name), int(self.control.clock()))
        return login

    def add(self, why, name, address, controller=""):
        """One emergency login: kept until it is confirmed, in the audit log, and the others are told. `controller`: through which."""
        if why not in WHY:
            raise ValueError("unknown emergency login reason")
        name, known = clean(name), self.known()
        name = name.lower() if name.lower() in known else name
        row = {"id": secrets.token_hex(8), "name": name, "known": name in known, "why": why, "at": int(self.control.clock()),
               "address": address, "controller": controller, "state": "open", "audited": False, "told": False}
        if why == "recovery-key" and self.control.network_mode() == "accounts":
            row["by_key"] = True
        with self._lock:
            try:
                self._save(self.rows() + [row])
            except OSError as e:  # cannot read the old list: leave it alone, still log and tell
                util.warn("control: cannot read emergency logins: %s" % e)
            self.retry([row])
        return row

    def give_name(self, ident, typed, controller, address="?"):
        """Fill in a missing name once, by the opening controller or the page with its pending mark."""
        name = clean(typed)
        if not name:
            raise util.NamedError("person-missing", "Type a name.")
        with self._lock:
            rows = self.rows()
            row = next((r for r in rows if r["id"] == ident and r.get("controller") == controller and r["state"] == "open" and not r["name"]), None)
            if row is None:
                raise util.NamedError("login-named", "This emergency login has a name already.")
            known = self.known()
            name = name.lower() if name.lower() in known else name
            row.update(name=name, known=name in known, named={"by": controller, "address": address, "audited": False})
            self._save(rows)
            self.retry([row])
        return row

    def refused(self, controller):
        """Its person said Not me to this controller's emergency login: it gets none again until another admin has dismissed that."""
        try:
            return any(r["state"] == "not-me" and r["why"] == "own-device" and r["controller"] == controller for r in self.rows())
        except OSError:
            return True

    # ---- afterwards ----
    def seen_by(self, person="", admin=False, controller=""):
        """The ones nobody confirmed, newest first, as who looks sees them: `person`, an account ("": none), `admin`: with that role by an
        account or a controller, never by the network password. `can`: not-mine for the named person, mine if also an admin, but never by a
        device that is an admin's by this very login; dismiss for another admin once it was denied, or when nobody of that name can answer;
        name for the `controller` that opened the store without one."""
        try:
            rows = [r for r in self.rows() if r["state"] in ("open", "not-me")]
        except OSError as e:
            util.warn("control: cannot read emergency logins: %s" % e)
            return []
        if not rows:
            return []
        # (the accounts silent for days name no admin any more: then whoever has a controller can still answer)
        known = (self.control.admin_accounts() or [p.lower() for p in self.control.controller_persons().values()]) if admin else []
        stands = bool(controller) and self.control.stands_in(controller)
        out = []
        for r in reversed(rows):
            mine = bool(person) and r["name"].lower() == person.lower() and r["state"] == "open"        # (typed before there was an account, too)
            own = bool(controller) and r.get("controller") == controller
            can = []
            if mine:
                can = ["mine", "not-mine"] if admin and not (own and stands and r["why"] == "own-device") else ["not-mine"]
            elif own and not r["name"]:
                can = ["name"]
            elif admin and not own and (r["state"] == "not-me" or r["name"].lower() not in known):
                can = ["dismiss"]
            shown = {k: r[k] for k in ("id", "name", "known", "why", "at", "address", "controller", "state")}
            out.append(dict(shown, text=WHY[r["why"]][1], can=can))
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
            login = self._tokens.pop(ident, None)
            if login and what == "not-mine":        # whoever it was is out at once, as a device is after its Not me
                self.control.logout(login)
            if row["why"] == "own-device" and what == "not-mine":
                self.control.stand_in_ends(row["controller"])
            rows = self.rows()
            saved = next(r for r in rows if r["id"] == ident)
            answer = {"by": by, "address": address, "audited": False}
            if what == "not-mine":
                saved.update(state="not-me", denied=dict(answer, told=False))
            else:
                saved.update(state=what, resolved=answer)
            self._save(rows)
            self.retry([saved])
        return row
