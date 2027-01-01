"""Choosing how admins log in. The page and the API read the same checks."""
import contextlib
import hashlib
import hmac
import json
import os
import re
import threading

from . import config, fleetstate, joinlogin, store, ui, util


def factor_setting(data):
    """The local setting tells us when to ask again. Only Accounts knows which rules apply to this person."""
    defaults = data.get("defaults") or {}
    for name, host in (data.get("hosts") or {}).items():
        role = (host or {}).get("role") or defaults.get("role")
        settings = config.deep_merge(defaults.get(role) or {}, (host or {}).get(role) or {})
        if "accounts" in (settings.get("modules") or []):
            return name, bool((settings.get("accounts") or {}).get("second_factor"))
    return "", False


class LoginFactor:
    """One answer per login, shared by its tabs and every refresh of its cookie."""
    AGAIN = 300                 # seconds until Accounts that did not answer are asked again (they start again with the apply that brings the rule)

    def __init__(self):
        self.lock = threading.Lock()
        self.setting = self.pending = None
        self.account_id = ""
        self._unconfirmed_id = None
        self.limited = self.announced = False
        self.again = 0

    def check(self, control, name, done, signing_in):
        with self.lock:
            setting, applied, changed = control.factor_policy()
            if not signing_in and self.setting == setting and self.pending in (None, applied) and not (done and self.limited) \
                    and not (self.again and control.clock() >= self.again):
                return self.limited
            if signing_in:
                self.account_id = ""
                self._unconfirmed_id = control._ids.get(name)
            try:
                answer = control.accounts("login", name) if control.has_accounts() else dict(required=False, second_factor=False)
                if not isinstance(answer, dict) or answer.get("name", name) != name or not all(
                        isinstance(answer.get(k), bool) for k in ("required", "second_factor")):
                    raise ValueError("Accounts did not report the second factor.")
            except (util.KiwiError, OSError, ValueError, TypeError, AttributeError) as e:
                joinlogin.factor_warning(name, e)
                # An unanswered login goes on. An existing limit needs confirmation before it can be lifted.
                self.setting, self.pending, self.again = setting, None, control.clock() + self.AGAIN
                if done and self.limited:
                    raise util.KiwiError("Accounts did not answer. Try again.")
                return self.limited
            if signing_in or self._unconfirmed_id:
                # On a retry only confirm the id known at sign-in. The name may belong to somebody else by now.
                known, self._unconfirmed_id = self._unconfirmed_id, None
                with contextlib.suppress(util.KiwiError, OSError, ValueError, TypeError, KeyError, AttributeError):
                    ident = control.link_account_id(name, answer, known)
                    if signing_in or ident == known:
                        self.account_id = ident
            before, self.limited, self.again = self.limited, answer["required"] and not answer["second_factor"], 0
            if answer["required"]:
                control.admin_login.note_factor(name, self.limited)
            # Save can precede Apply. If Accounts still has the old rule, ask once when its machine takes the change.
            waiting = changed or (setting[1] and self.setting != setting)
            self.pending = applied if waiting and answer["required"] != setting[1] else None
            self.setting = setting
            # (last: a full disk that takes no line leaves what was found out as it is)
            if self.limited and not self.announced:
                self.announced = True
                control.audit("account:" + name, "%s logged in without a second factor and has to add one" % name)
            elif before and answer["second_factor"]:
                control.audit("account:" + name, "%s added a second factor" % name)
            return self.limited


def check(key, title, state, line, **more):
    return dict(key=key, title=title, state=state, line=line, **more)


def missing(rows):
    return [r["title"].lower() for r in rows if r["state"] in ("missing", "checking")]


def factors(answer):
    if not isinstance(answer, dict) or not isinstance(answer.get("enrolled"), list) or not answer.get("people") \
            or not isinstance(answer["people"], list) or not all(isinstance(p, dict) for p in answer["people"]):
        raise util.KiwiError("Accounts did not report the second factors.")
    admins = {p["name"] for p in ui.account_people(answer["people"]) if p["admin"] and not p["off"]}
    # (Kanidm's credential status knows no passkeys; they stand in each person's own entry)
    keys = ("attested_passkeys",) if answer.get("kinds") == "attested" else ("passkeys", "attested_passkeys")
    enrolled = set(answer["enrolled"]) | {n for p in answer["people"] if any(p.get(k) for k in keys) for n in p.get("name") or []}
    return answer.get("required") is True, admins, admins & enrolled


class Switch:
    def __init__(self, control):
        self.c = control
        self.probes = {}
        self.reading = threading.Lock()
        self.without = None     # names for display only, never a login decision
        self.starting = threading.Lock()
        self.delivering = threading.Lock()
        self.current = self.asked = None
        self.pending = self.receipts()

    def receipts(self):
        return {n[12:-5] for n in os.listdir(self.c.dir) if re.fullmatch(r"admin-login-\d{8}-\d{6}-[a-f0-9]{6}\.json", n)}

    def probe(self, key, read, fresh):
        """One outstanding call per slow check across all tabs. Only the display uses these answers."""
        def ask():
            try:
                return read()
            except (util.KiwiError, OSError, ValueError, TypeError, KeyError, AttributeError, IndexError):
                return False

        def run():
            result = ask()
            with self.reading:
                self.probes[key] = (self.c.clock(), result)

        if fresh:
            return ask()
        with self.reading:
            if key in self.probes:
                at, result = self.probes[key]
                if at is None or 0 <= self.c.clock() - at < 15:
                    return result
            self.probes[key] = (None, None)
            threading.Thread(target=run, daemon=True).start()

    def app(self, fresh):
        ok = self.probe("app", self.c.accounts_answer, fresh)
        if ok is None:
            return check("app", "Accounts app", "checking", "Checking…")
        return check("app", "Accounts app", "ok" if ok else "missing", "Answers" if ok else "Connect Accounts and check that it answers")

    def account(self, who, fresh=True):
        """`fresh`: its person signed in just now (Control.account_fresh). An open page alone changes nobody's way in."""
        if who.startswith("account:") and self.c.role_of(who) == "admin" and who[8:] not in self.c.barred()[1]:
            if fresh:
                return check("account", "Your account", "ok", "Logged in as %s" % who[8:])
            return check("account", "Your account", "missing", "Log in again to change this", login=True)
        return check("account", "Your account", "missing", "Log in with your own admin account", login=True)

    def report(self, sums=False):
        """`sums`: with a sum over each one's ways to log in as well (JoinLogins.note_factors), which asks the accounts once more a person."""
        answer = self.c.accounts("factors", "sums") if sums else self.c.accounts("factors")
        data = factors(answer)
        passwords = answer.get("password_factors")
        missing = None
        if isinstance(passwords, dict):
            roles = {p["name"] for p in ui.account_people(answer["people"]) if p["role"] and not p["off"]}
            missing = [n for p in answer["people"] for n in p.get("name") or [] if n in roles
                       and not passwords.get(n, p.get("passkeys") or p.get("attested_passkeys"))]
        with self.reading:
            self.without = missing
        return answer, data

    def note_factor(self, name, missing):
        with self.reading:
            names = self.without
            if names is None:           # (nobody has said yet who else has none: one name alone would read as all of them)
                return
            if missing and name not in names:
                self.without = names + [name]
            elif not missing and name in names:
                self.without = [n for n in names if n != name]

    def kept_admins(self):
        return {n for n in self.c.role_groups() if self.c.account_role(n, kept=True) == "admin"}

    def report_roles(self, fresh):
        """The report's admins, and the roles kept here read anew where they name others: an admin made or ended by the command line
        is known here only with the next look at the roles, up to ten minutes later, and nothing is wrong at the accounts then."""
        data = self.report()[1]
        if data[0] and data[1] != self.kept_admins() and (fresh or self.c.clock() - self.c._roles_looked > 60):
            with contextlib.suppress(util.KiwiError, OSError):
                self.c.roles_tick(now=True)
        return data

    def second_factor(self, fresh):
        data = self.probe("factor", lambda: self.report_roles(fresh), fresh)
        if data is None:
            return check("factor", "Second factor", "checking", "Checking…")
        if not data:
            return check("factor", "Second factor", "missing", "Accounts did not report the second factors")
        required, admins, enrolled = data
        reset, more = sorted(admins - enrolled), {}
        if not required:
            line, more = "Not required yet", {"host": next((h["name"] for h in (self.c.fleet_info() or {}).get("hosts") or []
                                                         if "accounts" in (h.get("modules") or ())), "")}
        elif not admins or admins != self.kept_admins():
            line = "Check the admins in Accounts"
        elif reset:
            line = "Set a second factor for each admin"
        else:
            return check("factor", "Second factor", "ok", "Required for admins")
        return check("factor", "Second factor", "missing", line, reset=reset, **more)

    def device(self):
        logins = self.c.controller_logins()
        groups = self.c.role_groups()
        for name in self.c._open_devices(groups={n: groups[n] for n in self.c.admin_accounts() if n in groups}):
            login = logins.get(name, {})
            if "store-open" in login.get("can", ()) and 0 <= self.c.clock() - login["at"] < 600:
                return check("store", "Secret store", "ok", "Tried now: %s opens it" % name)
        return check("store", "Secret store", "missing", "Open Kiwi on your phone or Kiwi Server\non your computer")

    def key(self, typed, who, address):
        if not typed:
            return check("recovery", "Recovery key", "missing", "Not typed yet")
        if self.c.try_recovery(typed, who, address):
            return check("recovery", "Recovery key", "ok", "Typed correctly just now")
        return check("recovery", "Recovery key", "missing", "Check the recovery key")

    def backup(self):
        copy = fleetstate.read(self.c.fleet_dir).get("copy") or {}
        here = os.environ.get("KIWI_CONTROL_HOST") or "control"
        when, host = max(((t, n) for n, t in (copy.get("hosts") or {}).items() if n != here and t), default=(0, ""))
        if when:
            return check("backup", "Network backup", "ok", "On %s, %s" % (host, util.at(when)))
        if copy.get("fetched"):
            return check("backup", "Network backup", "ok", "Downloaded %s" % util.at(copy["fetched"]))
        return check("backup", "Network backup", "warn", "None known outside the control node")

    def persons(self):
        people = self.c.controller_persons()
        names = [n for n, _ in self.c.controllers() if n not in store.OWN_WAYS and people.get(n) in ("", None, self.c.NOBODY)]
        if names:
            line = "%s has no person" % names[0] if len(names) == 1 else "Some devices have no person"
            return check("devices", "Devices", "warn", line, devices=names)
        return check("devices", "Devices", "ok", "Every device has its person")

    def rows(self, who, typed="", address="?", fresh=False, signed_in=True):
        if self.c.locked():
            return [check("store", "Store closed", "missing", "Open the secret store first")]
        return [self.app(fresh), self.account(who, signed_in), self.second_factor(fresh), self.device(),
                self.key(typed, who, address), self.backup(), self.persons()]

    def start(self, mode, who, token, address, recovery="", password="", again=""):
        """Only this operation can queue the internal job. Its arguments never go in job metadata."""
        c = self.c
        from .control import MIN_PASSWORD
        if mode not in ("accounts", "password"):
            raise util.KiwiError("Choose accounts or a password.")
        if c.locked():
            raise util.KiwiError("Open the secret store first.")
        if self.account(who)["state"] != "ok" or c.session(token) != who:
            raise util.KiwiError("Log in with your own admin account first.")
        if mode == "password":
            if password != again:
                raise util.KiwiError("The passwords differ.")
            if len(password.strip()) < MIN_PASSWORD:
                raise util.KiwiError("Use at least %d characters for the password." % MIN_PASSWORD)
        # (the same form sent twice is one job. Another password is another wish, and its sender must not hear that it was done)
        asked = hmac.new(c._session_key, ("%s|%s|%s" % (who, mode, password)).encode(), hashlib.sha256).digest()
        with self.starting:
            current = self.current
            if current and current["mode"] == mode and current["state"] in ("waiting", "running", "ok"):
                if mode == "accounts" or asked == self.asked and (current["state"] != "ok" or self.opens(password)):
                    return current["id"]
                if current["state"] != "ok":
                    raise util.KiwiError("The network password is being set already.")
            if mode == c.network_mode():
                raise util.KiwiError("The network already uses this way to log in.")
            meta = dict(id=c.job_id(), action="admin-login", mode=mode, user=who, hosts=[], asked=c.clock(), priority="person",
                        state="waiting", stage="check", started=None, ended=None, rc=None)
            c._keep(meta)
            c._write(meta)
            thread = threading.Thread(target=self.worker, args=(meta, token, address, recovery, password), daemon=True)
            c._enqueue(meta, thread)
            self.current, self.asked = meta, asked
            thread.start()
            return meta["id"]

    def opens(self, password):
        """Is it the network password now? (Set once more after another one, the same words are no success of before.)"""
        try:
            return store.public_of(self.c._password_key(password)) == self.c._control_key()
        except (util.KiwiError, OSError):
            return False

    def worker(self, meta, token, address, recovery, password):
        c, jid = self.c, meta["id"]
        try:
            with c._turn(meta):
                if jid in c._stopped or meta.get("refused"):
                    raise util.KiwiError(meta.get("refused") or "Stopped before it began.")
                meta.update(started=c.clock(), state="running")
                c._write(meta)
                # (these wait for Accounts: before any lock, so that somebody can lose the admin role meanwhile)
                for _ in range(2):          # (twice where the first look brought other roles: no change under way, `verified`)
                    seen, rows = c.role_groups(), [self.app(True), self.second_factor(True)] if meta["mode"] == "accounts" else []
                    if c.role_groups() == seen:
                        break
                with c._changing_controllers():
                    job = (meta, token, address, recovery, seen, rows)
                    if meta["mode"] == "accounts":
                        c.switch_to_accounts(job=job)
                    else:
                        c.switch_to_password(password, job=job)
        except Exception as e:  # noqa: BLE001 -- every failed job needs an end, even on a full disk
            if not c.store.swap_brings(self.receipt(jid)) and not os.path.exists(self.receipt(jid)):      # (another change's swap decides nothing here)
                meta.update(state="stopped" if jid in c._stopped else "failed", error=str(e), ended=c.clock(), rc=1)
                c._write(meta)
                c._keep(meta)
                return
        finally:
            begun = c.store.swap_brings(self.receipt(jid))      # decided, and its files wait for the disk: it runs until retry() finds the receipt
            if not begun and meta["state"] in ("waiting", "running") and os.path.exists(self.receipt(jid)):
                meta.update(state="ok", ended=c.clock(), stage="tell", rc=0)
            c._release_job(dict(meta, state="saving") if begun else meta)
        self.pending.add(jid)
        self.retry()

    def receipt(self, jid):
        return os.path.join(self.c.dir, "admin-login-%s.json" % jid)

    @contextlib.contextmanager
    def verified(self, job, writes):
        """The caller holds the store gate. What waits for Accounts was asked before it did (worker)."""
        c = self.c
        if not job:
            with c._roles_lock, c.offboard_lock:
                yield
            return
        meta, token, address, recovery, seen, rows = job
        who = meta["user"]
        with c._roles_lock, c.offboard_lock:
            if c.session(token) != who or self.account(who)["state"] != "ok":
                raise util.KiwiError("Log in with your own admin account first.")
            if c._renew_due or c.role_groups() != seen:
                raise util.KiwiError("Roles changed. Check again.")
            if rows:
                rows.extend([self.device(), self.key(recovery, who, address), self.backup(), self.persons()])
            if missing(rows):
                raise util.KiwiError("Missing: %s." % ", ".join(missing(rows)))
            if meta["id"] in c._stopped:
                raise util.KiwiError("Stopped before the change.")
            meta["stage"] = "save"
            c._write(meta)
            # Only a committed swap leaves this record behind.
            done = dict(meta, state="ok", ended=c.clock(), stage="tell", rc=0)
            writes[self.receipt(meta["id"])] = json.dumps(done).encode()
            yield

    def retry(self, deliver=True):
        """Finish a committed job even if the process died before the switch returned."""
        if self.c.store.swap_begun() or not self.delivering.acquire(False):
            return
        try:
            self.pending |= self.receipts()         # (a swap that was finished only now brought one)
            for jid in sorted(self.pending):
                try:
                    self.finish(jid, deliver)
                except FileNotFoundError:           # (its receipt is gone: nothing is left to say)
                    self.pending.discard(jid)
                except (OSError, ValueError, TypeError, KeyError, util.KiwiError) as e:
                    util.warn("control: admin login notification: %s" % e)
        finally:
            self.delivering.release()

    def finish(self, jid, deliver):
        c, path = self.c, self.receipt(jid)
        meta = json.loads(util.read_text(path))
        if self.current and self.current["id"] == jid:
            self.current = meta
        who = meta["user"]
        if meta["mode"] == "accounts":
            title, text = "Admins log in with accounts now", "%s chose account login for admins." % who[8:]
        else:
            title, text = "Admins can use a password now", "%s set a new network password." % who[8:]
        if not meta.get("logged"):
            if not any(e.get("job") == jid and e.get("what") == title for e in c.audit_tail(1000, ssh=False)):
                c.audit(who, title, job=jid, result="ok")
            meta["logged"] = True
            util.write_text(path, json.dumps(meta), 0o600)

        def remember(left):
            meta.update(due=left, stage="tell" if left else "done")
            util.write_text(path, json.dumps(meta), 0o600)

        if meta["stage"] != "done":
            if not deliver or not meta.get("next"):
                c._write(meta)
                c._keep(meta)
            if not deliver or c.locked() or meta.get("next", 0) > c.clock():
                return
            left = c.tell_all(title, text, only=meta.get("due"), progress=remember)
            if left:
                meta["next"] = c.clock() + 60
            remember(left)
            if left:
                return
        c._keep(meta)
        c._write(meta)
        os.remove(path)
        self.pending.discard(jid)
