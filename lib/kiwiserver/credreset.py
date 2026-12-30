"""Credential reset: the network password and the recovery key are both lost, and a controller is still there
(docs/design/controllers.md, Credential reset; backlog 378).

A controller that is an admin asks with its own key. For 24 hours everybody who manages the network is told and can stop it;
a second admin controller that confirms ends the wait. Then the controller that asked, and no other, sets a new network
password and a new recovery key, which it made itself: this node gets that key's public half and its copy key. All of it
goes in place in one step (Store.new_ways). While a reset is under way, what would take somebody's say away is refused
(may.frozen).
"""
import contextlib
import io
import json
import os
import re
import secrets as pysecrets
import tarfile
import threading
from types import SimpleNamespace

from . import store as storemod, util
from .util import KiwiError
from .waitperiod import WaitPeriod

FILE = "credential-reset.json"          # below control/
FROZEN = "a credential reset is under way: stop it first"


class CredentialReset:
    RETRY, TRIES = 600, 144             # seconds until a channel that failed is tried again, and how often (a day)

    def __init__(self, control):
        self.control = control
        self.wait = WaitPeriod(os.path.join(control.dir, FILE), now=lambda: control.clock())
        self._read = None               # the notification settings as read when it was asked: for while the store is closed
        self._due = None                # what is told now, and the channels it did not reach yet
        self._out = threading.Lock()    # one at a time takes out who was removed while the store was closed

    # ---- who --------------------------------------------------------------------------------------------------------
    def _who(self):
        """{controller: its key}: the ones that count now, without the store's own two keys."""
        c = self.control
        barred = c.barred()[0]
        return {n: k for n, k in c.controllers() if n not in storemod.OWN_WAYS and n not in barred}

    def _is_admin(self, name):
        """By its person's role as last read, however long ago: while the accounts do not answer or the store is closed nobody
        can read it anew, and the two that help then are the two that are lost."""
        return self.control.role_of(name, controller=True, kept=True) == "admin"

    def _admin(self, name):
        """The controller's key; KiwiError when it is none, or no admin."""
        key = self._who().get(name)
        if not key or not self._is_admin(name):
            raise KiwiError("a credential reset takes a controller that is an admin")
        return key

    def audit(self, user, what, **more):
        """Into the audit log. A full disk takes the line and nothing else: what was done stands, and everybody is told."""
        try:
            self.control.audit(user, what, **more)
        except OSError as e:
            util.warn("control: the audit log took no line (%s): %s %s" % (e, user, what))

    # ---- the request ------------------------------------------------------------------------------------------------
    def look(self):
        """The waiting time counted, and what came of it said (the control node's loop, and before every answer here)."""
        c = self.control
        if not c.store.exists():
            return
        if c.charge.holds():            # (another machine may be the control node: nobody can stop it here)
            return self.wait.pause()
        if self.wait.request and c.store.swap_begun():
            self._go_on()
        who = self._who()
        shared = [n for n, p in c.controller_persons().items() if p == c.SHARED]        # (its role is that of who is at it)
        got = self.wait.tick(who, None if c.whose_unknown() else [n for n in who if (
            n in c.admin_here() if n in shared and c.roles_on() else self._is_admin(n))])
        self._again()
        if self.wait.out and not c.locked() and self._out.acquire(blocking=False):
            threading.Thread(target=self._take_out, daemon=True).start()
        what, r = got or ("", None)
        if what == "remind":
            self._tell(self._asked(r))
        elif what == "ready":
            self.audit("control", "the credential reset can be finished", host=r["name"])
            self._tell(self._asked(self.wait.request or r))
        elif what:
            self.audit("control", "the credential reset ended: %s" % (
                "its controller is gone" if what == "gone" else "not finished in %d days" % self.wait.OPEN_DAYS), host=r["name"])
            self._tell("The credential reset of %s ended." % r["name"])

    def waits(self):
        return self.wait.request is not None

    def _asked(self, r):
        """The request in a message: how it stands when the message goes out."""
        left = self.wait.left() or 0
        return ("%s %s. Not one of you? Stop it: Overview or Kiwi Server." % (r["name"], (
            "asked to replace the network password and the recovery key. It can in %d hours, or once a second controller confirms"
            % -(-left // 3600)) if left else "can replace the network password and the recovery key now"))

    def odd(self, who=""):
        """[{key, text, at}]: the request for GET /api/watch, as long as it is under way. A new key when it is told once more
        or can be finished, so that a phone says it again. Not for `who` asked for it."""
        r = self.wait.request
        if r is None or who == r["name"]:
            return []
        now = r.get("confirmed") or r.get("ready")
        return [{"key": "credential-reset:%d:%s" % (r["at"], "ready" if now else r.get("reminded", 0)), "at": r.get("said") or r["at"],
                 "text": "%s: stop it if it is not one of you" % (
                     "A controller can replace the network password and the recovery key now" if now else
                     "A controller asked to replace the network password and the recovery key")}]

    def state(self, name="", controller=False, admin=False):
        """What a controller or a page login is shown: {state: none, waiting or ready; by, person, at, left, confirmed; closed:
        finishing takes the controller's key; can: [ask, confirm, stop, finish]; why: "no-password", its admins log in with
        accounts; last: how the one before ended; begun: both are new, and the disk failed in the last step}."""
        self.look()
        c, w = self.control, self.wait
        with w.lock:
            r, left, key = w.request, w.left(), self._who().get(name) if controller else None
            mine = bool(r and key and r["name"] == name and r["key"] == key)
            admin = self._is_admin(name) if controller else admin
            out = {"state": "none" if r is None else "waiting" if left else "ready", "can": [], "closed": c.locked(),
                   "hours": w.HOURS, "last": w.last}
            if r:
                out.update(by=r["name"], person=c.person_of(r["name"]) or "", at=r["at"], left=int(left), confirmed=r.get("confirmed") or "",
                           mine=mine, begun=c.store.swap_begun())
            if r is None:
                try:
                    mode = c.network_mode()
                except (KiwiError, OSError):        # (asking says what is wrong with it)
                    mode = "password"
                out["can"] = ["ask"] if key and admin and mode == "password" else []
                if mode != "password":
                    out["why"] = "no-password"
            else:
                out["can"] = [x for x, ok in (("finish", mine and admin and not left),
                                              ("confirm", key and admin and left and not w.may_confirm(name, key)),
                                              ("stop", key or admin)) if ok]
            return out

    def ask(self, name, address="?", key=""):
        """`key`: the controller's own secret key, for a closed store only (finish): the notification settings are in it, and
        who closed it first and asked then would be told of nowhere."""
        self.look()
        with self.control._password_check():
            c, mine = self.control, self._admin(name)
            if c.network_mode() != "password":
                raise KiwiError("This network has no password to reset.")
            if c.locked():
                self._its_key(mine, key)
                try:
                    self._read = self._channels(key)
                except (OSError, ValueError, tarfile.TarError) as e:        # (the controllers are told all the same)
                    util.warn("control: the notification settings could not be read: %s" % e)
            r = self.wait.ask(name, mine)
        self.audit(name, "asked for a credential reset", address=address)
        self._tell(self._asked(r))

    @contextlib.contextmanager
    def _alone(self):
        c = self.control
        if not c.lock.acquire(timeout=c.MOVE_WAIT):
            raise util.NamedError("move-busy", "a job is running on the control node: try again when it has ended. Nothing changed")
        try:
            yield
        finally:
            c.lock.release()

    @staticmethod
    def _its_key(mine, key):
        if not storemod.is_identity(key) or storemod.public_of(key) != mine:
            raise util.NamedError("reset-closed", "the secret store is closed: this controller's key opens it")

    def _open(self, mine, key):
        """A closed store opened with the asking controller's own key (`mine`: its public half): True. It was open: False."""
        c = self.control
        if not c.locked():
            return False
        self._its_key(mine, key)
        c.store.recover_move()
        c._open(key)
        return True

    def confirm(self, name, which, address="?"):
        """`which`: (who asked, when), as it was shown to who confirms: a request that came in its place is not confirmed."""
        self.look()
        r = self.wait.confirm(name, self._admin(name), which)
        self.audit(name, "confirmed the credential reset", host=r["name"], address=address)
        self.look()

    def stop(self, by, which, address="?"):
        """Whoever is told may: every controller, whatever its role, and an admin's login. True when there was one."""
        if self.control.store.swap_begun():
            raise KiwiError("both are new already: it cannot be stopped any more")
        r = self.wait.stop(by, which=which)
        if r is None:
            return False
        self.audit(by, "stopped the credential reset", host=r["name"], address=address)
        self._tell("%s stopped the credential reset of %s." % (by, r["name"]))
        return True

    def proved(self, by):
        """The network password or the recovery key was just used to replace one of them: nobody needs the reset."""
        if self.waits() and self.wait.stop(by, "not needed"):
            self.audit("control", "the credential reset ended: the network password or the recovery key was used")
            self._tell("The credential reset ended: the network password or the recovery key was used.")

    def may_remove(self, name):
        """Removing a controller while a reset is under way: the one that asked only, which ends it."""
        r = self.wait.request
        if r and r["name"] != name:
            raise util.NamedError("reset-waits", FROZEN)

    def remove(self, name, by, own=False):
        """A controller removed (Control.remove). With the store closed its key cannot leave it, so one that asked for a reset, or
        ended the last one, is refused everywhere from now on (Control.barred) and removed once the store is open: else it asks
        again after every stop, and stops every request of the others. `own`: Control.remove's."""
        from .control import OWN_USERS
        c, w = self.control, self.wait
        if name == by and by not in OWN_USERS:
            raise KiwiError("that is the computer asking: remove it from another one")
        self.may_remove(name)
        key, last = dict(c.controllers()).get(name), w.last or {}
        asked = {(w.request or {}).get("name"), last.get("name"), last.get("by")} - set(storemod.OWN_WAYS)
        if not c.locked() or key is None or name not in asked:
            said = c.remove(name, by, own=own)
        else:
            hear = c.told_of_removal(name, by)
            w.put_out(name, key, by)
            c.withdraw_invites_of(name)
            c.audit_later(by, "removed controller %s: refused from now on, its key leaves the secret store when it opens" % name, **hear)
            said = ""
        self.look()
        return said

    def _take_out(self):
        """The store is open again: the controllers removed meanwhile leave it."""
        c = self.control
        try:
            for name, (key, by) in list(self.wait.out.items()):
                if dict(c.controllers()).get(name) == key:
                    c.remove(name, by, told=True)
                self.wait.back(name)
        except Exception as e:      # noqa: BLE001 -- said; it stays refused, and the next look tries again
            util.warn("control: a removed controller is still in the secret store: %s" % e)
        finally:
            self._out.release()

    def _tell(self, text):
        """On every notification channel, beside the request; a channel that fails is tried again (_again) until something newer
        is told. The controllers' own notification: odd."""
        self._due = {"text": text, "ways": None, "tries": 0, "next": None}
        self._send(self._due)

    def _again(self):
        due = self._due
        with self.wait.lock:
            if due is None or due["next"] is None or self.wait.clock() < due["next"]:
                return
            due["next"] = None
        self._send(due)

    def _send(self, due):
        c = self.control

        def work():
            from . import notify
            failed = due["ways"]
            try:
                if not c.locked():
                    self._read = self._channels()
                if self._read is not None:      # (None: closed since a restart. The controllers have it; the channels when it opens)
                    (cfg, network), r = self._read, self.wait.request
                    text = self._asked(r) if r else due["text"]
                    got = notify.send(cfg, "Kiwi %s: credential reset" % network, text, "emergency", network,
                                      **({"only": due["ways"]} if due["ways"] else {}))
                    due["tries"], failed = due["tries"] + 1, [way for way, ok, _why in got if not ok]
                    for way, ok, why in got:
                        if ok or due["tries"] == 1:
                            self.audit("control", "told by %s: %s" % (way, text) if ok else "could not tell by %s: %s" % (way, why))
            except Exception as e:      # noqa: BLE001 -- said; the request stands without it
                util.warn("control: the credential reset was not told: %s" % e)
                due["tries"], failed = due["tries"] + 1, due["ways"]
            due["ways"] = failed
            if failed != [] and due["tries"] < self.TRIES:
                due["next"] = self.wait.clock() + self.RETRY
        threading.Thread(target=work, daemon=True).start()

    def _channels(self, key=""):
        """(the notification settings, the network's name), from the open store. `key`: read with it from the closed one, in
        memory: the store does not open for it, so nothing else starts to work with it."""
        from . import cli, config
        c = self.control
        if key:
            import yaml
            net = yaml.safe_load(storemod.decrypt_file(key, c._fleet_file("fleet.yaml") + ".age")) or {}
            with tarfile.open(fileobj=io.BytesIO(storemod.decrypt_file(key, c.store.file))) as tar:
                pins = json.loads(tar.extractfile("pins.json").read()) if "pins.json" in tar.getnames() else {}
            fleet = SimpleNamespace(defaults=net.get("defaults") or {}, pins=lambda: pins)
        else:
            fleet = config.Fleet.load(c.fleet_path)
        return cli.notify_config(fleet), str(fleet.defaults.get("domain") or "")

    # ---- the new password and recovery key ----------------------------------------------------------------------------
    def finish(self, name, password, recovery, copy_key, key="", address="?"):
        """The network password and the recovery key replaced, by the controller that asked. `recovery`: the public half of the
        key it made, `copy_key` made from it. `key`: its own secret key, for a closed store only: kept nowhere."""
        from . import control as controlmod
        c, st, password = self.control, self.control.store, (password or "").strip()
        self.look()
        if len(password) < controlmod.MIN_PASSWORD:
            raise KiwiError("the network password needs %d characters at least: it guards every secret of the network" % controlmod.MIN_PASSWORD)
        if not storemod.is_public(recovery) or not re.fullmatch(r"[0-9a-f]{64}", str(copy_key or "")):
            raise KiwiError("that is not a recovery key's public half and its copy key")
        other = storemod.kind_error(recovery, st.pq())
        if other:
            raise storemod.KindError(other)
        # (a stop comes before this, or finds nothing to stop; a desktop's report waits: with the store open and its signing
        # pair not, a new pair would be made, answers.ready)
        with self._alone(), c.answers.steady(), self.wait.lock:
            if c.network_mode() != "password":
                raise KiwiError("This network has no password to reset.")
            if st.swap_begun():         # (no other password on top of it: these two count)
                raise util.NamedError("swap-begun", "both are new already, and the disk failed in the last step")
            mine, r = self._admin(name), self.wait.request
            if r is None:
                raise KiwiError("no credential reset is under way: nothing changed")
            if r["name"] != name or r["key"] != mine:
                self.audit(name, "a credential reset refused: another controller asked for it", host=r["name"], address=address)
                raise KiwiError("%s asked for the credential reset, and finishes it: nothing changed" % r["name"])
            if self.wait.left():
                raise KiwiError("the credential reset still waits: nothing changed")
            opened = self._open(mine, key)
            try:
                if c._pushed():
                    raise KiwiError("the network data was just pushed: try again")
                self._replace(name, password, recovery, copy_key)
            except BaseException as e:
                if util.error_name(e) == "swap-begun":
                    self.audit(name, "a credential reset set both, and the disk failed in the last step", address=address)
                    if not self._go_on():
                        raise
                else:
                    if opened and not c.locked():
                        c._close()
                    raise
        self.audit(name, "a credential reset set a new network password and recovery key", address=address)
        c._note_copy_login(password)
        self._tell("%s set a new network password and recovery key." % name)
        threading.Thread(target=c.arm_auto, daemon=True).start()        # (the ring and the disk hold the old password's key)

    def _go_on(self):
        """The last step's files are written, and the disk failed while they were put in place: that goes on, here with each look
        and at the next start (Store.finish_swap). The open tree is from before it, so the store is closed without a write. True:
        it is done."""
        c = self.control
        with self.wait.lock:
            if not c.store.swap_begun():        # (it was the last step under way in another thread, and that is done)
                return False
            c._identity, c._saved, c._age = None, {}, {}
            try:
                if not c.store.finish_swap():
                    return False
            except OSError as e:
                util.warn("control: the credential reset's last step waits for the disk: %s" % e)
                return False
            self.wait.load()
            c._end_logins("*")
        self.audit("control", "the credential reset's last step is finished")
        return True

    def _replace(self, name, password, recovery, copy_key):
        c, st = self.control, self.control.store
        ways = dict(st.ways())
        if recovery in ways.values():
            raise KiwiError("that key opens the secret store already: nothing changed")
        c.save_fleet()
        salt = pysecrets.token_hex(16)
        key = storemod.password_identity(password, salt, pq=st.pq())
        ways.update(control=storemod.public_of(key), recovery=recovery)
        also = {c._fleet_file(n) + ".age": util.read_bytes(c._fleet_file(n)) for n in c._saved if os.path.isfile(c._fleet_file(n))}
        writes = {c.salt_file: (salt + "\n").encode(), self.wait.path: self.wait.done_text(name).encode()}
        if os.path.isfile(c.disk_key_file) and c._disk_encrypted():     # (arm_auto's, after a power cut before it ran)
            writes[c.disk_key_file] = (key + "\n").encode()
        inside = {}
        with c.answers.steady():
            blob, held = c.answers.sealed([ways["control"], recovery])      # (nothing open here: a new pair is made, answers.ready)
            if blob:
                writes[c.answers.own] = inside[os.path.basename(c.answers.file)] = blob
            st.new_ways(list(ways.items()), copy_key, key, also, writes, inside)
            if blob:
                c.answers.hold(held)
        self.wait.load()
        c._identity, c._held_closed = key, False
        for n in c._saved:
            if os.path.isfile(c._fleet_file(n) + ".age"):
                c._age[n] = util.sha256_file(c._fleet_file(n) + ".age")
        c._note_files()
        c._reads.pop("recovery", None)
        c._end_logins("*")              # every login of the page
