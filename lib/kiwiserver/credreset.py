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
    def __init__(self, control):
        self.control = control
        self.wait = WaitPeriod(os.path.join(control.dir, FILE), now=lambda: control.clock())
        self._read = None               # the notification settings as read when it was asked: for while the store is closed

    # ---- who --------------------------------------------------------------------------------------------------------
    def _who(self):
        """{controller: its key}: the ones that count now, without the store's own two keys."""
        c = self.control
        barred = c.barred()[0]
        return {n: k for n, k in c.controllers() if n not in ("control", "recovery") and n not in barred}

    def _admin(self, name):
        """The controller's key; KiwiError when it is none, or no admin."""
        key = self._who().get(name)
        if not key or self.control.role_of(name, controller=True) != "admin":
            raise KiwiError("a credential reset takes a controller that is an admin")
        return key

    # ---- the request ------------------------------------------------------------------------------------------------
    def look(self):
        """The waiting time counted, and what came of it said (the control node's loop, and before every answer here)."""
        c = self.control
        if not c.store.exists():
            return
        got = self.wait.tick(self._who())
        what, r = got or ("", None)
        if what == "ready":
            c.audit("control", "the credential reset can be finished", host=r["name"])
            self._tell("%s can set a new network password and recovery key now." % r["name"])
        elif what:
            c.audit("control", "the credential reset ended: %s" % (
                "its controller is gone" if what == "gone" else "not finished in %d days" % self.wait.OPEN_DAYS), host=r["name"])
            self._tell("The credential reset of %s ended." % r["name"])

    def waits(self):
        return self.wait.request is not None

    @staticmethod
    def _asked(r):
        return ("%s asked to replace the network password and the recovery key. It can in %d hours. Not one of you? Stop it: Overview, "
                "Kiwi Server or Kiwi." % (r["name"], WaitPeriod.HOURS))

    def state(self, name="", controller=False, admin=False):
        """What a controller or a page login is shown: {state: none, waiting or ready; by, person, at, left, confirmed; closed:
        finishing takes the controller's key; can: [ask, confirm, stop, finish]; last: how the one before ended}."""
        self.look()
        c, w = self.control, self.wait
        with w.lock:
            r, left, key = w.request, w.left(), self._who().get(name) if controller else None
            mine = bool(r and key and r["name"] == name and r["key"] == key)
            admin = c.role_of(name, controller=True) == "admin" if controller else admin
            out = {"state": "none" if r is None else "waiting" if left else "ready", "can": [], "closed": c.locked(),
                   "hours": w.HOURS, "last": w.last}
            if r:
                out.update(by=r["name"], person=c.person_of(r["name"]) or "", at=r["at"], left=int(left), confirmed=r.get("confirmed") or "",
                           mine=mine)
            if r is None:
                out["can"] = ["ask"] if key and admin else []
            else:
                out["can"] = [x for x, ok in (("finish", mine and admin and not left),
                                              ("confirm", key and admin and left and not w.may_confirm(name, key)),
                                              ("stop", key or admin)) if ok]
            return out

    def ask(self, name, address="?", key=""):
        """`key`: the controller's own secret key, for a closed store only (finish): the notification settings are in it, and
        who closed it first and asked then would be told of nowhere."""
        self.look()
        c, mine = self.control, self._admin(name)
        if c.locked():
            self._its_key(mine, key)
            try:
                self._read = self._channels(key)
            except (OSError, ValueError, tarfile.TarError) as e:        # (the controllers are told all the same)
                util.warn("control: the notification settings could not be read: %s" % e)
        r = self.wait.ask(name, mine)
        c.audit(name, "asked for a credential reset", address=address)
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

    def confirm(self, name, address="?"):
        self.look()
        r = self.wait.confirm(name, self._admin(name))
        self.control.audit(name, "confirmed the credential reset", host=r["name"], address=address)
        self.look()

    def stop(self, by, address="?"):
        """Whoever is told may: every controller, whatever its role, and an admin's login. True when there was one."""
        r = self.wait.stop(by)
        if r is None:
            return False
        self.control.audit(by, "stopped the credential reset", host=r["name"], address=address)
        self._tell("%s stopped the credential reset of %s." % (by, r["name"]))
        return True

    def proved(self, by):
        """The network password or the recovery key was just used to replace one of them: nobody needs the reset."""
        if self.waits() and self.wait.stop(by, "not needed"):
            self.control.audit("control", "the credential reset ended: the network password or the recovery key was used")
            self._tell("The credential reset ended: the network password or the recovery key was used.")

    def may_remove(self, name):
        """Removing a controller while a reset is under way: the one that asked only, which ends it."""
        r = self.wait.request
        if r and r["name"] != name:
            raise util.NamedError("reset-waits", FROZEN)

    def _tell(self, text):
        """On every notification channel, beside the request. The controllers' own notification is the audit log's line (Control.ODD)."""
        c = self.control

        def work():
            from . import notify
            try:
                if not c.locked():
                    self._read = self._channels()
                if self._read is None:          # (closed since a restart: the audit log and the controllers have it)
                    return
                cfg, network = self._read
                for way, ok, why in notify.send(cfg, "Kiwi %s: credential reset" % network, text, "emergency", network):
                    c.audit("control", "told by %s: %s" % (way, text) if ok else "could not tell by %s: %s" % (way, why))
            except Exception as e:      # noqa: BLE001 -- said; the request stands without it
                util.warn("control: the credential reset was not told: %s" % e)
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
        key it made, `copy_key` made from it. `key`: its own secret key, for a closed store only: used once, kept nowhere."""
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
            mine, r = self._admin(name), self.wait.request
            if r is None:
                raise KiwiError("no credential reset is under way: nothing changed")
            if r["name"] != name or r["key"] != mine:
                c.audit(name, "a credential reset refused: another controller asked for it", host=r["name"], address=address)
                raise KiwiError("%s asked for the credential reset, and finishes it: nothing changed" % r["name"])
            if self.wait.left():
                raise KiwiError("the credential reset still waits: nothing changed")
            opened = self._open(mine, key)
            if c._pushed():
                raise KiwiError("the network data was just pushed: try again")
            try:
                self._replace(name, password, recovery, copy_key)
            except BaseException:
                if opened and not c.locked():
                    c._close()
                raise
        c.audit(name, "a credential reset set a new network password and recovery key", address=address)
        c._note_copy_login(password)
        self._tell("%s set a new network password and recovery key." % name)
        threading.Thread(target=c.arm_auto, daemon=True).start()        # (the ring and the disk hold the old password's key)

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
        c._ended["*"] = c._ended["admin"] = int(c.clock())              # every login of the page
