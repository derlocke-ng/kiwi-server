"""A newer OS image for a master in RAM (backlog 332, docs/design/ram-master.md).

Such a master starts from its live image every time: an update is a new image at its hosting provider and a start from it.
Update network does that after the master's role: `Renewal.begin` while the master runs, `Renewal.step` for all that follows.

The network remembers how far it is (fleet state, `os_image`), written before each step, so that whatever ends the process that
does it (the control node restarts, a power cut), the next one goes on: the control node's look at its masters in RAM every
minute, or the next update.

  upload   the new image goes to the provider; the master runs on the one before
  switch   it goes down and starts from the new one
  boot     waited for: it answers with its own SSH host key, on the new release, takes its role, and is well
  back     it did not: it starts from the one before again
  return   ...and that is waited for
  clean    it is over; what `drop` names is still in the provider's storage

Each image carries the machine's SSH host key. So the one before leaves the provider's storage as soon as the new one has proven
itself, the new one when it has not, and no new one is uploaded while an old one could not be deleted."""
import contextlib
import fcntl
import hashlib
import os
import re
import socket
import time

from . import facts, osimage, remote, thin, util
from .util import KiwiError

KEY = "os_image"                # in the fleet's state: {machine: how far its new image is}
FAILED = "os_image_failed"      # ...{machine: {version, before, at, why}}: the last image that did not work there
BACK = 900                      # seconds a master gets to answer after its start (as careful.BACK)
AWAY = 600                      # seconds the provider may not answer before this gives up for now
TRIES = 3                       # how often its role is sent, and how often a start is asked for, before it goes back
HOLD = 8 * 86400                # an image that did not work is not tried again unasked for so long (a window comes every week)
CLEAN_AGAIN = 1800              # seconds between two tries to delete an image at the provider
STOCK_ROOM = 1300 << 20         # Fedora's live ISO (1.0 GB in December 2026)
SPARE = 1 << 30                 # ...and what stays free on the disk
STOCK = re.compile(r"^fedora-coreos-(\d+\.\d+\.\d+\.\d+)-live(?:-iso)?\.([a-z0-9_]+)\.iso$")
LOOK = 'echo "image $(. /etc/os-release; echo "${OSTREE_VERSION:-}")"\n'


class NotNow(KiwiError):
    """Nothing was taken down, and this is no fault of the image: the other master went away meanwhile."""


class Stuck(KiwiError):
    """It answers on no image: a person has to look."""


class NoWayBack(Stuck):
    """Only then may the next update start from an image that did not pass its checks."""


def record(state, name):
    """How far the new image of this machine is, or {}."""
    rec = (state.get(KEY) or {}).get(name)
    return dict(rec) if isinstance(rec, dict) else {}


def failed(state, name):
    """{version, before, at, why} of the last image that did not work on this machine, or {}."""
    rec = (state.get(FAILED) or {}).get(name)
    return dict(rec) if isinstance(rec, dict) else {}


def can(fleet, host):
    """Can Update bring this machine a newer image: through its provider's API, with the network's token?"""
    return host.target == "coreos-ram" and host.provider() in ("", "netcup") \
        and os.path.isfile(fleet.resolve_path("secrets/netcup.token"))


def in_time(until, now):
    """For a change the control node began in the machine's maintenance window (`until`: when that ends): NotNow when the
    window is over before the machine went down."""
    if until and int(until) <= now:
        raise NotNow("its maintenance window ended before its new OS image was ready: it waits for the next one. "
                     "Update on its page does it at once")


def held(state, name, version, now=None):
    """Until when this release is not tried again unasked (a time), or 0."""
    was = failed(state, name)
    until = int(was.get("at") or 0) + HOLD
    return until if was.get("version") == version and until > (time.time() if now is None else now) else 0


def me(fleet):
    """Who does it, for the others that share the network's data: the control node, or this computer (no name of it)."""
    node = os.environ.get("KIWI_CONTROL_HOST")
    return "control:" + node if node else hashlib.sha256((socket.gethostname() + fleet.path).encode()).hexdigest()[:12]


def ours(rec, who, now=None):
    """May this process go on with it? With its own always (alone() says whether another process here is at it); with that of
    another computer once it has not moved for longer than its step takes."""
    quiet = (time.time() if now is None else now) - int(rec.get("at") or 0)
    return rec.get("by") == who or quiet > (6 * 3600 if rec.get("phase") == "upload" else 45 * 60)


@contextlib.contextmanager
def alone(fleet, name):
    """One process here at a time for a machine's image. Yields whether this is the one."""
    d = fleet.resolve_path("output")
    util.guard_store_dir(d)
    os.makedirs(d, mode=0o700, exist_ok=True)
    fd = os.open(os.path.join(d, ".os-image-%s" % name), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            yield False
        else:
            yield True
    finally:
        os.close(fd)


def told(image, was, problems, notes, quiet, can):
    """A machine's rows about its OS image, with what only the network knows (`problems` and `notes` in place): `was`: the
    last image that did not work there (failed()), `can`: Update can bring it one (and the control node does in the
    machine's maintenance window, Control.image_tick). True when that is a new problem."""
    # (just started it has not asked yet whether a newer one is out: what the network remembers says it at once)
    if was and (was.get("version") == image.get("newer") or not image.get("newer") and osimage.newer(was.get("version"), image["version"])):
        problems[:] = [p for p in problems if p["key"] != "image-waits"]
        notes[:] = [n for n in notes if getattr(n, "title", "") != "Update pending"]
        p = facts.problem("warn", "OS image %s did not work there (%s): it runs %s again" % (was["version"], was.get("why") or "?", image["version"]),
                          "image-failed", "It runs %s again" % image["version"])
        if "image-failed" in quiet:
            notes.append(facts.Note(p["text"], p["title"], p["line"]))
            return False
        problems.append(p)
        return True
    for p in problems if can else ():
        if p["key"] == "image-waits":
            p.update(hint="In its maintenance window, or now with Update." if os.environ.get("KIWI_CONTROL_HOST") else
                     "Update makes its new OS image and restarts it from there.", actions=facts.actions("image-failed"))
    return False


# ---- the image, before anything is taken down ---------------------------------------------------------------------------

def stock_version(path):
    """The release a stock live ISO is of, by its name. KiwiError when it is none for a rented server (x86_64)."""
    m = STOCK.match(os.path.basename(path))
    if not m:
        raise KiwiError("%s is no Fedora CoreOS live image" % os.path.basename(path))
    if m.group(2) != "x86_64":
        raise KiwiError("%s is for another processor (%s)" % (os.path.basename(path), m.group(2)))
    return m.group(1)


def tidy(cache_dir, media_dir):
    """The stock CoreOS images on a control node's disk that no install media there are made from: a gigabyte each, and
    fetched again when one is needed. A controller keeps its own."""
    if not thin.wanted() or not os.path.isdir(cache_dir):
        return []
    needed = set()
    for d, _dirs, files in os.walk(media_dir) if os.path.isdir(media_dir) else ():
        needed |= {os.path.basename((thin._read(os.path.join(d, f)) or {}).get("base") or "") for f in files if f.endswith(thin.END)}
    gone = [f for f in sorted(os.listdir(cache_dir)) if STOCK.match(f) and f not in needed]
    for f in gone:
        for p in (f, f + ".sig"):
            with contextlib.suppress(OSError):
                os.remove(os.path.join(cache_dir, p))
    return gone


def room(cache_dir, media_dir, version, free=None):
    """KiwiError when the disk has no room for the download, and for the image where it is kept whole."""
    os.makedirs(cache_dir, exist_ok=True)
    free = free or (lambda d: os.statvfs(d).f_bavail * os.statvfs(d).f_frsize)
    there = any((STOCK.match(f) or [None, None])[1] == version for f in os.listdir(cache_dir))
    need = (0 if there else STOCK_ROOM) + (0 if thin.wanted() else STOCK_ROOM)
    have = free(cache_dir)
    if need and have < need + SPARE:
        raise KiwiError("no room for its new OS image: %.1f GB are free on this disk, %.1f GB are needed. Nothing was changed"
                        % (have / 1e9, (need + SPARE) / 1e9))


# ---- the change of images -----------------------------------------------------------------------------------------------

class Renewal:
    """The new image of one machine, from the upload to the end. `state()` and `change(fn)`: the network's memory. `role()`
    sends its role (KiwiError when that failed), `well()` says what is not well then, `ready()` raises NotNow when it must
    not go down now. `keep()`: the network's copies of what the machine holds in RAM."""

    def __init__(self, fleet, host, client, state, change, role, well, keep=lambda: None, ready=lambda: None,
                 say=util.say, run=remote.run, reach=remote.reach, clock=time.time, sleep=time.sleep):
        self.fleet, self.host, self.client = fleet, host, client
        self.state, self.change = state, change
        self.role, self.well, self.keep, self.ready = role, well, keep, ready
        self.run, self.reach, self.clock, self.sleep = run, reach, clock, sleep
        self._say = say
        self.outcome = ""           # "done", "back" once it is over
        self.why = ""
        self.started = False        # ...did it start from the new image at all
        self.left = []              # what is not well on the new image, and was not before it either

    def say(self, text):
        self._say("%s: %s" % (self.host.name, text))

    def rec(self):
        return record(self.state(), self.host.name)

    def note(self, **more):
        name, more = self.host.name, dict(more, by=me(self.fleet), at=int(self.clock()))

        def do(state):
            state.setdefault(KEY, {}).setdefault(name, {}).update(more)
        self.change(do)

    # -- while it runs --
    def begin(self, server, media, key, version, had):
        """The new image into the provider's storage, what the machine holds in RAM into the network's data; then `step`.
        Until the end of this the machine runs as before, and whatever fails here leaves nothing behind."""
        if self.rec() and not self.clean(self.rec().get("drop") or [], force=True):
            raise KiwiError("an OS image of %s from before is still in the provider's storage, with its SSH host key, and cannot be "
                            "deleted now: no new one is uploaded. Nothing was changed" % self.host.name)
        attached = old = self.client.attached_iso(server)
        stored = self.client.stored_isos()
        if key == attached or key in stored:
            raise KiwiError("The provider already has an OS image named %s. Nothing was changed." % key)
        # (netcup, 23 Dec 2026: the image a server ran from for ten days was attached, and no longer in the storage: 404)
        if old and old not in stored:
            self.say("the OS image it runs from is not in the provider's storage any more")
            old = None
        own = os.environ.get("KIWI_CONTROL_OWN") == "1"
        if not old and own:                 # (at night nobody reads that, and nobody is there when it does not start)
            raise KiwiError("its provider does not have the image it runs from, so there is no way back if the new one does not start: "
                            "not by itself. Update on its page does it")
        if not old:
            self.say("the provider does not have the image it runs from: if the new one does not start, there is no way back to an earlier one")
        from . import careful
        before = self.well()                # (one app that is not well is no fault of the new image: nothing goes back for it)
        if not all(careful.one_part(x) for x in before):    # (its VPN server is, or nobody could ask: no telling then what the image broke)
            raise KiwiError("%s is not well now (%s): apply it first. Nothing was changed" % (self.host.name, ", ".join(before)))
        if before:
            self.say("not well before the new OS image, and not counted against it: %s" % ", ".join(before))
        # noted before the first byte goes out: a run that ends here leaves the next one the name to delete
        until = os.environ.get("KIWI_UNTIL") or ""      # (kept with it: also for whoever goes on with it later)
        self.note(phase="upload", server=server, new=key, old=old or "", version=version, had=had, drop=[], tries=0, since=int(self.clock()),
                  attached=attached, before=[careful.which(x) for x in before],
                  **({"until": int(until)} if own and until.isdigit() else {}))
        try:
            self.say("uploading its new OS image %s (%d MB); it runs meanwhile" % (version, thin.size(media) >> 20))
            self.client.upload_iso(key, media, say=self.say)
            self.keep()
        except (KiwiError, OSError, KeyboardInterrupt):
            if self.rec().get("new") == key:
                self.clean([key])
            raise
        if self.rec().get("new") != key:        # (an upload takes a while: somebody else took it for ended)
            if self.client.attached_iso(server) != key:
                self.client.delete_iso(key)
            raise KiwiError("another controller changes the OS image of %s now. Nothing was changed from here" % self.host.name)
        self.note(phase="switch", since=int(self.clock()))

    # -- from the switch on --
    def _down(self):
        """Its own restart first, not only the power: it says goodbye to the control node and, of two masters, to its peers.
        What it starts into is cut off a moment later, and nothing of it is on a disk."""
        from . import careful
        try:
            tgt = self.reach(self.host)
            self.run(tgt, careful.REBOOT_SCRIPT)
        except (KiwiError, OSError):
            return                      # it does not answer: only the power is left
        end = self.clock() + 120
        while self.clock() < end:
            self.sleep(5)
            try:
                self.run(tgt, "true")
            except (KiwiError, OSError):
                return

    def _check_attachment(self, sid, expected, off=False):
        """Its restart and switching it off can take long enough for a person to choose another image meanwhile."""
        if self.client.attached_iso(sid) != expected:
            raise Stuck("%s has another OS image at its provider. It stays there%s" % (
                self.host.name, ", and the server is switched off now: switch it on at its provider" if off else ""))

    def _start(self, rec, key):
        """The machine on this image: asked for twice, it is done once."""
        sid = rec["server"]
        attached = self.client.attached_iso(sid)
        if attached == key:
            if self.client.state(sid) == "SHUTOFF":
                self.client.power(sid, True)
            return
        # A person may have chosen another image since the upload, even while the machine was off.
        if attached and attached not in (rec.get("attached"), rec.get("old"), rec["new"]):
            raise Stuck("%s has another OS image at its provider. It stays there" % self.host.name)
        if self.client.state(sid) != "SHUTOFF":
            # `down`: it went down by itself for this step already, and its provider did not switch it off then. It is not
            # rebooted with every look, and one that is blank since goes on whatever the other master does
            down = rec.get("down")
            version, state = self.look()
            if version and version not in (rec.get("had"), rec["version"]):
                raise Stuck("%s runs another OS image (%s). It stays on it" % (self.host.name, version))
            if state == "busy":
                raise NotNow("%s is still applying its role" % self.host.name)
            # A lost answer says nothing about whether it still carries the network. One that has said nothing since its start from
            # the new image goes back whatever the other master does: with both away nothing else brings the network back
            if not (down and state == "blank") and not (rec.get("silent") and state == "unreachable"):
                if rec.get("phase") == "switch":
                    in_time(rec.get("until"), self.clock())
                self.ready()
                if rec.get("phase") == "switch" and state == "ready":
                    self.keep()                     # peers that came while it uploaded
            if not down:
                if rec.get("phase") == "switch":
                    self.say("its OS update waits for a reboot: rebooting it from the new image")      # (jobsummary.py reads it)
                self.note(down=True)
                self._down()
            self._check_attachment(sid, attached)
            self.client.power(sid, False)
        self._check_attachment(sid, attached, off=True)
        self.client.attach_iso(sid, key)
        self.client.power(sid, True)

    def look(self):
        """(the release it runs, ready|busy|blank|unreachable)."""
        from .targets import ram
        try:
            out = self.run(self.reach(self.host), LOOK + ram.STATE_PROBE).decode(errors="replace").split("\n")
        except (KiwiError, OSError):
            return "", "unreachable"
        said = [ln.strip() for ln in out if ln.strip()]
        version = next((ln[6:].strip() for ln in said if ln.startswith("image ")), "")
        return version, said[-1] if said and said[-1] in ("ready", "busy", "blank") else "unreachable"

    def _apply(self):
        self.role()
        if self.rec().get("images_left"):
            self.note(images_left=False)

    def _settle(self, apply):
        """Its role, and whether all is well. What is not, "" when nothing."""
        try:
            if apply:
                self._apply()
            from . import careful
            before, now = self.rec().get("before") or [], self.well()
            self.left = [x for x in now if careful.which(x) in before]
            return ", ".join(x for x in now if x not in self.left)
        except (KiwiError, OSError) as e:
            return (str(e).splitlines() or ["its role failed"])[-1][:160]

    def clean(self, keys, force=False):
        """Delete these images at the provider; the record goes with the last one. False while one is left."""
        rec, name = self.rec(), self.host.name
        if not force and rec.get("refused") and self.clock() - int(rec["refused"]) < CLEAN_AGAIN:
            return False
        left = []
        for key in dict.fromkeys(k for k in list(keys) + list(rec.get("drop") or []) if k):
            try:
                if self.client.attached_iso(rec["server"]) == key:      # (a person chose it meanwhile: theirs from now on)
                    self.say("the OS image %s is in use: it stays in the provider's storage" % key)
                    continue
                self.client.delete_iso(key)
            except KiwiError as e:
                if ": 404 " not in str(e):          # (not there any more: that is what was asked for)
                    left.append(key)
                    self.say("the OS image %s stays in the provider's storage for now: %s" % (key, str(e).splitlines()[-1][:120]))
        if left:
            self.note(phase="clean", drop=left, refused=int(self.clock()))
            return False

        def do(state):
            (state.get(KEY) or {}).pop(name, None)
            if not state.get(KEY):
                state.pop(KEY, None)
        self.change(do)
        return True

    def _over(self, rec, back):
        name, self.started = self.host.name, bool(rec.get("started"))

        def do(state):
            marks = state.setdefault(FAILED, {})
            if back and not self.started:       # (its provider did not take it: that is no fault of the image)
                pass
            elif back:
                marks[name] = {"version": rec["version"], "before": rec.get("had") or "", "at": int(self.clock()),
                               "why": str(rec.get("why") or "")[:160]}
            else:
                marks.pop(name, None)
            if not marks:
                state.pop(FAILED, None)
        self.change(do)
        self.outcome, self.why = ("back", str(rec.get("why") or "")) if back else ("done", "")
        # the other one's name on record before it is deleted: a run that ends between the two leaves it to the next
        drop = list(rec.get("drop") or []) + [rec["new"] if back else rec.get("old")]
        self.note(phase="clean", drop=[k for k in drop if k])
        self.clean([], force=True)
        return True

    def _go_back(self, rec, why, silent=False):
        if rec.get("stay"):                 # (tried: that is how it came back to this one. Not off and on for ever)
            raise NoWayBack("%s does not work on its new OS image (%s), and the one before cannot be started at its provider: its "
                            "console there says more" % (self.host.name, why))
        if not rec.get("old"):
            raise NoWayBack("%s does not work on its new OS image (%s), and there is no earlier one at its provider: its console there "
                            "says more" % (self.host.name, why))
        self.say("the new OS image %s %s there (%s): back to the one before"
                 % (rec["version"], "does not work" if rec.get("started") else "could not be started", why))
        self.note(phase="back", why=why, tries=0, since=int(self.clock()), images_left=False, silent=silent)
        return False

    def settle_for(self):
        """Nothing here helps any more (Stuck), but it runs on the new image: the change ends there, and what a person does
        next goes on from it. False when it does not run on it."""
        rec = self.rec()
        if rec.get("phase") != "boot" or self.look() != (rec.get("version"), "ready"):
            return False
        return self._over(rec, back=False)

    def step(self):
        """One step on from where it stands: True when it is over, False to come again in a moment. KiwiError when the
        provider does not answer (come again too), Stuck when nothing here can help."""
        rec = self.rec()
        phase, tries = rec.get("phase"), int(rec.get("tries") or 0)
        if not rec:
            return True
        if phase in ("upload", "clean"):        # (a run that ended while it uploaded: the machine was never touched)
            self.clean([rec.get("new")] if phase == "upload" else [])
            return True
        if phase in ("switch", "back"):
            try:
                self._start(rec, rec["new"] if phase == "switch" else rec["old"])
            except Stuck:
                raise
            except NotNow:
                if phase == "switch":           # only then does it still run on the one before
                    self.clean([rec["new"]])
                raise
            except KiwiError as e:
                self.note(tries=tries + 1)
                if phase == "switch" and tries + 1 >= TRIES and rec.get("old"):
                    return self._go_back(rec, str(e).splitlines()[-1][:160])
                if phase == "back" and tries + 1 >= TRIES and self.client.state(rec["server"]) == "SHUTOFF":
                    # the one before cannot be attached any more (deleted at the provider, a fault there): on again from
                    # the new one, and it stays on it, well or not. Better than a master that is switched off
                    self.say("the OS image before cannot be started (%s): on from the new one again" % str(e).splitlines()[-1][:120])
                    self.note(phase="switch", stay=True, tries=0)
                    return False
                raise
            self.note(phase="boot" if phase == "switch" else "return", tries=0, offs=0, down=False, since=int(self.clock()),
                      **({"started": True} if phase == "switch" else {}))
            return False
        version, state = self.look()
        if state == "busy":                     # its role is still running: neither finished nor safe to reboot
            if self.clock() - int(rec.get("since") or 0) >= BACK:
                raise Stuck("%s is still applying its role after %d minutes" % (self.host.name, BACK // 60))
            return False
        apply = state == "blank" or rec.get("images_left")
        if phase == "return":
            # Only the release it had proves it is back. Another one (or no answer) is no reason to delete an image.
            if version and version == rec.get("had") and version != rec["version"] and state in ("ready", "blank"):
                if apply:                       # (now, not with the control node's next look: there may be none)
                    if tries >= TRIES:
                        raise Stuck("%s is on its previous OS image but its role failed %d times" % (self.host.name, tries))
                    try:
                        self._apply()
                    except (KiwiError, OSError) as e:
                        self.say("its role failed: %s" % (str(e).splitlines() or ["?"])[-1][:160])
                        self.note(tries=tries + 1)
                        return False
                return self._over(rec, back=True)
        elif version == rec["version"] and state != "unreachable":
            if apply and tries >= TRIES:
                return self._go_back(rec, "its role failed %d times" % tries)
            bad = self._settle(apply)
            if not bad:
                return self._over(rec, back=False)
            self.note(tries=tries + 1)      # even the last try: when there is no way back the next look finds it here
            if tries + 1 >= TRIES:
                return self._go_back(rec, bad)
            return False
        if state == "unreachable" and int(rec.get("offs") or 0) < TRIES and self.client.state(rec["server"]) == "SHUTOFF":
            self.say("it is switched off at its provider: powering it on")        # (a power cut there while it started)
            self.note(offs=int(rec.get("offs") or 0) + 1, since=int(self.clock()))
            self.client.power(rec["server"], True)
            return False
        if self.clock() - int(rec.get("since") or 0) < BACK:
            return False
        if phase == "return":
            raise Stuck("%s has not confirmed its previous OS image. Its console at the provider says more" % self.host.name)
        return self._go_back(rec, "it still runs %s" % version if version else "it did not answer within %d minutes" % (BACK // 60),
                             silent=state == "unreachable")

    def through(self, every=10):
        """All steps to the end: "done" or "back". KiwiError when the provider stays away or the machine does: the record
        stays, and the control node's look (or the next update) goes on with it."""
        away = 0
        while True:
            try:
                if self.step():
                    return self.outcome
                away = 0
            except NotNow as e:
                # Skipping an upload is harmless. With the new image still in use and not well the next master must stay up.
                if self.rec().get("phase") == "back":
                    raise Stuck("it cannot go back to its previous OS image yet. %s" % e)
                raise
            except Stuck:
                raise
            except KiwiError as e:
                away = away or self.clock()
                if self.clock() - away > AWAY:
                    raise KiwiError("the change of its OS image waits: %s. It goes on when the provider answers"
                                    % str(e).splitlines()[-1][:160])
                self.sleep(20)
            self.sleep(every)
