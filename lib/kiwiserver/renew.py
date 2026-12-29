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
  power    somebody chose another image while it was off: only switch it back on
  chosen   somebody put the previous image back: wait for a person to ask for Update
  clean    it is over; what `drop` names is still in the provider's storage

Each image Kiwi makes carries the machine's SSH host key. So its previous image leaves the provider's storage as soon as the
new one has proven itself, the new one when it has not, and no new one is uploaded while an old one could not be deleted."""
import contextlib
import fcntl
import hashlib
import os
import re
import socket
import time

from . import targets as systems
from . import facts, install, osimage, providers, remote, thin, updateskip, util
from .targets.coreos_ram import live as ram
from .util import KiwiError

KEY = "os_image"                # in the fleet's state: {machine: how far its new image is}
FAILED = "os_image_failed"      # ...{machine: {version, before, at, why}}: the last image that did not work there
BACK = 900                      # seconds a master gets to answer after its start (as careful.BACK)
AWAY = 600                      # seconds the provider may not answer before this gives up for now
STOPPING = 960                  # ...and that a power-off may take before it counts as never sent: longer than netcup.wait stays with its task
TRIES = 3                       # how often its role is sent, and how often a start is asked for, before it goes back
HOLD = 8 * 86400                # an image that did not work is not tried again unasked for so long (a window comes every week)
CLEAN_AGAIN = 1800              # seconds between two tries to delete an image at the provider
STOCK_ROOM = 1300 << 20         # Fedora's live ISO (1.0 GB in December 2026)
SPARE = 1 << 30                 # ...and what stays free on the disk
STOCK = re.compile(r"^fedora-coreos-(\d+\.\d+\.\d+\.\d+)-live(?:-iso)?\.([a-z0-9_]+)\.iso$")
LOOK = 'echo "image $(. /etc/os-release; echo "${OSTREE_VERSION:-}")"\n'


class ImagesWaiting(KiwiError):
    """The role worked. Keep both OS images until the container update and checks have finished."""


class NotNow(KiwiError):
    """Nothing was taken down, and this is no fault of the image: the other master went away meanwhile."""


class Taken(NotNow):
    """Another process or controller changes the image of this machine now: nothing of it is touched from here."""


class Chosen(NotNow):
    """Only a person's Update can end the wait after a change at the provider."""


class Stuck(KiwiError):
    """It answers on no image: a person has to look."""


class NoWayBack(Stuck):
    """Only then may the next update start from an image that did not pass its checks."""


def record(state, name):
    """How far the new image of this machine is, or {}."""
    rec = (state.get(KEY) or {}).get(name)
    if not isinstance(rec, dict):
        return {}
    rec = dict(rec)
    who = providers.PROVIDERS.get(rec.get("provider", providers.DEFAULT))
    if who and "server" in rec:
        rec["server"] = who.number(rec["server"])
    return rec


def failed(state, name):
    """{version, before, at, why} of the last image that did not work on this machine, or {}."""
    rec = (state.get(FAILED) or {}).get(name)
    return dict(rec) if isinstance(rec, dict) else {}


def can(fleet, host):
    """Can Update bring this machine a newer image: through its provider's API, with the network's token?"""
    where = host.provider() or providers.DEFAULT
    return systems.get(host.target).IN_RAM and providers.supports(where, "servers", "power", "media") \
        and os.path.isfile(fleet.resolve_path(providers.get(where).token_file()))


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
        self.provider = providers.using(client, self.say) if client is not None else None
        self.outcome = ""           # "done", "back" once it is over
        self.why = ""
        self.started = False        # ...did it start from the new image at all
        self.left = []              # what is not well on the new image, and was not before it either
        self.went_down = False      # its own restart came before the change was given up

    def say(self, text):
        self._say("%s: %s" % (self.host.name, text))

    def rec(self):
        rec = record(self.state(), self.host.name)
        if rec and self.provider and rec.get("provider", providers.DEFAULT) != self.provider.id:
            raise Stuck("The hosting provider of %s changed. Check its OS image." % self.host.name)
        return rec

    def note(self, **more):
        name, more = self.host.name, dict(more, by=me(self.fleet), at=int(self.clock()))
        if self.provider and self.provider.id != providers.DEFAULT:
            more["provider"] = self.provider.id

        def do(state):
            state.setdefault(KEY, {}).setdefault(name, {}).update(more)
        self.change(do)

    # -- while it runs --
    def begin(self, server, iso, key, version, had, update=True, pending_images=None):
        """The new image into the provider's storage, what the machine holds in RAM into the network's data; then `step`.
        Until the end of this the machine runs as before, and whatever fails here leaves nothing behind."""
        rec = self.rec()
        server = self.provider.number(server)
        if rec and rec["server"] != server:
            raise Stuck("The server of %s changed. Check its OS image." % self.host.name)
        if rec.get("off"):
            raise NotNow("the server must be switched back on before another OS image can be uploaded")
        image = install.manual(self.host, iso)
        if not image or not systems.get(image["target"]).IN_RAM or not image["bare"]:
            raise KiwiError(install.MAKE_AGAIN)
        if rec and not self.clean(rec.get("drop") or [], force=True):
            raise KiwiError("an OS image of %s from before is still in the provider's storage, with its SSH host key, and cannot be "
                            "deleted now: no new one is uploaded. Nothing was changed" % self.host.name)
        attached = old = self.provider.attached(str(server))
        stored = self.provider.stored()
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
        # A rebuild can replace both the file and its record while we ask the running machine how it is.
        media = thin.find(iso)
        if not media or install.digest(media) != image["sha256"]:
            raise KiwiError(install.MAKE_AGAIN)
        self._check_server(str(server))          # the build and the checks above can have taken minutes
        # A name chosen for the upload is no receipt. The provider can still refuse it because somebody else got there first.
        until = os.environ.get("KIWI_UNTIL") or ""      # (kept with it: also for whoever goes on with it later)
        self.note(phase="upload", server=server, new=key, old=old or "", version=version, had=had, drop=[], tries=0,
                  since=int(self.clock()), pending_images=pending_images or {}, attached=attached, before=[careful.which(x) for x in before],
                  image=dict(image, key=key, ref=providers.reference(self.host)),
                  **({"until": int(until)} if own and until.isdigit() else {}))
        made = True             # (its name is a random one: whatever is there under it came from here, also when the reply was lost)
        try:
            self.say("uploading its new OS image %s (%d MB); it runs meanwhile" % (version, thin.size(media) >> 20))
            try:
                self.provider.upload(key, media, image["sha256"])
            except KiwiError as e:
                made = getattr(e, "kind", "") != "refused"      # refused: one of that name is somebody else's
                raise
            if self.rec().get("new") == key:
                self.note(uploaded=key)
            self.keep()
        except (KiwiError, OSError, KeyboardInterrupt):
            if self.rec().get("new") == key:
                self.clean([key] if made else [])
            raise
        if self.rec().get("new") != key:        # (an upload takes a while: somebody else took it for ended)
            if self.provider.attached(str(server)) != key:
                self.provider.delete_media(key)
            raise KiwiError("another controller changes the OS image of %s now. Nothing was changed from here" % self.host.name)
        self.note(phase="switch", since=int(self.clock()), update=update)

    # -- from the switch on --
    def _ready(self):
        """A last look after the backup or the restart. Keep the upload for the next look if the other master just went away."""
        try:
            self.ready()
        except NotNow:
            self.note(waiting=True)
            raise

    def _check_server(self, sid, off=False):
        # A refusal is no failed boot. Retrying it as a rollback could take down a different master.
        try:
            providers.before(None if off else self.host, self.provider, sid)
        except (providers.Protected, providers.Changed) as e:
            raise Stuck("%s %s" % (e, providers.off(sid)) if off else str(e)) from e

    def _down(self, check, back):
        """Its own restart first, not only the power: it says goodbye to the control node and, of two masters, to its peers.
        What it starts into is cut off a moment later, and nothing of it is on a disk."""
        from . import careful
        try:
            tgt = self.reach(self.host)
        except (KiwiError, OSError):
            return
        if check:
            self._ready()
        if not back:
            self.say("its OS update waits for a reboot: rebooting it from the new image")      # (jobsummary.py reads it)
        self._check_server(str(self.rec()["server"]))
        self.note(down=True)
        try:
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

    def _power_on(self, sid):
        # Only after seeing it off and asking for power can RUNNING mean it is back. The reply can be lost here too.
        self.note(starting=True)
        try:
            self.provider.power_back(sid)
        except (providers.Protected, providers.Changed) as e:
            raise Stuck("%s %s" % (e, providers.off(sid))) from e
        except KiwiError as e:
            raise KiwiError("Server %s is off. %s" % (sid, e)) from e
        return self.provider.state(sid) == "on"

    def _power_back(self, sid, why):
        """Once the change stops here, even a later look may only restore power."""
        if self.rec().get("phase") != "power":
            self.note(phase="power", why=why)
        try:
            state = self.provider.state(sid)
            on = self._power_on(sid) if state == "off" else state == "on" and self.rec().get("starting")
        except Stuck:
            raise
        except KiwiError as e:
            raise Stuck("%s %s" % (why, providers.off(sid))) from e
        if not on:
            raise Stuck("%s %s" % (why, providers.off(sid)))
        self.note(off=False)
        self.clean([self.rec().get("new")])     # (with its SSH host key: not left there. One that is attached stays)
        raise Stuck("%s The server is switched back on." % why)

    def _changed(self, sid):
        if self.rec().get("off"):
            self._power_back(sid, "%s has another OS image at its provider. It stays attached." % self.host.name)
        raise Stuck("%s has another OS image at its provider. It stays there" % self.host.name)

    def _chosen(self, rec):
        """The provider had the new image, and now has the previous one again. Leave it even past the next maintenance window."""
        if rec["phase"] != "chosen":
            self.note(phase="chosen", images_left=False, drop=[rec["new"]])
        if rec.get("off"):
            sid = str(rec["server"])
            state = self.provider.state(sid)
            if not (state == "on" or state == "off" and self._power_on(sid)):
                raise Stuck(providers.off(sid))
            self.note(off=False)
        if self.rec().get("drop"):
            self.clean([])
        raise Chosen("The previous OS image was put back at the hosting provider. Choose Update to change it.")

    def _switch_off(self, rec, attached):
        """Only for a server that is running. Nothing here may keep a server that is off from starting again."""
        sid = str(rec["server"])
        down, back = rec.get("down"), rec["phase"] == "back"
        version, state = self._look(rec)
        if version and version not in (rec.get("had"), rec["version"]):
            raise Stuck("%s runs another OS image (%s). It stays on it" % (self.host.name, version))
        if state == "busy":
            raise NotNow("%s is still applying its role" % self.host.name)
        # Losing SSH after even one answer says nothing about whether its VPN still works. One that never answered on
        # the new image may be the only way to bring the network back.
        empty = state == "blank" and (back or down and not rec.get("waiting"))
        if empty:
            # A role can fail after starting the VPN server. Only a successful look without it counts as empty.
            from . import careful
            try:
                running = self.run(self.reach(self.host), careful.RUNTIME + '"$rt" ps --format \'{{.Names}}\'').splitlines()
                empty = not any(name in running for name in (b"km-vpn-server", b"kn-vpn-server"))
            except (KiwiError, OSError):
                empty = False
        silent = back and state == "unreachable" and rec.get("answered") is False
        check = not (empty or silent)
        if check:
            if not back:
                in_time(rec.get("until"), self.clock())
                if rec.get("until") and not down and updateskip.held(self.fleet, self.host.name, self.clock()):
                    raise NotNow("This machine skips this maintenance window.")
            self.ready()
            if not back and state == "ready":
                self.keep()                     # peers that came while it uploaded
        if not down:                            # one reboot, however often the provider has to be asked
            self._down(check, back)
        if self.provider.attached(sid) != attached:
            self._changed(sid)
        if check:
            self._ready()
        self._check_server(sid)
        # The request can outlive its caller. Only a refusal of this first request rules out a later power-off.
        self.note(off=True, stopping=int(self.clock()), starting=False, attached=attached)
        try:
            self.provider.power(sid, False)
        except KiwiError as e:
            if not rec.get("off") and getattr(e, "kind", "") == "refused":
                self.note(off=False, stopping=False)
            raise
        if self.provider.state(sid) != "off":
            raise KiwiError("the provider has not switched the server off yet")

    def _start(self, rec, key):
        """A power-off may still be on its way, or we may have missed the reply to the start itself."""
        sid = str(rec["server"])
        power = self.provider.state(sid)
        if power not in ("on", "off"):
            raise KiwiError("the provider has not said whether the server is on")
        # RUNNING cannot tell a lost request from a delayed one. A second power-off could arrive after the next start. After
        # STOPPING seconds the first one never went out (this run ended right before it), and it is asked for again.
        if power == "on" and self.clock() - int(rec.get("stopping") or 0) < STOPPING:
            raise KiwiError("the provider has not switched the server off yet")
        if power == "off":
            if rec.get("stopping"):
                self.note(stopping=False)
            self._check_server(sid, off=True)
        attached = self.provider.attached(sid)
        # We only ask for attachment after seeing it off. Even if the reply was lost, running the old one again took a start.
        if rec["phase"] == "switch" and rec.get("last") == key and attached == rec.get("old") and (rec.get("attached") == key or power == "on"):
            self._chosen(rec)
        # After an interrupted attachment either the image we saw or the one we asked for can be there, even when
        # the next step already goes the other way. Anything else is a person's choice.
        if attached != key and attached not in (rec.get("attached", attached), rec.get("last", rec["new"])):
            self._changed(sid)
        if power == "on":
            if attached == key:
                # The new image is attached only once the server is off. Seen running it, somebody switched it on at the provider.
                its = rec["version"] if rec["phase"] == "switch" else rec.get("had")
                if rec.get("off") and not rec.get("starting") and (not its or self._look(rec)[0] != its):
                    raise NotNow("the provider has not switched the server off yet")
                return True
            self._fits(rec, key)            # (while it still runs)
            self._switch_off(rec, attached)
            self.note(stopping=False)
        if attached != key:
            self._fits(rec, key)
            if self.provider.attached(sid) != attached:
                self._changed(sid)
            self.note(attached=attached, last=key)
            self.provider.attach(sid, key)
        # (no Stuck here: after some tries it goes back to the image before, instead of staying off)
        if self.provider.attached(sid) != key:
            raise KiwiError("Check the OS image attached to server %s before starting it." % sid)
        if self.rec().get("attached") != key:
            self.note(attached=key)
        return self._power_on(sid)

    def _fits(self, rec, key):
        """The new image is for the machine and the disks as they are set now. Asked before the server goes off and before the
        image is attached: from then on it can only start from it."""
        if key == rec["new"] and "image" in rec:        # (one begun before its image was noted goes on as it began)
            if (rec["image"] or {}).get("key") != key:
                raise KiwiError("Check the new OS image of %s before starting it." % self.host.name)
            install.check_ram(self.fleet, rec["image"], rec["server"], self.provider.id)

    def _look(self, rec):
        version, state = self.look()
        if rec["phase"] in ("boot", "back") and not rec.get("answered") and (version or state != "unreachable"):
            self.note(answered=True)         # even busy, or a late answer just before going back
            rec["answered"] = True
        return version, "unreachable" if state == "unknown" else state

    def look(self):
        """(the release it runs, ready|busy|blank|unknown|unreachable). Even an incomplete answer is an answer."""
        try:
            out = self.run(self.reach(self.host), LOOK + ram.STATE_PROBE).decode(errors="replace").split("\n")
        except (KiwiError, OSError):
            return "", "unreachable"
        said = [ln.strip() for ln in out if ln.strip()]
        version = next((ln[6:].strip() for ln in said if ln.startswith("image ")), "")
        return version, said[-1] if said and said[-1] in ("ready", "busy", "blank") else "unknown"

    def _apply(self):
        self.role()
        if self.rec().get("images_left"):
            self.note(images_left=False)

    def _settle(self, apply):
        """Its role, and whether all is well. What is not, "" when nothing."""
        try:
            waiting = None
            if apply:
                try:
                    self._apply()
                except ImagesWaiting as e:
                    waiting = e
            from . import careful
            before, now = self.rec().get("before") or [], self.well()
            self.left = [x for x in now if careful.which(x) in before]
            bad = ", ".join(x for x in now if x not in self.left)
            if waiting and not bad:
                raise waiting
            return bad
        except ImagesWaiting:
            raise
        except (KiwiError, OSError) as e:
            return (str(e).splitlines() or ["its role failed"])[-1][:160]

    def clean(self, keys, force=False):
        """Delete these images at the provider; the record goes with the last one. False while one is left."""
        rec, name = self.rec(), self.host.name
        if rec.get("off"):              # even a request without a reply can still switch it off
            return False
        if not force and rec.get("refused") and self.clock() - int(rec["refused"]) < CLEAN_AGAIN:
            return False
        left = []
        for key in dict.fromkeys(k for k in list(keys) + list(rec.get("drop") or []) if k):
            # The attachment and the list for a later cleanup say nothing about who made an image (cli._iso_key).
            if key != rec.get("uploaded") and not re.fullmatch(r"kiwi-%s-[0-9]+(?:-[0-9a-f]{16})?\.iso" % re.escape(name), key):
                self.say("the OS image %s stays in the provider's storage. Kiwi has no record of making it." % key)
                continue
            try:
                try:
                    attached = self.provider.attached(str(rec["server"]))
                except KiwiError as e:
                    if getattr(e, "kind", "") != "not-found":     # (its server is gone, nothing else)
                        raise
                    attached = None
                if attached == key:                     # (a person chose it meanwhile: theirs from now on)
                    self.say("the OS image %s is in use: it stays in the provider's storage" % key)
                    continue
                self.provider.delete_media(key)
            except KiwiError as e:
                if getattr(e, "kind", "") != "not-found":    # (not there any more: that is what was asked for)
                    left.append(key)
                    self.say("the OS image %s stays in the provider's storage for now: %s" % (key, str(e).splitlines()[-1][:120]))
                    continue
        if rec.get("phase") == "chosen":
            self.note(drop=left, refused=int(self.clock()) if left else 0)
            return not left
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
                # A restart after cleanup must still check the scratch disk of the image that actually boots.
                # Keep the original install and its key together, also when a sync follows the update.
                server = providers.server_key(self.provider.id, rec["server"])
                installs = state.setdefault("server_installs", {})
                if rec.get("image"):
                    image = dict(rec["image"], media=rec["image"]["id"], pending=False)
                    if server in installs:
                        installs[server]["updated"] = image
                    else:
                        installs[server] = image
            if not marks:
                state.pop(FAILED, None)
        self.change(do)
        self.outcome, self.why = ("back", str(rec.get("why") or "")) if back else ("done", "")
        # the other one's name on record before it is deleted: a run that ends between the two leaves it to the next
        drop = list(rec.get("drop") or []) + [rec["new"] if back else rec.get("old")]
        self.note(phase="clean", drop=[k for k in drop if k])
        self.clean([], force=True)
        return True

    def _go_back(self, rec, why):
        if rec.get("stay"):                 # (tried: that is how it came back to this one. Not off and on for ever)
            raise NoWayBack("%s does not work on its new OS image (%s), and the one before cannot be started at its provider: its "
                            "console there says more" % (self.host.name, why))
        if not rec.get("old"):
            raise NoWayBack("%s does not work on its new OS image (%s), and there is no earlier one at its provider: its console there "
                            "says more" % (self.host.name, why))
        self.say("the new OS image %s %s there (%s): back to the one before"
                 % (rec["version"], "does not work" if rec.get("started") else "could not be started", why))
        self.note(phase="back", why=why, tries=0, since=int(self.clock()))
        return False

    def settle_for(self):
        """Nothing here helps any more (Stuck), but it runs on the new image: the change ends there, and what a person does
        next goes on from it. False when it does not run on it."""
        rec = self.rec()
        if rec.get("phase") != "boot" or rec.get("images_left") or self._look(rec) != (rec.get("version"), "ready"):
            return False
        return self._over(rec, back=False)

    def step(self):
        """One step on from where it stands: True when it is over, False to come again in a moment. KiwiError when the
        provider does not answer (come again too), Stuck when nothing here can help."""
        rec = self.rec()
        phase, tries = rec.get("phase"), int(rec.get("tries") or 0)
        if not rec:
            return True
        if phase == "chosen":
            self._chosen(rec)
        if phase == "power" or rec.get("off") and phase not in ("switch", "back"):
            self._power_back(str(rec["server"]), rec.get("why") or "The change of OS image stopped.")
        if phase in ("upload", "clean"):        # (a run that ended while it uploaded: the machine was never touched)
            self.clean([rec.get("new")] if phase == "upload" else [])
            return True
        if phase in ("switch", "back"):
            try:
                if not self._start(rec, rec["new"] if phase == "switch" else rec["old"]):
                    # The provider took the request but the server is still off. Give it its usual three tries.
                    if rec.get("starting"):
                        raise KiwiError("Server %s is still off at the provider." % rec["server"])
                    return False
            except Stuck:
                raise
            except NotNow:
                # Once the window closes the next window needs a fresh upload, as before.
                expired = rec.get("until") and int(rec["until"]) <= self.clock()
                if self.rec().get("phase") == "switch" and (expired or not self.rec().get("waiting")):
                    self.went_down = bool(self.rec().get("down"))       # (its record goes now)
                    self.clean([rec["new"]])
                raise
            except KiwiError as e:
                if self.rec().get("phase") == "chosen" or self.rec().get("stopping"):
                    raise                       # waiting for power is no failed try at starting an image
                self.note(tries=tries + 1)
                if tries + 1 < TRIES:
                    raise
                # RUNNING is also what the provider says while a power-off is on its way. Going back then would
                # take the still attached previous image for a completed start.
                if (phase == "back" or self.rec().get("off")) and self.provider.state(str(rec["server"])) != "off":
                    raise
                if phase == "switch":
                    if rec.get("old") and not rec.get("stay"):
                        return self._go_back(rec, str(e).splitlines()[-1][:160])
                    # No stored image to go back to. The provider may still have the one it ran from attached.
                    if self.rec().get("off") and self.provider.attached(str(rec["server"])) != rec["new"]:
                        self._power_back(str(rec["server"]), "%s could not start its new OS image (%s)." % (self.host.name, str(e).splitlines()[-1][:120]))
                else:
                    # the one before cannot be attached any more (deleted at the provider, a fault there): on again from
                    # the new one, and it stays on it, well or not. Better than a master that is switched off
                    self.say("the OS image before cannot be started (%s): on from the new one again" % str(e).splitlines()[-1][:120])
                    self.note(phase="switch", stay=True, tries=0)
                    return False
                raise
            # The next look may send the role, and lose the reply after the role already says ready.
            self.note(phase="boot" if phase == "switch" else "return", tries=0, offs=0, down=False, off=False, starting=False, since=int(self.clock()),
                      **({"started": True, "answered": False, "images_left": rec.get("update", True)} if phase == "switch" else {}))
            return False
        version, state = self._look(rec)
        if phase == "boot" and version and version == rec.get("had") and rec.get("old") and self.provider.attached(str(rec["server"])) == rec["old"]:
            self._chosen(rec)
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
                    if state == "ready":        # only its containers wait: while the other master carries the network too
                        self.ready()
                    try:
                        self._apply()
                    except ImagesWaiting:
                        bad = self._settle(False)
                        if bad:
                            raise Stuck("%s is back on its previous OS image but is still unwell (%s)." % (self.host.name, bad))
                        raise
                    except (KiwiError, OSError) as e:
                        self.say("its role failed: %s" % (str(e).splitlines() or ["?"])[-1][:160])
                        self.note(tries=tries + 1)
                        return False
                return self._over(rec, back=True)
        elif version == rec["version"] and state != "unreachable":
            if apply and tries >= TRIES:
                return self._go_back(rec, "its role failed %d times" % tries)
            if apply and state == "ready":      # it carries the network: only while the other master does too
                self.ready()
            bad = self._settle(apply)
            if not bad:
                return self._over(rec, back=False)
            self.note(tries=tries + 1)      # even the last try: when there is no way back the next look finds it here
            if tries + 1 >= TRIES:
                return self._go_back(rec, bad)
            return False
        if state == "unreachable" and int(rec.get("offs") or 0) < TRIES and self.provider.state(str(rec["server"])) == "off":
            self.say("it is switched off at its provider: powering it on")        # (a power cut there while it started)
            self._check_server(str(rec["server"]), off=True)
            self.note(offs=int(rec.get("offs") or 0) + 1, since=int(self.clock()))
            self.provider.power_back(str(rec["server"]))
            return False
        if self.clock() - int(rec.get("since") or 0) < BACK:
            return False
        if phase == "return":
            raise Stuck("%s has not confirmed its previous OS image. Its console at the provider says more" % self.host.name)
        return self._go_back(rec, "it still runs %s" % version if version else "it did not answer within %d minutes" % (BACK // 60))

    def _role_back(self):
        """Its own restart left it blank, and then the other master went away: its role on the image it still runs. The look
        every minute does the same, but an update from a person's computer may have nobody who looks."""
        rec = self.rec()
        if not self.went_down and (rec.get("phase") != "switch" or not rec.get("down")):
            return
        for _ in range(BACK // 10):
            state = self.look()[1]
            if state == "ready":
                return
            if state == "blank":
                self.say("it is back on the OS image from before, without its role: sending it")
                try:
                    self.role()
                except (KiwiError, OSError) as e:
                    self.say("its role failed: %s" % (str(e).splitlines() or ["?"])[-1][:160])
                return
            self.sleep(10)
        self.say("it has not come back from its reboot yet")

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
                if self.rec().get("off"):
                    raise Stuck("The server may still switch off. %s" % e)
                if self.rec().get("phase") == "back":
                    raise Stuck("it cannot go back to its previous OS image yet. %s" % e)
                self._role_back()
                raise
            except (Stuck, ImagesWaiting):
                raise
            except KiwiError as e:
                away = away or self.clock()
                if self.clock() - away > AWAY:
                    raise KiwiError("the change of its OS image waits: %s. It goes on when the provider answers"
                                    % str(e).splitlines()[-1][:160])
                self.sleep(20)
            self.sleep(every)
