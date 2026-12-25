"""The key pair with which the control node signs its answers to the network's desktops: their profile, their orders, a
newer agent (docs/design/clients.md). The control node makes it. The private half is in a file of its own, encrypted for the
network password and the recovery key: the control node's own (control/answers.age), which counts while it opens, and a
copy in the secret store for a network backup. A controller carries that copy and cannot use it, and what a controller puts
in its place counts for nothing here. The public half is in secrets/pins.json: an enrolment code and the desktop's profile
bring it.

A new seed brings a new pair (docs/design/rotate-seed.md): a desktop learns it from its next profile, which is signed with
the one it has. The private half of before stays until every desktop has reported with the new one.
"""
import base64
import contextlib
import hashlib
import json
import os
import subprocess
import threading

from . import clientagent, store as storemod, util
from .util import KiwiError

FILE = "answers.age"                    # below control/ and secrets/: {"keys": {sum of the public half: private half (PEM)}, "now": as PIN,
#                                         "for": the sum of who can open the file}
BEFORE = FILE + ".before-"              # below control/: one that did not open when it was needed; every login tries it again
PIN = ".answers-key"                    # in secrets/pins.json: "SEED-ID PUBLIC-HALF", the pair of now
OLD = ".old-key/desktop/%s/%s"          # a desktop that has not reported with the pair of now, and the sum of the one it has
WAYS = ("control", "recovery")          # who can open FILE


def _openssl(*args, data=b"", fds=()):
    try:
        return subprocess.run(["openssl"] + list(args), input=data, capture_output=True, check=True, timeout=20, pass_fds=fds).stdout
    except FileNotFoundError:
        raise KiwiError("openssl is required to sign for the desktops")
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
        raise KiwiError("openssl could not sign for the desktops")


def pair():
    """(private half as PEM, public half as one line of base64): P-256, as a desktop's own signing key."""
    pem = _openssl("ecparam", "-name", "prime256v1", "-genkey", "-noout")
    return pem.decode(), base64.b64encode(_openssl("ec", "-pubout", "-outform", "DER", data=pem)).decode()


def public(fleet):
    """The public half of the pair of now, "" before the control node made one."""
    return (str(fleet.pins().get(PIN) or "").split() + ["", ""])[1]


_LOCK = threading.RLock()               # one change of them at a time


class Answers:
    """The pairs of one control node. Their private halves are open in RAM beside the open secret store, as that is."""
    def __init__(self, store):
        self.store = store
        self.foreign = False        # (ready: the network's data named a pair that is not this node's)

    @property
    def file(self):
        return os.path.join(self.store.link, FILE)

    @property
    def own(self):              # (the control node's own folder: no controller's sync writes it)
        return os.path.join(self.store.dir, "control", FILE)

    @property
    def _open(self):            # (a store that is not encrypted: the file itself is open)
        return os.path.join(self.store.runtime(), "answers.json") if self.store.exists() else self.file

    def _paths(self):
        return {"own": self.own, "store": self.file} if self.store.exists() else {}

    @staticmethod
    def steady():
        """Held while who can open the store changes, and while it closes: a desktop's report in that moment (ready) waits."""
        return _LOCK

    def _keep_before(self, *which):
        """The files that did not open stay beside the new one: what kept them closed may pass (no memory for age, say)."""
        for name, path in self._paths().items():
            if name in which and os.path.isfile(path):
                util.write_bytes(os.path.join(os.path.dirname(self.own), BEFORE + util.sha256_file(path)[:8]), util.read_bytes(path), 0o600)

    def _before(self):
        folder = os.path.dirname(self.own)
        return [os.path.join(folder, n) for n in sorted(os.listdir(folder)) if n.startswith(BEFORE)] if os.path.isdir(folder) else []

    def _state(self):
        """What is open here: {"keys", "now", "for"} as in the file, "files": {"own" or "store": the sum of the file that holds it},
        and "before": [the files that did not open once and do now]."""
        try:
            got = json.loads(util.read_text(self._open))
            return got if isinstance(got.get("keys"), dict) else {}
        except (OSError, ValueError, AttributeError):
            return {}

    def held(self):
        """{sum: private half}: the ones open here."""
        return self._state().get("keys") or {}

    def _hold(self, state):
        if self.store.exists():
            util.write_text(self._open, json.dumps(state, sort_keys=True) + "\n", 0o600)

    @staticmethod
    def _read(identity, path):
        try:
            got = json.loads(storemod.decrypt_file(identity, path))
            return got if isinstance(got, dict) and isinstance(got.get("keys"), dict) and got["keys"] else None
        except (KiwiError, OSError, ValueError):
            return None         # (a controller's own key, or one from before)

    def opened(self, identity, had=None):
        """The secret store was opened with `identity`: the pairs into RAM. `had`: what was open here before (_state): it
        stays, whatever a controller's push has put into the store meanwhile. Else this node's own file, else the store's."""
        with _LOCK:
            state, kept = had or self._state(), False
            if not state:
                for which, path in self._paths().items():
                    got = self._read(identity, path) if os.path.isfile(path) else None
                    if got and not state:
                        state = dict(got, files={which: util.sha256_file(path)})
                    elif got == {k: v for k, v in state.items() if k != "files"}:
                        state["files"][which] = util.sha256_file(path)
                    elif not got and which == "own":
                        kept = True
                if state and kept:
                    self._keep_before("own")
            for path in self._before():
                got = self._read(identity, path)
                if got:
                    state = dict(state or dict(got, files={}), keys=dict(got["keys"], **(state.get("keys") or {})),
                                 before=(state.get("before") or []) + [path])
            if state:
                self._hold(state)

    def _to(self):
        """Who can open the file: the network password and the recovery key. Nobody while the store has no key for the
        control node: then it is not written."""
        ways = dict(self.store.ways()) if self.store.exists() else {}
        return [ways[n] for n in WAYS if n in ways] if "control" in ways else []

    @staticmethod
    def _made(state, to):
        state = {"keys": state["keys"], "now": state.get("now") or "", "for": clientagent.held_sum(" ".join(to)), "files": {}}
        data = (json.dumps({k: state[k] for k in ("keys", "now", "for")}, sort_keys=True) + "\n").encode()
        return storemod.encrypt_to(to, data) if to else data, state

    def sealed(self, to):
        """(the file, encrypted for `to`; what hold() takes once it is in place), for a change that puts it there together
        with the store (Store.new_ways); (None, None) when nothing is open here."""
        with _LOCK:
            state = self._state()
            if not state or not self.store.exists():
                return None, None
            data, state = self._made(state, to)
            return data, dict(state, files=dict.fromkeys(self._paths(), hashlib.sha256(data).hexdigest()))

    def hold(self, state):
        with _LOCK:
            self._hold(state)

    def _put(self, state, to, only=()):
        """The files (`only`: these of them) with what is open here, encrypted for `to`."""
        if self.store.exists() and not to:      # (its list of keys could not be read: never in the clear)
            raise KiwiError("the key that signs for the desktops is not written: nobody could open it")
        data, state = self._made(state, to)
        for which, path in self._paths().items() or [("store", self.file)]:
            if not only or which in only:
                os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
                util.write_bytes(path, data, 0o600)
                state["files"][which] = hashlib.sha256(data).hexdigest()
        return state

    def write_for(self, *more, only=False):
        """Before who can open the store changes: the files for these keys too; `only`: the store's for them alone (the store's
        move to another kind of key: this node's own stays for the ones of now until it is done). Without `more`: for who can
        open the store now, after the change. ready() does that too, so a power cut on either side leaves a file that opens."""
        with _LOCK:
            state = self._state()
            if state and self.store.exists():
                if only:
                    self._put(state, list(more), only=("store",))
                else:
                    got = self._put(state, self._to() + list(more))
                    if not more:
                        self._hold(got)

    def keep_own(self):
        """The store was given another network password (over SSH), which the key here does not open: it closes. Who
        did it could not encrypt the pairs for that password; this does, in this node's own file, for the login with it."""
        with _LOCK:
            state, to = self._state(), self._to()
            if state and to:
                self._put(state, to, only=("own",))

    def half(self):
        """The public half of the pair of now, as this node has it."""
        return (str(self._state().get("now") or "").split() + ["", ""])[1]

    def ready(self, fleet):
        """[sum of a pair] with which an answer can be signed, the one of now first. A pair is made when there is none or the
        seed is new; the desktops that are enrolled are noted with the one they have. One that no desktop has any more goes.
        Which pair is the one of now says this node's own file: another one in the network's data is put right (`foreign`)."""
        with _LOCK:
            if self.store.locked():         # (closed since the caller looked: nothing is open here, and nothing is made or put back)
                raise KiwiError("the secret store is closed: log in")
            pins, state, to = fleet.pins(), self._state(), self._to()
            keys, listed = dict(state.get("keys") or {}), clientagent.names(fleet)
            enrolled = [n for n in listed if pins.get(clientagent.SIGNING % n)]
            used = {v for k, v in pins.items() if k.startswith(OLD.split("%")[0]) and k.split("/")[2] in listed}
            pin, waits = " ".join(str(pins.get(PIN) or "").split()[:2]), set()
            seed, half = ((state.get("now") or pin).split() + ["", ""])[:2]
            now, theirs = [clientagent.held_sum(x) if x else "" for x in (half, (pin.split() + ["", ""])[1])]
            if theirs != now and theirs in keys:        # (the store is from before a new seed: a desktop may have that one yet)
                waits.add(theirs)
            self.foreign = bool(theirs) and theirs != now and theirs not in keys
            if now not in keys or seed != fleet.seed_id():
                if now not in keys and half and enrolled:
                    self._keep_before("own", "store")
                    util.warn("control: the key that signs for the desktops is not here (a network backup from before it was made?): "
                              "a new one is made. Each needs an enrolment code: %s" % ", ".join(enrolled))
                if half:                # (also when it is not here: a file that did not open may open at the next login)
                    waits.add(now)
                pem, half = pair()
                now, seed = clientagent.held_sum(half), fleet.seed_id()
                keys[now] = pem
            used |= waits if enrolled else set()
            keep, line = {n: pem for n, pem in keys.items() if n == now or n in used}, "%s %s" % (seed, half)
            files = {w: util.sha256_file(p) if os.path.isfile(p) else "" for w, p in self._paths().items()}
            if keep != state.get("keys") or line != state.get("now") or state.get("for") != clientagent.held_sum(" ".join(to)) \
                    or files != (state.get("files") or {}) or state.get("before"):
                # this node's own on the disk at once, the store's with the store's next save, together with the note
                self._hold(self._put(dict(state, keys=keep, now=line), to))
            if line != pin or waits:
                self._note(fleet, line, [(n, was) for n in enrolled for was in sorted(waits)])
            for path in state.get("before") or []:      # (in the files of now)
                with contextlib.suppress(FileNotFoundError):
                    os.remove(path)
            return [now] + sorted(n for n in keep if n != now)

    @staticmethod
    def _note(fleet, now, waits):
        def note(pins):
            pins[PIN] = now
            for name, was in waits:
                pins[OLD % (name, was)] = was           # (beside an earlier one: which of them it has, its next report says)
        fleet.change_pins(note)

    def sign(self, which, text):
        """`text`, signed with the pair of this sum: one line of base64."""
        pem = self.held().get(which)
        if not pem:
            raise KiwiError("the control node does not have the key that signs for this desktop")
        fd = os.memfd_create("kiwi-answers")            # (openssl reads a key from a file only: one in RAM, for this call)
        try:
            os.write(fd, pem.encode())
            os.lseek(fd, 0, os.SEEK_SET)
            return base64.b64encode(_openssl("dgst", "-sha256", "-sign", "/dev/fd/%d" % fd, data=text.encode(), fds=(fd,))).decode()
        finally:
            os.close(fd)
