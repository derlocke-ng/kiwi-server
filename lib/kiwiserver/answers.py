"""The key pair with which the control node signs its answers to the network's desktops: their profile, their orders, a
newer agent (docs/design/clients.md). The control node makes it. The private half is in the secret store as a file of its
own, encrypted for the control node's password and the recovery key, so a controller carries it and cannot use it. The
public half is in secrets/pins.json: an enrolment code and the desktop's profile bring it.

A new seed brings a new pair (docs/design/rotate-seed.md): a desktop learns it from its next profile, which is signed with
the one it has. The private half of before stays until every desktop has reported with the new one.
"""
import base64
import json
import os
import subprocess
import threading

from . import clientagent, store as storemod, util
from .util import KiwiError

FILE = "answers.age"                    # below secrets/: {sum of the public half: private half (PEM)}
PIN = ".answers-key"                    # in secrets/pins.json: "SEED-ID PUBLIC-HALF FOR": the pair of now, the sum of who can open FILE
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

    @property
    def file(self):
        return os.path.join(self.store.link, FILE)

    @property
    def aside(self):            # (the control node's own folder: see keep_aside)
        return os.path.join(self.store.dir, "control", FILE)

    @property
    def _open(self):            # (a store that is not encrypted: the file itself is open)
        return os.path.join(self.store.runtime(), "answers.json") if self.store.exists() else self.file

    def held(self):
        """{sum: private half}: the ones open here."""
        try:
            return json.loads(util.read_text(self._open))
        except (OSError, ValueError):
            return {}

    def _hold(self, keys):
        if self.store.exists():
            util.write_text(self._open, json.dumps(keys, sort_keys=True) + "\n", 0o600)

    def opened(self, identity, had=None):
        """The secret store was opened with `identity`: the pairs it opens into RAM, beside the ones that were open before."""
        with _LOCK:
            keys = dict(had or self.held())
            for path in (self.aside, self.file):
                if os.path.isfile(path):
                    try:
                        keys.update(json.loads(storemod.decrypt_file(identity, path)))
                    except (KiwiError, ValueError):
                        pass            # (a controller's own key, or one from before)
            if keys:
                self._hold(keys)

    def _to(self, ways=None):
        """Who can open the file: the control node's password and the recovery key. (No control node: everybody the store has.)"""
        ways = dict(self.store.ways() if ways is None else ways) if self.store.exists() else {}
        return [key for name, key in ways.items() if name in WAYS or "control" not in ways]

    def _write(self, keys, to, path=None):
        if self.store.exists() and not to:      # (its list of keys could not be read: never in the clear)
            raise KiwiError("the key that signs for the desktops is not written: nobody could open it")
        data = (json.dumps(keys, sort_keys=True) + "\n").encode()
        util.write_bytes(path or self.file, storemod.encrypt_to(to, data) if to else data, 0o600)

    def write_for(self, *more, only=False):
        """Before who can open the store changes: the file for these keys, too or only. ready() writes it for the ways it then
        finds, so a power cut on either side of the change leaves a file that opens."""
        with _LOCK:
            keys = self.held()
            if keys and self.store.exists():
                self._write(keys, list(more) if only else self._to() + list(more))

    def keep_aside(self):
        """A controller sent a store with another password for the control node, which the key here does not open: it closes.
        The controller could not encrypt the pairs for that password; this does, beside the store, until it is open again."""
        with _LOCK:
            keys, to = self.held(), self._to()
            if keys and to:
                self._write(keys, to, self.aside)

    def ready(self, fleet):
        """[sum of a pair] with which an answer can be signed, the one of now first. A pair is made when there is none or the
        seed is new; the desktops that are enrolled are noted with the one they have. One that no desktop has any more goes."""
        with _LOCK:
            pins, keys, to = fleet.pins(), self.held(), self._to()
            listed = clientagent.names(fleet)
            used = {v for k, v in pins.items() if k.startswith(OLD.split("%")[0]) and k.split("/")[2] in listed}
            seed, half, known = (str(pins.get(PIN) or "").split() + ["", "", ""])[:3]
            now, marks = clientagent.held_sum(half) if half else "", clientagent.held_sum(" ".join(to))
            there, waits = now in keys, {}
            if not there or seed != fleet.seed_id():
                enrolled = [n for n in listed if pins.get(clientagent.SIGNING % n)]
                if there:
                    waits = {n: now for n in enrolled}
                    used.add(now)
                elif half and enrolled:
                    util.warn("control: the key that signs for the desktops is not here (a network backup from before it was made?): "
                              "a new one is made. Each needs an enrolment code: %s" % ", ".join(enrolled))
                pem, half = pair()
                now, seed = clientagent.held_sum(half), fleet.seed_id()
                keys[now] = pem
            keep = {n: pem for n, pem in keys.items() if n == now or n in used}
            beside = os.path.isfile(self.aside)
            if keep != self.held() or known != marks or beside:
                # all of it in RAM: the store's next save brings the file and the note to the disk together
                self._write(keep, to)
                self._hold(keep)
                self._note(fleet, "%s %s %s" % (seed, half, marks), waits)
            if beside:
                self.store.sync()
                os.remove(self.aside)
            return [now] + sorted(n for n in keep if n != now)

    @staticmethod
    def _note(fleet, now, waits):
        def note(pins):
            pins[PIN] = now
            for name, was in waits.items():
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
