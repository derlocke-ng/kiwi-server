"""The control node's key, sealed for the personal devices of admins."""
import base64
import json
import os
import re
import secrets
import stat

from . import store, util
from .util import KiwiError

FILE = "control/open.json"
COPY = "control/controller-persons.json"
NO_PASSWORD = "This network has no password."      # (the control node's answer to one, 404)
DUE = "control/open-due"        # a change outside the swap, to check against the last sealed devices
GEN = re.compile(r"[0-9a-f]{32}")
KEY = re.compile(r"[0-9a-f]{64}")


class Damaged(KiwiError):
    """The control page can name this file even before login."""

    def __init__(self, name):
        self.file = name
        super().__init__("The network data is damaged. The network's kind cannot be read from %s." % name)


def record(path):
    """The controller record or its copy. None means unreadable. A missing file raises FileNotFoundError."""
    try:
        if not stat.S_ISREG(os.lstat(path).st_mode):
            return None
        return _record(util.read_bytes(path))
    except FileNotFoundError:
        raise
    except OSError:
        return None


def _record(data):
    try:
        got = json.loads(data)
    except ValueError:
        return None
    ok = isinstance(got, dict) and (got.get("roles") is None or isinstance(got["roles"], bool)) and isinstance(got.get("controllers"), dict) \
        and all(isinstance(e, dict) for e in got["controllers"].values())
    return got if ok and got.get("mode", "password") in ("accounts", "password") else None


def tree_mode(tree):
    """A controller has only the record in the decrypted store."""
    name = "secrets/controllers.json"
    got = _record(tree[name]) if name in tree else {}
    if got is None:
        raise Damaged(name)
    return got.get("mode", "password")


def mode(st, *, copy=False):
    """The network's kind. Older networks have no mode, and may have no controller record either."""
    name = "secrets/controllers.json" if not copy and st.is_open() else COPY
    try:
        got = record(os.path.join(st.dir, name))
    except FileNotFoundError:
        got = None if copy or os.path.lexists(os.path.join(st.dir, FILE)) else {}
    if got is not None:
        return got.get("mode", "password")
    # These files tell us only the kind. They say nothing about anyone's role.
    opening = os.path.lexists(os.path.join(st.dir, FILE))
    if opening != os.path.lexists(os.path.join(st.dir, "control/salt")):
        return "accounts" if opening else "password"
    raise Damaged(name)


def encode(got):
    return (json.dumps(got, sort_keys=True) + "\n").encode()


def make(network, identity, devices):
    gen, key = secrets.token_hex(16), secrets.token_hex(32)
    plain = ("kiwi-store-open\n%s\n%s\n%s\n" % (network, gen, key)).encode()
    blobs = {name: base64.b64encode(store.encrypt_to(public, plain)).decode() for name, public in devices.items()}
    return encode({"v": 1, "gen": gen, "box": store.wrap(identity, key), "for": blobs})


def checked(data):
    try:
        got = json.loads(data)
        if set(got) != {"v", "gen", "box", "for"} or type(got["v"]) is not int or got["v"] != 1 or not GEN.fullmatch(got["gen"]):
            raise ValueError
        box = got["box"]
        if not store.is_wrapped(box) or len(base64.b64decode(box[len(store.WRAPPED):], validate=True)) not in (48 + 74, 48 + 77):
            raise ValueError
        for name, blob in got["for"].items():
            if not name or name in store.OWN_WAYS or not base64.b64decode(blob, validate=True).startswith(b"age-encryption.org/v1\n"):
                raise ValueError
        return got
    except (ValueError, KeyError, TypeError, AttributeError):
        raise KiwiError("The store opening file is damaged.") from None


def read(folder, *, raw=False):
    path = os.path.join(folder, FILE)
    try:
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
            if os.fstat(f.fileno()).st_mode != stat.S_IFREG | 0o600:
                raise KiwiError("The store opening file must be private.")
            data = f.read()
            got = checked(data)
            return data if raw else got
    except OSError:
        raise KiwiError("The store opening file cannot be read.") from None


def blob(got, name):
    if name not in got["for"]:
        raise KiwiError("This device cannot open the store.")
    return {"gen": got["gen"], "blob": got["for"][name]}


def unseal(got, gen, key, public):
    if gen == got["gen"] and isinstance(key, str) and KEY.fullmatch(key):
        try:
            identity = store.unwrap(got["box"], key)
        except KiwiError as e:
            if not util.named(e, "key-password-wrong"):
                raise
        else:
            if store.is_identity(identity) and store.public_of(identity) == public:
                return identity
    raise store.WrongKey("The key did not open the store.")


def unwrap(reply, identity, network):
    """On the controller only. Never return the plaintext of a login challenge."""
    try:
        gen = reply["gen"]
        data = store._decrypt_blob(identity, base64.b64decode(reply["blob"], validate=True))
        first, here, made, key = data.decode().splitlines()
        if first == "kiwi-store-open" and here == network and made == gen and GEN.fullmatch(gen) and KEY.fullmatch(key):
            return {"gen": gen, "key": key}
    except (ValueError, KeyError, TypeError, KiwiError):
        pass
    raise KiwiError("This device could not open the store key.")
