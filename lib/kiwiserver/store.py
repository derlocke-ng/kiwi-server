"""The secret store: secrets/ as one age-encrypted file, opened into tmpfs.

secrets.age is a tar of what secrets/ holds; secrets.recipients lists the public
keys it is encrypted to, one per way of opening it. While it is open, `secrets`
in the fleet directory is a symlink into $XDG_RUNTIME_DIR, so everything that
reads or writes secrets/ goes on working unchanged, and every command saves what
it changed before it exits: a disk key that exists only in tmpfs would be lost
with the next power cut. Nothing but age and tar is needed to open it by hand.

Design: docs/design/control-plane.md, Secrets.
"""
import base64
import contextlib
import contextvars
import errno
import getpass
import glob
import hashlib
import hmac
import io
import json
import lzma
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import zlib

from . import util
from .util import KiwiError

FILE = "secrets.age"
CHANGING = "secrets.changing"     # there while the list of keys is changed and the store is not encrypted for it yet (Store._finish)
RECIPIENTS = "secrets.recipients"
_BREW = "/home/linuxbrew/.linuxbrew/bin"     # not on PATH for a desktop launcher or a timer
_KEYRING = ("service", "kiwi-server", "store")


def _tool(name):
    path = shutil.which(name) or shutil.which(name, path=_BREW)
    if not path:
        raise KiwiError("%s is not installed: brew install age, or your distribution's age package" % name)
    return path


COPY_KEY = "copy-auth.key"     # in secrets/: what signs the network's copies (backup.py)
COPY_KEY_FOR = "copy-auth.for"     # in secrets/ beside it: the recovery key it is for (key_sum), written with it by every writer
EMERGENCY = "emergency"        # the emergency key's name on the list of keys: its parts are on paper (emergency.py)
OWN_WAYS = ("control", "recovery", EMERGENCY)       # the keys on the list that are no controller of their own
EMERGENCY_COPY_KEY = "copy-auth-emergency.json"     # in secrets/: the second signature's key, and the emergency key it is for


def copy_key_from(identity):
    """The key that signs a network's copies, from its recovery key: whoever restores with that
    key can check a copy is the network's own, and a computer that opens the store can sign."""
    # as age reads it: one key in capitals or in small letters (bech32), around it nothing
    return hashlib.sha256(b"kiwi-server copy key 1\0" + str(identity).strip().upper().encode()).hexdigest()


def emergency_copy_key(data, public):
    """The key of a network backup's second signature in EMERGENCY_COPY_KEY's content, when it is for the emergency key
    `public`; else None. One that is for another key is left from parts made before: a power cut after the list of keys, or a
    controller that did not have it yet."""
    try:
        got = json.loads(data or b"{}")
    except (ValueError, TypeError):
        return None
    key = got.get("key") if isinstance(got, dict) else None
    if not public or not re.fullmatch(r"[0-9a-f]{64}", str(key)) or got.get("for") != key_sum(public):
        return None
    return key


def copy_key_names_another(for_data, recipients_text):
    """Whether COPY_KEY_FOR names another recovery key than the list: the copy key is left from the recovery key of before (a
    power cut after the list of keys, before the store had the new copy key) and signs nothing. One without it signs."""
    if for_data is None:
        return False
    named = str(for_data.decode(errors="replace") if isinstance(for_data, bytes) else for_data).strip()
    # (any recovery key on it: a network backup can bring a list with two, Store.one_key_each)
    return named not in {key_sum(k) for n, k in list_ways(str(recipients_text)) if n == "recovery"}


def recovery_public(recipients_text):
    """The recovery key's public half, as a store's list of keys names it, or ""."""
    lines = [l.strip() for l in str(recipients_text).splitlines()]
    for i, line in enumerate(lines):
        if re.match(r"# recovery\s*(\(|$)", line, re.I) and i + 1 < len(lines):
            return lines[i + 1]
    return ""


# ---- the two kinds of key -------------------------------------------------------------------
# age 1.3 and later make post-quantum keys too: ML-KEM-768 and X25519 together, so that the store
# stays shut while either one holds (docs/design/engine.md, Cryptography). age encrypts for one
# kind at a time, so a store's keys are all of one kind: a new store is post-quantum when this
# computer's age makes such keys, and every key added later is made of the store's kind.
_PUBLIC = re.compile(r"age1[0-9a-z]{58}|age1pq1[0-9a-z]{1952}")
_IDENTITY = re.compile(r"AGE-SECRET-KEY-(PQ-)?1[0-9A-Z]+")


def is_public(key):
    """An age public key of either kind: age1… (classic) or age1pq1… (post-quantum)."""
    return bool(_PUBLIC.fullmatch(str(key or "")))


def fingerprint(key):
    """What a person compares on two screens before a new controller is let in (docs/design/controllers.md, "A device
    that is in says yes"): SHA-256 over the public key as sent, its first 10 bytes in base32, groups of four."""
    import base64
    b = base64.b32encode(hashlib.sha256(str(key).encode()).digest()[:10]).decode().rstrip("=")
    return "-".join(b[i:i + 4] for i in range(0, len(b), 4))


def is_identity(key):
    return bool(_IDENTITY.fullmatch(str(key or "")))


def is_pq(key):
    """A post-quantum key: age1pq1… as a public key, AGE-SECRET-KEY-PQ-1… as a secret one."""
    k = str(key or "").strip()
    return k.startswith("age1pq1") or k.upper().startswith("AGE-SECRET-KEY-PQ-1")


def kind(pq):
    return "post-quantum" if pq else "classic"


def unmoved(name):
    """The name a file has without a move to combined keys (OLD, NEW): what must not leave this machine must not leave it under those either."""
    return name.removesuffix(OLD).removesuffix(NEW)


OLD = ".classic"                    # beside each file a move to combined keys replaced: the file as it was
OLD_LIST = "secrets.classic.json"   # which those are, so they are deleted together
NEW = ".pq-new"                     # a file of a move, written whole beside the one it replaces
KEPT = ".before-move"               # a key file's content of before, beside it while a move is under way
CONTROL_OWN = "The control node has its own key."       # (in the list of keys, where admins have accounts: no network password makes it)
SWAP = "secrets.swap"               # a folder: files on their way to their places, all in one step (Store.swap)
JOURNAL = "secrets.move.json"       # a move under way: what it replaces and how far it got (no secret in it)
BEFORE = ":before-move"             # in the keyring beside this computer's key: its key of before, until a move is settled
_UNSET = object()
_MOVING = set()                     # only under .push.lock: no recovery inside the move itself
PUSH_WAITS = "control/move-push.json"   # moved here, the synced copy not yet: the key of before is kept until it is


def held_pq(value):
    """Whether a key a keyring keeps for a store is post-quantum, also one with a password of its own
    (wrapped): its length tells, 77 characters against 74 (checked with age 1.3.1, 8 December 2026)."""
    value = str(value or "")
    if is_wrapped(value):
        try:
            raw = base64.b64decode(value[len(WRAPPED):])
        except ValueError:
            return False
        return len(raw) - 48 == len("AGE-SECRET-KEY-PQ-1") + 58
    return is_pq(value)


def key_in_file(path, pq=None):
    """The age secret key in a file of keys: the first of the kind asked for (a file a move to combined
    keys added the new key to holds the classic one of before too), else the first. "-": from stdin (Kiwi
    Server's Open with recovery key: the key is never written to a file)."""
    if path == "-":
        lines = sys.stdin.read().splitlines()
    else:
        with open(path) as f:
            lines = f.read().splitlines()
    keys = [line.strip() for line in lines if line.strip().upper().startswith("AGE-SECRET-KEY-")]
    if not keys:
        raise KiwiError("%s holds no age secret key" % ("stdin" if path == "-" else path))
    return next((k for k in keys if pq is None or is_pq(k) == bool(pq)), keys[0])


def pq_possible():
    """Whether combined keys can be made and used here: with this computer's age (1.3 or later), or the
    age of a container image that is here already."""
    return makes_pq() or _container() is not None


def too_old_to_move():
    return ("hybrid keys need age 1.3 or later, and this controller's age (%s) knows only classic ones: %s (a "
            "container image with a newer age; it needs podman or docker), or install age 1.3 or later. Nothing changed"
            % (age_version(), TOOLCHAIN_BUILD))


class AgeTooOld(KiwiError):
    """Post-quantum keys, and no age here that knows them: neither this computer's nor one in a container image."""


class NotAKey(KiwiError):
    """age-keygen does not take what was typed as a key (a typo: its checksum does not match)."""


class KindError(KiwiError):
    """A key of the other kind than the store's."""


TOOLCHAIN_BUILD = "run kiwi-server toolchain build once"      # the app shows its button in place of it


def age_version():
    try:
        r = subprocess.run([_tool("age"), "--version"], capture_output=True, text=True)
    except (OSError, KiwiError):
        return "?"
    return r.stdout.strip() or "?"


def makes_pq():
    """Whether this computer's own age makes and opens post-quantum keys (age 1.3 or later)."""
    try:
        r = subprocess.run([_tool("age-keygen"), "-pq"], capture_output=True, text=True)
    except (OSError, KiwiError):
        return False
    return r.returncode == 0 and "AGE-SECRET-KEY-PQ-1" in r.stdout


def too_old():
    return ("these keys are hybrid (classical and post-quantum combined), and this controller's age (%s) knows only classic ones: %s (a container image "
            "with a newer age, used by itself from then on; it needs podman or docker), or install age 1.3 or later"
            % (age_version(), TOOLCHAIN_BUILD))


# ---- an age before 1.3 on this computer: the age of a container image ----------------------
# Ubuntu 26.04, for one, ships age 1.2.1. Such a computer works with a post-quantum store (one
# the control node made, say) through the age in kiwi-server's toolchain image, or in the control
# node's image, whichever is here already: nothing is pulled, the container has no network and
# keeps no log, and a secret goes only through its stdin and stdout, never onto a disk.
CONTROL_IMAGE = "ghcr.io/derlocke-ng/kiwi-server-control:2"
_IMAGE_AGE = {}         # (runtime, image) -> whether its age makes post-quantum keys


def _box(program, rt, image):
    # (the Flatpak: the computer's podman, util.on_host, as Toolchain finds it)
    return util.on_host([rt, "run", "--rm", "-i", "--pull=never", "--network", "none", "--log-driver", "none",
                         "--entrypoint", program, image])


def _container():
    """(runtime, image) whose age makes post-quantum keys, or None."""
    from . import toolchain
    tc = toolchain.Toolchain()
    rt = tc.runtime()
    if not rt:
        return None
    for image in (tc.image, CONTROL_IMAGE):
        if (rt, image) not in _IMAGE_AGE:
            probe = toolchain.Toolchain(image=image, runtime=rt)
            ok = False
            if probe.image_present():
                try:
                    r = subprocess.run(_box("age-keygen", rt, image) + ["-pq"], capture_output=True, text=True,
                                       stdin=subprocess.DEVNULL, timeout=120)
                    ok = r.returncode == 0 and "AGE-SECRET-KEY-PQ-1" in r.stdout
                except (OSError, subprocess.TimeoutExpired):
                    ok = False
            _IMAGE_AGE[(rt, image)] = ok
        if _IMAGE_AGE[(rt, image)]:
            return rt, image
    return None


def _age(argv, pq, data=None, text=False):
    """age or age-keygen (argv[0]): this computer's own; for post-quantum keys with an age before 1.3, the
    one in a container image (above). AgeTooOld when neither is here."""
    if pq and not makes_pq():
        box = _container()
        if box is None:
            raise AgeTooOld(too_old())
        cmd = _box(argv[0], *box) + list(argv[1:])
    else:
        cmd = [_tool(argv[0])] + list(argv[1:])
    return subprocess.run(cmd, input=data, capture_output=True, text=text)


def _decrypt(identity, path):
    """age's answer for a file and a key: the key on stdin, never on a command line or a disk. In a
    container the file follows the key on stdin, and bash hands the key to age through a pipe."""
    if is_pq(identity) and not makes_pq():
        with open(path, "rb") as f:
            data = identity.encode() + b"\n" + f.read()
        return _age(["bash", "-c", 'IFS= read -r k && age -d -i <(printf "%s\\n" "$k")'], True, data)
    return subprocess.run([_tool("age"), "-d", "-i", "-", path], input=identity.encode() + b"\n", capture_output=True)


class WrongKey(KiwiError):
    """A push that needs another password closes the store. A failed save must leave it open."""


def _decrypt_blob(identity, blob, ram=None):
    """The store's plain bytes from its file's bytes as read once (unlock: the sum it notes is of what it decrypted). They go
    to age from a file in RAM of their own: encrypted, they are no secret."""
    base = ram or os.environ.get("KIWI_STORE_RAM") or util.ram_dir()     # (where the open store goes too: Store._home_runtime)
    try:
        os.makedirs(base, mode=0o700, exist_ok=True)        # (as _open makes it: not there before a first open)
        fd, path = tempfile.mkstemp(prefix="kiwi-blob-", dir=base)
    except OSError as e:
        raise KiwiError("the secret store could not be put in memory to open it: %s" % (e.strerror or e))
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(blob)
        r = _decrypt(identity, path)
    except OSError as e:
        raise KiwiError("the secret store could not be put in memory to open it: %s" % (e.strerror or e))
    finally:
        with contextlib.suppress(OSError):
            os.remove(path)
    return _decrypted(r, "this secret store")


def _decrypted(r, what):
    if not r.returncode:
        return r.stdout
    # A container runtime can also report an unexpected EOF. Only age diagnoses the file.
    error = next((line.lower() for line in (r.stderr or b"").splitlines() if line.startswith(b"age: error:")), b"")
    if any(word in error for word in (b"no identity matched", b"malformed secret key", b"unknown identity type",
                                      b"no secret keys found", b"invalid identity")):
        raise WrongKey("that key does not open %s" % what)
    # What age 1.3 says of a file that was cut, changed or is empty (measured, 29 Dec 2026). A disk that cannot be read is no damaged file.
    if not any(word in error for word in (b"failed to read identity file", b"input/output error", b"permission denied", b"no such file", b"cannot allocate")) and any(
            word in error for word in (b"unexpected eof", b"bad header mac", b"failed to decrypt and authenticate payload", b"trailing data",
                                       b"invalid header", b"malformed", b"failed to read header", b"failed to read nonce", b"failed to parse", b"file is empty")):
        raise BrokenArchive("Cannot read the encrypted secret store. Check the copy that was sent.")
    raise util.NamedError("age-failed", "The age program could not open the file. Check that it can run.")


def _listed(recipients_file):
    try:
        with open(recipients_file) as f:
            return [line.strip() for line in f if line.startswith("age1")]
    except OSError:
        return []           # age says what is wrong with it


def kind_error(public, store_pq):
    """Why a key cannot open a store of the other kind, or None."""
    if is_pq(public) == bool(store_pq):
        return None
    if store_pq:
        return ("that key is classic and this secret store's keys are hybrid (age encrypts for one kind only): "
                "on that controller, update kiwi-server, then join again")
    return ("that key is hybrid and this secret store's keys are classic (age encrypts for one kind only): join again "
            "from that controller with this kiwi-server, which makes a key of the secret store's kind")


def keygen(pq=False):
    """(secret key, public key) of a new age identity: post-quantum (ML-KEM-768 with X25519) or classic
    (X25519). The kind is always asked for: age 1.4 makes post-quantum keys unless told otherwise,
    and a store takes keys of its own kind only (found 7 December 2026 on age 1.4.0)."""
    if pq:
        r = _age(["age-keygen", "-pq"], True, text=True)
        if r.returncode != 0 or "AGE-SECRET-KEY-PQ-1" not in r.stdout:
            raise AgeTooOld(too_old())
    else:
        tool = _tool("age-keygen")
        r = subprocess.run([tool, "-pq=false"], capture_output=True, text=True)
        if r.returncode != 0:       # an age before 1.3 knows no -pq: its keys are classic
            r = subprocess.run([tool], capture_output=True, text=True, check=True)
    out = r.stdout
    secret = next(line for line in out.splitlines() if line.startswith("AGE-SECRET-KEY-"))
    public = next(line.split(": ", 1)[1] for line in out.splitlines() if line.startswith("# public key:"))
    return secret, public


# ---- a key from a password: how the control node opens the store ---------------------------
# No hash and no wrapped key on disk: the password and a salt make an age identity (scrypt),
# its public key is one more recipient of secrets.age, and the password is right when the
# store opens. Whoever holds the disk has to guess against scrypt (64 MiB per guess).
_BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
SCRYPT = {"n": 2 ** 16, "r": 8, "p": 1}


def _bech32(hrp, data):
    def polymod(values):
        chk = 1
        for v in values:
            top = chk >> 25
            chk = (chk & 0x1ffffff) << 5 ^ v
            for i, g in enumerate((0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)):
                chk ^= g if (top >> i) & 1 else 0
        return chk
    acc, bits, five = 0, 0, []
    for b in data:
        acc, bits = (acc << 8) | b, bits + 8
        while bits >= 5:
            bits -= 5
            five.append((acc >> bits) & 31)
    if bits:
        five.append((acc << (5 - bits)) & 31)
    expand = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    mod = polymod(expand + five + [0] * 6) ^ 1
    check = [(mod >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(_BECH32[d] for d in five + check)


def password_identity(password, salt_hex, pq=False):
    """The age secret key a password and a salt make: post-quantum for a store whose keys are.
    Both kinds are 32 bytes under their own prefix; age makes the ML-KEM-768 and the X25519 key
    of a post-quantum one from them (checked with age 1.3.1 and 1.4.0, 8 December 2026)."""
    raw = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt_hex), dklen=32, maxmem=2 ** 28, **SCRYPT)
    return _bech32("age-secret-key-pq-" if pq else "age-secret-key-", raw).upper()


def public_of(identity):
    r = _age(["age-keygen", "-y"], is_pq(identity), identity + "\n", text=True)
    if r.returncode != 0 or not r.stdout.startswith("age1"):
        if "parse" in r.stderr or "malformed" in r.stderr:          # (what it says for every typo; measured with age 1.4.0)
            raise NotAKey("age-keygen did not take the key")
        raise KiwiError("The key could not be checked: age-keygen ended with %d: %s"
                        % (r.returncode, (r.stderr.strip().splitlines() or ["no message"])[0][:160]))
    return r.stdout.strip()


_login_keys = contextvars.ContextVar("login_keys", default=None)


@contextlib.contextmanager
def login_keys():
    """Share age-keygen's answer only within one login, including unlock. Never cache the list of recipients."""
    token = _login_keys.set({})
    try:
        yield
    finally:
        _login_keys.reset(token)


def login_public(identity):
    keys = _login_keys.get()
    if keys is None:
        return public_of(identity)
    mark = hashlib.sha256(identity.encode()).digest()
    if mark not in keys:
        keys[mark] = public_of(identity)
    return keys[mark]


def encrypt_bytes(recipients_file, data, what=""):
    """Data for the keys listed in a recipients file; needs no secret key."""
    keys = _listed(recipients_file)
    pq = any(is_pq(k) for k in keys)
    if pq and not makes_pq():               # in a container: the keys on its command line (they are public)
        r = _age(["age", "-e"] + [x for k in keys for x in ("-r", k)], True, data)
    else:
        r = subprocess.run([_tool("age"), "-e", "-R", recipients_file], input=data, capture_output=True)
    if r.returncode != 0:
        raise KiwiError("age could not encrypt%s: %s" % (what, r.stderr.decode(errors="replace").strip()[:200]))
    return r.stdout


def encrypt_to(public, data):
    """Data for one public key, or for each of a list."""
    keys = [public] if isinstance(public, str) else list(public)
    r = _age(["age", "-e"] + [x for k in keys for x in ("-r", k)], any(is_pq(k) for k in keys), data)
    if r.returncode != 0:
        raise KiwiError("age could not encrypt: %s" % r.stderr.decode(errors="replace").strip()[:200])
    return r.stdout


def decrypt_file(identity, path):
    return _decrypted(_decrypt(identity, path), os.path.basename(path))


def snapshot(root):
    """The tree as a tar, byte for byte the same while the tree is the same. Others may write into it meanwhile: it holds every
    file, the old one or the new one, or this ends with an error (util.whole). A store is never written with less."""
    return util.whole(root, _pack)


def _pack(root):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.GNU_FORMAT) as tar:
        for here, dirs, files in util.walk(root):
            for name in sorted(dirs + files):
                if name == ".kiwi-lock":        # a writer's lock (util.dir_lock), not a secret
                    continue
                path = os.path.join(here, name)
                tar.inodes.clear()              # (a second name of one file is a file too: extract takes no hard links)
                info = tar.gettarinfo(path, arcname=os.path.relpath(path, root))
                info.mtime, info.uid, info.gid, info.uname, info.gname = 0, 0, 0, "", ""
                if info.isreg():
                    data = util.read_bytes(path)
                    info.size = len(data)       # (of what was read: the file may have been replaced since it was looked at)
                    tar.addfile(info, io.BytesIO(data))
                else:
                    tar.addfile(info)
    return buf.getvalue()


def with_files(data, more):
    """A store's tar with the files of `more` ({name: bytes}) in it too, a file of that name replaced: made in memory."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=io.BytesIO(data)) as old, \
            tarfile.open(fileobj=buf, mode="w", format=tarfile.GNU_FORMAT) as tar:
        for info in old.getmembers():
            if info.name not in more:
                tar.addfile(info, old.extractfile(info) if info.isreg() else None)
        for name, body in sorted(more.items()):
            info = tarfile.TarInfo(name)
            info.size, info.mode = len(body), 0o600
            tar.addfile(info, io.BytesIO(body))
    return buf.getvalue()


class BrokenArchive(KiwiError):
    """A damaged store, distinct from a changed password or a full RAM."""


def extract(data, target):
    """A store's tar into a directory. A store is encrypted for public keys, which anyone can
    read: a file that opens is not proof of who made it. So nothing in it may write outside
    the directory, not by its name and not through a link an earlier entry made. A link that points
    out of it is left out, with a warning, and the store opens all the same: it is not in the open
    tree, so the next save drops it. Something written through such a link is refused."""
    try:
        _extract(data, target)
    except (tarfile.TarError, EOFError, ValueError, FileExistsError, NotADirectoryError, IsADirectoryError):
        raise BrokenArchive("Cannot read the files in the secret store")
    except KiwiError as e:
        raise BrokenArchive(str(e)) from e


def _extract(data, target):
    os.makedirs(target, mode=0o700, exist_ok=True)
    root = os.path.realpath(target)
    left = []                           # the links that point out of it, not made
    raw = io.BytesIO(data)
    with tarfile.open(fileobj=raw, mode="r:*") as tar:
        try:
            members = tar.getmembers()
            if tar.fileobj is not raw:
                tar.fileobj.seek(0)
                data = tar.fileobj.read()
        except (OSError, lzma.LZMAError, zlib.error):
            raise tarfile.ReadError("incomplete secret store")
        # A tar ends in two zero blocks. The writer chooses the record size.
        block = tarfile.BLOCKSIZE
        if len(data) % block or len(data) - tar.offset < 2 * block or any(data[tar.offset:]):
            raise tarfile.ReadError("incomplete secret store")
        for m in members:
            if os.path.isabs(m.name) or ".." in m.name.split("/"):
                raise KiwiError("the secret store holds a path that is not allowed: %s" % m.name)
            if not (m.isdir() or m.issym() or m.isreg()):
                raise KiwiError("the secret store holds something that is not a file: %s" % m.name)
            # GNU long names and pax attributes have their own headers and padding.
            pos = m.offset
            while pos + block < m.offset_data and data[pos + 156:pos + 157] in (b"L", b"K", b"x", b"g"):
                size = tarfile.nti(data[pos + 124:pos + 136])
                if size < 0:
                    raise tarfile.ReadError("invalid name size")
                end = pos + block + size
                pos = end + (-end % block)
                if any(data[end:pos]):
                    raise tarfile.ReadError("damaged padding after a name")
            end = m.offset_data + m.size
            if any(data[end:end + (-m.size % block)]):
                raise tarfile.ReadError("damaged padding after a file")
        for m in members:
            dest = os.path.join(target, m.name)
            name = os.path.normpath(m.name)
            if any(name == n or name.startswith(n + "/") for n in left) or \
                    os.path.commonpath([root, os.path.realpath(os.path.dirname(dest))]) != root or (
                    os.path.islink(dest) and not m.issym()):
                raise KiwiError("the secret store holds a path that leaves it through a link: %s" % m.name)
            if m.isdir():
                os.makedirs(dest, mode=0o700, exist_ok=True)
            elif m.issym():
                # (util._write follows links: a later write through this one would go outside)
                to = os.path.realpath(os.path.join(os.path.dirname(dest), m.linkname))
                if os.path.isabs(m.linkname) or os.path.commonpath([root, to]) != root:
                    util.warn("%s: a link that leaves the secret store was left out" % m.name)
                    left.append(name)
                    continue
                os.symlink(m.linkname, dest)
            elif m.isreg():
                os.makedirs(os.path.dirname(dest), mode=0o700, exist_ok=True)
                fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
                with os.fdopen(fd, "wb") as out:
                    shutil.copyfileobj(tar.extractfile(m), out)
                os.chmod(dest, m.mode & 0o777)


LEFT = re.compile(r"secrets\.left-\d{8}-\d{6}-[a-z0-9_]{8}")


def put_aside(st):
    """A plain folder where the closed store's link belongs kept every key out, the recovery key too (util.make_folder: how one
    came there until 2.449.0). It goes out of the way, so that the store opens. What it holds is encrypted beside, like the changes
    that give way to a push (Store.keep), and only what is in that copy leaves the disk. One whose copy did not come to its end (a
    power cut, a full disk) is tried again at the next opening. [(where it is now, encrypted?, tried before?)]"""
    if not st.exists():
        return []
    before = sorted(n for n in os.listdir(st.dir) if LEFT.fullmatch(n) and not os.path.islink(os.path.join(st.dir, n)))
    aside = ""
    if os.path.isdir(st.link) and not os.path.islink(st.link):
        # (first, and no new folder for it: a rename needs no room, so the store opens on a full disk too)
        aside = os.path.join(st.dir, "secrets.left-%s-%s" % (time.strftime("%Y%m%d-%H%M%S"), os.urandom(4).hex()))
        os.rename(st.link, aside)
    out = [(*got, True) for got in (_encrypt_aside(st, os.path.join(st.dir, n)) for n in before) if got]
    got = _encrypt_aside(st, aside) if aside else None
    return out + ([(*got, False)] if got else [])


def _encrypt_aside(st, aside):
    def stop(e):
        raise e
    try:        # (every name there is: a snapshot leaves half-written files and links out)
        found = [os.path.relpath(os.path.join(d, n), aside) for d, dirs, names in os.walk(aside, onerror=stop)
                 for n in names + [x for x in dirs if os.path.islink(os.path.join(d, x))] if n != ".kiwi-lock"]
        if not found:
            shutil.rmtree(aside)
            return None
        data = snapshot(aside)
        with tarfile.open(fileobj=io.BytesIO(data)) as tar:
            packed = {m.name for m in tar if m.isfile()}
        if packed == set(found) and _unused(aside, data):
            path = st.keep("secrets", data)
            if _unused(aside, data):
                shutil.rmtree(aside)
                return path, True
    except Exception as e:                  # (a full disk, a socket in it: the store opens all the same)
        util.warn("%s is not encrypted: %s" % (aside, e))
    return aside, False                     # (a half-written file, a link, somebody still writes: it stays, and is named)


def _unused(folder, original=None):
    # After the rename an editor may still have the file open for writing. Linux refuses a read lease
    # then. Check the contents again afterwards for editors that finished before we got there.
    import fcntl
    try:
        for here, _dirs, files in util.walk(folder):
            for name in files:
                path = os.path.join(here, name)
                if name != ".kiwi-lock" and not os.path.islink(path):
                    with open(path, "rb") as f:
                        try:
                            fcntl.fcntl(f, fcntl.F_SETLEASE, fcntl.F_RDLCK)
                        except AttributeError:
                            pass
                        except OSError as e:
                            # Where leases are not available only the contents can tell. EAGAIN means a writer.
                            if e.errno == errno.EAGAIN:
                                return False
        return original is None or snapshot(folder) == original
    except OSError:
        return False


def keyring_lock():
    # secret-tool has no "store if still empty". The same keyring serves all the copies of a network in this session,
    # also while their stores are closed: the lock cannot be in any of their folders.
    # The desktop and Flatpak can have different XDG_RUNTIME_DIRs for the very same Secret Service.
    uid = os.getuid()
    user = "/run/user/%d" % uid
    # Only the app's folder is shared with the host. Without logind, never lock the common folder itself.
    folder = os.path.join(user, "app", util.flatpak_id(), "keyring") if os.path.isdir(user) else "/dev/shm/kiwi-keyring-%d" % uid
    os.makedirs(folder, mode=0o700, exist_ok=True)
    info = os.lstat(folder)
    if os.path.islink(folder) or info.st_uid != uid or info.st_mode & 0o077:
        raise KiwiError("%s is not a private folder for this controller's keyring" % folder)
    return util.dir_lock(folder, None)


def keyring_change(store_id, held, secret):
    """Put the controller key only if the keyring still holds what this change started from."""
    with keyring_lock():
        return keyring_read(store_id) == (held, True) and keyring_put(store_id, secret)


def keyring_put(store_id, secret):
    tool = shutil.which("secret-tool")
    if not tool:
        return False
    try:
        with keyring_lock():
            r = subprocess.run([tool, "store", "--label=kiwi-server secret store %s" % store_id, *_KEYRING, store_id],
                               input=secret, text=True, capture_output=True, timeout=60)
    except (subprocess.TimeoutExpired, OSError):
        return False
    return r.returncode == 0


def keyring_get(store_id):
    tool = shutil.which("secret-tool")
    if not tool:
        return None
    try:
        r = subprocess.run([tool, "lookup", *_KEYRING, store_id], text=True, capture_output=True, timeout=60)
    except (subprocess.TimeoutExpired, OSError, ValueError):
        return None
    return (r.stdout.strip() or None) if r.returncode == 0 else None


def keyring_read(store_id):
    """(what the keyring holds for a store, or None; whether it answered). secret-tool's lookup ends with 1 both when nothing is
    there and when it could not ask (no keyring running, one it was not let into): only then does it say why, on stderr. So only
    1 with nothing on stderr is "nothing there"; any other end (another code, a signal, a tool that does not start) is no answer.
    An item there that is blank is "" (something there, not nothing)."""
    tool = shutil.which("secret-tool")
    if not tool:
        return None, False
    try:
        r = subprocess.run([tool, "lookup", *_KEYRING, store_id], text=True, capture_output=True, timeout=60)
    except (subprocess.TimeoutExpired, OSError, ValueError):
        return None, False
    if r.returncode == 0:
        return r.stdout.strip(), True
    return None, r.returncode == 1 and not r.stderr.strip()


def keyring_held(store_id):
    """What the keyring holds for a store (None: nothing), for a step that writes a new key there after: a keyring that did not
    answer is refused, as that key would go over one it holds. Without secret-tool nothing can be written: None."""
    value, answered = keyring_read(store_id)
    if not answered and shutil.which("secret-tool"):
        raise KiwiError("the keyring did not answer (secret-tool): nothing was put in it, and what it holds stays as it is. Try again")
    return value


def keyring_clear(store_id):
    tool = shutil.which("secret-tool")
    if not tool:
        return False
    try:
        with keyring_lock():
            r = subprocess.run([tool, "clear", *_KEYRING, store_id], capture_output=True, timeout=60)
    except (subprocess.TimeoutExpired, OSError):
        return False
    return r.returncode == 0


def _item(value):
    # Include the password wrapping: undo must not undo a change of password either.
    return hashlib.sha256(value.encode()).hexdigest() if value is not None else None


def move_items(old, new):
    """What a move may put back or take out of the keyring. Neither key goes in the note."""
    return {"before": _item(old), "after": _item(new)}


def rewrapped(fleet_dir, changes):
    """Another password for the keys in the keyring while a rekey waits for its end: {item: the new one}. Its notes know both,
    before the keyring has the new ones: a cut in between changes nothing."""
    for path in ("control/move-pending.json", PUSH_WAITS, JOURNAL):
        path = os.path.join(fleet_dir, path)
        try:
            note = json.loads(util.read_text(path))
        except (OSError, ValueError):
            continue
        if not isinstance(note, dict):
            continue
        was = json.dumps(note)
        for slot in ("before", "after"):
            for old, new in changes.items():
                if note.get(slot) and _item(old) in _items(note, slot):
                    note["also_" + slot] = sorted(_items(note, slot) - {note[slot]} | {_item(new)})
        if json.dumps(note) != was:
            util.write_text(path, json.dumps(note) + "\n", 0o600)


def _items(note, slot):
    return {note[slot], *note.get("also_" + slot, [])}


def finish_items(sid, note, undo=False, installed=None):
    """Under the keyring lock. A cut after putting back or clearing is safe to repeat."""
    before, saved = keyring_read(sid + BEFORE)
    now, answered = keyring_read(sid)
    error = util.NamedError("move-undo-key", "The controller key could not be put back in the keyring or checked. The move record and both keys are kept. Check the keyring and try again")
    if not answered or not saved:
        raise error
    if "before" not in note and "after" not in note:
        # A rekey started before the two sums were noted. Only put back a classic key that opens the
        # installed store. On a retry it may already be back. A different key in either slot stays.
        if not now or not installed or before is not None and (not before or held_pq(before)):
            raise error
        old = before if before is not None else now
        if undo and (held_pq(old) or now != old and not held_pq(now)) or not undo and not held_pq(now):
            raise error
        try:
            if note.get("key") and held_pq(now) and public_of(keyring_key(sid, now)) != note["key"]:
                raise error
            decrypt_file(keyring_key(sid, old if undo else now), installed)
            if not undo and before and os.path.isfile(installed + OLD):
                decrypt_file(keyring_key(sid, before), installed + OLD)
        except (KiwiError, OSError, ValueError):
            raise error from None
        note = move_items(old if undo else before, now)
    if not note.get("after") or "before" not in note or before is not None and _item(before) not in _items(note, "before"):
        raise error
    if undo and _item(now) not in _items(note, "before"):
        if _item(now) not in _items(note, "after") or _item(before) not in _items(note, "before"):
            raise error
        if not (keyring_put(sid, before) if before is not None else keyring_clear(sid)):
            raise error
        if keyring_read(sid) != (before, True):
            raise error
    if not undo and _item(now) not in _items(note, "after"):
        raise error
    if before is not None and not keyring_clear(sid + BEFORE):
        raise error


# ---- the list of keys (secrets.recipients) ---------------------------------------------------
# Under its first lines a line for each key that was taken out: `# removed: SUM TAG`, the key's hash and a tag of that one
# removal; when the key joins again, ` back` is added to it. So two copies of the list say which one knows more: a key that is
# in one of them only has just joined, or was removed there (merge.merge_ways). For age, and for a release before, a comment.
_REMOVED = re.compile(r"# removed: ([0-9a-f]{32}) ([0-9a-f]{8})( back)?")


def key_sum(public):
    return hashlib.sha256(str(public).strip().encode()).hexdigest()[:32]


def list_ways(text):
    """[(name, public key)] of a list of keys, in its order."""
    out, name = [], ""
    for line in text.splitlines():
        if line.startswith("# ") and "who can open" not in line and not line.startswith(("# store: ", "# removed: ")):
            name = line[2:].split("(")[0].strip()
        elif line.startswith("age1"):
            out.append((name or "unnamed", line.strip()))
            name = ""
    return out


def list_removed(text):
    """{(a key's hash, the removal's tag): whether the key joined again since}."""
    out = {}
    for m in map(_REMOVED.fullmatch, text.splitlines()):
        if m:
            out[m.group(1), m.group(2)] = bool(m.group(3)) or out.get((m.group(1), m.group(2)), False)
    return out


def list_id(text):
    """The store's id: its `# store:` line, else the hash of the first key."""
    lines = text.splitlines()
    for line in lines:
        if line.startswith("# store: "):
            return line.split(":", 1)[1].strip()
    keys = [line.strip() for line in lines if line.strip() and not line.startswith("#")]
    if not keys:
        raise KiwiError("There are no keys in secrets.recipients")
    return hashlib.sha256(keys[0].encode()).hexdigest()[:16]


def list_removals(before, ways, removed=None):
    """The removals to write beside `ways`, after `before` [(name, key)] with the removals `removed`: a key that is gone gets
    one, those of a key that is there are over."""
    now, removed = {key_sum(k) for _n, k in ways}, dict(removed or {})
    out = {(k, tag): back or k in now for (k, tag), back in removed.items()}
    open_ = {k for (k, _tag), back in out.items() if not back}
    for k in sorted({key_sum(k) for _n, k in before} - now - open_):
        out[k, os.urandom(4).hex()] = False
    return out


# ---- the keys that sign a synced folder (docs/design/signed-folder.md) -------------------------
FOLDER_KEYS = "folder-keys.json"        # in secrets/: {ID: {"key", "out": the removals in the list of keys it was made for}}; all of them sign


def folder_keys_in(data):
    """{ID: {"key", "out"}} of such a file, {} when it is none. A key's ID is worked out from the key: two keys never have the same."""
    try:
        got = json.loads(data or b"{}").values()
    except (ValueError, AttributeError):
        return {}
    return {key_sum(v["key"]): {"key": str(v["key"]), "out": str(v.get("out") or "")} for v in got
            if isinstance(v, dict) and re.fullmatch(r"[0-9a-f]{64}", str(v.get("key")))}


def _folder_keys_text(keys):
    return (json.dumps(keys, indent=1, sort_keys=True) + "\n").encode()


def folder_keys(data, text, first=False, apart=False):
    """The content of FOLDER_KEYS that goes with the list of keys `text`: `data`, with one key more unless one of them was made for
    the removals in that list. None: as it is. Without any there is none, unless it is the `first`. `apart`: `data` is of two copies
    that each had a key of their own; the one more is a key that nobody had who had only one of the two."""
    keys = folder_keys_in(data)
    out = hashlib.sha256("".join("%s %s\n" % r for r in sorted(list_removed(text))).encode()).hexdigest()
    if not keys and not first or not apart and any(k["out"] == out for k in keys.values()):
        return None
    key = os.urandom(32).hex()
    return _folder_keys_text({**keys, key_sum(key): {"key": key, "out": out}})


def folder_keys_of_both(here, there):
    """FOLDER_KEYS of two copies in one: every key of both."""
    h, t = folder_keys_in(here), folder_keys_in(there)
    both = {**t, **h}
    return here if both == h else there if both == t else _folder_keys_text(both)


class Store:
    made, left = None, ()       # of init: (recovery key, keyring took its key) once the store exists; what a failed one left

    def __init__(self, fleet_dir, ram=None):
        self.dir = os.path.abspath(fleet_dir)
        self.ram = ram
        self.file = os.path.join(self.dir, FILE)
        self.recipients = os.path.join(self.dir, RECIPIENTS)
        self.link = os.path.join(self.dir, "secrets")

    @classmethod
    def for_fleet(cls, fleet_path):
        return cls(os.path.dirname(os.path.abspath(fleet_path)))

    def exists(self):
        if os.path.lexists(self.file + ".starting"):
            raise KiwiError("Making the secret store was interrupted. Keep the original secrets folder. Move secrets.age.starting, "
                            "secrets.age and secrets.recipients aside in %s before trying again" % self.dir)
        return os.path.isfile(self.file)

    def cut_off(self):
        """What to do where a power cut stopped the store's making: the secrets in plain text are still beside the encrypted
        file, and its recovery key may never have been on the screen. "" in every other state."""
        aside, folder = self.link + ".replaced", os.path.isdir(self.link) and not os.path.islink(self.link)
        plain = next((d for d in (aside, folder and self.link) if d and os.path.isfile(os.path.join(d, "seed"))), "")
        if not plain or not os.path.isfile(self.file):
            return ""
        return ("%s still holds the network's secrets in plain text, because making the secret store was interrupted. If its recovery key "
                "never appeared: move %s and %s aside%s, then make the store again. If you have the key: open the store, compare, "
                "then delete that folder" % (plain, FILE, RECIPIENTS, " and name that folder secrets" if plain == aside else ""))

    def store_id(self):
        """What each computer's keyring files its key under: the hash of the first key, or the
        `# store:` line written once that key had to go."""
        return list_id(util.read_text(self.recipients))

    # ---- who can open it: one key per computer, plus the recovery key ----------------------

    def is_recovery(self, typed):
        """Is `typed` this store's recovery key (its public half is on the list)? Opens nothing. KiwiError: age cannot say."""
        key = "".join(str(typed or "").split()).upper()
        try:
            mine = dict(self.ways()).get("recovery")        # (its kind first: an older age cannot read a hybrid key, and would not say)
            return bool(mine) and is_identity(key) and is_pq(key) == is_pq(mine) and public_of(key) == mine
        except NotAKey:                     # (a typo: its checksum does not match)
            return False

    def ways(self):
        """[(name, public key)] in the order of secrets.recipients."""
        return list_ways(util.read_text(self.recipients))

    ways_in = staticmethod(list_ways)

    @classmethod
    def ways_checked(cls, text, one_name=True):
        """ways_in of a list from elsewhere, as a store writes it: KiwiError when a line is something else (age would take
        an SSH key there as well, which no list here shows), or a name or a key stands there twice. Not `one_name`: a sync,
        where two controllers can each have let somebody in under the same name (merge.merge_ways keeps both)."""
        ways = cls.ways_in(text)
        lines = [x for x in text.splitlines() if x.strip() and not x.startswith("#")]
        if not ways or lines != [k for _n, k in ways] or not all(is_public(k) for _n, k in ways):
            raise KiwiError("the list of who opens the secret store (secrets.recipients) is not one a secret store writes")
        for what, had in (("name", [n for n, _k in ways if one_name]), ("key", [k for _n, k in ways])):
            if len(set(had)) != len(had):
                raise KiwiError("the list of who opens the secret store (secrets.recipients) has a %s twice" % what)
        return ways

    def one_key_each(self, **keep):
        """One key for each name, the rest out: the first one, or `keep`'s for its name where that is there. The names that
        had another. A network backup can hold a list with a name twice; the store is open."""
        with self.alone():
            ways, out = self.ways(), {}
            for n, k in ways:
                if n not in out or k == keep.get(n):
                    out[n] = k
            if len(out) == len(ways):
                return []
            self._set_ways(list(out.items()), self.store_id())
            return sorted({n for n, k in ways if out[n] != k})

    def pq(self):
        """Whether its keys are post-quantum. One kind per store: a key added is made of its kind."""
        try:
            return any(is_pq(k) for _n, k in self.ways())
        except OSError:
            return False

    # Lock order: control/.kiwi-lock (one sync), .push.lock, the open folder's .kiwi-lock, then the keyring or key file.
    # A move holds .push.lock from before its journal to the end. Recovery needs only the store locks:
    # it also runs inside a save or a pull, where waiting for the sync lock would reverse that order.
    @contextlib.contextmanager
    def alone(self, read=False):
        """A push over SSH takes .push.lock too. It stays beside the store through a close and another opening, and a
        private copy can save even while the store is closed. Take it before looking for the open folder."""
        with util.dir_lock(self.dir, ".push.lock", read=read):
            with util.dir_lock(self.runtime(), read=read) if self.is_open() else contextlib.nullcontext():
                yield

    CLOSE_WAIT = 5      # seconds a close waits for a push over SSH, at most

    @contextlib.contextmanager
    def closing(self):
        """alone(), to close the store. A push holds .push.lock while it receives, and one whose connection stalled holds it for
        long: the store does not stay open for that. False then: nothing may be saved, what was changed is kept beside (keep,
        close_kept)."""
        with contextlib.ExitStack() as stack:
            free = True
            try:
                stack.enter_context(util.dir_lock(self.dir, ".push.lock", timeout=self.CLOSE_WAIT))
            except util.LockBusy:
                free = False
                stack.enter_context(util.unlocked(self.dir, ".push.lock"))
            with self.alone():
                yield free

    @contextlib.contextmanager
    def settled(self):
        """The list of keys and the store's file, read as they fit together. Refused after a cut in the middle of a change, while closed."""
        with self.alone(read=True):
            if self.is_open():
                self._finish()
            if os.path.exists(self.changing):
                raise KiwiError("a change of the secret store's keys was cut off here: %s first" % util.do("open the secret store", "kiwi-server secrets open"))
            yield

    def locks(self):
        """The files alone() waits for."""
        out = [self.dir, os.path.join(self.dir, ".push.lock")]
        if self.is_open():
            out += [self.runtime(), os.path.join(self.runtime(), ".kiwi-lock")]
        return out

    def _changed(self):
        with contextlib.suppress(FileNotFoundError):
            os.remove(self.changing)

    def _set_ways(self, ways, store_id):
        with self.alone():
            self._set_ways_alone(ways, store_id)

    def _set_ways_alone(self, ways, store_id):
        """Who can open the store, written, and the store encrypted for them. When age refuses them, the
        list is as it was before: a list the store is not encrypted for locked the next save out too."""
        if not self.is_open():
            raise util.NamedError("store-locked", "the secret store is closed: kiwi-server secrets open first", page=util.STORE_CLOSED)
        self._keep_unrecorded()
        self._unchanged_on_disk()       # (before even the list: a rollback could put an older list over another controller's)
        before, opened = util.read_text(self.recipients), self.written()
        from . import storeopen
        due = os.path.join(self.dir, storeopen.DUE)
        if os.path.lexists(os.path.join(self.dir, storeopen.FILE)) and not os.path.exists(due):
            util.write_text(due, "", 0o600)     # the running control page, or the next opening, must check its seals
        util.write_text(self.changing, "", 0o600)
        listed = self._write_ways(ways, store_id)
        try:
            self._reencrypt()
        except (KiwiError, OSError) as e:       # (OSError: a full disk)
            if util.read_text(self.recipients) != listed or util.sha256_file(self.file) != opened:
                raise                   # another list, or the new file is already in place
            util.write_text(self.recipients, before)
            if isinstance(e, KiwiError):        # (else the store may be written already: the note stays, and it follows the list)
                self._changed()
            if "incompatible recipients" in str(e):
                raise KiwiError("this secret store's keys and the new one are of two kinds (hybrid and classic), and age "
                                "does not encrypt for both at once: nothing was changed")
            if isinstance(e, OSError):
                raise KiwiError("the secret store could not be written (%s): its keys are as before" % e)
            raise

        # From here the file has the new keys. Even the caller must not put its old copy key back.
        try:
            self._changed()
        except OSError as e:
            util.warn("The secret store has its new keys. The next save will finish the change (%s)" % e)

    @property
    def changing(self):
        return os.path.join(self.dir, CHANGING)

    def _finish(self):
        """The power went between the list of keys and the store: it is encrypted for the listed ones now that it is open."""
        if os.path.exists(self.changing):
            self._reencrypt()
            self._changed()

    @staticmethod
    def _ways_text(ways, store_id, removed=None, accounts=False):
        lines = ["# who can open secrets.age: one public key per way of opening it", "# store: %s" % store_id]
        lines += ["# removed: %s %s%s" % (k, tag, " back" if back else "") for (k, tag), back in sorted((removed or {}).items())]
        for name, key in ways:
            note = "its secret key is in the keyring" if name == "desktop" else (
                "kept by the owner" if name == "recovery" else
                "its secret key is in parts on paper, nowhere whole" if name == EMERGENCY else
                CONTROL_OWN if name == "control" and accounts else
                "the network password makes its secret key" if name == "control" else
                "its secret key is in that controller's keyring")
            lines += ["# %s (%s)" % (name, note), key]
        return "\n".join(lines) + "\n"

    def _next_text(self, ways, store_id, accounts=False):
        """The list with these keys, after the one that is there: what left it is noted."""
        try:
            was = util.read_text(self.recipients)
        except OSError:
            was = ""
        # (a controller's copy has no opening file: the control node's own key stays that, while it is the same key)
        accounts = accounts or CONTROL_OWN in was and dict(list_ways(was)).get("control") == dict(ways).get("control")
        return self._ways_text(ways, store_id, list_removals(list_ways(was), ways, list_removed(was)), accounts)

    def _write_ways(self, ways, store_id):
        from . import storeopen
        text = self._next_text(ways, store_id, os.path.lexists(os.path.join(self.dir, storeopen.FILE)))
        tmp = util.tmp_name(self.recipients)
        with open(tmp, "w") as f:
            f.write(text)
        os.chmod(tmp, 0o644)
        util.settle(tmp, self.recipients)
        return text

    def _reencrypt(self):
        """For the keys now listed: from the open tree, after making sure nobody saved over it."""
        if not self.is_open():
            raise util.NamedError("store-locked", "the secret store is closed: kiwi-server secrets open first", page=util.STORE_CLOSED)
        self._unchanged_on_disk()
        signs = os.path.join(self._tree(), FOLDER_KEYS)
        try:
            had = util.read_bytes(signs)
        except FileNotFoundError:
            had = None
        self._folder_keys(self._tree(), util.read_text(self.recipients))
        data = snapshot(self._tree())
        try:
            self._encrypt_open(data)
        except BaseException:
            # (age refused the list, and the caller puts the one of before back: no key stays for removals not made)
            if had is None:
                with contextlib.suppress(FileNotFoundError):
                    os.remove(signs)
            else:
                util.write_bytes(signs, had, 0o600)
            raise

    @staticmethod
    def _folder_keys(tree, text, first=False):
        """FOLDER_KEYS in the open `tree`, as they go with the list of keys `text`."""
        path = os.path.join(tree, FOLDER_KEYS)
        new = folder_keys(util.read_bytes(path) if os.path.isfile(path) else None, text, first)
        if new:
            util.write_bytes(path, new, 0o600)

    def join(self):
        """A key for this computer, kept in its keyring; the public half goes to a computer that
        can open the store already (`add`). Refuses when this computer has a key for it; one of the
        other kind is from before the store moved to combined keys, opens nothing new and is replaced."""
        sid = self.store_id()
        held = keyring_held(sid)     # (one that did not answer: no new key over what it may hold)
        if held and held_pq(held) == self.pq():
            raise util.Worded("this controller's keyring already holds a controller key for this secret store: it can open it, or joined before "
                              "and waits for `kiwi-server secrets add` on another controller",
                              "this controller's keyring already holds a controller key for this secret store: it can open it, or "
                              "joined before and waits for another controller to let it in")
        secret, public = keygen(self.pq())
        if not keyring_change(sid, held, secret):
            raise KiwiError("no keyring took the controller key (secret-tool): a controller without one opens the secret store with its recovery key")
        return public

    def add(self, name, public):
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,30}", name or ""):
            raise KiwiError("a name for the controller: lowercase letters, digits and hyphens, e.g. laptop")
        if not is_public(public):
            raise util.Worded("%r is not an age public key (age1…, as `kiwi-server secrets join` prints it)" % str(public)[:30],
                              "%r is not an age public key (age1…)" % str(public)[:30])
        with self.alone():
            other = kind_error(public, self.pq())
            if other:
                raise KindError(other)
            if name == EMERGENCY:           # (its parts are on paper: new parts replace it, take_emergency)
                raise KiwiError("emergency is the name of the secret store's emergency key: take another name, e.g. laptop")
            ways = self.ways()
            if any(n == name for n, _k in ways):
                raise KiwiError("%s can open the secret store already" % name)
            if any(k == public for _n, k in ways):
                raise KiwiError("that controller key opens the secret store already, as %s" % next(n for n, k in ways if k == public))
            sid = self.store_id()
            self._set_ways(ways + [(name, public)], sid)

    def new_recovery(self, keep=None, secret=None):
        """A new recovery key in place of the old one (lost, or seen by someone): the store is
        encrypted for it, the copies are signed with its copy key from now on. `keep(secret)` is
        asked first and must say it was kept (shown and typed back, or written to a file): nothing
        changes before. Returns its secret. Copies made before open with the old key, and only with it."""
        if not self.is_open():
            raise util.NamedError("store-locked", "the secret store is closed: kiwi-server secrets open first (this controller's key opens it)",
                                  page=util.STORE_CLOSED)
        if secret is not None:      # made before and kept already (the app shows it, then hands it back); an empty one is none
            if not is_identity(secret):
                raise KiwiError("that is not an age secret key")
            if is_pq(secret) != self.pq():
                raise KiwiError("this secret store's keys are %s, and its recovery key must be too: nothing changed" % ("hybrid" if self.pq() else "classic"))
            public = public_of(secret)
            if public == recovery_public(util.read_text(self.recipients)):
                raise KiwiError("that is the recovery key already")
        else:
            secret, public = keygen(self.pq())
        if keep is not None and not keep(secret):
            raise KiwiError("nothing changed: the old recovery key is still the one")
        with self.alone():          # (the copy key, the list and the store: one change)
            self.take_recovery(public, copy_key_from(secret))
            try:
                if self._decrypt(secret) != snapshot(self._tree()):
                    raise KiwiError("the files read back differ from the open secret store")
            except (KiwiError, OSError) as e:
                raise util.NamedError("recovery-not-sent", "The secret store now uses the new recovery key. The check failed (%s). Keep both recovery keys and leave the secret store open" % e)
        return secret

    def fits_recovery(self, public, copy_key):
        """Raises when these cannot be this store's next recovery key, by its public half, and the copy key made from it."""
        if not is_public(public) or not re.fullmatch(r"[0-9a-f]{64}", str(copy_key or "")):
            raise KiwiError("that is not a recovery key's public half and its copy key")
        other = kind_error(public, self.pq())
        if other:
            raise KindError(other)
        if public in {k for _n, k in self.ways()}:
            raise KiwiError("that key opens the secret store already")

    def take_recovery(self, public, copy_key):
        """The recovery key's public half and the copy key made from it, in place of the old ones. A control node has more files that
        must agree with it (Control.recovery_take)."""
        self.fits_recovery(public, copy_key)
        with self.alone():
            self._put_recovery(public, copy_key)

    def _put_recovery(self, public, copy_key):
        from . import answers
        if not self.is_open():      # (closed while the key was being kept)
            raise util.NamedError("store-locked", "the secret store is closed: nothing changed, the old recovery key is still the one", page=util.STORE_CLOSED)
        paths = [os.path.join(self._tree(), n) for n in (COPY_KEY, COPY_KEY_FOR)]
        before = []
        for path in paths:
            try:
                before.append(util.read_bytes(path))
            except OSError:
                before.append(None)
        if before[0] is not None and before[1] is None:
            # a store from before COPY_KEY_FOR: its copy key is the listed recovery key's. That is said on the disk first,
            # else a power cut after the new list left the copy key of before signing for a key nobody restores with
            self._write_copy_key(paths[1], (key_sum(dict(self.ways()).get("recovery", "")) + "\n").encode())
            try:
                self._reencrypt()
            except BaseException:
                with contextlib.suppress(OSError):
                    os.remove(paths[1])
                raise
            before[1] = util.read_bytes(paths[1])
        ways = [(n, k) for n, k in self.ways() if n != "recovery"] + [("recovery", public)]
        try:
            # (first the copy key and what it is for, then the list: cut off in between, what is beside it names another key
            # than the list, and no network backup is signed with it, copy_key_names_another)
            self._write_copy_keys(self._tree(), copy_key, public)
            answers.Answers(self).write_for(public)
            self._set_ways(ways, self.store_id())
        except Exception:
            # not put in place: the tree keeps the old copy key, so no copy is signed for a key nobody holds
            for path, was in zip(paths, before):
                if was is None:
                    with contextlib.suppress(FileNotFoundError):
                        os.remove(path)
                else:
                    self._write_copy_key(path, was)
            raise

    def take_emergency(self, public, copy_key):
        """The emergency key's public half and the copy key made from it on the list, in place of an older one
        (docs/design/emergency-recovery.md): its secret half was made, split and forgotten where the parts were printed.
        The parts of before open only the network backups made before."""
        if not is_public(public) or not re.fullmatch(r"[0-9a-f]{64}", str(copy_key or "")):
            raise KiwiError("that is not an emergency key's public half and its copy key")
        other = kind_error(public, self.pq())
        if other:
            raise KindError(other)
        if public in {k for _n, k in self.ways()}:
            raise KiwiError("that key opens the secret store already")
        with self.alone():
            if not self.is_open():
                raise util.NamedError("store-locked", "the secret store is closed: nothing changed, the parts of before are still "
                                      "the ones", page=util.STORE_CLOSED)
            path = os.path.join(self._tree(), EMERGENCY_COPY_KEY)
            try:
                before = util.read_bytes(path)
            except OSError:
                before = None
            # (first the copy key, then the list: cut off in between, the copy key names a key that is not listed, and no
            # network backup is signed for it, emergency_copy_key)
            self._write_copy_key(path, (json.dumps({"for": key_sum(public), "key": copy_key}) + "\n").encode())
            try:
                self._set_ways([(n, k) for n, k in self.ways() if n != EMERGENCY] + [(EMERGENCY, public)], self.store_id())
            except Exception:
                if before is None:
                    os.remove(path)
                else:
                    self._write_copy_key(path, before)
                raise

    def emergency_signs(self):
        """The key of the second signature, when the store is open and it is for the emergency key on the list; else None."""
        public = dict(self.ways()).get(EMERGENCY)
        if not public or not self.is_open():
            return None
        try:
            return emergency_copy_key(util.read_bytes(os.path.join(self._tree(), EMERGENCY_COPY_KEY)), public)
        except OSError:
            return None

    @classmethod
    def _write_copy_keys(cls, tree, copy_key, recovery):
        """The copy key into a tree, and beside it the recovery key it is for (its public half's key_sum). First what is beside
        it names no key: cut off at any of the three writes, the copy key there signs nothing (copy_key_names_another), the old
        one or the new one."""
        cls._write_copy_key(os.path.join(tree, COPY_KEY_FOR), b"\n")
        cls._write_copy_key(os.path.join(tree, COPY_KEY), (copy_key + "\n").encode())
        cls._write_copy_key(os.path.join(tree, COPY_KEY_FOR), (key_sum(recovery) + "\n").encode())

    @staticmethod
    def _write_copy_key(path, data):
        fd = os.open(path + ".new", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(data)
            util.settle(path + ".new", path)
        except BaseException:           # (a full disk: no half key beside it, which the next sync would put in the store)
            with contextlib.suppress(OSError):
                os.remove(path + ".new")
            raise

    # ---- a classic store moved to combined keys (docs/design/engine.md, Cryptography) ------
    # A choice a person makes per network, never asked for. age encrypts a file for one kind of
    # key only, so every way in gets a new key: the recovery key, the ways that stay (this computer,
    # the network password), the copy key with the recovery key. The other ways go: those
    # computers join again. Copies made before open only with the old recovery key.

    def old_files(self):
        """The files a move to combined keys replaced, as they were (<name>.classic beside each), kept
        until the person deletes them: paths below the fleet directory."""
        try:
            listed = json.loads(util.read_text(os.path.join(self.dir, OLD_LIST)))
        except (OSError, ValueError):
            return []
        files = listed.get("files") if isinstance(listed, dict) else None
        return [p for p in (files or []) if isinstance(p, str) and p.endswith(OLD) and ".." not in p.split("/")
                and not os.path.isabs(p) and os.path.isfile(os.path.join(self.dir, p))]

    def delete_old(self):
        """The files as they were before the move, deleted. Their names."""
        gone = self.old_files()
        for rel in gone:
            os.remove(os.path.join(self.dir, rel))
        if os.path.exists(os.path.join(self.dir, OLD_LIST)):
            os.remove(os.path.join(self.dir, OLD_LIST))
        return gone

    def move_pq(self, stay, recovery=None, copy_key=None, also=None, writes=None, keyring=None, keyfile=None,
                keep_before=False, held=_UNSET):
        """This classic store encrypted anew for combined keys only (ML-KEM-768 with X25519).
        `stay`: {way: its new combined key, secret or public}: the ways that go on opening it (this
        computer, the network password); every other way but the recovery key is dropped.
        `recovery`: the new recovery key, made before and kept (shown and typed back first), or its
        public half together with `copy_key` (a control node that is given only that); None: made here.
        `also`: {path: plain bytes} of files beside it encrypted for the store's keys (a control node's
        fleet files, the last sync's base), encrypted anew for the new keys. `writes`: {path: bytes}
        written in the same step (the control node's new salt). `keyring`: this computer's new key as
        its keyring keeps it, `held` the one read before making it; `keyfile`: (path, new key, old key) for a computer whose key is in a file
        instead: the new key is added to it, the old key's line and everything else stays (the file may
        serve more than this store), written through a link to the file it names. `keep_before`: the key of before stays (beside the new one in the keyring, or
        as <file>.before-move) until drop_before, after the synced copy took the move.
        All of it or nothing: everything is made and checked first, beside the files it replaces
        (<name>.pq-new), the files as they are stay beside as <name>.classic (until delete_old), and a
        journal (secrets.move.json, no secret in it) says how far it got. A failure undoes it here; a
        move cut off (a crash, a power cut) is finished at the next open once its files were being put
        in place, else undone (recover_move). The store's lock is held from the start to the end:
        locking it (by hand, after a while unused, with the screen) waits for the move.
        {"recovery": its secret or None, "dropped": [ways], "old": [files]}."""
        if self.recover_move() == "undoing":
            raise KiwiError("The previous rekey still needs the keyring. Try again when it answers")
        if not self.exists():
            raise KiwiError("this network has no secret store")
        if not self.is_open():
            raise util.NamedError("store-locked", "the secret store is closed: kiwi-server secrets open first", page=util.STORE_CLOSED)
        if self.pq():
            raise KiwiError("this secret store's keys are hybrid already")
        if not pq_possible():
            raise AgeTooOld(too_old_to_move())
        listed = util.read_bytes(self.recipients)
        if keyring is not None and held is _UNSET:
            held = keyring_held(self.store_id())
        ways = self.ways()
        names = [n for n, _k in ways]
        for name in stay:
            if name == EMERGENCY:
                raise KiwiError("the emergency key does not move: its parts are on paper, and new parts make a hybrid one")
            if name == "recovery" or name not in names:
                raise KiwiError("%s is not one of the keys that open this secret store (%s)" % (name, ", ".join(names)))
        if self.old_files():
            raise KiwiError("the files from before an earlier rekey are still beside the secret store (%s): delete them first"
                            % ", ".join(self.old_files()))
        new, check = {}, []
        for name, key in stay.items():
            key = str(key or "").strip()
            if is_identity(key) and is_pq(key):
                new[name] = public_of(key)
                check.append(key)
            elif is_public(key) and is_pq(key):
                new[name] = key
            else:
                raise KiwiError("the new key for %s is not a hybrid age key" % name)
        recovery = str(recovery or "").strip() or None
        if recovery is None:
            recovery, rec_public = keygen(True)
        elif is_identity(recovery) and is_pq(recovery):
            rec_public = public_of(recovery)
        elif is_public(recovery) and is_pq(recovery) and copy_key:
            rec_public, recovery = recovery, None
        else:
            raise KiwiError("the new recovery key is not a hybrid age key: nothing changed")
        if recovery:
            check.append(recovery)
            copy_key = copy_key_from(recovery)
        if not re.fullmatch(r"[0-9a-f]{64}", str(copy_key or "")):
            raise KiwiError("the new key that signs network backups is not one: nothing changed")
        if rec_public in new.values():
            raise KiwiError("each controller and the recovery key need a key of their own: nothing changed")
        if keyfile is not None:
            kpath, knew, kold = keyfile
            if not (is_identity(knew) and is_pq(knew) and os.path.isfile(kpath)):
                raise KiwiError("the new key for the key file is not a hybrid age key: nothing changed")
            original = util.read_bytes(kpath)
            text = original.decode()
            if not any(line.strip() == str(kold or "").strip() for line in text.splitlines()):
                raise KiwiError("%s does not hold this controller's key: nothing changed" % kpath)
            # added, not swapped: the file may serve more than this store (a keys.txt of sops, say)
            text = (text if text.endswith("\n") or not text else text + "\n") + \
                "# hybrid key for this secret store, added by kiwi-server's rekey (%s)\n%s\n" % (time.strftime("%Y-%m-%d"), knew.strip())
            keyfile = (os.path.realpath(kpath), text, original)
        kept = [(n, new[n]) for n, _k in ways if n in new] + [("recovery", rec_public)]
        dropped = [n for n in names if n not in new and n not in ("recovery", EMERGENCY)]     # (new parts make a hybrid emergency key)
        with util.dir_lock(os.path.join(self.dir, "control")), self.alone(), keyring_lock() if keyring is not None else contextlib.nullcontext():
            if not self.is_open():
                raise util.NamedError("store-locked", "the secret store was closed meanwhile: open it, then try again")
            if listed != util.read_bytes(self.recipients) or self.old_files():
                raise KiwiError("The list of keys changed. Try again")
            if keyring is not None:
                sid = self.store_id()
                if keyring_read(sid) != (held, True) or keyring_read(sid + BEFORE) != (None, True):
                    raise KiwiError("the keyring changed or did not answer. Check this controller's keys and try again")
            # A key file can serve several networks. Their push locks are different.
            with util.dir_lock(os.path.dirname(keyfile[0]), None) if keyfile else contextlib.nullcontext():
                _MOVING.add(self.dir)
                try:
                    old = self._move(kept, copy_key, check, also or {}, writes or {}, keyring, keyfile, keep_before, held)
                finally:
                    _MOVING.discard(self.dir)
        return {"recovery": recovery, "dropped": dropped, "old": old}

    def _move(self, kept, copy_key, check, also, writes, keyring, keyfile, keep_before, before):
        from . import storeopen
        self.sync()
        self._unchanged_on_disk()
        sid = self.store_id()
        tree = self._tree()
        text = self._next_text(kept, sid, any(self._rel(p) == storeopen.FILE for p in writes))
        watched = {p: util.sha256_file(p) if os.path.isfile(p) else None for p in [self.recipients, *also, *writes]}
        work = tempfile.mkdtemp(prefix="move-", dir=self.runtime())     # in RAM: the open tree as it will be
        try:
            copy, original = os.path.join(work, "secrets"), snapshot(tree)
            extract(original, copy)           # (all of it, also while something writes into the open one)
            self._write_copy_keys(copy, copy_key, dict(kept)["recovery"])
            with contextlib.suppress(FileNotFoundError):        # (the emergency key stays behind: new parts make one)
                os.remove(os.path.join(copy, EMERGENCY_COPY_KEY))
            self._folder_keys(copy, text)
            data = snapshot(copy)
        finally:
            shutil.rmtree(work, ignore_errors=True)
        # in the order they are put in place: the store first, the list of its keys after the files
        # encrypted for them, the salt last
        files = [self.file] + list(also) + [self.recipients] + list(writes)
        kf = keyfile[0] if keyfile else None            # (the file a link names: written there)
        for path in files + ([kf] if kf else []):
            for leftover in (path + OLD, path + NEW, path + KEPT):
                if os.path.lexists(leftover) and not (leftover == path + OLD and path == kf):
                    raise KiwiError("%s is in the way: nothing changed" % leftover)
        j = {"what": "the secret store's rekey to hybrid keys: the files beside it ending in %s are the new ones, those "
                     "ending in %s the ones of before" % (NEW, OLD), "phase": "staging", "store": sid,
             "files": [{"path": self._rel(p), "had": os.path.isfile(p)} for p in files],
             "keyring": False, "keyfile": kf, "keep_before": bool(keep_before)}
        if keyring is not None:
            j.update(move_items(before, keyring))
        if kf:
            j.update(original=hashlib.sha256(keyfile[2]).hexdigest(), replacement=hashlib.sha256(keyfile[1].encode()).hexdigest())
        self._write_journal(j)
        try:
            util.write_bytes(self.recipients + NEW, text.encode(), 0o644)
            blob = encrypt_bytes(self.recipients + NEW, data, " the secret store")
            util.write_bytes(self.file + NEW, blob, 0o600)
            for secret in check:                # every new way whose secret is here opens it, before anything moves
                r = _decrypt(secret, self.file + NEW)
                if r.returncode != 0 or r.stdout != data:
                    raise KiwiError("the secret store did not open with its new keys: nothing changed")
            for path, plain in also.items():
                util.write_bytes(path + NEW, encrypt_bytes(self.recipients + NEW, plain, " %s" % os.path.basename(path)), 0o600)
            for path, b in writes.items():
                util.write_bytes(path + NEW, b, 0o600)
            for path in files:                  # what is there now, kept beside: the old store, until deleted
                if os.path.isfile(path):
                    util.write_bytes(path + OLD, util.read_bytes(path), os.stat(path).st_mode & 0o777)
            if kf:
                mode = os.stat(kf).st_mode & 0o777
                util.write_bytes(kf + KEPT, util.read_bytes(kf), mode)
                util.write_bytes(kf + NEW, keyfile[1].encode(), mode)
            old = [self._rel(p + OLD) for p in files if os.path.isfile(p + OLD)]
            util.write_text(os.path.join(self.dir, OLD_LIST), json.dumps(
                {"what": "the files as they were before the secret store's rekey to hybrid keys", "files": old}, indent=1) + "\n", 0o600)
            j["phase"] = "staged"
            if keyring is not None:             # the key of before stays beside the new one until the end
                if keyring_read(sid) != (before, True) or keyring_read(sid + BEFORE) != (None, True):
                    raise KiwiError("The keyring changed or did not answer. Try again")
                j["keyring"] = True
            self._write_journal(j)
            if keyring is not None:
                if before is not None and not (keyring_put(sid + BEFORE, before) and keyring_read(sid + BEFORE) == (before, True)):
                    raise KiwiError("the keyring did not keep this controller's key of before (secret-tool): nothing changed")
                if not (keyring_put(sid, keyring) and keyring_get(sid) == keyring):
                    raise KiwiError("no keyring took this controller's new key (secret-tool): nothing changed")
            for path, digest in watched.items():
                if (util.sha256_file(path) if os.path.isfile(path) else None) != digest:
                    raise KiwiError("%s changed during the rekey. Your changes are still there. Try again" % path)
            if kf and util.read_bytes(kf) != keyfile[2]:
                raise KiwiError("%s changed during the rekey. Your changes are still there. Try again" % kf)
            self._unchanged_on_disk()
            j["phase"] = "swapping"
            self._write_journal(j)
            for path in files + ([kf] if kf else []):
                util.settle(path + NEW, path)
            j["phase"] = "done"
            self._write_journal(j)
        except BaseException:
            self._move_undo(j)
            raise
        self._refresh(original, data, blob)
        self._move_ended(j)
        return old

    def _rel(self, path):
        rel = os.path.relpath(os.path.abspath(path), self.dir)
        return os.path.abspath(path) if rel.startswith("..") else rel

    def _abs(self, path):
        return path if os.path.isabs(path) else os.path.join(self.dir, path)

    def _write_journal(self, j):
        util.write_text(os.path.join(self.dir, JOURNAL), json.dumps(j, indent=1) + "\n", 0o600)

    def _journal_files(self, j):
        out = []
        for f in j.get("files") or []:
            p = str(f.get("path") or "")
            if p and (os.path.isabs(p) or ".." not in p.split("/")):
                out.append((self._abs(p), bool(f.get("had"))))
        return out

    def _move_undo(self, j):
        """A move not finished, undone: the files and the keys as they were before it. The journal says
        "undoing" first, so a crash on the way is undone further at the next open, never finished."""
        renamed = bool(j.get("renamed", j.get("phase") in ("swapping", "done")))
        if j.get("phase") != "undoing":
            j.update(phase="undoing", renamed=renamed)
            self._write_journal(j)
        for path, had in self._journal_files(j):
            if os.path.exists(path + NEW):
                os.remove(path + NEW)               # not put in place
            elif renamed:
                if had and os.path.isfile(path + OLD):
                    util.write_bytes(path, util.read_bytes(path + OLD), os.stat(path + OLD).st_mode & 0o777)
                elif not had and os.path.exists(path):
                    os.remove(path)
            if had and os.path.exists(path + OLD):
                os.remove(path + OLD)
        kf = j.get("keyfile")
        if kf:
            if os.path.exists(kf + NEW):
                os.remove(kf + NEW)
            elif renamed and os.path.isfile(kf + KEPT):
                if j.get("replacement") and util.sha256_file(kf) not in (j["replacement"], j["original"]):
                    raise KiwiError("%s changed. Both files are kept in %s and %s" % (kf, kf, kf + KEPT))
                util.write_bytes(kf, util.read_bytes(kf + KEPT), os.stat(kf + KEPT).st_mode & 0o777)
        if os.path.exists(os.path.join(self.dir, OLD_LIST)):
            os.remove(os.path.join(self.dir, OLD_LIST))
        with keyring_lock() if j.get("keyring") else contextlib.nullcontext():
            self._drop_before(j, undo=True)
            os.remove(os.path.join(self.dir, JOURNAL))

    def _move_finish(self, j):
        """A move whose files were being put in place, finished: the rest of them put in place too."""
        for path, _had in self._journal_files(j):
            if os.path.exists(path + NEW):
                util.settle(path + NEW, path)
        kf = j.get("keyfile")
        if kf and os.path.exists(kf + NEW):
            if j.get("original") and util.sha256_file(kf) != j["original"]:
                raise KiwiError("%s changed. Your changes are still there. The new controller key is in %s" % (kf, kf + NEW))
            util.settle(kf + NEW, kf)
        self._move_ended(j)

    def _move_ended(self, j):
        """After a move: the key of before goes, or waits for the synced copy's push (keep_before)."""
        if j.get("keep_before"):
            util.write_text(os.path.join(self.dir, PUSH_WAITS), json.dumps(
                {"what": "the secret store has hybrid keys here now, and the synced network data (a folder, the control node) has "
                         "not taken them yet: this controller keeps its key of before until it has", "store": j.get("store"),
                 "keyring": j.get("keyring"), "keyfile": j.get("keyfile"), **{k: j[k] for k in ("before", "after", "also_before", "also_after") if k in j}}) + "\n", 0o600)
        else:
            try:
                self._drop_before(j)
            except KiwiError as e:
                util.warn(str(e))       # the move is done, its note stays until the keyring answers
                return
        os.remove(os.path.join(self.dir, JOURNAL))

    def _drop_before(self, j, undo=False):
        if j.get("keyring"):
            with keyring_lock():
                finish_items(j.get("store") or self.store_id(), j, undo, self.file)
        kf = j.get("keyfile")
        if kf and os.path.exists(kf + KEPT):
            os.remove(kf + KEPT)

    def key_before(self):
        """While this computer keeps its key of before a move (the synced copy has not taken the move
        yet): that key, ready for age, to open the other copy, which is still the classic one. Else None."""
        try:
            m = json.loads(util.read_text(os.path.join(self.dir, PUSH_WAITS)))
        except (OSError, ValueError):
            return None
        if m.get("keyring"):
            value = keyring_get((m.get("store") or self.store_id()) + BEFORE)
            if value and is_wrapped(value):
                return unwrap(value, self.password())
            return value
        kf = m.get("keyfile")
        if kf and os.path.isfile(kf):
            try:
                return key_in_file(kf, False)
            except KiwiError:
                return None
        return None

    def before_kept(self):
        """Whether this computer keeps its key of before a move until the synced copy takes the move."""
        return os.path.isfile(os.path.join(self.dir, PUSH_WAITS))

    def drop_before(self):
        """The synced copy (a folder, the control node) took the move: the key of before goes. True when one went."""
        path = os.path.join(self.dir, PUSH_WAITS)
        try:
            m = json.loads(util.read_text(path))
        except (OSError, ValueError):
            return False
        with keyring_lock() if m.get("keyring") else contextlib.nullcontext():
            try:
                self._drop_before(m)
            except KiwiError as e:
                util.warn(str(e))
                return False
            os.remove(path)
        return True

    # ---- several files in one step ----------------------------------------------------------------------------------
    def swap(self, files, ready=None):
        """{path: (bytes, mode)}, None for the bytes removes a file. All or none: written beside the store first, with a list of
        where they go. Once that list is there, a power cut in the middle is finished at the next start (finish_swap)."""
        folder = os.path.join(self.dir, SWAP)
        if self.swap_begun():
            raise KiwiError("A previous change is still being saved. Try again")
        shutil.rmtree(folder, ignore_errors=True)
        try:
            os.makedirs(folder, mode=0o700)
            util._sync_parent(folder)
            destinations = []
            for i, (path, (data, mode)) in enumerate(files.items()):
                if data is None:
                    destinations.append([self._rel(path), None])
                    continue
                destinations.append([self._rel(path), mode, util.sha256_file(path) if os.path.lexists(path) else None])
                util.write_bytes(os.path.join(folder, str(i)), data, mode)
            if ready:
                ready()
            util.write_text(os.path.join(folder, "list"), json.dumps(destinations), 0o600)
        except BaseException as e:
            if self.swap_begun():
                raise
            shutil.rmtree(folder, ignore_errors=True)
            if isinstance(e, OSError):
                raise KiwiError("the new files could not be written (%s): nothing changed" % e)
            raise
        try:
            self._swap_in(folder)
        except OSError as e:
            raise util.NamedError("swap-begun", "the disk failed in the last step (%s). It is finished as soon as the disk takes it, at "
                                                "the next start of the control node at the latest" % e)

    def swap_begun(self):
        """Is a swap under way whose list was written? Then what it brings is what counts, and is still to be put in place."""
        return os.path.isfile(os.path.join(self.dir, SWAP, "list"))

    def swap_brings(self, path):
        """Is a swap under way that puts this file in place?"""
        try:
            return any(self._abs(f[0]) == os.path.abspath(path) for f in json.loads(util.read_text(os.path.join(self.dir, SWAP, "list"))))
        except FileNotFoundError:
            return False

    def _swap_in(self, folder):
        for i, (path, mode, *before) in enumerate(json.loads(util.read_text(os.path.join(folder, "list")))):     # (cut off before 2.449.0: without `before`)
            new, path = os.path.join(folder, str(i)), self._abs(path)
            if mode is None:
                with contextlib.suppress(FileNotFoundError):
                    os.remove(path)
                util._sync_parent(path)
                continue
            if not os.path.exists(new):         # (in place before the cut)
                continue
            # A person may have edited the destination since a cut. A copy across mounts may already be there.
            now = util.sha256_file(path) if os.path.lexists(path) else None
            if before and now != before[0]:
                if now == util.sha256_file(new):
                    continue
                # The new files count since their list was written. An error here kept the control node from starting.
                if now:
                    aside = tempfile.mkdtemp(prefix="before-save-", dir=self.dir)
                    util.write_bytes(os.path.join(aside, os.path.basename(path)), util.read_bytes(path), 0o600)
                    util.warn("%s changed after a change of the keys was cut off. The new keys count. What was there is kept in %s" % (path, aside))
            try:
                util.settle(new, path)          # (a rename: it takes no room on a full disk)
            except OSError as e:
                if e.errno != errno.EXDEV:      # (another file system: a container's own mount)
                    raise
                util.write_bytes(path, util.read_bytes(new), mode)
        if self.dir not in _MOVING:
            self._swap_done(folder)

    @staticmethod
    def _swap_done(folder):
        os.remove(os.path.join(folder, "list"))
        shutil.rmtree(folder, ignore_errors=True)

    def finish_swap(self):
        """A swap that was cut off: finished when its list was there, else nothing was changed. The open tree is from before
        it: it closes. True when one was finished."""
        folder = os.path.join(self.dir, SWAP)
        if not os.path.isdir(folder):
            return False
        with self.alone():
            if self.dir in _MOVING:
                return False
            done = os.path.isfile(os.path.join(folder, "list"))
            if done:
                _MOVING.add(self.dir)
                try:
                    self._swap_in(folder)       # (first: a disk that is still full leaves the store open, and nothing is kept at each try)
                finally:
                    _MOVING.discard(self.dir)
                if self.is_open():
                    data = snapshot(self.link) if self.changed() else None
                    if data is not None:
                        self.keep("secrets", data)
                    self.close_kept(data)
                self._swap_done(folder)
            shutil.rmtree(folder, ignore_errors=True)
        return done

    def new_ways(self, ways, copy_key, opens, also=None, writes=None, inside=None, *, installed=None, accounts=False):
        """Other keys for the open store and what lies beside it, in one step (swap): `also` ({path: plain bytes}) is encrypted
        for them too, `writes` ({path: bytes}) goes in place as it is, `inside` ({name: bytes}) into the store itself. `opens`:
        the secret of one of the new keys, which opens the new file before anything is changed. `installed` updates RAM
        before the journal goes. A copy_key of None keeps the old one."""
        with util.dir_lock(os.path.join(self.dir, "control")), self.alone():
            self.sync()
            self._unchanged_on_disk()
            work = tempfile.mkdtemp(prefix="ways-", dir=self.runtime())      # (in RAM: the open tree as it will be)
            try:
                copy, listed, made = [os.path.join(work, n) for n in ("secrets", "recipients", "made")]
                original = snapshot(self._tree())
                extract(original, copy)
                if copy_key is not None:
                    self._write_copy_keys(copy, copy_key, dict(ways).get("recovery", ""))
                for name, data in (inside or {}).items():
                    util.write_bytes(os.path.join(copy, name), data, 0o600)
                text = self._next_text(ways, self.store_id(), accounts)
                self._folder_keys(copy, text)       # (as _reencrypt: a key that left knows no signing key made from now on)
                data = snapshot(copy)
                util.write_text(listed, text)
                blob = encrypt_bytes(listed, data, " the secret store")
                util.write_bytes(made, blob, 0o600)
                r = _decrypt(opens, made)
                if r.returncode != 0 or r.stdout != data:
                    raise KiwiError("the secret store did not open with its new keys: nothing changed")
                files = {self.file: (blob, 0o600), self.recipients: (text.encode(), 0o644)}
                files.update({p: (encrypt_bytes(listed, plain, " %s" % os.path.basename(p)), 0o600) for p, plain in (also or {}).items()})
                files.update({p: (b, 0o600) for p, b in (writes or {}).items()})
                _MOVING.add(self.dir)
                try:
                    self.swap(files)
                    # A restart with the old tree still in RAM must close it before it reads the new keys.
                    try:
                        self._refresh(original, data, blob)
                        if installed:
                            installed()
                        self._swap_done(os.path.join(self.dir, SWAP))
                    except OSError as e:            # (memory is full: the new keys count, and finish_swap does the rest)
                        raise util.NamedError("swap-begun", "the new keys are in place, and the control node's memory failed in the last step (%s)" % e)
                finally:
                    _MOVING.discard(self.dir)
            finally:
                shutil.rmtree(work, ignore_errors=True)
            self._changed()

    def _refresh(self, original, data, blob):
        # The new keys already open the file. Installing the keys one by one in the open folder can leave it
        # half changed, with no way to tell that apart from an edit. Replace just secrets/, never the fleet files.
        ram, tree = self.runtime(), self._tree()
        work = tempfile.mkdtemp(prefix="keys-", dir=ram)
        try:
            extract(data, work)
            self._saving(blob, data, work)
            before = tempfile.mkdtemp(prefix=".before-keys-", dir=os.path.dirname(ram))
            try:
                os.replace(tree, before)
            except BaseException:
                with contextlib.suppress(OSError):
                    os.rmdir(before)
                raise
            try:
                os.rename(work, tree)
            except BaseException:
                os.rename(before, tree)
                raise
            if _unused(before, original):
                shutil.rmtree(before, ignore_errors=True)
            if os.path.exists(before):
                util.warn("The old secrets folder is still in %s in memory. Check for changes before deleting it" % before)
            self._saved(hashlib.sha256(blob).hexdigest(), data)
        finally:
            shutil.rmtree(work, ignore_errors=True)

    def recover_move(self):
        """A move to combined keys that was cut off (a crash, a power cut): finished when its new files
        were being put in place, else undone. "finished", "undone" or None (nothing to do)."""
        self.finish_swap()
        path = os.path.join(self.dir, JOURNAL)
        if not os.path.isfile(path):
            return None
        with self.alone():
            if self.dir in _MOVING:
                return None
            try:
                j = json.loads(util.read_text(path))
            except (OSError, ValueError):
                return None                     # (it ended meanwhile)
            if not isinstance(j, dict):
                return None
            done = j.get("phase") in ("swapping", "done")      # ("undoing": undone further, never finished)
            try:
                with contextlib.ExitStack() as locks:
                    if j.get("keyring"):
                        locks.enter_context(keyring_lock())
                    if j.get("keyfile"):
                        locks.enter_context(util.dir_lock(os.path.dirname(j["keyfile"]), None))
                    (self._move_finish if done else self._move_undo)(j)
            except util.LockBusy:
                raise
            except KiwiError as e:              # the keyring not there: tried again at the next open
                util.warn(str(e))
                return "undoing"
            if done and self.is_open():
                # the open tree holds the store as it was: it closes, unless something changed in it since
                try:
                    same = util.read_text(self._digest_file()) == hashlib.sha256(snapshot(self._tree())).hexdigest()
                except OSError:
                    same = False
                if same and self.written() != util.sha256_file(self.file):
                    self.close_kept(None)
                elif not same:
                    util.warn("what changed in the open secret store since the rekey was cut off is still in %s: the secret store on "
                              "disk has its new keys" % self._tree())
        util.note("a rekey to hybrid keys was cut off: %s" % (
            "it is finished now, and the secret store opens with its new keys" if done else
            "it is undone, and the secret store keeps its classic keys"))
        return "finished" if done else "undone"

    def replace(self, name, public):
        """Another key for one of its names (or its first), in one step."""
        with self.alone():
            self._set_ways([(n, k) for n, k in self.ways() if n != name] + [(name, public)], self.store_id())

    def remove(self, name):
        with self.alone():
            ways = self.ways()
            keep = [(n, k) for n, k in ways if n != name]
            if len(keep) == len(ways):
                raise KiwiError("nothing called %s opens the secret store (%s)" % (name, ", ".join(n for n, _k in ways)))
            if not keep:
                raise KiwiError("%s is the last key that opens the secret store" % name)
            sid = self.store_id()        # kept in the file, so the other computers' keyrings still find it
            self._set_ways(keep, sid)

    def set_ways(self, ways):
        """The keys that open the store, as a whole: encrypted anew for them once, whatever joins and leaves."""
        if not ways:
            raise KiwiError("nothing would open the secret store")
        self._set_ways(ways, self.store_id())

    # ---- the file on disk: another computer may have saved it since it was opened ----------

    def _file_digest_path(self):
        return os.path.join(self.runtime(), "file-sha256")

    def _remember_file(self, digest):
        """The sha256 of secrets.age as this controller opened or wrote it: the bytes it decrypted or wrote, never the file read
        again after the moment (another controller's save in between would be taken for this one's)."""
        util.write_text(self._file_digest_path(), digest, 0o600)
        listed = os.path.join(self.runtime(), RECIPIENTS)
        text = util.read_bytes(self.recipients)
        if not os.path.isfile(listed) or util.read_bytes(listed) != text:
            util.write_bytes(listed, text, 0o600)

    def written(self):
        """The sha256 of secrets.age as this controller last opened or wrote it; None while the store is closed, or not known."""
        if not self.is_open():
            return None
        try:                    # cut right after its own save, before that was noted: the file there is still this controller's
            note = self._saving_note(self.runtime())
            if note and note[0] == util.sha256_file(self.file):
                return note[0]
        except (OSError, ValueError):
            pass
        try:
            with open(self._file_digest_path()) as f:
                return f.read().strip() or None
        except (OSError, UnicodeError):
            return None

    def _keep_unrecorded(self, identity=None):
        # An opening without a file note cannot tell what arrived while it was open. Keep that whole revision
        # before saving. An unreadable or damaged note still stops a save.
        if not self.written() and not os.path.lexists(self._file_digest_path()):
            blob = util.read_bytes(self.file)
            # Never adopt a replacement as the base of local edits. Older openings kept the tree digest.
            if self.changed():
                key = identity or keyring_get(self.store_id())
                try:
                    if not is_identity(key) or hashlib.sha256(self._decrypt(key, blob)).hexdigest() != self._saved_digest(self.runtime()):
                        return     # the usual conflict check stops the save
                except (WrongKey, BrokenArchive):
                    return
            folder = tempfile.mkdtemp(prefix="before-save-", dir=self.dir)
            util.write_bytes(os.path.join(folder, FILE), blob, 0o600)
            util.write_bytes(os.path.join(folder, RECIPIENTS), util.read_bytes(self.recipients), 0o600)
            util.warn("The open secret store has no record of the file it opened. The encrypted files from before this save are in %s" % folder)
            self._remember_file(hashlib.sha256(blob).hexdigest())

    def keep(self, name, data, encrypted=False, identity=None):
        """Keep a change that has to give way to a push or pull. Only the keys of the open copy may read it."""
        listed = os.path.join(self.runtime(), RECIPIENTS) if self.is_open() else self.recipients
        if encrypted:
            blob = data
        elif os.path.isfile(listed):
            blob = encrypt_bytes(listed, data)
        elif identity:
            # A push already there at the update: the old opening has its own key, but no list in memory.
            blob = encrypt_to(public_of(identity), data)
        else:
            self._unchanged_on_disk()
            blob = encrypt_bytes(self.recipients, data)
        folder = os.path.join(self.dir, "control")
        os.makedirs(folder, mode=0o700, exist_ok=True)
        fd, path = tempfile.mkstemp(prefix=name + ".age.unsaved-", dir=folder)
        os.close(fd)
        try:
            util.write_bytes(path, blob, 0o600)
        except OSError:                 # (a full disk: no empty file that looks like kept changes)
            with contextlib.suppress(OSError):
                os.remove(path)
            raise
        util.warn("Your changes are kept in %s" % path)
        return path

    def keep_if_replaced(self, identity=None):
        # A push may have damaged the only copy on disk. A manual close must retry a failed rescue too.
        try:
            self._unchanged_on_disk()
        except KiwiError:
            if not identity and not os.path.isfile(os.path.join(self.runtime(), RECIPIENTS)) and not self.changed():
                return None     # an older opening has no trusted recipients for a copy
            data = snapshot(self.link)
            self.keep("secrets", data, identity=identity)
            return data

    def close_kept(self, data):
        # Never mark the old tree saved. If we stop before unlinking it, the next run still sees the edits.
        if self.is_open():
            if data is None and self.changed() or data is not None and snapshot(self.link) != data:
                raise util.NamedError("changed-here", "The secret store changed again. Your changes are still in %s. Try again" % self.link)
            ram = self.runtime()
            os.remove(self.link)
            self._discard(ram, data)

    def _unchanged_on_disk(self):
        opened = self.written()
        if not opened or util.sha256_file(self.file) != opened:
            raise KiwiError("%s changed on disk since this controller opened it, or this controller cannot tell. Nothing is saved over it. "
                            "Copy your changes from %s to an encrypted disk. Undo them here, close the secret store, take the latest network data and open it again"
                            % (self.file, self._tree()))

    def runtime(self):
        """The open store's folder in RAM: where its link points while it is open, also from a process
        with another XDG_RUNTIME_DIR (a service, `su -`, another session), else this environment's.
        Before 2 December 2026 such a process looked under its own folder: every command warned
        "changes in secrets/ were not saved", and lock ended in "No such file or directory"."""
        return self._linked_runtime() or self._home_runtime()

    def _home_runtime(self):
        # KIWI_STORE_RAM: the control node's folder in the machine's memory (/dev/shm/…, bound into its container), so
        # that its open store outlives a restart of the container (an update), and goes only with the machine's reboot
        # (the owner, 12 Dec 2026: "can it do anything while locked?")
        base = self.ram or os.environ.get("KIWI_STORE_RAM") or util.ram_dir()
        return os.path.join(base, "kiwi-server-%s" % self.store_id())

    def _linked_runtime(self):
        """The folder the link points into, when it is this store's and there; else None."""
        try:
            target = os.path.normpath(os.readlink(self.link))
        except OSError:
            return None
        d = os.path.dirname(target)
        if os.path.basename(target) != "secrets" or not os.path.isdir(d):
            return None
        try:
            mine = os.path.basename(d) == os.path.basename(self._home_runtime())
        except OSError:
            return None
        return d if mine and self._owns(d) else None

    @staticmethod
    def _leads_to(folder, ram):
        try:
            there = os.path.dirname(os.path.normpath(os.readlink(os.path.join(folder, "secrets"))))
        except OSError:
            return False
        return os.path.realpath(there) == os.path.realpath(ram)

    def _owns(self, ram):
        # A copy made while open has the same store id and even the same absolute link.
        try:
            owner = util.read_text(os.path.join(ram, "fleet-dir"))
            if os.path.isabs(owner) and not os.path.islink(ram):
                if os.path.realpath(owner) == os.path.realpath(self.dir):
                    return True
                # The folder was renamed while it was open: its link came along, and nothing at the old name uses this one any more.
                # Or it is gone, and this is the network restored somewhere else.
                if self._leads_to(owner, ram) or not self._leads_to(self.dir, ram) and os.path.isdir(owner):
                    return False
                if self._leads_to(self.dir, ram):
                    util.write_text(os.path.join(ram, "fleet-dir"), self.dir, 0o600)
                return True
        except (OSError, ValueError):
            if not os.path.lexists(ram) or self._nobodys(ram):
                return False
        raise KiwiError("Cannot tell which network uses %s. Check its fleet-dir file before saving or closing the secret store" % ram)

    def _nobodys(self, ram):
        """A folder in the open store's place in memory that no opening made: an opening puts a whole one there, with its owner
        and its digest in it. Until 2.450.0 a write that came just after a close made one (util.guard_store_dir)."""
        try:
            info = os.lstat(ram)
            return (stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid() and not self._leads_to(self.dir, ram)
                    and not any(os.path.lexists(os.path.join(ram, n)) for n in ("fleet-dir", "digest", "file-sha256", "this-key")))
        except OSError:
            return False

    def _leftover_aside(self, ram):
        """Such a folder out of the way of the opening. Rendered files go; anything else somebody wrote stays in memory, and is named."""
        gone = tempfile.mkdtemp(prefix=".left-", dir=os.path.dirname(ram))
        os.rename(ram, gone)
        shutil.rmtree(os.path.join(gone, "output"), ignore_errors=True)
        with contextlib.suppress(OSError):
            if not os.path.getsize(os.path.join(gone, ".kiwi-lock")):
                os.remove(os.path.join(gone, ".kiwi-lock"))
        try:
            os.rmdir(gone)
        except OSError:
            util.warn("Files written while the secret store closed are in %s in memory. Look at them before this machine restarts" % gone)

    def _tree(self):
        return os.path.join(self.runtime(), "secrets")

    def _digest_file(self):
        return os.path.join(self.runtime(), "digest")

    def _locks_at_file(self):
        return os.path.join(self.runtime(), "locks_at")

    def locks_at(self):
        """When the timer locks it again (epoch seconds), or None."""
        try:
            with open(self._locks_at_file()) as f:
                return int(f.read().split()[0]) or None
        except (OSError, ValueError, IndexError):
            return None

    def is_open(self):
        return self.exists() and os.path.isdir(self.link) and self._linked_runtime() is not None

    def locked(self):
        return self.exists() and not self.is_open()

    def _encrypt(self, data, new=None, private=None):
        listed = util.read_bytes(self.recipients)
        blob = encrypt_bytes(self.recipients, data, " the secret store")
        tmp = util.tmp_name(self.file)
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(blob)
            if new is None:
                # The other Kiwi writers wait on the lock. A file copied here by hand during encryption can still be caught.
                if private is None:
                    # Even if RAM fills up immediately after the rename, the two sums together identify that exact save.
                    self._saving(blob, data)
                    self._unchanged_on_disk()
                elif util.sha256_file(self.file) != private:
                    raise KiwiError("%s changed on disk meanwhile: this run's changes are not saved" % self.file)
            if util.read_bytes(self.recipients) != listed:
                raise KiwiError("%s changed on disk. Your changes are still in %s" % (self.recipients, self.link))
            if new is None:
                util.settle(tmp, self.file)
            else:
                util.settle(tmp, self.file, new=new)
        except BaseException:           # on a full disk the half-written file would hold the last room: what comes next must fit
            with contextlib.suppress(OSError):
                os.remove(tmp)
            raise
        return hashlib.sha256(blob).hexdigest()

    def _encrypt_open(self, data):
        """_encrypt for the open tree: the open store's note of the file it wrote moves on with it. A private copy's save does
        not move it (save_private): the open tree does not hold what that one wrote, and its next save is refused."""
        self._saved(self._encrypt(data), data)

    def _saving(self, blob, data, work=None):
        # A second interrupted save must not take away the only record of the first one.
        pair = self._saved_pair(self.runtime())
        if pair:
            wrote = self.written()      # (its file too: else that save would look like another controller's)
            if wrote:
                util.write_text(self._file_digest_path(), wrote, 0o600)
            self._remember_tree(pair)
        # A change of keys has already replaced the encrypted file. The note belongs to the new tree only
        # once its rename succeeds. Until then the old digest still describes the open folder.
        pair = hashlib.sha256(blob).hexdigest() + " " + hashlib.sha256(data).hexdigest()
        if work:
            pair += " " + str(os.stat(work).st_ino)
        util.write_text(os.path.join(self.runtime(), "saving"), pair, 0o600)

    def _saved(self, digest, data):
        # A stale tree note can match a later edit that undoes the last save. Keep the pair until both notes agree.
        noted = True
        for write, value in ((self._remember_file, digest), (self._remember_tree, hashlib.sha256(data).hexdigest())):
            try:
                write(value)
            except OSError as e:
                noted = False
                util.warn("the secret store was saved, but this controller could not note the save (%s). Close it and open it again before making changes" % e)

        if noted:
            with contextlib.suppress(OSError):
                os.remove(os.path.join(self.runtime(), "saving"))

    def _remember_tree(self, digest):
        util.write_text(self._digest_file(), digest, 0o600)

    def require_identity(self, identity):
        """A push changed the recipients. Before giving up the open copy, let age distinguish a
        broken header from an ordinary key change. A disposable key cannot open the new store."""
        if not identity:
            _decrypted(_decrypt(keygen(self.pq())[0], self.file), "this secret store")
            raise WrongKey("that key does not open this secret store")

    def _decrypt(self, identity, blob=None):
        if not identity:
            # A push replaced the control key. Let age check the header before calling it a change of password.
            _decrypt_blob(keygen(self.pq())[0], blob if blob is not None else util.read_bytes(self.file), self.ram)
            raise WrongKey("that key does not open this secret store")
        if blob is not None:
            return _decrypt_blob(identity, blob, self.ram)
        return _decrypted(_decrypt(identity, self.file), "this secret store")

    def private_copy(self, identity):
        """The store decrypted into a directory of its own for one process: the shared link, and
        a session that opens or locks the store meanwhile, are not touched. Returns a handle for
        save_private."""
        blob = util.read_bytes(self.file)
        on_disk = hashlib.sha256(blob).hexdigest()
        data = self._decrypt(identity, blob)
        base = os.environ.get("XDG_RUNTIME_DIR") or "/dev/shm"
        d = tempfile.mkdtemp(prefix="kiwi-private-", dir=base)
        try:
            tree = os.path.join(d, "secrets")
            extract(data, tree)
            return {"dir": d, "tree": tree, "digest": hashlib.sha256(snapshot(tree)).hexdigest(), "file": on_disk}
        except BaseException:
            shutil.rmtree(d, ignore_errors=True)
            raise

    def save_private(self, copy):
        """What the process changed in its copy into the store, unless the file changed under it;
        leave the copy in RAM if it could not be saved."""
        try:
            data = snapshot(copy["tree"])
            if hashlib.sha256(data).hexdigest() == copy["digest"]:
                shutil.rmtree(copy["dir"], ignore_errors=True)
                return False
            with self.alone():          # (a session that opened it meanwhile writes under this lock too)
                if util.sha256_file(self.file) != copy["file"]:
                    raise KiwiError("%s changed on disk meanwhile: this run's changes are not saved" % self.file)
                self._encrypt(data, private=copy["file"])
        except BaseException:
            util.warn("Your changes are still in %s in memory. Copy them to an encrypted disk before restarting" % copy["tree"])
            raise
        shutil.rmtree(copy["dir"], ignore_errors=True)
        return True

    def _discard(self, ram, kept=None):
        # A cut during removal must not leave a half-empty folder in the way of the next open.
        if self._owns(ram):
            gone = tempfile.mkdtemp(prefix=".closing-", dir=os.path.dirname(ram))
            try:
                os.replace(ram, gone)
            except BaseException:
                with contextlib.suppress(OSError):
                    os.rmdir(gone)
                raise
            try:
                # Someone can still be writing through a file opened before the close, even after the link went.
                tree = os.path.join(gone, "secrets")
                if os.path.isdir(tree):
                    digest = hashlib.sha256(snapshot(tree)).hexdigest() if _unused(tree) else None
                    saved = hashlib.sha256(kept).hexdigest() if kept is not None else self._saved_digest(gone)
                    if not digest or digest != saved:
                        util.warn("The secrets folder may still be changing. Your files are in %s in memory. Copy them to an encrypted disk before restarting" % tree)
                        return
                shutil.rmtree(gone)
            except OSError as e:
                util.warn("The secret store is closed. Check the files left in memory in %s before deleting them (%s)" % (gone, e))

    def _open(self, data, kept=None, check=None):
        # A folder that belongs to another copy of this network stays.
        old = self._linked_runtime()
        home = self._home_runtime()
        busy = util.NamedError("store-in-use", "%s is in use. Close the other copy of the secret store first" % home)
        if os.path.lexists(home) and not self._owns(home) and not self._nobodys(home):
            raise busy
        # Publish only a nonempty directory with an owner. Two copies cannot rename over each other.
        base = os.path.dirname(home)
        os.makedirs(base, mode=0o700, exist_ok=True)
        work = tempfile.mkdtemp(prefix=".opening-", dir=base)
        try:
            util.write_text(os.path.join(work, "fleet-dir"), self.dir, 0o600)
            tree = os.path.join(work, "secrets")
            extract(data, tree)
            if check:
                check(tree)         # a closed node's copy of whose device it is can predate an encrypted push
            util.write_text(os.path.join(work, "digest"), hashlib.sha256(snapshot(tree)).hexdigest(), 0o600)
            # A broken archive or a full RAM must leave the open store and the fleet files beside it in place.
            if kept is not None:
                self.close_kept(kept)
            elif self.is_open() and self.changed():
                raise KiwiError("the open secret store changed while it was being opened again. Try again")
            # one copy of the network at a time looks whose the place is and takes it. The place itself moves: the folder it is in is locked
            with util.dir_lock(base, None):
                if self._nobodys(home):
                    self._leftover_aside(home)
                elif os.path.lexists(home):
                    if not self._owns(home):       # (another copy opened after the first look)
                        raise busy
                    self._discard(home)
                try:
                    os.rename(work, home)
                except OSError as e:
                    if e.errno in (errno.ENOTEMPTY, errno.EEXIST):
                        raise busy from None
                    raise
        except BaseException:
            shutil.rmtree(work, ignore_errors=True)
            raise
        if old and old != home:
            self._discard(old)
        return home

    def init(self, combined=False, more=None):
        """secrets/ into the store. Returns (recovery key, whether the keyring took the desktop key).
        The plaintext goes only after both keys have been seen to open the file. Its keys are classic
        (X25519); `combined`: classic and post-quantum together (X25519 with ML-KEM-768, age 1.3 or
        later), an option the person chooses (the owner, 8 Dec 2026: never forced). `more`: {name in
        secrets/: bytes}, files that go into the store's first snapshot from memory and are written into no
        directory before it is encrypted (the first run's passwords and keys: setup.first_pins)."""
        if self.exists():
            raise KiwiError("%s already exists" % self.file)
        if os.path.islink(self.link) or not os.path.isdir(self.link):
            raise KiwiError("there is no secrets/ directory in %s" % self.dir)
        # A close must not mistake the new folder for an interrupted open. Lock the folder itself if there is
        # no lock file yet, so a failed first run leaves no file behind.
        with self.alone(read=True):
            return self._init(combined, more)

    def _init(self, combined, more):
        pq = bool(combined)
        desktop, recovery = keygen(pq), keygen(pq)
        # Up to the link to RAM nothing of it counts: any failure (a full disk is an OSError, Ctrl-C no Exception) takes
        # back what this call made, and only that, so that no secrets.age is left whose recovery key nobody was shown;
        # `left` says what could not be. From the link on the store exists: `made` has its recovery key, and nothing is
        # taken back whatever fails.
        self.made, self.left = None, []
        run, begun, aside = util.Made(), {"sums": {}}, self.link + ".replaced"
        text = ("# who can open secrets.age: one public key per way of opening it\n"
                "# desktop (its secret key is in the keyring)\n%s\n# recovery\n%s\n" % (desktop[1], recovery[1]))
        try:
            try:
                fd = os.open(self.recipients, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
            except FileExistsError:
                raise KiwiError("%s is left of an earlier try. Move it aside and try again" % self.recipients) from None
            run.created(self.recipients)
            with os.fdopen(fd, "w") as f:
                f.write(text)
            begun["sums"][self.recipients] = hashlib.sha256(text.encode()).hexdigest()
            plain = snapshot(self.link)
            # The key that signs network backups must never be in the original folder, even after a cut.
            data = with_files(plain, {COPY_KEY: (copy_key_from(recovery[0]) + "\n").encode(),
                                      COPY_KEY_FOR: (key_sum(recovery[1]) + "\n").encode(), **(more or {})})
            written = begun["sums"][self.file] = self._encrypt(data, new=run)
            blob = util.read_bytes(self.file)       # both checks on the same bytes, and those we wrote
            if hashlib.sha256(blob).hexdigest() != written or util.read_text(self.recipients) != text:
                raise KiwiError("the secret store changed while it was being made. Your secrets folder stays as it was")
            for secret, _public in (desktop, recovery):
                if self._decrypt(secret, blob) != data:
                    raise KiwiError("the secret store did not decrypt to what went in; nothing was removed")
            if util.read_text(self.recipients) != text:
                raise KiwiError("the list of controller keys changed. Your secrets folder stays as it was")
            sid = list_id(text)
            saved = False
            if keyring_read(sid) == (None, True):
                with keyring_lock():
                    if keyring_read(sid) == (None, True):
                        begun["keyring"] = (sid, desktop[0])        # a timeout or Ctrl-C may come after the key went in
                        saved = keyring_put(sid, desktop[0])
            begun["ram"] = self._open(data)
            self._remember_file(written)
            if any(util.sha256_file(p) != digest for p, digest in begun["sums"].items()):
                raise KiwiError("the secret store changed while it was being made. Your secrets folder stays as it was")
            begun["aside"] = aside
            os.rename(self.link, aside)
            begun["moved"] = True
            if snapshot(aside) != plain:        # a secret written while the two keys were tried must not go with this folder
                raise KiwiError("the secrets folder changed while the secret store was being made. Your changes stay there. Try again")
            if not _unused(aside, plain):
                raise KiwiError("A file may still be open. The original secrets folder stays in plain text. Check for changes and try again")
            begun["link"] = self._tree()
            os.symlink(begun["link"], self.link)
            self.made = (recovery[0], saved)
        except BaseException:
            if not self.made:
                self.left = self._init_undone(run, begun)
            raise
        shutil.rmtree(aside, ignore_errors=True)
        if os.path.lexists(aside):
            util.warn("%s is left in plain text. A file may still be open. Check for changes before deleting the folder" % aside)
        return self.made

    def _init_undone(self, run, begun):
        """What a failed init made, taken back, each step on its own. Returns what could not be: [(where, what about it)]."""
        left = []
        with contextlib.suppress(OSError):
            if begun.get("link") and os.path.islink(self.link) and os.readlink(self.link) == begun["link"]:
                os.remove(self.link)
        still = os.path.isdir(self.link) and not os.path.islink(self.link)
        if begun.get("aside") and (begun.get("moved") or not still):
            try:
                if still:           # (another program's folder of that name by now: nothing goes over it)
                    raise FileExistsError(self.link)
                os.rename(begun["aside"], self.link)
            except OSError:         # never deleted: a person's files are in it
                left.append((begun["aside"], "it is your secrets folder, name it secrets again"))
        if begun.get("ram") and self._owns(begun["ram"]):
            shutil.rmtree(begun["ram"], ignore_errors=True)
            if os.path.lexists(begun["ram"]):
                left.append((begun["ram"], "delete it"))
        if begun.get("keyring"):
            sid, secret = begun["keyring"]
            try:
                with keyring_lock():
                    now, answered = keyring_read(sid)
                    unsure = not answered or now == secret and not keyring_clear(sid)
            except (KiwiError, OSError):
                unsure = True
            if unsure:
                left.append(("the controller key %s in the keyring" % sid, "check whether it belongs to another network"))
        gone = [d for d, _why in left if d == begun.get("aside")]       # (the copy keys went with their folder)
        return left + [x for x in run.undo(begun["sums"]) if not (gone and os.path.dirname(x[0]) == self.link)]

    def unlock(self, identity, kept=None, check=None):
        self.recover_move()
        with self.alone():
            if kept is None and self.changed():          # the file opened below must include what was still in RAM, in either session
                self.sync()
            self._unlock(identity, kept, check)

    def _unlock(self, identity, kept=None, check=None):
        from . import answers
        self.require_identity(identity)
        if os.path.exists(self.link) and not os.path.islink(self.link):     # (asked before anything is decrypted into RAM)
            raise KiwiError("%s exists and is not the secret store's link: move it away first" % self.link)
        # the file read once: its sum is of the bytes decrypted. A save in between is newer than what is opened, and the next
        # save of this one is refused instead of going over it
        try:
            blob = util.read_bytes(self.file)
        except OSError as e:
            raise KiwiError("%s could not be read: %s" % (self.file, e.strerror or e))
        data = self._decrypt(identity, blob)
        pairs = answers.Answers(self)
        had = pairs._state()
        home = self._open(data, kept, check)
        try:
            self._remember_file(hashlib.sha256(blob).hexdigest())
            if os.path.islink(self.link):
                os.remove(self.link)
            os.symlink(self._tree(), self.link)
        except BaseException:           # a full RAM: no plaintext left beside a closed store, and the next open can try again
            if self._owns(home):
                shutil.rmtree(home, ignore_errors=True)
            raise
        pairs.opened(identity, had)             # (they lie behind the link)
        if login_public(identity) in [k for _n, k in self.ways()]:     # (another one, an old password say: whoever opened it decides)
            try:
                with self.alone():
                    self._finish()
            except (KiwiError, OSError) as e:       # (a full disk: open all the same, the next time does it)
                util.warn("the secret store is not encrypted for its new keys yet: %s" % e)

    def sync(self):
        """Encrypt what changed. Needs only the public keys, so it works from any command.
        One at a time (a lock in the open store's RAM): two at once could write the older
        snapshot last while the digest says the newer one, and a secret written in between
        never reached secrets.age."""
        self.recover_move()
        if not self.is_open():
            return False
        with self.alone(read=not self.changed() and not os.path.exists(self.changing)):
            if not self.is_open():
                return False
            if not self.written() and self.changed():
                self._keep_unrecorded()
            try:
                self._unchanged_on_disk()
            except KiwiError as e:
                if self.changed():
                    raise
                # Even an unfinished change of keys must wait for the file to open again.
                util.warn(str(e))
                return False
            self._finish()
            data = snapshot(self._tree())
            digest = hashlib.sha256(data).hexdigest()
            if self._saved_digest(self.runtime()) == digest:
                return False
            self._encrypt_open(data)
            return True

    def changed(self):
        """Is something in the open store that secrets.age does not have?"""
        if not self.is_open():
            return False
        with self.alone(read=True):
            if not self.is_open():
                return False
            return self.differs()

    def differs(self):
        """`changed`, of an open store, without waiting for a lock: also while somebody else saves it."""
        digest = hashlib.sha256(snapshot(self._tree())).hexdigest()
        return digest != self._saved_digest(self.runtime())

    def _saved_digest(self, ram):
        try:
            return self._saved_pair(ram) or util.read_text(os.path.join(ram, "digest"))
        except (FileNotFoundError, UnicodeError):
            return None

    def _saving_note(self, ram):
        """(the file's sum, the open tree's) of a save that was not noted to its end, or None."""
        written, digest, *tree = util.read_text(os.path.join(ram, "saving")).split()
        return (written, digest) if not tree or tree == [str(os.stat(os.path.join(ram, "secrets")).st_ino)] else None

    def _saved_pair(self, ram):
        try:
            note = self._saving_note(ram)
            # A push can have replaced the file since we saved it and wrote just its first note.
            if note and (note[0] == util.sha256_file(self.file) or note[0] == util.read_text(os.path.join(ram, "file-sha256"))):
                return note[1]
        except (FileNotFoundError, ValueError):
            return None

    def seal(self):
        """secrets.age encrypted anew for the keys on its list now, whether something changed or not: a network backup that is
        all that is left of a network takes it so (netdelete.keep_backup). The store has to be open."""
        self.recover_move()
        with self.alone():
            if not self.is_open():
                raise util.NamedError("store-locked", "the secret store is closed: nothing was encrypted", page=util.STORE_CLOSED)
            self._keep_unrecorded()
            self._finish()
            data = snapshot(self._tree())
            self._unchanged_on_disk()
            self._encrypt_open(data)

    def lock(self):
        if not os.path.isdir(self.dir):
            return
        self.recover_move()
        with self.alone(read=True):
            ram = self._linked_runtime()
            if not ram and self._owns(self._home_runtime()):
                ram = self._home_runtime()       # link never made, or removed just before a cut
            if self.is_open():
                self.sync()
                if self.changed():
                    raise KiwiError("The secret store changed while closing. Your changes are still in %s. Try again" % self.link)
                self.keep_if_replaced()
            if ram and not self.exists():       # is_open also says no when only the encrypted file went away
                raise KiwiError("%s is missing. Your changes are still in %s. Put the file back before closing the secret store" % (self.file, self.link))
            if ram or not os.path.isdir(self._home_runtime()):
                cancel_lock(self)
            if os.path.islink(self.link):
                os.remove(self.link)
            if ram:
                self._discard(ram)

    password_given = None       # from --password-stdin (the app), else asked at the terminal

    def password(self):
        if Store.password_given is not None:
            return Store.password_given
        if not sys.stdin.isatty():
            raise util.NamedError("key-has-password", "this controller's key has a password: give it (Kiwi Server asks; in a terminal it is asked)")
        return getpass.getpass("Password for this controller's key: ")

    def identity(self, path=None):
        """The key to open it with: a file named, the keyring, or typed."""
        self.recover_move()              # a cut can leave the list naming the other key in the file
        if path:
            return key_in_file(path, self.pq())
        key = keyring_get(self.store_id())
        if key and is_wrapped(key):         # this computer's key wants its password too
            return unwrap(key, self.password())
        if key:
            return key
        if not sys.stdin.isatty():
            if self.cut_off():
                raise util.NamedError("store-key-missing", self.cut_off())
            raise util.NamedError("store-key-missing", "no key in the keyring and nobody to ask: give the recovery key with --identity FILE",
                                  page="This controller has no key for the secret store in its keyring.")
        if self.cut_off():
            util.warn(self.cut_off())
        key = getpass.getpass("Recovery key (AGE-SECRET-KEY-...): ").strip()
        if not key:
            raise KiwiError("no key given")
        return key


# ---- locking by itself (docs/security.md): after a while unused, and with the screen -------

AUTOLOCK_DEFAULT = {"idle": "5m", "screen": True}         # (5 minutes, as Kiwi on the phone: the owner, 28 Dec 2026; it was 30)


def _autolock_file():
    return os.path.join(os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config"), "kiwi-server", "autolock.json")


def autolock():
    """This computer's choice: {idle: a time like 30m, or 0 for never; screen: lock with the screen}."""
    try:
        data = json.loads(util.read_text(_autolock_file()))
    except (OSError, ValueError):
        data = {}
    now = dict(AUTOLOCK_DEFAULT, **{k: v for k, v in (data if isinstance(data, dict) else {}).items() if k in AUTOLOCK_DEFAULT})
    if not re.fullmatch(r"\d+[smhd]?", str(now["idle"])):       # (a file somebody edited: never "stays open")
        now["idle"] = AUTOLOCK_DEFAULT["idle"]
    return now


def set_autolock(**changes):
    now = autolock()
    never = re.fullmatch(r"0+[smhd]?", str(now["idle"]))
    if changes.get("idle") is not None and not re.fullmatch(r"\d+[smhd]?", str(changes["idle"])):
        raise KiwiError("--idle takes a time like 30m, 1h or 0 (never)")
    now.update({k: v for k, v in changes.items() if v is not None})
    os.makedirs(os.path.dirname(_autolock_file()), mode=0o700, exist_ok=True)
    util.write_text(_autolock_file(), json.dumps(now, indent=1) + "\n", 0o600)
    if never and not re.fullmatch(r"0+[smhd]?", str(now["idle"])):
        for d in open_stores():
            touch(Store(d), os.path.join(d, "fleet.yaml"))
    return now


def touch(store, fleet_path):
    """It is in use: it locks itself the idle time from now (not from when it was opened)."""
    idle = str(autolock()["idle"])
    try:            # the timer never stands in a command's way
        if store.is_open() and not re.fullmatch(r"0+[smhd]?", idle) and not _asked_for(store, idle):
            schedule_lock(store, fleet_path, idle)
    except (KiwiError, OSError, AttributeError):
        pass


_KEEPER = []


def keep_open(store, fleet_path, every=100):
    """While this process runs, the idle timer starts anew every few minutes: a command that
    runs longer than the idle time (an apply pulling a big image) is not left without its
    secrets halfway. Once per process; the thread ends with it. `every`: well below the shortest idle time offered,
    5 minutes; a shorter one of a person's own: three times within it. Where it would close sooner, before that."""
    if _KEEPER:
        return
    import threading

    def loop():
        while True:
            left = (store.locks_at() or time.time() + 2 * every) - time.time()
            time.sleep(max(0.2, min(every, (_seconds(str(autolock()["idle"])) or 3 * every) / 3, left / 2)))
            touch(store, fleet_path)
    th = threading.Thread(target=loop, name="kiwi-store-keep-open", daemon=True)
    _KEEPER.append(th)
    th.start()


def open_stores():
    """The folders of the networks whose store is open on this computer now."""
    base = util.ram_dir()
    out = []
    for d in sorted(glob.glob(os.path.join(base, "kiwi-server-*"))):
        try:
            out.append(util.read_text(os.path.join(d, "fleet-dir")).strip())
        except OSError:
            continue
    return [d for d in out if d]


def lock_all():
    """Every open store locked, what changed in it saved first. The names of those it locked."""
    done = []
    for d in open_stores():
        try:
            if not os.path.isdir(d):        # (renamed: its new place closes it. Deleted: what is in memory is all there is)
                raise KiwiError("the folder is not there any more, and its secrets are still in memory. Renamed: close it there")
            Store(d).lock()
            done.append(d)
        except (KiwiError, OSError) as e:
            util.warn("%s: not closed: %s" % (d, e))
    return done


SCREEN_SIGNALS = ("org.gnome.ScreenSaver", "org.freedesktop.ScreenSaver")


def screen_locked_lines(lines):
    """From dbus-monitor's lines: one True for each time a screen saver says it went on."""
    waiting = False
    for line in lines:
        if "member=ActiveChanged" in line and any(("interface=%s;" % i) in line for i in SCREEN_SIGNALS):
            waiting = True
        elif waiting and line.strip().startswith("boolean"):
            waiting = False
            if line.strip() == "boolean true":
                yield True


def watch_screen(on_lock=lock_all):
    """Lock every open store whenever the screen locks (GNOME, KDE and others that say so on D-Bus)."""
    rules = ["type='signal',interface='%s',member='ActiveChanged'" % i for i in SCREEN_SIGNALS]
    # (the Flatpak: the computer's own dbus-monitor, on its session bus; the app's is filtered)
    p = subprocess.Popen(util.on_host(["dbus-monitor", "--session"] + rules), stdout=subprocess.PIPE, text=True)
    for _ in screen_locked_lines(p.stdout):
        names = on_lock()
        if names:
            util.say("the screen locked: the secret stores of %s are closed" % ", ".join(names))


SCREEN_UNIT = "kiwi-server-screenlock.service"


def screen_watcher(on=True, runner=subprocess.run):
    """The user service that runs watch_screen, on or off. False where there is no systemd here. (The Flatpak: this
    computer's systemd, with the app started by flatpak run: util.on_host, util.self_command.)"""
    if not util.host_which("systemctl"):
        return False
    path = os.path.join(util.user_units(), SCREEN_UNIT)
    if not on:
        runner(util.on_host(["systemctl", "--user", "disable", "--now", SCREEN_UNIT]), capture_output=True)
        try:
            os.remove(path)
        except OSError:
            pass
        return True
    text = ("[Unit]\nDescription=kiwi-server: close the secret stores when the screen locks\n\n"
            "[Service]\nExecStart=%s\nRestart=on-failure\nRestartSec=10\n\n"
            "[Install]\nWantedBy=default.target\n" % util.unit_command(util.self_command() + ["secrets", "screen-watch", "-"]))
    try:
        same, before = util.read_text(path) == text, True
    except OSError:
        same, before = False, False
    if not same:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        util.write_text(path, text, 0o644)
        runner(util.on_host(["systemctl", "--user", "daemon-reload"]), capture_output=True)
    r = runner(util.on_host(["systemctl", "--user", "enable", "--now", SCREEN_UNIT]), capture_output=True)
    if r.returncode == 0 and before and not same:       # a watcher on the unit's old command (the installed app's) takes the new
        r = runner(util.on_host(["systemctl", "--user", "restart", SCREEN_UNIT]), capture_output=True)
    return r.returncode == 0


# ---- an extra password for this computer's key (optional; docs/security.md) ----------------

WRAPPED = "kiwipw1:"


def wrap(secret, password):
    """This computer's key, kept in the keyring only together with a password: the keyring
    alone (an unlocked session) no longer opens the store."""
    if len(password or "") < 8:
        raise KiwiError("a password of 8 characters or more")
    salt, data = os.urandom(16), secret.encode()
    k = hashlib.scrypt(password.encode(), salt=salt, n=2 ** 15, r=8, p=1, dklen=len(data) + 32, maxmem=2 ** 26)
    enc = bytes(a ^ b for a, b in zip(data, k))
    mac = hmac.new(k[len(data):], salt + enc, hashlib.sha256).digest()
    return WRAPPED + base64.b64encode(salt + enc + mac).decode()


def unwrap(value, password):
    raw = base64.b64decode(value[len(WRAPPED):])
    salt, enc, mac = raw[:16], raw[16:-32], raw[-32:]
    k = hashlib.scrypt(str(password).encode(), salt=salt, n=2 ** 15, r=8, p=1, dklen=len(enc) + 32, maxmem=2 ** 26)
    if not hmac.compare_digest(mac, hmac.new(k[len(enc):], salt + enc, hashlib.sha256).digest()):
        raise util.NamedError("key-password-wrong", "that password does not open this controller's key")
    return bytes(a ^ b for a, b in zip(enc, k)).decode()


def is_wrapped(value):
    return str(value or "").startswith(WRAPPED)


def _cached_key(store_id):
    """While a store is open: this computer's key, unwrapped once at the unlock, in its RAM folder."""
    return os.path.join(util.ram_dir(), "kiwi-server-%s" % store_id, "this-key")


def keyring_key(store_id, value=None):
    """This computer's key for a store, as age takes it: from the keyring (or `value`, as read from it), its password asked
    once per unlock when it has one (kept in the open store's RAM folder until it locks)."""
    given = value is not None
    value = value if given else keyring_get(store_id)
    if not is_wrapped(value):
        return value
    if not given:               # (a value read just now is unwrapped itself: the cache may be of another one before)
        try:
            return util.read_text(_cached_key(store_id)).strip()
        except OSError:
            pass
    probe = Store.__new__(Store)
    return unwrap(value, probe.password())


def remember_key(store_id, key):
    path = _cached_key(store_id)
    if os.path.isdir(os.path.dirname(path)):
        util.write_text(path, key + "\n", 0o600)


def _lock_unit(store):
    return "kiwi-lock-%s" % store.store_id()


def cancel_lock(store):
    if util.host_which("systemctl"):
        unit = _lock_unit(store)
        subprocess.run(util.on_host(["systemctl", "--user", "stop", unit + ".timer", unit + "-next.timer"]), capture_output=True)
    try:
        os.remove(store._locks_at_file())
    except OSError:
        pass


def _seconds(after):
    return int(after.rstrip("smhd")) * {"m": 60, "h": 3600, "d": 86400}.get(after[-1], 1)


def _asked_for(store, idle):
    """A person opened it for a time of their own (`secrets open --for 8h`, or 0: stay open) that ends later than the idle time
    would: no command shortens it."""
    try:
        with open(store._locks_at_file()) as f:
            at, *marks = f.read().split()
        return "asked" in marks and (int(at) == 0 or int(at) > time.time() + _seconds(idle))
    except (OSError, ValueError, TypeError):
        return False


def schedule_lock(store, fleet_path, after, asked=False):
    """A user timer that locks the store again. False where there is none to set. `asked`: a person named this time (_asked_for)."""
    if not re.fullmatch(r"\d+[smhd]?", after):
        raise KiwiError("--for takes a time like 8h, 30m or 0 (stay open)")
    if re.fullmatch(r"0+[smhd]?", after):
        cancel_lock(store)
        if asked:
            util.write_text(store._locks_at_file(), "0 asked", 0o600)
        return False
    if not util.host_which("systemd-run"):
        return False

    def stop(name):
        try:
            return subprocess.run(util.on_host(["systemctl", "--user", "stop", name + ".timer"]), capture_output=True).returncode in (0, 5)
        except OSError:
            return False
    warning = "Could not stop the earlier timer. Check when the secret store closes before going on."
    # Take turns between two names. Until the new timer runs and its deadline is saved, the old one stays.
    path, unit = store._locks_at_file(), _lock_unit(store)
    with util.dir_lock(os.path.dirname(path), None, read=True):
        try:
            before = util.read_text(path)
        except FileNotFoundError:
            before = ""
        had = before.split()
        timed = had and had[0] != "0"
        other = timed and "next" not in had
        if timed and not util.host_which("systemctl"):
            util.warn(warning)
            return False
        new, old = (unit + "-next", unit) if other else (unit, unit + "-next")
        r = subprocess.run(util.on_host(["systemd-run", "--user", "--quiet", "--unit", new, "--on-active", after]
                                        + util.self_command() + ["secrets", "lock", os.path.abspath(fleet_path)]), capture_output=True)
        if r.returncode != 0:
            return False
        try:
            util.write_text(path, "%d%s%s" % (int(time.time()) + _seconds(after), " asked" if asked else "", " next" if other else ""), 0o600)
        except OSError:
            if timed:
                stop(new)
            raise
        if timed and not stop(old):
            # Both would run. In particular a five-minute timer could close a store just opened for hours.
            stop(new)
            util.write_text(path, before, 0o600)
            util.warn(warning)
            return False
    return True
