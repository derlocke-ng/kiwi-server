"""The fleet itself, backed up to its own nodes.

Everything kiwi-server knows lives in one directory: the fleet file,
secrets/ (WireGuard configs, the CA, passwords) and what file settings point
at. Lose that machine and the fleet is unmanageable — no CA key, no way to
render a changed node. So the directory goes, encrypted, to the nodes it
built, into /var/lib/kiwi-server/backups: after every render or build when
`backup.hosts` is set, or by hand with `kiwi-server backup`. It comes back
with `kiwi-server restore` on a fresh machine over plain SSH to a node's LAN
address, before there is any mesh.

Two kinds of archive. A fleet with a secret store (secrets.age) gets a copy
that its recovery key opens: a plain tar of the store as it is and of the fleet
file, encrypted with age for the store's keys (see "the copy" below). Nothing
but tar and age is needed to open one by hand:
  tar xf X && age -d -i KEYFILE fleet.yaml.age

A fleet without a store keeps the older kind: a gzipped tar encrypted by
openssl (AES-256-CBC, PBKDF2 key from a passphrase):
  openssl enc -d -aes-256-cbc -md sha256 -pbkdf2 -iter 600000 -in X | tar xz

A backup server with an offsite copy gets the newest network backups for its offsite host too (backlog 473): each
one whole, encrypted once more with age for the same keys and named by its time only, for its list and its file names
say which network it is, its controllers and its version. Its backup-offsite.sh puts them there beside the copy of
the store, outside that copy's encryption (its key is in them): the offsite host and the recovery key alone bring the
network back (offsite.py, kiwi-server restore --offsite):
  age -d -i KEYFILE 20261225T030000Z.age > X
"""
import contextlib
import datetime
import io
import json
import os
import re
import shutil
import hashlib
import hmac
import shlex
import signal
import stat
import subprocess
import sys
import tarfile
import zlib
import tempfile
import threading
import time
import yaml

from . import VERSION, remote, store as storemod, util
from .util import KiwiError

REMOTE_DIR = "/var/lib/kiwi-server/backups"
OFFSITE_DIR = REMOTE_DIR + "/offsite"       # on a backup server with an offsite copy: what goes to its offsite host
OFFSITE_KEEP = 3                            # the newest network backups kept there, and at the offsite host
OFFSITE_NAME = re.compile(r"[0-9]{8}T[0-9]{6}Z\.age")
SUFFIX = ".tar"             # a fleet with a store: opened by its recovery key
OLD_SUFFIX = ".tar.enc"     # a fleet without one: opened by a passphrase
ENC_ARGS = ["-aes-256-cbc", "-md", "sha256", "-pbkdf2", "-iter", "600000"]
EXCLUDE_DIRS = {"output", ".work", "__pycache__", ".git"}
EXCLUDE_SUFFIXES = (".iso", ".tmp", ".part")


# ---- the archive ------------------------------------------------------------------

def _openssl(args, data, passphrase):
    if "\0" in passphrase:         # (no variable carries one: no network backup was ever made with it)
        raise KiwiError("a backup passphrase holds no NUL character")
    if "\n" in passphrase or "\r" in passphrase or len(passphrase.encode()) > 1000:
        # (openssl reads its first line from the pipe, 1023 bytes at most: it would take another one)
        raise KiwiError("a backup passphrase is one line of 1000 characters at most")
    # on a pipe of its own, as pieces._openssl: in no process's environment and on no command line
    rfd, wfd = os.pipe()
    try:
        os.write(wfd, passphrase.encode() + b"\n")
        os.close(wfd)
        wfd = None
        r = subprocess.run(["openssl", "enc"] + args + ["-pass", "fd:%d" % rfd],
                           input=data, capture_output=True, pass_fds=(rfd,))
    except FileNotFoundError:
        raise KiwiError("openssl is required for network backups")
    finally:
        os.close(rfd)
        if wfd is not None:
            os.close(wfd)
    if r.returncode != 0:
        lines = (r.stderr or b"").decode(errors="replace").strip().splitlines() or ["failed"]
        raise KiwiError("openssl: %s" % lines[-1])
    return r.stdout


def encrypt(data, passphrase):
    return _openssl(ENC_ARGS + ["-salt"], data, passphrase)


def decrypt(data, passphrase):
    try:
        return _openssl(["-d"] + ENC_ARGS, data, passphrase)
    except KiwiError as e:
        if "openssl is required" in str(e) or "NUL" in str(e) or "one line" in str(e):
            raise
        raise util.NamedError("passphrase-wrong", "the backup passphrase does not open this network backup")


def _regular(path):
    """Is it a file, or a link to one? A link that leads nowhere, a FIFO or a socket is not. A name that is gone meanwhile counts
    as one: whoever reads it finds out (util.whole)."""
    try:
        return stat.S_ISREG(os.stat(path).st_mode)
    except OSError:
        return not os.path.islink(path)


def _walk(path, files, left):
    """The files at `path` go into `files`; into `left` what is there and is no file (_regular), and the folders below it that this
    user cannot read."""
    if not os.path.isdir(path):
        (files if _regular(path) else left).append(path)
        return
    dirs = []
    for name in util.names(path):
        p = os.path.join(path, name)
        if os.path.isdir(p):
            if name not in EXCLUDE_DIRS:
                dirs.append(p)
        elif not name.endswith(EXCLUDE_SUFFIXES):
            (files if _regular(p) else left).append(p)
    for p in dirs:
        if os.path.islink(p) or not os.access(p, os.R_OK | os.X_OK) and os.path.isdir(p):
            left.append(p)
        else:
            _walk(p, files, left)


def _below(fleet, roots, skip):
    """([(path, name in the network backup)] of the files at `roots`, each once, [the names of what is left out there (_walk)]).
    `skip(name, real path)`: not that one."""
    files, left, out, without, seen = [], [], [], [], set()
    for root in roots:
        if os.path.exists(root):
            _walk(root, files, left)

    def name(path):
        rel = os.path.relpath(path, fleet.dir)
        if rel.startswith(".."):        # outside the fleet directory: kept under outside/<path>
            rel = os.path.join("outside", os.path.abspath(path).lstrip("/"))
        return rel
    for f in files:
        real = os.path.realpath(f)
        if real not in seen and not skip(name(f), real):
            seen.add(real)
            out.append((f, name(f)))
    taken = tuple(os.path.realpath(r) + os.sep for r in roots)
    for p in left:
        there = os.path.join(os.path.realpath(os.path.dirname(p)), os.path.basename(p))
        folder = os.path.islink(p) and os.path.isdir(p) and (os.path.realpath(p) + os.sep).startswith(taken)     # (taken by its own name)
        if not folder and name(p) not in without and not skip(name(p), there):
            without.append(name(p))
    return out, sorted(without)


def _content(path):
    """(bytes, mode, time) of a file. When something else is in its place meanwhile, the file is gone (util.whole): a FIFO would
    hold the reader."""
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        now = os.fstat(fd)
        if not stat.S_ISREG(now.st_mode):
            raise FileNotFoundError("%s is no file any more" % path)
        with open(fd, "rb", closefd=False) as f:
            return f.read(), stat.S_IMODE(now.st_mode), int(now.st_mtime)
    finally:
        os.close(fd)


def _read(fleet, listed):
    """([(name, bytes, mode, time)], [the names left out]) of what `listed(fleet)` says, every file, also while others put files in
    their place (util.whole)."""
    def read(_dir):
        files, without = listed(fleet)
        return [(name, *_content(path)) for path, name in files], without
    return util.whole(fleet.dir, read)


def _fleet_files(fleet):
    cfg = fleet.defaults.get("backup") or {}
    tls = fleet.defaults.get("tls") or {}
    roots = [fleet.path, fleet.resolve_path("secrets"), fleet.resolve_path(tls.get("ca_dir") or "secrets/ca")]
    roots += [fleet.resolve_path(str(x)) for x in (cfg.get("extra") or [])]
    out, without = _below(fleet, roots, lambda _name, _real: False)
    return sorted(out, key=lambda t: t[1]), without


def fleet_files(fleet):
    """(path, name in the archive) for what the fleet needs: the fleet file,
    secrets/, the CA directory and backup.extra. Never output/ or an ISO."""
    return util.whole(fleet.dir, lambda _dir: _fleet_files(fleet))[0]


def archive_name(fleet, when=None):
    stem = os.path.splitext(os.path.basename(fleet.path))[0]
    return "fleet-%s-%s%s" % (stem, time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(when)),
                              SUFFIX if has_store(fleet) else OLD_SUFFIX)


def is_name(name):
    """Is this what an archive on a node is called (either kind)?"""
    return "/" not in name and name.startswith("fleet-") and name.endswith((SUFFIX, OLD_SUFFIX))


def create(fleet, passphrase):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, data, mode, when in _read(fleet, _fleet_files)[0]:
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(data), mode, when
            tar.addfile(info, io.BytesIO(data))
    return encrypt(buf.getvalue(), passphrase)


MEMBERS_MOST = 10000        # what a network backup unpacked with a limit may hold (a real one: tens of files)
NAME_MOST = 4096            # ... and the longest name or link in it
HEADERS_MOST = 64 << 10     # ... and the most a member's PAX header may say


def _gunzip(raw, most, too_large):
    """`raw` gunzipped into memory, `most` bytes at most: it stops the moment it passes them. tarfile reads a GNU
    long name or a PAX header whole, and neither is a member's size: so what it may read is capped before it reads."""
    d, out, rest = zlib.decompressobj(16 + zlib.MAX_WBITS), bytearray(), raw
    while rest and not d.eof:
        out += d.decompress(rest, most + 1 - len(out))
        if len(out) > most:
            raise too_large
        rest = d.unconsumed_tail
    if not d.eof:
        raise EOFError("cut short")
    return bytes(out)


def restore(data, passphrase, into, most=None):
    """Unpack an archive into a directory (created 0700); every file 0600, and 0700 a script from outside secrets/. `most`: the bytes its
    files may unpack to, and then MEMBERS_MOST files at most (a control node unpacks it in RAM):
    gunzipped with that limit first, then looked at member by member."""
    raw = decrypt(data, passphrase)
    # a wrong passphrase gets past openssl's padding check about once in 256 tries: what comes
    # out is then noise, which gzip or tar refuse in their own words (it once failed CI so)
    too_large = KiwiError("this network backup unpacks to more than %d MB or %d files: too large here"
                          % ((most or 0) >> 20, MEMBERS_MOST))
    try:
        if most is None:
            tar = tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz")
        else:           # (the tar's own lines, its headers and padding, beside the files: a MB more)
            tar = tarfile.open(fileobj=io.BytesIO(_gunzip(raw, most + (1 << 20), too_large)), mode="r:")
        members, total = [], 0
        for m in tar:
            members.append(m)
            total += m.size
            if most is not None and (total > most or len(members) > MEMBERS_MOST):
                tar.close()
                raise too_large
            if most is not None and (len(m.name) > NAME_MOST or len(m.linkname) > NAME_MOST
                                     or sum(len(k) + len(v) for k, v in m.pax_headers.items()) > HEADERS_MOST):
                tar.close()
                raise KiwiError("this network backup holds a name longer than %d characters, or a header larger than "
                                "%d KB: no network backup does" % (NAME_MOST, HEADERS_MOST >> 10))
    except (tarfile.TarError, OSError, EOFError, zlib.error):
        raise util.NamedError("passphrase-wrong", "the backup passphrase does not open this network backup, "
                              "or it is not a kiwi-server network backup",
                              page="the backup passphrase does not open this network backup, or it is not a network backup")
    names = []
    kw = {"filter": "data"} if hasattr(tarfile, "data_filter") else {}
    with tar:
        there = []
        for m in members:
            parts = m.name.split("/")
            if m.name.startswith("/") or ".." in parts or not (m.isfile() or m.isdir()):
                raise KiwiError("refusing archive member %r" % m.name)
            # what is there already and is not as this backup has it: nothing is written over it (the same rule as restore_copy's)
            if differs(into, m.name, tar.extractfile(m).read() if m.isfile() else None):
                there.append(m.name)
        if there:
            raise KiwiError("%s holds a network already (%s): give an empty directory with --into"
                            % (into, ", ".join(sorted(there)[:NAMED_MOST])))
        os.makedirs(into, mode=0o700, exist_ok=True)
        for m in members:
            try:
                tar.extract(m, into, **kw)
            except (OSError, ValueError, tarfile.TarError) as e:    # a folder and a file of one name, a full disk …
                raise KiwiError("the network backup could not be unpacked (%s): %s" % (m.name[:80], getattr(e, "strerror", None) or e))
            if m.isfile():
                names.append(m.name)
    # (its own files and folders only, and the folders on their way: what else the directory holds keeps its modes)
    folders = {os.path.dirname(os.path.normpath(m.name)) for m in members} | {os.path.normpath(m.name) for m in members if m.isdir()}
    for d in folders:
        while d:
            os.chmod(os.path.join(into, d), 0o700)
            d = os.path.dirname(d)
    for m in members:
        if m.isfile():
            name = os.path.normpath(m.name)
            runs = m.mode & 0o100 and name.split(os.sep)[0] != "secrets"
            os.chmod(os.path.join(into, m.name), 0o700 if runs else 0o600)
    return names


def differs(into, name, mine):
    """Is `name` in `into` there already and not as a restore would write it: `mine` its bytes, None a folder. Through a link on
    the way there, it is another (a file written through it would land outside `into`)."""
    path, at = os.path.join(into, name), into
    for part in name.split("/")[:-1]:
        at = os.path.join(at, part)
        if os.path.islink(at) or (os.path.lexists(at) and not os.path.isdir(at)):
            return True
    if not os.path.lexists(path):
        return False
    if os.path.islink(path):
        return True
    if mine is None:
        return not os.path.isdir(path)
    try:
        return not os.path.isfile(path) or util.read_bytes(path) != mine
    except OSError:
        return True


# ---- the copy of a fleet that has a secret store ---------------------------------------
#
# The store is encrypted already (secrets.age, for the keys in secrets.recipients), so the
# copy is the store as it is, plus the fleet file and what else is a plain file, each
# encrypted with age for the same keys. What opens the store opens the copy: the recovery
# key above all, so there is no passphrase to set or to lose.
#
#   MANIFEST.json          what kind of copy, when, by which version, every file's sha256
#   secrets.age            the store, as it rests in the fleet directory
#   secrets.recipients     the public keys it is encrypted for
#   <fleet file>.age       the fleet file
#   federation.yaml.age    when there is one
#   <path>.age             backup.extra, and a CA directory outside secrets/
#
# It is not signed. The list finds a damaged copy, not a forged one: whoever can replace
# the file where it is kept can hand back another network, encrypted for the same public
# keys (ROADMAP, problem 21).

MANIFEST = "MANIFEST.json"
FORMAT = 2                  # (1: the passphrase kind, which has no list)
_KEY = re.compile(r"age1[0-9a-z]{20,200}|age1pq1[0-9a-z]{1952}")     # classic, post-quantum
_STORE_ID = re.compile(r"# store: [0-9a-f]{16}")


NAMED_MOST = 10              # names of what is left out, in one sentence
COPY_MOST = 64 << 20         # bytes of a network backup that the control page and a machine's copy login take


def missing(fleet):
    """What the network backup is told to take (backup.extra) and cannot, for it is not there: as the fleet file names it.
    It was left out without a word (the outside review of 20 Dec 2026, C2)."""
    extra = (fleet.defaults.get("backup") or {}).get("extra") or []
    return [str(x) for x in extra if not os.path.exists(fleet.resolve_path(str(x)))]


def left_out(fleet):
    """The names of what is there and does not go into the network backup, for it is no file, or cannot be read (_walk)."""
    return util.whole(fleet.dir, lambda _dir: (_copy_files if has_store(fleet) else _fleet_files)(fleet))[1]


def shortfalls(fleet, data):
    """What is short of whole in a network backup just made, a sentence each: said where it is made."""
    out = ["it is without %s: named in backup.extra, and not there" % x for x in missing(fleet)]
    left = left_out(fleet)
    if left:
        out.append("it is without %s%s: not a file (a link that leads nowhere or to a folder, a socket), or a folder that cannot be read"
                   % (", ".join(left[:NAMED_MOST]), " and %d more" % (len(left) - NAMED_MOST) if len(left) > NAMED_MOST else ""))
    if len(data) > COPY_MOST:
        out.append("it is %d MB, more than the %d MB the control page takes: restore it with Kiwi Server or kiwi-server restore"
                   % (len(data) >> 20, COPY_MOST >> 20))
    return out


def has_store(fleet):
    return storemod.Store.for_fleet(fleet.path).exists()


def _copy_files(fleet):
    from . import federation
    st = storemod.Store.for_fleet(fleet.path)
    inside, own = os.path.realpath(st.link) + os.sep, {os.path.realpath(st.file), os.path.realpath(st.recipients)}
    cfg = fleet.defaults.get("backup") or {}
    tls = fleet.defaults.get("tls") or {}
    # (and the fleet's state: what was set up and applied, names and times; a control node restored from the copy
    # needs it for moves and Rebuild, recovery audit, 9 Dec 2026)
    roots = [fleet.path, os.path.join(fleet.dir, federation.FILE), fleet.resolve_path(tls.get("ca_dir") or "secrets/ca"),
             os.path.join(fleet.dir, ".kiwi-state.json")]
    roots += [fleet.resolve_path(str(x)) for x in (cfg.get("extra") or [])]
    # (secrets/ is the store's place: nothing plain belongs there)
    return _below(fleet, roots, lambda name, real: real in own or real.startswith(inside) or name.split("/")[0] == "secrets")


def copy_files(fleet):
    """(path, name in the copy) of the plain files a copy takes, each encrypted on the way:
    the fleet file, federation.yaml, backup.extra, and a CA kept outside secrets/. What is in
    secrets/ travels in the store."""
    return util.whole(fleet.dir, lambda _dir: _copy_files(fleet))[0]


SECOND = "emergency_signature"      # the second signature, with the copy key of the emergency key (docs/design/emergency-recovery.md)


def _signature(key, manifest):
    """The copy's signature: its list, every file's sha256 in it, under the network's copy key. Neither signature signs the
    other: each one holds alone."""
    body = json.dumps({k: v for k, v in manifest.items() if k not in ("signature", SECOND)}, sort_keys=True).encode()
    return hmac.new(str(key).encode(), body, hashlib.sha256).hexdigest()


def signed_with(manifest, key):
    """Is the copy's list signed with this copy key (the network's own, from its recovery key)?"""
    return bool(key) and "signature" in manifest and hmac.compare_digest(str(manifest["signature"]), _signature(key, manifest))


def pack(fleet_name, files, when=None, key=None, without=(), second=None):
    """The copy from {name: bytes}, its list in front, signed with the copy key when there is one, and a second time with
    the emergency key's (`second`). `without`: what it was told to take and could not (missing), in the list too."""
    now = time.time() if when is None else when
    manifest = {"format": FORMAT, "what": "a kiwi-server network: its secret store and its fleet file, for the secret store's keys",
                "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)), "kiwi-server": VERSION, "fleet": fleet_name,
                "files": [{"name": n, "size": len(b), "sha256": hashlib.sha256(b).hexdigest()} for n, b in files.items()]}
    if without:
        manifest["without"] = list(without)
    if key:
        manifest["signature"] = _signature(key, manifest)
    if second:
        manifest[SECOND] = _signature(second, manifest)
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.GNU_FORMAT) as tar:
        for name, blob in [(MANIFEST, json.dumps(manifest, indent=1).encode() + b"\n")] + list(files.items()):
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(blob), 0o600, int(now)
            tar.addfile(info, io.BytesIO(blob))
    return buf.getvalue()


def create_copy(fleet, when=None):
    """The copy of a fleet that has a store, as it is now. Needs the public keys only."""
    st = storemod.Store.for_fleet(fleet.path)
    if not st.exists():
        raise KiwiError("this network has no secret store: its network backup is encrypted with a backup passphrase")
    st.sync()                   # what changed in the open store, into secrets.age first
    with st.settled():          # (all of it for the same keys, else no recovery key opened the whole backup)
        files = {storemod.FILE: util.read_bytes(st.file), storemod.RECIPIENTS: util.read_bytes(st.recipients)}
        # the store as it rests: an age file, and the one this controller wrote while it is open here (a file cut short on the
        # disk would be signed and taken as a backup, and no key would open it)
        written = st.written()
        if not files[storemod.FILE].startswith(AGE_HEAD) or (
                written and hashlib.sha256(files[storemod.FILE]).hexdigest() != written):
            raise KiwiError("%s on the disk is not the secret store this controller opened or saved (damaged, or another controller's "
                            "came in since): no network backup was made" % storemod.FILE)
        read, left = _read(fleet, _copy_files)
        for name, data, _mode, _time in read:
            files[name + ".age"] = storemod.encrypt_bytes(st.recipients, data)
        try:
            key = util.read_text(fleet.resolve_path("secrets/" + storemod.COPY_KEY)).strip()
        except FileNotFoundError:
            key = None          # a store made before 2.170.0: unsigned until `secrets copy-key`
        if key == "":           # (there and empty: a write cut off, not a store without one; a review, 25 Dec 2026)
            raise KiwiError("the network backup's signing key (secrets/%s) is empty: nothing was made" % storemod.COPY_KEY)
        second = _second_key(fleet, files[storemod.RECIPIENTS]) if st.is_open() else None     # (closed: no copy key to read)
        try:
            names = util.read_bytes(fleet.resolve_path("secrets/" + storemod.COPY_KEY_FOR))
        except FileNotFoundError:
            names = None
        if key and storemod.copy_key_names_another(names, files[storemod.RECIPIENTS].decode(errors="replace")):
            util.warn(OLD_COPY_KEY)
            key = None
    data = pack(os.path.basename(fleet.path), files, when, key or None, missing(fleet) + left, second)
    read_copy(data)             # read back before it counts: it holds the fleet file and the store (a review, 25 Dec 2026)
    return data


OLD_COPY_KEY = ("this network backup has no signature for the recovery key: the secret store's signing key is still the one of "
                "the recovery key before. Run kiwi-server secrets copy-key NETWORK --identity RECOVERY-KEY-FILE once")
NO_SECOND = ("this network backup has no second signature for the emergency key: the secret store does not have its copy "
             "key. Make new parts")


def _second_key(fleet, recipients):
    """The key of the second signature, for the emergency key on the list `recipients`; None without one. Listed, and its copy
    key is missing or for another key: said, and the network backup is made all the same (a power cut while new parts were
    put in place, docs/design/emergency-recovery.md)."""
    public = dict(storemod.list_ways(recipients.decode(errors="replace"))).get(storemod.EMERGENCY)
    if not public:
        return None
    try:
        second = storemod.emergency_copy_key(util.read_bytes(fleet.resolve_path("secrets/" + storemod.EMERGENCY_COPY_KEY)), public)
    except OSError:
        second = None
    if second is None:
        util.warn(NO_SECOND)
    return second


UNSIGNED = ("this network backup has no signature. Network backups are signed since 2.170.0, once the secret store has "
            "its signing key (kiwi-server secrets copy-key NETWORK --identity RECOVERY-KEY-FILE); an older network backup of yours has none, and "
            "neither would one someone else made")


NO_SECOND_YET = ("this network backup has no signature for the emergency key: it was made before these parts were, or by a "
                 "release without emergency recovery, or someone else made it")


def check_signature(manifest, identity, unsigned_ok=False, emergency=False):
    """None when the copy is the network's own (signed with the key its recovery key gives, or, `emergency`, the second
    signature with the one its emergency key gives), a warning when that signature is missing and that is allowed;
    KiwiError otherwise. Its store's own keys prove nothing: whoever forges a copy encrypts it for the same public keys,
    and writes its list of keys as well. So which key opened it is the caller's word (the parts were typed), never the
    list's, and each signature counts for its own key only."""
    field = SECOND if emergency else "signature"
    if field not in manifest:
        said = NO_SECOND_YET if emergency else UNSIGNED
        if unsigned_ok:
            return said
        raise util.NamedError("unsigned-copy", said + ": open it only when you know it is yours (--unsigned)")
    if hmac.compare_digest(str(manifest[field]), _signature(storemod.copy_key_from(identity), manifest)):
        return None
    raise KiwiError("this network backup is not your network's: its signature does not match your %s. Someone may have put "
                    "another network in its place; nothing was opened" % ("emergency key" if emergency else "recovery key"))


def kind(data):
    """"store" (the recovery key opens it), "passphrase" (the older kind), or None."""
    if data[:8] == b"Salted__":         # how openssl enc -salt begins
        return "passphrase"
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tar:
            return "store" if MANIFEST in tar.getnames() else None
    except (tarfile.TarError, EOFError):
        return None


def _safe(name):
    return (isinstance(name, str) and 0 < len(name) < 1000 and "\\" not in name and "\0" not in name
            and all(p and p not in (".", "..") for p in name.split("/")))


def _check_recipients(blob):
    """secrets.recipients as the store writes it: comments and public keys. The store's id in
    it names a directory, so it is hex and nothing else."""
    try:
        lines = blob.decode().splitlines()
    except UnicodeDecodeError:
        lines = ["?"]
    keys = 0
    for line in lines:
        if _KEY.fullmatch(line.strip()):
            keys += 1
        elif (line.startswith("# store: ") and not _STORE_ID.fullmatch(line)) or (line.strip() and not line.startswith("#")):
            keys = 0
            break
    if not keys:
        raise KiwiError("the network backup's list of keys (%s) is not one a secret store writes" % storemod.RECIPIENTS)


def read_copy(data):
    """(its list, {name: bytes}) of a copy, checked: only plain files with names that stay
    in one directory, exactly the ones the list names, each with the list's sha256."""
    files = {}
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tar:
            for m in tar.getmembers():
                if not m.isreg() or not _safe(m.name) or m.name in files or m.size > len(data):
                    raise KiwiError("the network backup holds something that is not allowed: %r" % m.name[:80])
                files[m.name] = tar.extractfile(m).read()
    except (tarfile.TarError, EOFError):
        raise util.NamedError("copy", "this is not a network backup, or it is cut short")
    try:
        manifest = json.loads(files.pop(MANIFEST))
        fmt, fleet_name = manifest["format"], manifest["fleet"]
        listed = {f["name"]: f["sha256"] for f in manifest["files"]}
    except (KeyError, ValueError, TypeError):
        raise util.NamedError("copy", "this is not a network backup: it has no list of its files")
    if fmt != FORMAT:
        raise KiwiError("this network backup is of a kind this version does not know (%r): a newer kiwi-server opens it" % (fmt,))
    if set(listed) != set(files):
        raise KiwiError("the network backup is damaged: its files are not the ones its list names")
    for name, blob in files.items():
        if hashlib.sha256(blob).hexdigest() != listed[name]:
            raise KiwiError("the network backup is damaged: %s is not what its list says" % name)
    needed = (storemod.FILE, storemod.RECIPIENTS)
    if not _safe(fleet_name) or "/" in fleet_name or not all(n in files for n in needed + (fleet_name + ".age",)):
        raise util.NamedError("copy", "this is not a network backup: the secret store or the fleet file is missing")
    for name in files:
        plain = name[:-4]
        if name not in needed and (not name.endswith(".age") or not plain or plain in needed
                                   or plain.split("/")[0] == "secrets"):
            raise KiwiError("the network backup holds something that is not allowed: %r" % name[:80])
    _check_recipients(files[storemod.RECIPIENTS])
    return manifest, files


def made_at(data):
    """When a copy was made (seconds since the epoch), as its list says; None where it does not."""
    import calendar
    try:
        return calendar.timegm(time.strptime(str(read_copy(data)[0].get("time")), "%Y-%m-%dT%H:%M:%SZ"))
    except (KiwiError, ValueError):
        return None


@contextlib.contextmanager
def stopped_as_interrupt():
    """SIGTERM (Stop in Kiwi Server, a shutdown) as Ctrl+C while this runs, so that what it staged or wrote is cleaned up on the way
    out (Python's own SIGTERM ends the process at once, past every `finally`). SIGKILL cannot be caught: what open_copy stages is
    encrypted and in memory (XDG_RUNTIME_DIR, /dev/shm), and goes with the session. Only in the main thread, where signals are."""
    if threading.current_thread() is not threading.main_thread():
        yield
        return

    def stop(_sig, _frame):
        raise KeyboardInterrupt()
    before = signal.signal(signal.SIGTERM, stop)
    try:
        yield
    finally:
        signal.signal(signal.SIGTERM, before)


def open_copy(data, identity, unsigned_ok=False, emergency=False):
    """(the fleet file's name, {name: plain bytes}, the store's two files) of a copy, opened
    with a key of its store. Nothing reaches a disk: what age reads is staged in memory, and is
    removed on every way out, a SIGTERM too (stopped_as_interrupt). Its signature is checked first
    (check_signature; `emergency`: `identity` is the emergency key, from parts)."""
    manifest, files = read_copy(data)
    plain = {}
    with stopped_as_interrupt():
        tmp = tempfile.mkdtemp(prefix="kiwi-copy-", dir=os.environ.get("XDG_RUNTIME_DIR") or "/dev/shm")
        try:
            staged = os.path.join(tmp, "one.age")
            for name in [storemod.FILE] + sorted(n for n in files if n not in (storemod.FILE, storemod.RECIPIENTS)):
                util.write_bytes(staged, files[name], 0o600)
                try:
                    opened = storemod.decrypt_file(identity, staged)
                except storemod.AgeTooOld:
                    raise           # the key may be right: this computer's age is too old for it, and it says what helps
                except KiwiError:
                    if name == storemod.FILE:
                        raise util.NamedError("copy-key-wrong", "that key does not open this network backup")
                    raise KiwiError("the network backup is damaged: the key opens its secret store but not %s" % name)
                if name != storemod.FILE:
                    plain[name[:-4]] = opened
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    # the key opens it: now whether it is the network's own (a forged one opens with it too)
    said = check_signature(manifest, identity, unsigned_ok, emergency)
    if said:
        util.warn(said)
    return manifest["fleet"], plain, {n: files[n] for n in (storemod.FILE, storemod.RECIPIENTS)}


def restore_copy(data, identity, into, unsigned_ok=False, emergency=False):
    """A copy into a directory (created 0700), as a desktop keeps a fleet: the store as it is,
    the fleet file and the others as plain files 0600. A key that does not open it, or a
    directory that holds a network already: nothing is written. What this same copy wrote before it was
    cut off (a full disk, a power cut) is no other network: run again, it goes on (the outside review of 20 Dec
    2026, C2). Returns (the fleet file's name, the files written)."""
    fleet_name, plain, kept = open_copy(data, identity, unsigned_ok, emergency)

    def another(name):                  # there, and not as this copy has it (a link on the way there too)
        mine = kept.get(name, plain.get(name))
        return differs(into, name, mine) if mine is not None else os.path.lexists(os.path.join(into, name))
    there = [n for n in (storemod.FILE, storemod.RECIPIENTS, "secrets", fleet_name) if another(n)]
    there += [n for n in sorted(plain) if n != fleet_name and another(n)]
    if there:
        raise KiwiError("%s holds a network already (%s): give an empty directory with --into" % (into, ", ".join(there)))
    os.makedirs(into, mode=0o700, exist_ok=True)
    util.write_bytes(os.path.join(into, storemod.FILE), kept[storemod.FILE], 0o600)
    util.write_bytes(os.path.join(into, storemod.RECIPIENTS), kept[storemod.RECIPIENTS], 0o644)
    for name, blob in plain.items():
        path = os.path.join(into, name)
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        util.write_bytes(path, blob, 0o600)
    return fleet_name, sorted(list(kept) + list(plain))


WHOSE = "controllers.json"      # in the secret store: whose the controllers are, and whether roles count (Control._whose)


def _with_accounts(fleet_path):
    """Is the accounts app in this network, whose groups give the roles? True as well when that cannot be told."""
    from . import config, modules as modmod, roles as rolesmod
    try:
        if not (yaml.safe_load(util.read_text(fleet_path)) or {}).get("hosts"):
            return False                                # (no machine yet, so no app: Fleet.load refuses such a file)
        fleet, roles, ms = config.Fleet.load(fleet_path), rolesmod.discover(), modmod.discover()
        unsure = False
        for h in fleet.hosts.values():
            if h.role in roles and not h.standby_of:
                try:
                    rolesmod.resolve_settings(roles[h.role], h, ms)
                except KiwiError:       # (a module of the network's own sources, a file that is not here: its apps are not known)
                    unsure = True
            if "accounts" in (h.modules or []) or "accounts" in ((h.role_settings_raw or {}).get("modules") or []):
                return True
        return unsure
    except yaml.YAMLError as e:         # (its message quotes the line, and a line of a fleet file may hold a secret)
        mark = getattr(e, "problem_mark", None)
        util.warn("restore: whether this network has the accounts app could not be told: the fleet file is no YAML%s"
                  % (" (line %d)" % (mark.line + 1) if mark else ""))
        return True
    except (KiwiError, OSError, ValueError, AttributeError, TypeError) as e:
        util.warn("restore: whether this network has the accounts app could not be told: %s" % e)
        return True


def roles_restored(fleet_path, st):
    """Whether roles count for the controllers of a network just restored, by its own switch in its secret store (`st`,
    open): True, False (an admin had turned them off, or there is no accounts app), or "again". That is a network backup
    from before the first person was set, or without the record: nobody can tell whether roles counted later, so they are
    turned on here. No controller is an admin by a restore; the persons are set again with the network password."""
    path = os.path.join(st.dir, "secrets", WHOSE)
    try:
        got = json.loads(util.read_text(path))
        controllers = got["controllers"]
        roles = got.get("roles")
        if not isinstance(controllers, dict) or roles not in (True, False, None):
            raise ValueError
    except FileNotFoundError:
        controllers, roles = {}, None
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return "again"          # (there but unreadable: no controller has a role by it)
    if roles is not None:
        return roles
    if not _with_accounts(fleet_path):
        return False
    util.write_text(path, json.dumps({"roles": True, "controllers": controllers}, sort_keys=True) + "\n", 0o600)
    st.sync()
    return "again"


def recovery_key(path=None, passphrase_path=None):
    """The key that opens a copy: from --recovery-file, the KIWI_RECOVERY_KEY variable, or a
    prompt (only on a terminal). A --passphrase-file that holds the key is taken too: the
    app's dialog has one box for either kind of copy."""
    if path or passphrase_path:
        p = os.path.expanduser(path or passphrase_path)
        if not os.path.isfile(p):
            raise KiwiError("recovery key file not found: %s" % p)
        key = next((ln for ln in util.read_text(p).splitlines() if ln.strip().upper().startswith("AGE-SECRET-KEY-")), "")
        if not key:
            raise KiwiError("this network backup opens with the network's recovery key (AGE-SECRET-KEY-…), not with a backup passphrase"
                            if not path else "%s holds no recovery key (a line that starts with AGE-SECRET-KEY-)" % p)
    elif os.environ.get("KIWI_RECOVERY_KEY"):
        key = os.environ["KIWI_RECOVERY_KEY"]
    elif not sys.stdin.isatty():
        raise KiwiError("this network backup opens with the network's recovery key: give --recovery-file FILE, "
                        "or export KIWI_RECOVERY_KEY")
    else:
        import getpass
        key = getpass.getpass("recovery key: ")
    key = "".join(key.split()).upper()
    if not key.startswith("AGE-SECRET-KEY-"):
        raise KiwiError("a recovery key starts with AGE-SECRET-KEY-")
    return key


# ---- the passphrase --------------------------------------------------------------

def passphrase(fleet=None, path=None, confirm=False):
    """From --passphrase-file, the fleet's backup.passphrase_file, the
    KIWI_BACKUP_PASS variable, or a prompt (only on a terminal)."""
    cfg = (fleet.defaults.get("backup") if fleet is not None else None) or {}
    p = path or cfg.get("passphrase_file")
    if p:
        p = fleet.resolve_path(p) if fleet is not None else os.path.expanduser(str(p))
        if not os.path.isfile(p):
            raise KiwiError("backup passphrase file not found: %s" % p)
        lines = util.read_text(p).splitlines()
        if not lines or not lines[0].strip():
            raise KiwiError("backup passphrase file is empty: %s" % p)
        return lines[0].strip()
    if os.environ.get("KIWI_BACKUP_PASS"):
        return os.environ["KIWI_BACKUP_PASS"]
    if not sys.stdin.isatty():
        raise KiwiError("no backup passphrase: set backup.passphrase_file in the fleet file, give --backup-passphrase-file, "
                        "or export KIWI_BACKUP_PASS")
    import getpass
    pw = getpass.getpass("backup passphrase: ")
    if not pw:
        raise KiwiError("an empty backup passphrase protects nothing")
    if confirm and getpass.getpass("again: ") != pw:
        raise KiwiError("the backup passphrases differ")
    return pw


# ---- the nodes -------------------------------------------------------------------

def ssh_target(host, override=None):
    # where it answers from here: its name resolves on the VPN only, and the computer that
    # holds the fleet may not be on it (the copy went nowhere from such a computer)
    return remote.reach(host, override)


def _ssh(target, script, data=None, runner=subprocess.run):
    return remote.run(target, script, data, runner)


def store_local(data, directory, name):
    p = os.path.join(directory, name)
    util.write_bytes(p, data, 0o600)
    return p


# both kinds, newest first; a kind the node keeps none of is not an error
_LIST = "ls -1t %s/fleet-*" + SUFFIX + " %s/fleet-*" + OLD_SUFFIX + " 2>/dev/null"
# (in "$d", "$t" the file that came: what follows runs for one at a time; one that waits too long removes its file and fails)
_ONE_AT_A_TIME = ("if command -v flock >/dev/null 2>&1; then exec 9>\"$d/.lock\"; flock -w 300 9 || { rm -f \"$t\"; "
                  "echo 'another network backup was being stored there for 5 minutes: nothing was replaced' >&2; exit 1; }; fi; ")


def store_remote(data, target, name, keep=10, runner=subprocess.run):
    """Into REMOTE_DIR on the node (root, 0700); the newest `keep` stay.
    Returns what the node keeps afterwards. It takes its name only when all of it came, as long and with the sum it had here, and is
    on the disk before an older one goes (a review, 25 Dec 2026)."""
    d, n = REMOTE_DIR, shlex.quote(name)
    # (the one just stored is never pruned, whatever time the others have; one name a line. One at a time from its name to the
    # end of the pruning: two controllers at once, with keep 1, each took the other's away and none was left)
    script = ("set -e; d=%s; install -d -m 0700 \"$d\"; find \"$d\" -maxdepth 1 -name '.incoming.??????' -mtime +0 -exec rm -f {} + 2>/dev/null || true; "
              "t=$(mktemp \"$d\"/.incoming.XXXXXX); cat > \"$t\"; "
              "if [ \"$(wc -c < \"$t\")\" -ne %d ] || [ \"$(sha256sum < \"$t\" | cut -c1-64)\" != %s ]; then "
              "rm -f \"$t\"; echo 'the network backup came cut short or changed: nothing was replaced' >&2; exit 1; fi; "
              "chmod 0600 \"$t\"; sync \"$t\"; %s mv -f \"$t\" \"$d\"/%s; sync -f \"$d\"; "
              "{ %s || true; } | grep -vxF -- \"$d\"/%s | tail -n +%d | while IFS= read -r f; do rm -f -- \"$f\"; done; "
              "ls -1t \"$d\"" % (d, len(data), hashlib.sha256(data).hexdigest(), _ONE_AT_A_TIME, n, _LIST % ('"$d"', '"$d"'), n,
                                 max(int(keep), 1)))
    return _ssh(target, script, data, runner).decode(errors="replace").splitlines()


def list_remote(target, runner=subprocess.run):
    out = _ssh(target, "%s || true" % (_LIST % (REMOTE_DIR, REMOTE_DIR)), None, runner)
    return [os.path.basename(x) for x in out.decode(errors="replace").split()]


def fetch_remote(target, name=None, runner=subprocess.run):
    """(name, data) of one archive — the newest when no name is given."""
    if not name:
        names = list_remote(target, runner)
        if not names:
            raise KiwiError("%s keeps no network backups in %s" % (target, REMOTE_DIR))
        name = names[0]
    if not is_name(name):
        raise KiwiError("not a network backup name: %r" % name)
    return name, _ssh(target, "cat %s/%s" % (REMOTE_DIR, shlex.quote(name)), None, runner)


# ---- the network backups for an offsite copy --------------------------------------

def offsite_name(when=None):
    """A network backup's name at the offsite host: the time it was made, nothing else."""
    return time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(when)) + ".age"


def offsite_hosts(fleet, set_up=None):
    """The machines whose backup server keeps an offsite copy (backup-server.offsite_url), of those that are set up."""
    return [h for h in fleet.hosts.values() if "backup-server" in (h.modules or []) and not h.standby_of
            and str((h.module_settings.get("backup-server") or {}).get("offsite_url") or "")
            and (set_up is None or h.name in set_up)]


def for_offsite(fleet, data):
    """A network backup (create_copy) as its offsite host gets it: whole, encrypted once more for the secret store's keys:
    those it holds itself (its secrets.recipients), so the keys that open its store open it, also after a new recovery key
    since it was made. Needs the public keys only."""
    listed = read_copy(data)[1].get(storemod.RECIPIENTS)
    if not listed:
        raise KiwiError("this network backup names no keys to encrypt it for: it has no secret store")
    tmp = tempfile.mkdtemp(prefix="kiwi-offsite-", dir=os.environ.get("XDG_RUNTIME_DIR") or "/dev/shm")
    try:
        keys = os.path.join(tmp, "recipients")
        util.write_bytes(keys, listed, 0o600)
        return storemod.encrypt_bytes(keys, data, " the network backup for the offsite copy")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def store_offsite(data, target, name, keep=OFFSITE_KEEP, runner=subprocess.run):
    """Into OFFSITE_DIR on a backup server (root, 0700); the newest `keep` stay. Returns what it keeps."""
    if not OFFSITE_NAME.fullmatch(name):
        raise KiwiError("not a name of a network backup for an offsite copy: %r" % name)
    d = OFFSITE_DIR
    # as store_remote: its name only when all of it came, on the disk before an older one goes, one at a time, and the one just
    # stored stays whatever names the others have (a controller's clock behind made it the oldest)
    script = ("set -e; d=%s; install -d -m 0700 %s \"$d\"; find \"$d\" -maxdepth 1 -name '.incoming.??????' -mtime +0 -exec rm -f {} + 2>/dev/null || true; "
              "t=$(mktemp \"$d\"/.incoming.XXXXXX); cat > \"$t\"; "
              "if [ \"$(wc -c < \"$t\")\" -ne %d ] || [ \"$(sha256sum < \"$t\" | cut -c1-64)\" != %s ]; then "
              "rm -f \"$t\"; echo 'the network backup came cut short or changed: nothing was replaced' >&2; exit 1; fi; "
              "chmod 0600 \"$t\"; sync \"$t\"; %s mv -f \"$t\" \"$d\"/%s; sync -f \"$d\"; "
              "ls -1 \"$d\" | grep -E '^[0-9]{8}T[0-9]{6}Z[.]age$' | grep -vxF %s | sort -r | tail -n +%d | sed \"s|^|$d/|\" | xargs -r rm -f; "
              "ls -1 \"$d\"" % (d, REMOTE_DIR, len(data), hashlib.sha256(data).hexdigest(), _ONE_AT_A_TIME, name, name, int(keep)))
    return _ssh(target, script, data, runner).decode(errors="replace").split()


def from_offsite(data, identity):
    """The network backup inside one from an offsite host, opened with the recovery key (or a controller's key). What it
    holds is checked as any network backup is (read_copy, its signature in open_copy)."""
    tmp = tempfile.mkdtemp(prefix="kiwi-offsite-", dir=os.environ.get("XDG_RUNTIME_DIR") or "/dev/shm")
    try:
        staged = os.path.join(tmp, "one.age")
        util.write_bytes(staged, data, 0o600)
        try:
            inner = storemod.decrypt_file(identity, staged)
        except storemod.AgeTooOld:
            raise
        except KiwiError:
            raise util.NamedError("copy-key-wrong", "that key does not open the network backup at the offsite host")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    if kind(inner) != "store":
        raise util.NamedError("copy", "what the offsite host holds is no network backup")
    return inner


# ---- the network backup on a machine's boot partition (backlog 365, piece 3) --------------------
#
# The network backups in REMOTE_DIR lie on the machine's encrypted disk: to open that disk one needs what is in them. So each
# machine that gets a network backup keeps the newest one on its boot partition too, which is not encrypted: the same file as
# its offsite host gets (for_offsite: whole, encrypted once more for the store's keys, the emergency key among them), named by
# its time only. The stick of docs/design/emergency-recovery.md looks there ("What the stick does", step 2; boot_newest).
# Nothing here may stop a machine from booting or updating: only where /boot is a partition of its own, only one copy, only
# while the system keeps room for its next kernel, and a read-only /boot stays read-only for everybody else.
# The room: apt (Debian, Armbian) writes a new kernel and initramfs beside the old ones, so BOOT_ROOM and the biggest file
# there stay free. ostree (CoreOS, uCore) drops its rollback's boot files to make room for a new deployment, and its /boot is
# that full by design: 34 MB of 350 free with two deployments (Fedora CoreOS 45, the drill, 26 Dec 2026), so BOOT_ROOM_OSTREE.
# The room is counted for what stays: a new copy is written before the old one goes (there is always one), and for that
# moment it may take the old one's size of the room. The room is looked at before the write: once a new one is whole there, it
# stays, the only one left, also when the system took room meanwhile; the next run gives the room back (full).

BOOT = "/boot"
BOOT_FOLDER = "kiwi-network-backup"     # on the boot partition, at its top
BOOT_MOST = 4 << 20                     # bytes of one copy there (a real network backup is tens to hundreds of KB)
BOOT_ROOM = 64 << 20                    # free after it at least, beside the biggest file there
BOOT_ROOM_OSTREE = 16 << 20             # ... on a boot partition of ostree's
BOOT_OSTREE_MARK = "/run/ostree-booted"  # (the system runs on ostree: an ostree/ folder left on /boot is not enough)
BOOT_WORK = "/run"                      # (tmpfs, root's: where it waits until it is checked, and the lock)
BOOT_TIMEOUT = 120
BOOT_PUT_TIMEOUT = 50                   # for the write itself, on the machine (after up to 60 s for the lock)
BOOT_FS = ("ext2", "ext3", "ext4", "xfs", "vfat")
AGE_HEAD = b"age-encryption.org/v1"

# Run as `sh PUT BOOT FILE` with the boot partition writable, the lock held. Says one word: kept NAME, full [NAME],
# failed. Of ours there it keeps the newest whole one (an age file of at most BOOT_MOST, not dated after tomorrow); the others
# go once a new one is whole there, read back and compared, never before. Only those: plain files by their names
# (YYYYMMDDTHHMMSSZ.age, .incoming.XXXXXX, as wipe.BOOT_COPY deletes them), each found by the shell's own pattern and removed
# right there (never a list of names: a name can hold a newline); never a folder, a link or what else is there. The folder is
# not written when it is a link or a mount point (mountpoint answers 32 for "not one"; anything else is not known), checked
# again right before the write; the new one is moved into place with mv -n (renameat2 RENAME_NOREPLACE), so it replaces
# nothing: a link, a folder, or on vfat a name that differs only in case stays, and the copy is not written. Sizes are counted
# in the file system's blocks. A new one that does not read back the same goes again (the machine can check a copy's head only:
# left there it would be the newest whole one for the next run, and the good one before it would go). One that comes late does
# not replace a newer one. Not covered: root's own processes changing the
# folder between a check and the write (it is root's, 0700, on root's /boot). Full is said only when none of ours is left.
_BOOT_PUT = r"""set -u
b=$1; src=$2; f=$b/@FOLDER@; n=@NAME@; size=@SIZE@; room=@ROOM@
fail() { echo failed; exit 0; }
free() { k=$(df -P -k "$b" | awk 'NR == 2 { print $4 }') && [ "$k" -ge 0 ] 2>/dev/null && echo $(( k * 1024 )); }
plain() { [ -f "$1" ] && [ ! -L "$1" ]; }
safe() { [ ! -L "$f" ] && { [ ! -e "$f" ] || { [ -d "$f" ] && { mountpoint -q "$f"; [ $? = 32 ]; }; }; }; }
whole() { plain "$1" && k=$(wc -c < "$1") && [ "$k" -gt 0 ] && [ "$k" -le @MOST@ ] && [ "$(head -c 21 "$1")" = age-encryption.org/v1 ]; }
blocks() { echo $(( ($1 + bs - 1) / bs * bs )); }
newest() { have=; old=0; for p in "$f"/[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]T[0-9][0-9][0-9][0-9][0-9][0-9]Z.age; do
    x=${p##*/}; ! expr "$x" \> "$lim" > /dev/null && whole "$p" && { have=$x; old=$k; }; done; }
drop() { r=0; for p in "$f"/[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]T[0-9][0-9][0-9][0-9][0-9][0-9]Z.age "$f"/.incoming.??????; do
    [ "$p" != "$f/${1:-/}" ] && plain "$p" || continue; rm -f -- "$p" || r=1; done; return $r; }
full() { drop; r=$?; rmdir "$f" 2>/dev/null; sync -f "$b" || r=1; [ $r = 0 ] && { echo full; exit 0; }
    newest; [ -n "$have" ] && { echo "full $have"; exit 0; }; fail; }
safe || fail
bs=$(stat -f -c %S "$b" 2>/dev/null); [ "$bs" -gt 0 ] 2>/dev/null || bs=65536
if [ -e @MARK@ ] && [ -d "$b/ostree" ]; then room=@OSTREE@
else s=$(find "$b" -xdev -type f ! -path "$f/*" -printf '%s\n') || fail
    big=$(printf '%s\n' 0 $s | sort -n | tail -n 1); room=$(( room + big )); fi
lim=$(date -u -d tomorrow +%Y%m%dT%H%M%SZ) || fail
have=; old=0
[ ! -d "$f" ] || newest
fr=$(free) || fail
if [ -n "$have" ] && ! expr "$n" \> "$have" > /dev/null; then [ "$fr" -ge "$room" ] || full; drop "$have"; echo "kept $have"; exit 0; fi
if [ $(( fr + $(blocks "$old") - $(blocks "$size") )) -lt "$room" ]; then
    [ -n "$have" ] && [ "$fr" -ge "$room" ] && { drop "$have"; echo "full $have"; exit 0; }; full; fi
install -d -m 0700 "$f" 2>/dev/null || fail
safe && [ -d "$f" ] || fail
t=$(mktemp "$f/.incoming.XXXXXX") || fail
if cat "$src" > "$t" && sync "$t" && [ "$(sha256sum < "$t" | cut -c1-64)" = @SUM@ ]; then mv -n -T "$t" "$f/$n" 2>/dev/null; fi
if [ -e "$t" ] || [ -L "$t" ]; then rm -f -- "$t"; fail; fi
sync -f "$f" && plain "$f/$n" && [ "$(sha256sum < "$f/$n" | cut -c1-64)" = @SUM@ ] || { plain "$f/$n" && rm -f -- "$f/$n"; fail; }
drop "$n"; sync -f "$f"
echo "kept $n"
"""

# The whole of it, as root on the machine; the copy on stdin. Says one word: kept NAME, none, unseen, full [NAME], read-only,
# busy, changed, failed; "writable" after it when a lifted read-only flag could not be put back. Always exit 0: a word is the
# answer, a failed ssh is the only error. The copy is read in before the lock is taken (its holder waits for nobody's network);
# a work folder in /run that a killed run left is removed by the next, ten minutes on. No mount at /boot is "unseen" (one that is
# not mounted now can hold one), a mount there that is no partition of its own "none". The mount on top at /boot counts
# (findmnt lists the bottom one first); a whole partition only (FSROOT /, not a folder bound there). Read-only: its own mount's
# flag (VFS-OPTIONS) is what a private namespace lifts, for that mount alone (a bind remount, as wipe.BOOT_COPY's deletion does
# it): the file system and every other mount stay as they are. Both read-only (mounted `ro`, as fstab's ro does it on Debian and
# Armbian): the file system's own flag is lifted in the namespace for the write (a plain remount, as before; for that moment the
# file system is writable through every mount of it without a read-only flag of its own, /boot keeps its own), and put back on
# every way out: the write's end, a copy that does not fit, a failure, a signal. The write runs in the background and the shell
# waits for it, so that a signal is taken at once: the trap ends the write (timeout passes it on to the write's process group)
# and puts the flag back. Before the lift a mark in /run names the file system (MAJ:MIN); a run killed outright (SIGKILL) leaves
# it, and the next run puts the flag back first, under the lock. Put back only what this lifted: the mount at /boot is still
# that file system, read-only for its mount (nobody made it writable meanwhile) and writable in itself; else the mark goes and
# nothing is remounted. A mark that names nothing is dropped. Not covered: a mount of it made meanwhile elsewhere (findmnt is
# asked right before the remount). Read-only beneath a writable mount (the file system after an error), or mounted once more
# without that flag of its own, is not written.
_BOOT_SCRIPT = r"""set -u
b=@BOOT@; lifted=@WORK@/kiwi-boot-copy-lifted; pid=; tried=
command -v findmnt > /dev/null && command -v flock > /dev/null && command -v mountpoint > /dev/null || { cat > /dev/null; echo failed; exit 0; }
back() {
    [ -e "$lifted" ] || [ -L "$lifted" ] || return 0
    d=$(head -c 32 "$lifted" 2>/dev/null) || d=
    case "$d" in *[!0-9:]*|'') rm -f "$lifted"; return 0 ;; esac
    for _t in 1 2 3 4 5; do
        set -f; set -- $(findmnt -n -r -o MAJ:MIN,VFS-OPTIONS,FS-OPTIONS --mountpoint "$b" 2>/dev/null | tail -n 1); set +f
        if [ "${1:-}" != "$d" ]; then rm -f "$lifted"; return 0; fi
        case ",${2:-},${3:-}," in *,ro,*,rw,*) ;; *) rm -f "$lifted"; return 0 ;; esac
        mount -o remount,ro "$b" 2>/dev/null && { rm -f "$lifted"; return 0; }
        sleep 1
    done
    return 1
}
stop() { trap '' HUP INT TERM PIPE; [ -z "$pid" ] || { kill -TERM "$pid" 2>/dev/null; wait "$pid" 2>/dev/null; }; exit 1; }
w=$(mktemp -d @WORK@/kiwi-boot-copy.XXXXXX) || { cat > /dev/null; echo failed; exit 0; }
trap 'trap "" PIPE; [ -n "$tried" ] || back || echo writable; rm -rf "$w"' EXIT
trap stop HUP INT TERM PIPE
timeout 30 cat > "$w/in" || { echo failed; exit 0; }
exec 9> @WORK@/kiwi-boot-copy.lock
flock -w 60 9 || { echo busy; exit 0; }
back || { tried=1; echo failed; echo writable; exit 0; }
find @WORK@ -maxdepth 1 -name 'kiwi-boot-copy.??????' -type d -mmin +10 -exec rm -rf {} + 2>/dev/null
[ @SIZE@ -gt 0 ] || { echo too-large; exit 0; }
if [ "$(wc -c < "$w/in")" -ne @SIZE@ ] || [ "$(sha256sum < "$w/in" | cut -c1-64)" != @SUM@ ]; then echo changed; exit 0; fi
set -f; set -- $(findmnt -n -r -o FSTYPE,VFS-OPTIONS,FS-OPTIONS,FSROOT,MAJ:MIN --mountpoint "$b" | tail -n 1); set +f
[ -n "${1:-}" ] || { echo unseen; exit 0; }
case "$1" in @FS@) ;; *) echo none; exit 0 ;; esac
[ "${4:-}" = / ] || { echo none; exit 0; }
cat > "$w/put.sh" <<'KIWI_EOF' || { echo failed; exit 0; }
@PUT@KIWI_EOF
case ",${2:-}," in
    *,ro,*) findmnt -n -r -o MAJ:MIN,VFS-OPTIONS | awk -v d="${5:-}" '$1 == d && ("," $2 ",") !~ /,ro,/ { x = 1 } END { exit x }' \
                || { echo read-only; exit 0; }
            case ",${3:-}," in
                *,ro,*) case "${5:-}" in *[!0-9:]*|'') echo failed; exit 0 ;; esac
                        printf '%s\n' "$5" > "$lifted.new" && mv -f "$lifted.new" "$lifted" || { rm -f "$lifted.new"; echo failed; exit 0; }
                        lift="remount,rw" ;;
                *) lift="remount,bind,rw" ;;
            esac
            timeout -k 5 @PUTTIME@ unshare -m --propagation private sh -c 'mount -o "$4" "$1" 2>/dev/null || { echo read-only; exit 0; }; sh "$2" "$1" "$3"' \
                _ "$b" "$w/put.sh" "$w/in" "$lift" &
            pid=$!; wait "$pid" || echo failed; pid=
            tried=1; back || echo writable ;;
    *) case ",${3:-}," in *,ro,*) echo read-only; exit 0 ;; esac
       timeout -k 5 @PUTTIME@ sh "$w/put.sh" "$b" "$w/in" &
       pid=$!; wait "$pid" || echo failed; pid= ;;
esac
"""


def boot_script(data, name):
    """The shell script that puts `data` (for_offsite) on the boot partition as `name`."""
    if not OFFSITE_NAME.fullmatch(name):
        raise KiwiError("not a name of a network backup for a boot partition: %r" % name)
    put = (_BOOT_PUT.replace("@FOLDER@", BOOT_FOLDER).replace("@NAME@", name).replace("@SIZE@", str(len(data)))
           .replace("@SUM@", hashlib.sha256(data).hexdigest())
           .replace("@ROOM@", str(int(BOOT_ROOM))).replace("@OSTREE@", str(int(BOOT_ROOM_OSTREE)))
           .replace("@MARK@", shlex.quote(BOOT_OSTREE_MARK)).replace("@MOST@", str(int(BOOT_MOST))))
    return (_BOOT_SCRIPT.replace("@PUT@", put).replace("@BOOT@", shlex.quote(BOOT)).replace("@WORK@", shlex.quote(BOOT_WORK))
            .replace("@SIZE@", str(len(data))).replace("@SUM@", hashlib.sha256(data).hexdigest()).replace("@FS@", "|".join(BOOT_FS))
            .replace("@PUTTIME@", str(int(BOOT_PUT_TIMEOUT))))


def store_boot(data, target, name, runner=subprocess.run):
    """The network backup for the boot partition (for_offsite) onto the machine's: (word, name). The word: kept, none (no boot
    partition of its own), unseen (nothing mounted at /boot: what it held before is not known), full (too little room for the
    system's updates: none is kept, or the one there that is named), read-only, busy, changed, failed, too-large; writable: the
    read-only flag it lifted could not be put back (name: the one it holds now, where that is known). A KiwiError only when the
    machine did not answer. One too large to send is not sent, and the machine is asked all the same: a flag that a killed run
    left lifted is put back."""
    big = len(data) > BOOT_MOST
    try:
        out = remote.run(target, boot_script(b"" if big else data, name), b"" if big else data, runner,
                         timeout=BOOT_TIMEOUT).decode(errors="replace").split()
    except KiwiError:
        if big:
            return "too-large", ""
        raise
    writable = out[-1:] == ["writable"]
    out = out[:-1] if writable else out
    if out[-2:-1] in (["kept"], ["full"]) and OFFSITE_NAME.fullmatch(out[-1]):
        word, kept = out[-2], out[-1]       # (full NAME: a newer one did not fit, the one there stays)
    else:
        word = out[-1] if out else "failed"
        word, kept = (word if word in ("none", "unseen", "full", "read-only", "busy", "changed", "too-large") else "failed"), ""
    if big and word != "failed":
        word = "too-large"
    return ("writable", kept) if writable else (word, kept)


def boot_newest(mounted):
    """The newest network backup on a boot partition mounted at `mounted`: its path, or None. For the stick, which opens it
    as one from an offsite host (from_offsite)."""
    d = os.path.join(mounted, BOOT_FOLDER)
    try:
        if not stat.S_ISDIR(os.lstat(d).st_mode):
            return None
        names = sorted((n for n in os.listdir(d) if OFFSITE_NAME.fullmatch(n)), reverse=True)
    except OSError:
        return None
    for n in names:                         # (a file only, never through a link, never waiting on one; an age file)
        p = os.path.join(d, n)
        try:
            fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except OSError:
            continue
        try:
            st = os.fstat(fd)
            if stat.S_ISREG(st.st_mode) and 0 < st.st_size <= BOOT_MOST and os.read(fd, len(AGE_HEAD)) == AGE_HEAD:
                return p
        except OSError:
            pass
        finally:
            os.close(fd)
    return None


# ---- old snapshots of the machines' data (the backup and backup-server modules) ----------

KEEP = {"daily": 7, "weekly": 4, "monthly": 6, "yearly": 0}   # (yearly: GoBD, keep_yearly)


PERIODS = (("daily", lambda t: t.date()), ("weekly", lambda t: t.isocalendar()[:2]), ("monthly", lambda t: (t.year, t.month)),
           ("yearly", lambda t: t.year))


def taken(snapshot):
    """When a snapshot was taken: restic's time (nanoseconds, its offset) as a datetime."""
    return datetime.datetime.fromisoformat(re.sub(r"(\.\d{6})\d+", r"\1", str(snapshot["time"])).replace("Z", "+00:00"))


def kept_by_rules(snapshots, keep):
    """The ids restic's rules keep of one list of snapshots: `restic forget --keep-daily …` looks at one repository, and
    an app that moved has its history in two (tests/test_prune_moved.py holds this against restic itself). The newest of each
    of the last days, weeks, months and years; the oldest of all while a rule still has room."""
    left, last, out = {k: int(keep.get(k) or 0) for k, _p in PERIODS}, {}, set()
    row = sorted(snapshots, key=taken, reverse=True)
    for i, s in enumerate(row):
        for k, period in PERIODS:
            p = period(taken(s))
            if left[k] and (p != last.get(k) or i == len(row) - 1):
                last[k] = p
                left[k] -= 1
                out.add(s["id"])
    return out


def outlived(groups, moved, keep, now=None):
    """The snapshots in the repository of a machine an app left that go now, as they would had it stayed: [id]. `groups`: what
    restic keeps there by itself ([{tags, keep: [snapshots]}], forget's answer); alone they would stay for good, their days
    are the last ones with a backup. `moved`: [{part, begin, end, later}]: the time the app was there, and its snapshots since,
    from the machines it moved to. Only its own from that time go. One dated ahead of the clock counts for nothing."""
    now = time.time() if now is None else now
    gone = []
    for g in groups:
        tags = sorted(g.get("tags") or [])
        for m in moved:
            if m["part"] not in tags:
                continue
            mine = [s for s in g.get("keep") or [] if m["begin"] < taken(s).timestamp() <= m["end"]]
            later = [s for s in m["later"] if sorted(s.get("tags") or []) == tags and m["end"] < taken(s).timestamp() <= now + 3600]
            keeps = kept_by_rules(mine + later, keep) if later else {s["id"] for s in mine}
            gone += [s["id"] for s in mine if s["id"] not in keeps]
    return sorted(set(gone))


def _restic(runtime, repo, image):
    return "%s run --rm -i --network none --security-opt label=disable -v %s:/repo %s -r /repo --no-cache --retry-lock 5m" % (
        shlex.quote(runtime), shlex.quote(repo), shlex.quote(image))


def _answer(lines, tgt, repo):
    """The JSON list in what restic wrote."""
    try:
        return json.loads(next((ln for ln in reversed(lines) if ln.startswith("[")), "[]"))
    except ValueError:
        raise KiwiError("%s: restic's answer about %s could not be read" % (tgt, repo))


def snapshots_in(tgt, runtime, repo, image, password, host, part, runner=subprocess.run):
    """The snapshots of one app of one machine in its repository on a backup server: [{id, time, tags}]."""
    script = "[ -d %s ] || { echo '[]'; exit 0; }\n%s --no-lock snapshots --json --host %s" % (
        shlex.quote(repo), _restic(runtime, repo, image), shlex.quote(host))
    out = remote.run(tgt, script, (password + "\n").encode(), runner=runner).decode(errors="replace")
    return [s for s in _answer(out.splitlines(), tgt, repo) if part in (s.get("tags") or [])]


BUSY = "kiwi-offsite-busy"


def prune_repository(tgt, runtime, repo, image, password, keep=None, dry_run=False, moved=(), fewer="", lock="", runner=subprocess.run):
    """Forget what the rules no longer keep in one machine's repository and free the space.

    A machine can only add to its repository, so this happens on the backup node, on the
    files themselves, from the operator's machine: the node does not hold the password. It
    comes in on stdin and lives in the container for as long as this takes.
    `moved`: the apps that left this machine (outlived); `fewer`: the shell line that tells the offsite copy that this
    repository shrinks on purpose. `lock`: the backup server's offsite.lock, which its offsite copy holds while it runs:
    what deletes waits for it ten minutes, then leaves its turn out (NamedError offsite-busy, no failure: the next try
    prunes). A prune during the copy kept that repository's new backups off the offsite host for a night, and the night's
    run failed (backlog 472)."""
    keep = keep or KEEP
    restic = _restic(runtime, repo, image)
    held = ("exec 8>>%s && flock -w 600 8 || { echo '%s: the offsite copy of this store runs' >&2; exit 75; }\n" % (shlex.quote(lock), BUSY)
            if lock and not dry_run else "")

    def run(script):
        try:
            return remote.run(tgt, held + script, data, runner=runner)
        except KiwiError as e:
            if BUSY in str(e):
                raise util.NamedError("offsite-busy", "the offsite copy of this store runs: pruned at the next try") from None
            raise
    rules = " ".join("--keep-%s %d" % (k, n) for k, n in keep.items())
    script = "[ -d %s ] || { echo '[]'; exit 0; }\n%s forget --json --group-by host,tags %s%s" % (
        shlex.quote(repo), restic, rules, " --dry-run" if dry_run else "")
    data = (password + "\n").encode()
    if not dry_run:
        # A restic killed half way, a power cut say, leaves its lock and this would wait on it
        # for nothing. Only those go: a lock in use is refreshed and is never old enough.
        remote.run(tgt, "[ -d %s ] || exit 0\n%s unlock" % (shlex.quote(repo), restic), data, runner=runner)
    groups = _answer(run(script).decode(errors="replace").splitlines(), tgt, repo)
    old = outlived(groups, moved, keep) if moved else []
    if old and not dry_run:
        if not all(re.fullmatch(r"[0-9a-f]{64}", i) for i in old):
            raise KiwiError("%s: restic's answer about %s could not be read" % (tgt, repo))
        # (the offsite copy hears of it once the forget went through: said before, a forget that failed left a word that a
        # later loss of that repository was on purpose)
        run("%s forget %s%s" % (restic, " ".join(old), " && {\n%s\n}" % fewer if fewer else ""))
    result = {"kept": sum(len(g.get("keep") or []) for g in groups) - len(old),
              "removed": sum(len(g.get("remove") or []) for g in groups) + len(old), "freed": ""}
    if moved:
        result["moved"] = len(old)
    if not dry_run:         # (also when nothing was forgotten now: a prune that failed or waited after a forget had nothing left to call it)
        out = run("[ -d %s ] || exit 0\n%s prune" % (shlex.quote(repo), restic)).decode(errors="replace")
        result["freed"] = " ".join(ln.split(":", 1)[1].strip() for ln in out.splitlines() if ln.startswith("total prune:"))
    return result


# ---- pruning on a timer --------------------------------------------------------------------
#
# Only this computer holds the keys that may delete, so the timer lives here, as a systemd user
# unit per fleet. The PC may be off or the store locked: Persistent= runs a missed prune at the
# next login, and a failed one is in the journal and in the record `status` reads.

PRUNE_LATE = 21 * 86400
_EVERY = {"day": "daily", "week": "weekly"}


def _prune_unit(fleet_path):
    return "kiwi-prune-%s" % hashlib.sha256(fleet_path.encode()).hexdigest()[:10]


def _user_units():
    return util.user_units()


def _systemctl_user(*args):
    return subprocess.run(util.on_host(["systemctl", "--user"] + list(args)), capture_output=True, text=True)


def prune_timer(fleet_path, every, systemctl=_systemctl_user):
    """A timer on this computer that prunes the fleet's backup nodes every day or week, or none."""
    unit, d = _prune_unit(fleet_path), _user_units()
    if every == "off":
        systemctl("disable", "--now", unit + ".timer")
        for ext in (".service", ".timer"):
            if os.path.isfile(os.path.join(d, unit + ext)):
                os.remove(os.path.join(d, unit + ext))
        systemctl("daemon-reload")
        util.say("no timer prunes %s any more" % fleet_path)
        return
    os.makedirs(d, exist_ok=True)
    util.write_bytes(os.path.join(d, unit + ".service"), (     # (the Flatpak: flatpak run, util.self_command)
        "[Unit]\nDescription=Kiwi Network: old snapshots off the backup servers of %s\n\n"
        "[Service]\nType=oneshot\nExecStart=%s\n" % (util.unit_text(fleet_path),
                                                      util.unit_command(util.self_command() + ["prune", fleet_path]))).encode(), 0o644)
    util.write_bytes(os.path.join(d, unit + ".timer"), (
        "[Unit]\nDescription=Kiwi Network: prune the backup servers of %s every %s\n\n"
        "[Timer]\nOnCalendar=%s\nRandomizedDelaySec=1h\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n"
        % (util.unit_text(fleet_path), every, _EVERY[every])).encode(), 0o644)
    systemctl("daemon-reload")
    r = systemctl("enable", "--now", unit + ".timer")
    if r.returncode != 0:
        raise KiwiError("the timer did not start: %s" % (r.stderr.strip().splitlines() or ["systemctl failed"])[-1])
    util.say("%s.timer prunes %s every %s (a missed run comes at the next login); journalctl --user -u %s"
             % (unit, fleet_path, every, unit))


def timer_on(fleet_path):
    return os.path.isfile(os.path.join(_user_units(), _prune_unit(fleet_path) + ".timer"))


def _prune_record(fleet):
    return fleet.resolve_path("output/prune.json")


def read_prune(fleet):
    try:
        return json.loads(util.read_bytes(_prune_record(fleet)))
    except (OSError, ValueError):
        return {}


def last_prune(rec, host):
    """(when, [repositories that failed]) of this backup server's last prune, or (None, []): each server on its own, as
    the control node prunes the ones that are due (a record of one run only, as before, for the ones it named)."""
    one = (rec.get("each") or {}).get(host)
    if one:
        return one.get("time"), list(one.get("failed") or [])
    if host in (rec.get("nodes") or []):
        return rec.get("time"), list(rec.get("failed") or [])
    return None, []


def _record_prune(fleet, nodes, failed, now, failed_by):
    path, now = _prune_record(fleet), int(now if now is not None else time.time())
    old = read_prune(fleet)
    each = dict(old.get("each") or {})
    for n in old.get("nodes") or []:            # (a record from before: kept per server)
        if n not in each and old.get("time"):
            each[n] = {"time": old["time"], "failed": list(old.get("failed") or [])}
    for n in nodes:
        each[n] = {"time": now, "failed": list((failed_by or {}).get(n, failed if failed_by is None else []))}
    os.makedirs(os.path.dirname(path), exist_ok=True)
    util.write_bytes(path, json.dumps({"time": now, "nodes": nodes, "failed": list(failed), "each": each}).encode(), 0o600)


def record_prune(fleet, nodes, failed, now=None, failed_by=None):
    """The prune of `nodes` now; `failed_by`: {server: [repositories that failed]} (all of `failed` on each, unsaid). One at a
    time: the control node prunes its backup servers side by side, and one record was written over the other's."""
    with util.dir_lock(os.path.dirname(_prune_record(fleet))):
        _record_prune(fleet, nodes, failed, now, failed_by)


def prune_every(h):
    """How often the control node prunes this backup server: week (as it is unless said), day or off."""
    node = h.cfg.get(h.role) or {}
    return str((node.get("backup-server") or {}).get("prune_every") or "week")


def prune_note(fleet, host, now=None):
    """(level or None, text) about when this backup node was last pruned from here."""
    now = now if now is not None else time.time()
    when, failed = last_prune(read_prune(fleet), host)
    h = fleet.hosts.get(host)
    every = prune_every(h) if h else "week"
    if os.environ.get("KIWI_CONTROL_HOST"):         # the control node prunes it by itself (control.prune_tick)
        timer = "the control node prunes it every %s" % every if every in ("week", "day") else "pruning is off here (prune_every)"
    else:
        timer = "a weekly or daily timer prunes it" if timer_on(fleet.path) else \
            "no timer prunes it: %s" % util.do("Prune now on its page", "kiwi-server prune --every week")
    if not when:
        return ("warn", "never pruned from here; %s" % timer)
    days = (now - when) / 86400
    ago = "today" if days < 1 else util.count(days, "day") + " ago"
    if failed:
        return ("warn", "the last prune (%s) failed for %s; %s" % (ago, ", ".join(failed), timer))
    return ("warn" if days * 86400 > PRUNE_LATE else None, "pruned %s; %s" % (ago, timer))


def prune_words(fleet, host, now=None):
    """(line,) for a machine's page: when this backup server was last pruned."""
    now = now if now is not None else time.time()
    when, failed = last_prune(read_prune(fleet), host)
    if not when:
        return ("Never pruned from here",)
    days = (now - when) / 86400
    ago = "today" if days < 1 else util.count(days, "day") + " ago"
    return ("The last one failed, %s" % ago if failed else "Last pruned %s" % ago,)


# ---- a master's WireGuard identity ------------------------------------------------------
#
# Its data backup goes over the mesh, and the mesh is that identity: a new master could
# not fetch it. So the fleet keeps a copy with its other secrets, refreshed by apply and
# enroll, and a master that has none gets it back before its stack starts.

def carries_wireguard(host):
    return "vpn-server" in (host.modules or [])


def _wireguard_copy(host):
    return host.fleet.resolve_path("secrets/wg-easy/%s.json" % (getattr(host, "standby_of", None) or host.name))


def _wireguard_file(host):
    return "%s/km-vpn-server/wg0.json" % ((host.role_settings or {}).get("docker_dir") or "/home/user/docker")


def other_masters_keys(host):
    """The public keys of the other masters' VPN servers in use, from the network's copies. A state on this master that
    holds one is another master's (backlog 60, 18 Dec 2026: a standby master made a second master in use still had its
    first master's state, and its wg-easy would have gone on with the first master's keys and peers). [] for a standby."""
    fleet = getattr(host, "fleet", None)
    if getattr(host, "standby_of", None) or not hasattr(fleet, "masters"):
        return []
    out = []
    for m in fleet.masters():
        if m.name == host.name:
            continue
        try:
            key = json.loads(util.read_text(fleet.resolve_path("secrets/wg-easy/%s.json" % m.name)))["server"]["publicKey"]
        except (OSError, ValueError, KeyError, TypeError):
            continue
        if isinstance(key, str) and _WG_KEY.fullmatch(key):
            out.append(key)
    return out


def put_back_wireguard(host, tgt, runner=subprocess.run):
    """Only where the machine has none: what is there is newer than any copy. A master with plain WireGuard
    (wgplain) gets its wg0.conf with its pieces: nothing to put back. A state there that is another master's
    (other_masters_keys) goes first: the network's data keeps that master's copy, and this one gets its own back
    from its copy, or its wg-easy makes new keys at its next start."""
    from . import wgplain
    if wgplain.plain(host):
        return False
    path = _wireguard_copy(host)
    others = other_masters_keys(host)
    if not os.path.isfile(path) and not others:
        return False
    f = shlex.quote(_wireguard_file(host))
    foreign = "".join("grep -qF -- %s %s 2>/dev/null && { rm -f %s; echo foreign; }\n" % (shlex.quote(k), f, f) for k in others)
    # (a master back from plain WireGuard: its peers are the network's data, wg-easy's file there may be older)
    was_plain = shlex.quote(_wireguard_file(host)[:-len(".json")] + ".conf")
    script = ('grep -q "^# The VPN server of" %s 2>/dev/null || { [ -s %s ] && { echo present; exit 0; }; }\n'
              'mkdir -p "$(dirname %s)"\numask 077\ncat > %s.new && mv %s.new %s && echo restored'
              % (was_plain, f, f, f, f, f))     # (not written, a full disk: no word that it was, and the run fails)
    if getattr(host, "standby_of", None):       # a standby: the master's peers, whenever they changed
        script = ('mkdir -p "$(dirname %s)"\numask 077\ncat > %s.new || exit 1\ncmp -s %s.new %s && { rm -f %s.new; echo present; exit 0; }\n'
                  'mv %s.new %s || exit 1\nsystemctl try-restart km-vpn-server.service 2>/dev/null || docker restart km-vpn-server >/dev/null 2>&1 || true\n'
                  'echo restored' % (f, f, f, f, f, f, f))
    if os.path.isfile(path):
        with open(path, "rb") as stored:
            out = remote.run(tgt, foreign + script, stored.read(), runner=runner)
    else:
        out = remote.run(tgt, foreign + "true", runner=runner)
    if b"foreign" in out:
        util.say("%s: the VPN server keys of another master are off it: it %s" % (
            host.name, "has its own again" if b"restored" in out else "makes its own at its next start"))
    return b"restored" in out


def wireguard_state(host, tgt, runner=subprocess.run):
    """wg-easy's state file on this master, {server, clients}."""
    out = remote.run(tgt, "cat %s" % shlex.quote(_wireguard_file(host)), runner=runner)
    try:
        state = json.loads(out)
        if not isinstance(state["clients"], dict):
            raise TypeError
    except (ValueError, KeyError, TypeError):
        raise KiwiError("%s: its VPN server's state is not wg-easy's" % host.name)
    return state


_WG_KEY = re.compile(r"[A-Za-z0-9+/]{43}=")
# the running interface changed the way wg-easy 7 changes it itself after every change (its saveConfig): wg0.conf
# written, then `wg syncconf` from it in its container. A peer that stays keeps its session.
_WG_SYNC = "bash -c 'wg syncconf wg0 <(wg-quick strip wg0)'"


def _put_keys(host, tgt, state, changes, runner):
    """`changes` ({client id: (private, public)}) into wg-easy's state file and into the running interface, with no
    restart: in wg0.conf the client's PublicKey line, then wg syncconf. Only when that cannot be done is the VPN
    server started again (its peers are gone for a few seconds). "live" or "restarted"."""
    f = _wireguard_file(host)
    conf = f[:-len(".json")] + ".conf"
    lines, odd = [], False
    for cid, (private, public) in changes.items():
        c = state["clients"][cid]
        old = c.get("publicKey") or ""
        if c.get("enabled", True) is not False and old != public:      # a disabled client is in no wg0.conf
            if _WG_KEY.fullmatch(old) and _WG_KEY.fullmatch(public):
                lines.append((old, public))
            else:
                odd = True
        c["privateKey"], c["publicKey"] = private, public
        c["updatedAt"] = time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime())
    q, qc = shlex.quote(f), shlex.quote(conf)
    script = 'umask 077\ncat > %s.new\nchmod --reference=%s %s.new 2>/dev/null || chmod 600 %s.new\nmv %s.new %s\n' % (q, q, q, q, q, q)
    if odd:
        live = "false"
    elif not lines:
        live = "true"
    else:
        # keys are base64: no # and no quote in them; + and / are plain characters to sed's and grep's basic patterns
        line = "^[[:space:]]*PublicKey[[:space:]]*=[[:space:]]*%s[[:space:]]*$"
        found = " && ".join("[ \"$(grep -c '%s' %s)\" = 1 ]" % (line % old, qc) for old, _new in lines)
        edits = " ".join("-e 's#^\\([[:space:]]*PublicKey[[:space:]]*=[[:space:]]*\\)%s[[:space:]]*$#\\1%s#'" % (old, new)
                         for old, new in lines)
        live = ("{ [ -f %s ] && %s && sed %s %s > %s.new && { chmod --reference=%s %s.new 2>/dev/null || chmod 600 %s.new; } && "
                "mv %s.new %s && { { command -v docker >/dev/null 2>&1 && docker exec km-vpn-server %s; } || "
                "{ command -v podman >/dev/null 2>&1 && podman exec km-vpn-server %s; }; }; }"
                % (qc, found, edits, qc, qc, qc, qc, qc, qc, qc, _WG_SYNC, _WG_SYNC))
    script += ('if %s; then echo live; else\n'
               'systemctl try-restart km-vpn-server.service 2>/dev/null || docker restart km-vpn-server >/dev/null 2>&1 || true\n'
               'echo restarted; fi\necho given' % live)
    done = remote.run(tgt, script, (json.dumps(state, indent=2) + "\n").encode(), runner=runner)
    if b"given" not in done:
        raise KiwiError("%s: the WireGuard key was not written" % host.name)
    return "live" if b"live" in done else "restarted"


# a one-time place on a master's VPN that ends by itself (docs/design/phone-vpn.md, One QR code): the master's own
# timer, so that it ends also while the control node is locked or gone. First at once a key nobody holds in place of
# its key (wg-easy's state file and wg0.conf, then the running interface as wg-easy changes it, _WG_SYNC: no restart,
# no other peer notices); then the client is deleted through wg-easy's own API, so that what wg-easy holds in memory
# agrees, and the keys given since wg-easy started (a phone's own key, a second master's copy) are given again right
# after, as kiwi-server does around every change (keys_pending, give_back). The units and the script hold names and
# a public key, no secret; wg-easy's password stays in its container.
_END_SWAP = (r'const fs=require("fs");const [o,n]=process.argv.slice(1);const f="/etc/wireguard/wg0.json";'
             r'const s=JSON.parse(fs.readFileSync(f,"utf8"));let hit=0;for(const c of Object.values(s.clients||{})){'
             r'if(c.publicKey===o){c.publicKey=n;c.privateKey="";c.updatedAt=new Date().toISOString();hit=1}}'
             r'if(hit){fs.writeFileSync(f+".new",JSON.stringify(s,null,2)+"\n",{mode:0o600});fs.renameSync(f+".new",f)}'
             r'const w="/etc/wireguard/wg0.conf";if(fs.existsSync(w)){fs.writeFileSync(w,fs.readFileSync(w,"utf8").split(o).join(n))}')
_END_DROP = (r'const fs=require("fs"),http=require("http");const name=process.argv[1];const F="/etc/wireguard/wg0.json",'
             r'W="/etc/wireguard/wg0.conf";function call(m,p,b,c){return new Promise((ok,no)=>{const d=b?JSON.stringify(b):null;'
             r'const h={"Content-Type":"application/json"};if(c)h.Cookie=c;if(d)h["Content-Length"]=Buffer.byteLength(d);'
             r'const r=http.request({host:"127.0.0.1",port:51821,path:p,method:m,headers:h},s=>{let t="";s.on("data",x=>t+=x);'
             r's.on("end",()=>s.statusCode<300?ok({h:s.headers,t}):no(new Error(m+" "+p+": "+s.statusCode)))});r.on("error",no);'
             r'if(d)r.write(d);r.end()})}(async()=>{const l=await call("POST","/api/session",{password:process.env.PASSWORD});'
             r'const c=(l.h["set-cookie"]||[]).map(x=>x.split(";")[0]).join("; ");'
             r'const mem=JSON.parse((await call("GET","/api/wireguard/client",null,c)).t)||[];'
             r'const file=(JSON.parse(fs.readFileSync(F,"utf8")).clients)||{};const me=mem.filter(x=>x.name===name);'
             r'if(!me.length){console.log("gone");return}const held={};for(const x of mem){const f=file[x.id];'
             r'if(x.name!==name&&f&&f.publicKey&&f.publicKey!==x.publicKey)held[x.id]=[f.privateKey||"",f.publicKey,x.publicKey]}'
             r'for(const x of me)await call("DELETE","/api/wireguard/client/"+x.id,null,c);if(Object.keys(held).length){'
             r'const s=JSON.parse(fs.readFileSync(F,"utf8"));let w=fs.existsSync(W)?fs.readFileSync(W,"utf8"):"";'
             r'for(const [id,[pr,pu,old]] of Object.entries(held)){if(s.clients[id]){s.clients[id].privateKey=pr;'
             r's.clients[id].publicKey=pu}w=w.split(old).join(pu)}fs.writeFileSync(F+".new",JSON.stringify(s,null,2)+"\n",'
             r'{mode:0o600});fs.renameSync(F+".new",F);if(w)fs.writeFileSync(W,w)}console.log("removed")})()'
             r'.catch(e=>{console.error(String(e&&e.message||e));process.exit(1)})')


def end_unit(client):
    """The name of the master's timer that ends a one-time place: kiwi-join-end-CLIENT."""
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", client or ""):
        raise KiwiError("%r is no device name" % client)
    return "kiwi-join-end-%s" % client


def end_key_at(host, tgt, client, public, until, runner=subprocess.run, now=False):
    """The client `client` of this machine's wg-easy (a master, or a standby that carries its peers) ends by itself at
    `until` (seconds since 1970, UTC): a systemd timer there (Persistent: a machine that was off then does it when it
    starts) runs a service that waits for the VPN server, puts a key nobody holds in place of `public` at once, then
    deletes the client through wg-easy's API (the keys given meanwhile given again), and takes its own units away. A
    failed try is tried again (two minutes later, for a day). Set again, its timer is re-armed with the new end.
    `now`: its end has passed: the service runs now. Plain WireGuard (wgplain): the peer is taken off the running
    interface and out of wg0.conf there; the control node takes it out of the network's data (sweep_phone_codes)."""
    from . import wgplain
    unit = end_unit(client)
    if not _WG_KEY.fullmatch(public or ""):
        raise KiwiError("%s: not a WireGuard public key" % client)
    when = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(int(until)))
    plain = wgplain.plain(host)
    conf = shlex.quote(wgplain._conf_on(host)) if plain else ""
    plain_script = None if not plain else ("#!/bin/sh\n# kiwi-server: the one-time place %s on this machine's VPN ends (docs/design/phone-vpn.md)\n"
                    "ex() { if command -v docker >/dev/null 2>&1 && docker inspect km-vpn-server >/dev/null 2>&1; then docker exec -i "
                    "km-vpn-server \"$@\"; else podman exec -i km-vpn-server \"$@\"; fi; }\n"
                    "n=0\nuntil ex true >/dev/null 2>&1; do n=$((n + 1)); [ \"$n\" -ge 60 ] && exit 1; sleep 10; done\n"
                    "k=%s\nf=%s\n%s"      # (the list of what is not loaded: wg0.conf may come back as it was until the control node knows)
                    "ex wg set wg0 peer \"$k\" remove || exit 1\n"
                    "[ -f \"$f\" ] && awk -v k=%s 'BEGIN{RS=\"\";ORS=\"\\n\\n\"} index($0, \"PublicKey = \" k \"\\n\") == 0' "
                    "\"$f\" > \"$f.new\" && mv \"$f.new\" \"$f\"\n"
                    "systemctl stop %s.timer 2>/dev/null\nsystemctl disable %s.timer 2>/dev/null\n"
                    "rm -f /etc/systemd/system/%s.timer /etc/systemd/system/%s.service /etc/kiwi/join-end/%s.sh\nsystemctl daemon-reload\n"
                    % (client, shlex.quote(public), conf, wgplain.NEVER_LOAD_SH, shlex.quote(public), unit, unit, unit, unit, client))
    script = plain_script if plain else ("#!/bin/sh\n# kiwi-server: the one-time place %s on this machine's VPN ends (docs/design/phone-vpn.md)\n"
              "ex() { if command -v docker >/dev/null 2>&1 && docker inspect km-vpn-server >/dev/null 2>&1; then docker exec -i "
              "km-vpn-server \"$@\"; else podman exec -i km-vpn-server \"$@\"; fi; }\n"
              "n=0\nuntil ex true >/dev/null 2>&1; do n=$((n + 1)); [ \"$n\" -ge 60 ] && exit 1; sleep 10; done\n"
              "new=$(ex sh -c 'wg genkey | wg pubkey') && [ -n \"$new\" ] || exit 1\n"
              "ex node -e %s %s \"$new\" || exit 1\n"
              "ex %s || systemctl try-restart km-vpn-server.service 2>/dev/null || docker restart km-vpn-server >/dev/null 2>&1 || true\n"
              "ex node -e %s %s || exit 1\n"
              "ex %s || true\n"
              "systemctl stop %s.timer 2>/dev/null\nsystemctl disable %s.timer 2>/dev/null\n"
              "rm -f /etc/systemd/system/%s.timer /etc/systemd/system/%s.service /etc/kiwi/join-end/%s.sh\nsystemctl daemon-reload\n"
              % (client, shlex.quote(_END_SWAP), shlex.quote(public), _WG_SYNC, shlex.quote(_END_DROP), shlex.quote(client),
                 _WG_SYNC, unit, unit, unit, unit, client))
    timer = ("[Unit]\nDescription=kiwi-server: the one-time VPN key %s ends\n[Timer]\nOnCalendar=%s\n"
             "Persistent=true\nAccuracySec=1s\n[Install]\nWantedBy=timers.target\n" % (client, when))
    service = ("[Unit]\nDescription=kiwi-server: the one-time VPN key %s ends\n"
               "Wants=km-vpn-server.service\nAfter=km-vpn-server.service docker.service network-online.target\n"
               "StartLimitIntervalSec=1d\nStartLimitBurst=40\n"
               "[Service]\nType=oneshot\nExecStart=/bin/sh /etc/kiwi/join-end/%s.sh\nRestart=on-failure\nRestartSec=120\n"
               % (client, client))
    install = ("mkdir -p /etc/kiwi/join-end\ncat > /etc/kiwi/join-end/%s.sh <<'KIWI_END'\n%sKIWI_END\n"
               "cat > /etc/systemd/system/%s.service <<'KIWI_END'\n%sKIWI_END\n"
               "cat > /etc/systemd/system/%s.timer <<'KIWI_END'\n%sKIWI_END\n"
               "systemctl daemon-reload && systemctl enable %s.timer >/dev/null 2>&1 && %s && echo ends"
               % (client, script, unit, service, unit, timer, unit,
                  "systemctl start --no-block %s.service" % unit if now else "systemctl restart %s.timer" % unit))
    if b"ends" not in remote.run(tgt, install, runner=runner):
        raise KiwiError("%s: the end of %s was not set there" % (host.name, client))


def drop_end(host, tgt, client, runner=subprocess.run):
    """The master's timer of a one-time place, taken away (the place went another way)."""
    unit = end_unit(client)
    remote.run(tgt, "systemctl disable --now %s.timer >/dev/null 2>&1; rm -f /etc/systemd/system/%s.timer "
                    "/etc/systemd/system/%s.service /etc/kiwi/join-end/%s.sh; systemctl daemon-reload; true"
               % (unit, unit, unit, client), runner=runner)


def give_key(host, tgt, client, private, public, runner=subprocess.run):
    """A client of this master's wg-easy gets a key wg-easy did not make: the one it has on the network's first
    master (docs/design/two-masters.md), or the public key a phone made (phone-vpn.md, `private` ""). wg-easy 7
    has no call for a client's key, so its state file is changed and the running interface the way wg-easy changes
    it (_put_keys): no other peer notices. wg-easy reads the file at its next start; until then a change through
    its API writes the old key back, and kiwi-server gives it again (keys_pending, give_back). "live", "restarted"
    (it could not be done live: the VPN server was started again), or False when it had it. Plain WireGuard
    (wgplain): a change of the network's data, onto the master at once."""
    from . import wgplain
    if wgplain.plain(host):
        peers = wgplain.Peers(host.fleet, host)
        if any(c.get("name") != client and c.get("publicKey") == public for c in peers.clients()):
            raise KiwiError("%s: something else on its VPN server has the WireGuard key of %s" % (host.name, client))
        if not peers.give_key(client, private, public):
            return False
        if tgt is None:             # (the caller brings the network's peers onto the master when it is through)
            return "kept"
        wgplain.push(host, tgt, runner)
        return "live"
    state = wireguard_state(host, tgt, runner)
    clients = state["clients"]
    mine = [(cid, c) for cid, c in clients.items() if c.get("name") == client]
    if not mine:
        raise KiwiError("%s: nothing called %s is on its VPN server" % (host.name, client))
    cid, c = mine[0]
    if c.get("privateKey") == private and c.get("publicKey") == public:
        return False
    if any(x is not c and x.get("publicKey") == public for x in clients.values()):
        raise KiwiError("%s: something else on its VPN server has the WireGuard key of %s" % (host.name, client))
    return _put_keys(host, tgt, state, {cid: (private, public)}, runner)


def keys_pending(host, tgt, listed, own=None, runner=subprocess.run):
    """The keys given on this master since its wg-easy last started, {client id: (private, public)}: in its state
    file, not in what wg-easy holds in memory (`listed`: its API's list of clients). A change through its API
    writes the file anew from memory, the old keys back in: these are given again right after (give_back).
    `own` ({client name: public key}): the keys phones made, as the fleet keeps them; one that is not in the file
    (written over on wg-easy's own page) is given again too. Plain WireGuard writes nothing over: none."""
    from . import wgplain
    if wgplain.plain(host):
        return {}
    state = wireguard_state(host, tgt, runner)
    held = {str(c.get("id")): c.get("publicKey") for c in listed or [] if c.get("id")}
    out = {cid: (c.get("privateKey") or "", c.get("publicKey")) for cid, c in state["clients"].items()
           if cid in held and c.get("publicKey") and held[cid] != c.get("publicKey")}
    for cid, c in state["clients"].items():
        if (own or {}).get(c.get("name")) and c.get("publicKey") != own[c["name"]]:
            out[cid] = ("", own[c["name"]])
    return out


def give_back(host, tgt, keys, runner=subprocess.run):
    """The keys of keys_pending again, after a change through wg-easy's API wrote them over: live, as give_key
    gives them. A client that is gone meanwhile is left out. "live", "restarted", or None when none was over."""
    if not keys:
        return None
    state = wireguard_state(host, tgt, runner)
    changes = {cid: k for cid, k in keys.items() if cid in state["clients"]
               and (state["clients"][cid].get("privateKey") or "", state["clients"][cid].get("publicKey")) != k}
    return _put_keys(host, tgt, state, changes, runner) if changes else None


def keep_wireguard(host, tgt, runner=subprocess.run):
    """The machine's state into the fleet's secrets, when there is one worth keeping. Never a
    standby's: the master's peers are the ones it carries. True when the copy changed; None when the master holds no state of
    wg-easy's that could be read."""
    from . import fleetstate, masters, wgplain
    if getattr(host, "standby_of", None) or wgplain.plain(host):     # (plain: the network's data is the state itself)
        return False
    f = shlex.quote(_wireguard_file(host))
    out = remote.run(tgt, "[ -s %s ] && cat %s || true" % (f, f), runner=runner)
    try:
        server = json.loads(out)["server"]
        if not server["privateKey"]:
            return None
    except (ValueError, KeyError, TypeError):
        return None                         # not started yet, or not wg-easy's: None, nothing was read (keep_identity)
    if server.get("publicKey") in other_masters_keys(host):     # never another master's keys as its own (backlog 60)
        util.warn("%s: its VPN server runs with the keys of another master: not kept as its own" % host.name)
        return False
    # Keep new clients too when a master answers again. Leave out only a removal still waiting
    # on this server, and only while nobody has given the key a place again.
    waiting = fleetstate.read(host.fleet.dir).get("removed_peers", {}).get(host.name, {})
    if waiting:
        peers = [{"key": k} for k, master in waiting.items() if master == server.get("publicKey")]
        try:
            unknown = masters.unknown_running(host.fleet, host.name, peers, (b"", out))
        except KiwiError as e:
            util.warn("%s: %s Keeping the whole VPN server copy." % (host.name, e))
        else:
            left = set()
            for peer in unknown:
                key = peer["key"]
                clean = wgplain.without_peer(b"", out, key)[1]
                if clean != out:
                    util.warn("%s: removing VPN peer %s is still to do." % (host.name, key[:8]))
                    left.add(key)
                    out = clean
            def finished(state):
                current = state.get("removed_peers", {}).get(host.name, {})
                for key in waiting.keys() - left:
                    if current.get(key) == waiting[key]:
                        del current[key]
            fleetstate.change(host.fleet.dir, finished)
    path = _wireguard_copy(host)
    if os.path.isfile(path) and util.read_bytes(path) == out:
        return False
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    util.write_bytes(path, out, 0o600)
    return True
