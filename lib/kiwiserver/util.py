"""Small helpers shared by every module: output, hashing, files."""
import base64
import contextlib
import datetime
import errno
import hashlib
import hmac
import os
import re
import secrets
import shlex
import stat
import subprocess
import sys
import time
import warnings


from kiwimodules.util import KiwiError, b64, deep_merge, read_bytes, read_text  # noqa: E402,F401


# The dot and these letters and digits are on the same keys on German and US keyboards.
# Leave out y/z, 0/o and 1/l/i. The agent also uses this expression in Bash.
PASSWORD_ALPHABET = "abcdefghjkmnpqrstuvwx23456789"
TYPED_PASSWORD = r"([%s]{5}\.){3}[%s]{5}" % (PASSWORD_ALPHABET, PASSWORD_ALPHABET)


def typed_password(number=None):
    """Four groups of five. A desktop supplies a number derived from its seed, so it gets the same password again."""
    letters = []
    for _ in range(20):
        if number is None:
            letters.append(secrets.choice(PASSWORD_ALPHABET))
        else:
            number, index = divmod(number, len(PASSWORD_ALPHABET))
            letters.append(PASSWORD_ALPHABET[index])
    return ".".join("".join(letters[i:i + 5]) for i in range(0, 20, 5))


# ---- names beside the sentences ---------------------------------------------------------------
# An error that a caller tells apart (the app, the control page, the control node) has a name beside
# its sentence: a short kebab-case word that stays when the sentence is reworded. Before, the callers
# searched the sentence, and a reworded message broke a feature without a word (the review of 1 Dec
# 2026). In a terminal nothing changes. With KIWI_NAMES=1 in its environment (the app sets it)
# kiwi-server also says the name on a line of its own on stderr: "kiwi-error: NAME" after the error,
# "kiwi-note: NAME" before a line a caller acts on (an outcome or a warning). KiwiError itself comes
# from kiwi-modules (vendored), so the name is on a subclass here. tests/test_names.py makes every
# name a caller decides by happen.
NAMES_ASKED = "KIWI_NAMES"
NAME_LINES = ("kiwi-error: ", "kiwi-note: ")


class NamedError(KiwiError):
    """A KiwiError with a name: `raise NamedError("store-locked", "the secret store is locked: …")`.
    It is a KiwiError like any other (printed as `error: …`, caught by `except KiwiError`).
    `page`: the same in the apps' words, where the message names a command to type (the owner, 7 Dec 2026: the control
    page, Kiwi and Kiwi Server give words, codes or buttons, never a command). Read in an app (from_an_app: the control
    node runs its commands so, Kiwi Server too) it is what the error says; `.cli` and `.page` keep both."""

    def __init__(self, name, message, page=None):
        self.cli, self.page = message, page or None
        super().__init__(page if page and from_an_app() else message)
        self.name = name


PARENT_SAVES = "KIWI_PARENT_SAVES"      # in the environment of a command the control page runs: the page saves what it changed


class Unsaved(NamedError):
    """A change on the control node that was refused before it began, or was not saved at its end (control.Gate). Its text names
    no file: the page says it to whoever asked."""


class LockBusy(Unsaved):
    """A lock another process holds was not free in the time its caller had for it (dir_lock)."""

    def __init__(self, message="another process holds the lock", short=False, path=""):
        super().__init__("lock-busy", message)
        self.short, self.path = short, path


class Busy(Exception):
    """Too many of the page's requests wait for the control node's lock already (control.Gate.WAITERS): this one is
    answered at once, 503, and not held. No KiwiError: a route's own `except KiwiError` does not take it for a refusal."""
    TEXT = "A job is running: try again in a moment."

    def __init__(self):
        super().__init__(self.TEXT)


NOT_INSTALLED = "not-installed"         # (a machine without its WireGuard config: its master has not issued it yet)


class Worded(NamedError):
    """A KiwiError said two ways, with or without a name: the command line's `message`, which names a command, and the
    apps' `page`, which says the same in words, or names the app's button (NamedError's page). tests/test_page_words.py
    finds every error that names a command: it is a Worded one, or the command line's alone with its reason there."""

    def __init__(self, message, page, name=None):
        super().__init__(name, message, page)


# the secret store, as the apps say it where the command line names `secrets open` or `secrets init` (Worded)
STORE_CLOSED = "the secret store is closed: open it first"
NO_STORE = "this network has no secret store yet"


def from_an_app():
    """True when what is said is read in an app (the control page, Kiwi, Kiwi Server), not a terminal: it names the
    app's buttons (Unlock disk), never a command to type (the owner, 7 Dec 2026: codes and buttons, not commands)."""
    return bool(os.environ.get("KIWI_CONTROL_HOST") or os.environ.get("KIWI_FROM_APP"))


def do(app, terminal):
    """What to do, in the apps' words (a button) or the terminal's (a command): see from_an_app."""
    return app if from_an_app() else terminal

def error_name(e):
    """The name of an error, or None (most have none)."""
    return getattr(e, "name", None) or None


def names_asked():
    return os.environ.get(NAMES_ASKED) == "1"


def tell(name, kind="note"):
    """The line with a name, for a caller that asked for names (KIWI_NAMES=1); nothing otherwise.
    On stderr, after what stdout has so far: a caller that reads both as one stream sees it in place."""
    if name and names_asked():
        sys.stdout.flush()
        print("kiwi-%s: %s" % (kind, name), file=sys.stderr, flush=True)


def error(e, prefix=""):
    """An error said on stderr as `error: …` (what a person reads), then its name when asked."""
    print("error: %s%s" % (prefix, e), file=sys.stderr)
    tell(error_name(e), "error")


class Said(str):
    """What a command printed, without the lines with names; the names are in `.names`."""
    names = ()


def said(text, names=()):
    """`text` without its name lines (`kiwi-error: NAME`, `kiwi-note: NAME`), as a Said whose
    `.names` are those names (after `names`, ones known already)."""
    keep, found = [], list(names)
    for line in (text or "").splitlines(keepends=True):
        if line.startswith(NAME_LINES):
            found.append(line.split(": ", 1)[1].strip())
        else:
            keep.append(line)
    out = Said("".join(keep))
    out.names = tuple(found)
    return out


def told(what, text, name, *phrases):
    """Did kiwi-server say `name` (one, or a tuple of them)? Yes when it gave that name, or when its
    sentence has one of the phrases the caller searched for before names: an older kiwi-server gives
    no names, and every decision taken by the sentence stays as it was. `what`: a Said, a text that
    may hold name lines, or a list of names; `text`: where the phrases are looked for."""
    if isinstance(what, Said):
        names = what.names
    elif isinstance(what, str):
        names = said(what).names
    else:
        names = tuple(what or ())
    wanted = (name,) if isinstance(name, str) else tuple(name)
    return any(n in names for n in wanted) or any(p in str(text or "") for p in phrases)


def named(e, name, *phrases):
    """Is the error `e` the one called `name` (or one of a tuple), or does its sentence have a phrase?"""
    return told((error_name(e),) if error_name(e) else (), str(e), name, *phrases)


def proxies():
    """The addresses whose X-Real-IP is believed (KIWI_PROXY, comma separated): the reverse proxy in
    front of a page. Anyone else could write any address there and slip past a limit per address."""
    return {x.strip() for x in os.environ.get("KIWI_PROXY", "").split(",") if x.strip()}


def client_address(request, none="?"):
    """Who asks: the address the proxy saw when the request comes through the proxy, else the peer's own."""
    peer = request.client.host if request.client else ""
    if peer and peer in proxies():
        return request.headers.get("x-real-ip") or peer
    return peer or none


def forwarded_allow():
    """uvicorn's forwarded_allow_ips: the proxy only (127.0.0.1 when none is named)."""
    return ",".join(sorted(proxies())) or "127.0.0.1"


_held = __import__("threading").local()


LOCK_WAIT = 60


def _holder(fd):
    # The kernel knows even about an SSH push, a read-only lock and a process that stopped just after flock.
    st = os.fstat(fd)
    which = "%02x:%02x:%d" % (os.major(st.st_dev), os.minor(st.st_dev), st.st_ino)
    with contextlib.suppress(OSError):
        for line in read_text("/proc/locks").splitlines():
            fields = line.split()
            if len(fields) >= 6 and fields[5] == which and fields[1] == "FLOCK":
                return "process " + fields[4]
    return "another process (its number is not available)"


def dir_lock(d, name=".kiwi-lock", timeout=None, busy="another process holds the lock", read=False):
    """One writer at a time across processes and threads. The same thread may take it again inside. With name=None
    the folder itself is locked. A reader needs no new file: until the first writer makes one, both lock the folder."""
    import fcntl

    @contextlib.contextmanager
    def held():
        key = os.path.realpath(d), name
        mine = getattr(_held, "dirs", None)
        if mine is None:
            mine = _held.dirs = set()
        if key in mine:
            yield
            return
        if not read and not os.path.isdir(d):
            make_folder(d)
        path = os.path.join(d, name) if name else d
        wait = LOCK_WAIT if timeout is None else min(LOCK_WAIT, timeout)
        with contextlib.ExitStack() as stack:
            if name and not os.path.exists(path):
                stack.enter_context(dir_lock(d, None, timeout=wait, busy=busy, read=True))
            if read and name and not os.path.exists(path):
                fd = None                   # the folder stays locked through the read
            else:
                fd = os.open(path, os.O_RDONLY if read or not name else os.O_RDWR | os.O_CREAT, 0o600)
                stack.callback(os.close, fd)
                end = time.monotonic() + wait
                while True:
                    try:
                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        break
                    except BlockingIOError:
                        left = end - time.monotonic()
                        if left <= 0:
                            if wait < LOCK_WAIT and busy != "another process holds the lock":
                                raise LockBusy(busy, short=True, path=path) from None       # the control page's shorter wait, without a local path
                            raise LockBusy("%s. After %g seconds %s still holds %s" % (busy, wait, _holder(fd), path), path=path) from None
                    time.sleep(min(0.1, left))
            mine.add(key)
            try:
                yield
            finally:
                mine.discard(key)
    return held()


@contextlib.contextmanager
def unlocked(d, name):
    """This thread goes on inside as if it held dir_lock(d, name): for a close that must not wait for its holder. Nothing that the
    lock guards may be written meanwhile."""
    if getattr(_held, "dirs", None) is None:
        _held.dirs = set()
    key = os.path.realpath(d), name
    new = key not in _held.dirs
    _held.dirs.add(key)
    try:
        yield
    finally:
        if new:
            _held.dirs.discard(key)


def tmp_name(path):
    """A temporary name beside `path` that no other process or thread writing `path` at the same
    moment uses: two writers on one shared ".tmp" interleave, and the one renamed last may be
    half of each (seen: a store that the recovery key no longer opened, after a backup and the
    control node's own look ran together)."""
    import threading
    return "%s.%d-%d.tmp" % (path, os.getpid(), threading.get_ident())


NEXT = re.compile(r"\.\d+-\d{9,}\.tmp$")          # tmp_name's: a process and a thread (its number is an address)


def names(folder):
    """The names in `folder` while others put files in their place there (write_text: a next file, renamed): without the next files,
    also one that a crash left. One look can miss a file that is replaced: its new entry lands where the look has been already
    (23 Dec 2026: one look in ten on a disk that is written without a pause, none in RAM). So it looks until three looks in a row
    say nothing new. A name that was there and is gone stays in the list: whoever reads it finds out (whole)."""
    own, seen, same = set(), set(), 0
    for _ in range(1000):
        look = os.listdir(folder)
        now = {NEXT.sub("", n) for n in look}
        own |= {n for n in look if not NEXT.search(n)}
        same = same + 1 if now <= seen else 1
        seen |= now
        if same == 3:
            break
    return sorted(n for n in seen if n in own or os.path.lexists(os.path.join(folder, n)))


def walk(root):
    """os.walk(root) with names(). A folder that goes away on the way is an error, not an empty one."""
    here = names(root)
    dirs = [n for n in here if os.path.isdir(os.path.join(root, n))]
    yield root, dirs, [n for n in here if n not in dirs]
    for d in dirs:
        if not os.path.islink(os.path.join(root, d)):
            yield from walk(os.path.join(root, d))


def whole(root, read):
    """read(root), a folder that others write into, with every file of it: when one goes away on the way (another writer renamed or
    removed it), all is read once more. After five times, or when the folder itself is gone: FileNotFoundError, never a part."""
    for left in (4, 3, 2, 1, 0):
        try:
            was = os.stat(root)
            got = read(root)
            now = os.stat(root)
            if (was.st_dev, was.st_ino) != (now.st_dev, now.st_ino):
                raise FileNotFoundError("%s was put in another place while it was read" % root)
            return got
        except (FileNotFoundError, NotADirectoryError):
            if not left:
                raise
        time.sleep(0.05)


def _rename_new(tmp, path):
    # Linux RENAME_NOREPLACE publishes the whole file even where the mount takes no hard links.
    import ctypes
    rename = getattr(ctypes.CDLL(None, use_errno=True), "renameat2", None)
    if not rename:
        return False
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    if rename(-100, os.fsencode(tmp), -100, os.fsencode(path), 1) == 0:     # AT_FDCWD, RENAME_NOREPLACE
        return True
    error = ctypes.get_errno()
    if error not in (errno.ENOSYS, errno.EINVAL, errno.EOPNOTSUPP, errno.EPERM):
        raise OSError(error, os.strerror(error), path)
    return False


def settle(tmp, path, new=None):
    """`tmp` becomes `path`, and stays so through a power cut: its bytes are forced to the
    disk before the name changes, and the folder after. Without this a file written and
    renamed a moment before the power went out came back empty (seen on a control node: the
    whole encrypted store, 0 bytes, a minute after a push)."""
    fd = os.open(tmp, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    if new is None:
        os.replace(tmp, path)
    else:                       # a first store: somebody else's file arriving meanwhile must stay
        new.created(path, tmp)      # even a cut just after link: undo checks this file's device and inode
        try:
            os.link(tmp, path)
        except OSError as e:
            if e.errno not in (errno.EOPNOTSUPP, errno.EPERM, errno.ENOSYS, errno.EMLINK, errno.EXDEV):
                raise
            if not _rename_new(tmp, path):
                new.files.pop()       # the copy has its own inode, and only if O_EXCL succeeds
                # Neither operation available: keep the complete file under a known name until the exclusive
                # copy has reached disk. After a power cut the original secrets folder is still there too.
                folder = path + ".starting"
                os.mkdir(folder, 0o700)
                copy = os.path.join(folder, "copy")
                try:
                    settle(tmp, copy)
                    _sync_parent(folder)        # the name of the recovery folder must reach disk before the empty file
                    out = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                    new.created(path)
                    with os.fdopen(out, "wb") as f:
                        f.write(read_bytes(copy))
                        f.flush()
                        os.fsync(f.fileno())
                finally:
                    with contextlib.suppress(FileNotFoundError):
                        os.remove(copy)
                    os.rmdir(folder)
        else:
            os.remove(tmp)
    _sync_parent(path)


def _sync_parent(path):
    try:
        d = os.open(os.path.dirname(os.path.abspath(path)), os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(d)
    except OSError:
        pass                    # a file system that does not sync folders
    finally:
        os.close(d)


def _store_closed(d):
    return NamedError("store-locked", "the secret store is closed: kiwi-server secrets open <network> "
                      "(nothing was written to %s)" % d, page=STORE_CLOSED + " (nothing was written)")


STORE_RAM = re.compile(r"kiwi-server-[0-9a-f]{16}")     # the open store's folder in memory (Store._home_runtime)


def guard_store_dir(d):
    """Never make the secret store's folder on disk: with the store locked its link is gone, and
    a write into secrets/ made a plain folder beside secrets.age (an apply that outlived the
    idle lock, 23 Nov 2026). Any folder still to be made whose name plus .age exists is it.
    Nor its folder in memory: only an opening puts that there, whole (Store._open). One made by a write that came just
    after the close had no owner in it and kept every key out (kiwi2, 30 Dec 2026)."""
    d = os.path.abspath(d)
    while d and not os.path.lexists(d):
        if os.path.exists(d + ".age") or STORE_RAM.fullmatch(os.path.basename(d)):
            raise _store_closed(d)
        parent = os.path.dirname(d)
        if parent == d:
            break
        d = parent


def make_folder(d, mode=0o700):
    """The folder `d` and those above it, as os.makedirs(exist_ok=True) makes them, but never the closed secret store's. Asked anew
    before each one: the store may close after a first look, and a plain folder in the place of its link then kept every key
    out, the recovery key too (2 of 7 runs of Kiwi's trial, 29 Dec 2026)."""
    guard_store_dir(d)
    head, tail = os.path.split(d)
    if not tail:
        head, tail = os.path.split(head)
    if head and tail and not os.path.exists(head):
        make_folder(head, 0o777)
        if tail == os.curdir:
            return
    if os.path.isdir(d):
        return
    if os.path.exists(d.rstrip(os.sep) + ".age") or STORE_RAM.fullmatch(tail):
        raise _store_closed(d)
    try:
        os.mkdir(d, mode)
    except FileExistsError:
        if not os.path.isdir(d):
            raise
    except FileNotFoundError:
        guard_store_dir(d)                  # (the link above it went away meanwhile)
        raise


def there(path):
    """Is this secret file there? False only when there is really none. os.path.isfile also says no to a file that cannot be
    read, and an empty one (a write cut off) read as no key: both got a new key in place of the one machines and disks know
    (18 Dec 2026)."""
    try:
        folder = stat.S_ISDIR(os.stat(path).st_mode)
        size = 0 if folder else len(read_bytes(path))
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError as e:
        raise KiwiError("%s cannot be read (%s): no new one is made in its place" % (path, e.strerror or e))
    if not size:
        raise KiwiError("%s is %s: put it back from a network backup, or remove it for a new one" % (path, "a folder" if folder else "empty"))
    return True


def ssh_key(path, comment):
    """The SSH key at path (path.pub beside it), made on first use. The path."""
    if not there(path):
        make_folder(os.path.dirname(path))          # a closed store: no key in a folder on the disk
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", comment, "-f", path], check=True)
    return path


def _write(path, data, mode, binary):
    if os.path.islink(path):        # the file the link names: a control node's fleet file is a
        path = os.path.realpath(path)   # link into RAM, and a copy beside the link would be on disk
    d = os.path.dirname(path)
    if d:
        make_folder(d, 0o777)
    tmp = tmp_name(path)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        with (os.fdopen(fd, "wb") if binary else os.fdopen(fd, "w", encoding="utf-8")) as f:
            f.write(data)
        os.chmod(tmp, mode)
        settle(tmp, path)
    except BaseException:           # a full disk, or stopped half way: the half-written file goes, `path` is as it was
        with contextlib.suppress(OSError):
            os.remove(tmp)
        raise


class Made:
    """What one run creates on disk, noted path by path as it does, and taken back when the run fails (the first run,
    Store.init). Only what is noted here is touched: a file somebody else made meanwhile stays, wherever it lies, and a
    file that was there before gets its bytes back. A power cut in the middle takes nothing back."""

    def __init__(self):
        self.folders = []
        self.files = []         # [path, (bytes, mode) of the file that was there or None, which file it is now or None]

    @staticmethod
    def _which(path):
        try:
            st = os.lstat(path)
        except OSError:
            return None
        return st.st_dev, st.st_ino

    def folder(self, path, mode=0o700):
        """`path` and the folders above it, as os.makedirs(exist_ok=True) makes them; the ones missing are this run's."""
        missing, d = [], os.path.abspath(path)
        while not os.path.isdir(d):
            missing.append(d)
            d = os.path.dirname(d)
        for d in reversed(missing):
            try:
                os.mkdir(d, mode if d == missing[0] else 0o777)
            except FileExistsError:
                if not os.path.isdir(d):
                    raise
                continue                    # (somebody else made it just now: theirs)
            self.folders.append(d)

    def created(self, path, source=None):
        """A file this run just made with O_EXCL or linked from its own file."""
        self.files.append([path, None, self._which(source or path)])

    @contextlib.contextmanager
    def file(self, path, new=False):
        """Around the writing of `path`. `new`: refused when something is there."""
        if new and os.path.lexists(path):
            raise KiwiError("%s exists: nothing is written over it" % path)
        if os.path.islink(path):
            path = os.path.realpath(path)   # (as _write)
        was = None
        if os.path.lexists(path):
            was = (read_bytes(path), stat.S_IMODE(os.stat(path).st_mode))
        noted = [path, was, None]
        tmp, half = tmp_name(path), None    # (_write leaves it behind on a full disk)
        if not os.path.lexists(tmp):
            half = [tmp, None, None]
            self.files.append(half)
        self.files.append(noted)
        try:
            yield
        finally:
            noted[2] = self._which(path)
            if half:
                half[2] = self._which(tmp)  # (which file the writing left there, if any)

    def undo(self, sums=None):
        """Taken back, the newest first, each on its own. Returns what could not be: [(path, what about it)]."""
        left = []
        for path, was, which in reversed(self.files):
            now = self._which(path)
            if was is None and (now is None or which is None):
                continue            # (gone again, or the writing never left a file there: one that is there now is not this run's)
            if now is None or which is None or now != which:    # (moved, or another program's file by now)
                left.append((path, "it was changed meanwhile, look at it"))
                continue
            if sums and path in sums:       # (even a write into the same file)
                try:
                    same = sha256_file(path) == sums[path]
                except OSError:
                    same = False
                if not same:
                    left.append((path, "it was changed meanwhile, look at it"))
                    continue
            try:
                if was is None:
                    os.remove(path)
                elif read_bytes(path) != was[0] or stat.S_IMODE(os.stat(path).st_mode) != was[1]:
                    write_bytes(path, *was)
            except OSError:
                left.append((path, "delete it" if was is None else "it was there before and is not put back"))
        for d in reversed(self.folders):
            try:
                os.rmdir(d)
            except FileNotFoundError:
                pass
            except OSError:
                left.append((d, "it is not empty"))
        return left


def swaps_in_clear(proc="/proc/swaps", sys="/sys"):
    """Can what lies in memory land on a disk that is not encrypted? True for any swap but zram without a disk behind it and one
    on dm-crypt (also under LVM), and where it cannot be told (a swap file: in a container nobody sees which disk it is on)."""
    try:
        with open(proc) as fh:
            rows = [line.split() for line in fh.read().splitlines()[1:] if line.strip()]
    except OSError:
        return True
    for name, kind in [(os.path.basename(r[0]), r[1]) for r in rows]:
        here = os.path.join(sys, "class", "block", name)
        try:
            if kind != "partition":
                return True
            if name.startswith("zram"):
                # (zram writes pages to a disk where it is given one; a kernel that cannot has no such file)
                if os.path.exists(os.path.join(here, "backing_dev")) and read_text(os.path.join(here, "backing_dev")).strip() != "none":
                    return True
            elif not crypted(*[int(x) for x in read_text(os.path.join(here, "dev")).strip().split(":")], sys=sys):
                return True
        except (OSError, ValueError, TypeError):
            return True
    return False


def crypted(major, minor, sys="/sys", depth=0):
    """Is this block device encrypted (dm-crypt), itself or everything under it (LVM on LUKS)? From /sys; what cannot be told: no."""
    base = os.path.join(sys, "dev", "block", "%d:%d" % (major, minor))
    try:
        with open(os.path.join(base, "dm", "uuid")) as fh:
            if fh.read().startswith("CRYPT-"):
                return True
    except OSError:
        return False                            # not a device-mapper device: a plain disk or partition
    if depth > 4:
        return False
    slaves = os.path.join(base, "slaves")
    try:
        names = os.listdir(slaves)
    except OSError:
        return False
    found = []
    for n in names:
        try:
            with open(os.path.join(slaves, n, "dev")) as fh:
                ma, mi = fh.read().strip().split(":")
            found.append(crypted(int(ma), int(mi), sys, depth + 1))
        except (OSError, ValueError):
            return False
    return bool(found) and all(found)


def on_encrypted_disk(path):
    """Is `path` on an encrypted disk (dm-crypt, LUKS), directly or under LVM? Read from /sys by the device the folder is
    on; whatever cannot be told counts as not encrypted."""
    try:
        dev = os.stat(path).st_dev
    except OSError:
        return False
    if os.major(dev):
        return crypted(os.major(dev), os.minor(dev))
    # btrfs (and others) give their files a device of their own: the mount's source names the disk (/dev/mapper/NAME),
    # found in /sys by that name (also inside a container, which has no /dev/mapper)
    try:
        real = os.path.realpath(path)
        best, source = "", ""
        with open("/proc/self/mountinfo") as fh:
            for line in fh:
                pre, _sep, post = line.partition(" - ")
                f, g = pre.split(), post.split()
                if len(f) < 5 or len(g) < 2:
                    continue
                point = f[4].replace("\\040", " ")
                if (real == point or real.startswith(point.rstrip("/") + "/")) and len(point) >= len(best):
                    best, source = point, g[1]
        if source.startswith("/dev/mapper/"):
            name = source[len("/dev/mapper/"):]
            for d in os.listdir("/sys/block"):
                try:
                    with open("/sys/block/%s/dm/name" % d) as fh:
                        if fh.read().strip() != name:
                            continue
                    with open("/sys/block/%s/dev" % d) as fh:
                        ma, mi = fh.read().strip().split(":")
                    return crypted(int(ma), int(mi))
                except (OSError, ValueError):
                    continue
        elif source.startswith("/dev/"):
            rdev = os.stat(source).st_rdev
            return crypted(os.major(rdev), os.minor(rdev))
    except (OSError, ValueError):
        pass
    return False


def write_text(path, text, mode=0o644):
    """Write a file whole or not at all, with the requested mode (secrets get 0600), and
    so that it survives a power cut once this returns."""
    _write(path, text, mode, False)


def write_bytes(path, data, mode=0o644):
    _write(path, data, mode, True)


QUIET = False


def say(msg, name=None):
    """`:: msg` on stdout; `name`: what it says has a name a caller acts on (tell)."""
    tell(name)
    if not QUIET:
        print(":: %s" % msg)


def log(msg):
    if not QUIET:
        print(msg)


def note(msg):
    """A say on stderr: for what a command notices on the way, so that its own output (JSON with
    --porcelain) stays clean (28 Nov 2026: the note about the control node's home address broke
    `client list --porcelain` for every script reading it)."""
    if not QUIET:
        print(":: %s" % msg, file=sys.stderr)


def warn(msg, name=None):
    tell(name)
    print("warning: %s" % msg, file=sys.stderr)


def die(msg, code=1):
    print("error: %s" % msg, file=sys.stderr)
    sys.exit(code)


def quote(s):
    return shlex.quote(str(s))


_SALT_ALPHABET = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


def derive_salt(*parts):
    """A 16-character crypt salt derived from its inputs.

    Deterministic on purpose: rendering the same fleet twice gives the same
    hash, so outputs can be diffed and an unchanged host shows as unchanged."""
    h = hashlib.sha256(":".join(parts).encode()).digest()
    return "".join(_SALT_ALPHABET[b % len(_SALT_ALPHABET)] for b in h[:16])


def sha512_crypt(password, salt):
    """SHA-512 crypt(3) hash, usable by Ignition (passwd) and d-i (preseed).

    `crypt` left the standard library in Python 3.13; Fedora ships crypt_r in
    its place, and openssl / mkpasswd are the fallbacks on anything else."""
    full = "$6$%s" % salt
    for modname in ("crypt_r", "crypt"):
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                mod = __import__(modname)
            out = mod.crypt(password, full)
            if out and out.startswith("$6$"):
                return out
        except ImportError:
            continue
    for argv, stdin in (
        (["openssl", "passwd", "-6", "-salt", salt, "-stdin"], password + "\n"),
        (["mkpasswd", "-m", "sha-512", "-S", salt, "-s"], password + "\n"),
    ):
        try:
            out = subprocess.run(argv, input=stdin, capture_output=True, text=True,
                                 check=True).stdout.strip()
            if out.startswith("$6$"):
                return out
        except (OSError, subprocess.CalledProcessError):
            continue
    raise KiwiError("cannot hash a password: need python crypt_r/crypt, openssl or mkpasswd")


def same_mark(a, b):
    """Marks are ASCII. compare_digest raises on other text, even in a form that should just be refused."""
    return isinstance(a, str) and isinstance(b, str) and a.isascii() and b.isascii() and hmac.compare_digest(a, b)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# The mark of a network's CA: the start of the SHA-256 of its certificate's PEM text, in hex. A controller invite
# ends with it, and a computer or phone that joins trusts the CA it is served only when the CA matches all of it.
# 32 digits (128 bits): with the 8 of before (32 bits), whoever answered in the control node's place (a router or
# a DNS server on the Wi-Fi) could make a PEM that matches in minutes on a GPU, and take the invite's code.
CA_MARK_DIGITS = 32


def ca_mark(pem):
    """The mark of the CA certificate `pem` (text or bytes): CA_MARK_DIGITS hex digits; "" without one."""
    if not pem:
        return ""
    return hashlib.sha256(pem.encode() if isinstance(pem, str) else pem).hexdigest()[:CA_MARK_DIGITS]


FLATPAK_INFO = "/.flatpak-info"         # what Flatpak puts into every sandbox it starts


def in_flatpak():
    """Does this run as Kiwi Server's Flatpak (packaging/flatpak/)? What it does on this computer itself (nmcli,
    systemctl --user, podman, certutil, a root step) then runs on the computer through flatpak-spawn --host
    (on_host), the same command lines as installed (docs/install.md)."""
    return os.path.isfile(FLATPAK_INFO)


def flatpak_id():
    return os.environ.get("FLATPAK_ID") or "eu.kiwinetwork.KiwiServer"


def on_host(argv):
    """A command for this computer itself: as it is when installed; in the Flatpak through flatpak-spawn --host, as
    this person, with the computer's own programs (the permission org.freedesktop.Flatpak). --watch-bus: it ends
    with the process that started it. No variables go along (flatpak-spawn's --env would show them to ps)."""
    if not in_flatpak():
        return list(argv)
    return ["flatpak-spawn", "--host", "--watch-bus"] + list(argv)


_HOST_FOUND = {}


def host_which(name):
    """The path of a program on this computer (which, in the Flatpak asked of the computer), or None."""
    if not in_flatpak():
        return which(name)
    if name not in _HOST_FOUND:
        try:
            r = subprocess.run(on_host(["sh", "-c", 'command -v "$1"', "sh", name]), capture_output=True, text=True,
                               timeout=20)
            _HOST_FOUND[name] = r.stdout.strip() if r.returncode == 0 and r.stdout.strip().startswith("/") else None
        except (OSError, subprocess.TimeoutExpired):
            _HOST_FOUND[name] = None
    return _HOST_FOUND[name]


def as_root(argv):
    """A command as root on this computer: sudo asks on the terminal; in the Flatpak pkexec, the computer's own
    password dialog."""
    return on_host(["pkexec"] + list(argv)) if in_flatpak() else ["sudo"] + list(argv)


def ram_dir():
    """This person's folder in memory for what lives longer than one process (an open secret store) or what a command
    on the computer reads: in the Flatpak its app folder there, which the computer and every start of the app share."""
    base = os.environ.get("XDG_RUNTIME_DIR")
    if base and in_flatpak() and os.path.isdir(os.path.join(base, "app", flatpak_id())):
        return os.path.join(base, "app", flatpak_id())
    return base or "/dev/shm"


def self_command():
    """kiwi-server as this computer starts it (a user unit's ExecStart): in the Flatpak through flatpak run."""
    if in_flatpak():
        return ["flatpak", "run", "--command=kiwi-server", flatpak_id()]
    return [which("kiwi-server") or os.path.abspath(sys.argv[0])]


_UNIT_PLAIN = re.compile(r"[A-Za-z0-9_@+=:,./-]+")


def unit_command(argv):
    """argv as the value of a unit file's ExecStart=, quoted as systemd reads it: a folder's name with a line break,
    a quote, a backslash, % (systemd's specifiers) or $ (its variables) stays that name and stays on its line."""
    def word(a):
        if _UNIT_PLAIN.fullmatch(a):
            return a
        out = []
        for c in a:
            if c in '\\"':
                out.append("\\" + c)
            elif c in "%$":
                out.append(c + c)
            elif ord(c) < 32 or ord(c) == 127:
                out.append("\\x%02x" % ord(c))
            else:
                out.append(c)
        return '"%s"' % "".join(out)
    return " ".join(word(a) for a in argv)


def unit_text(text):
    """Text for a unit file's Description=: on one line, % not taken for a specifier."""
    return "".join(" " if ord(c) < 32 or ord(c) == 127 else c for c in text).replace("%", "%%")


def user_units():
    """This computer's folder of user units (systemctl --user): in the Flatpak its own ~/.config, not the app's."""
    if in_flatpak():
        return os.path.expanduser("~/.config/systemd/user")
    return os.path.join(os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config"), "systemd", "user")


def which(name):
    for d in os.environ.get("PATH", "").split(os.pathsep):
        p = os.path.join(d, name)
        if os.path.isfile(p) and os.access(p, os.X_OK):
            return p
    return None


def home_dir():
    """The directory holding roles/ and container/ — set by bin/kiwi-server."""
    h = os.environ.get("KIWI_SERVER_HOME")
    if h:
        return h
    # running from a checkout: lib/kiwiserver/util.py -> repo root
    return os.path.realpath(os.path.join(os.path.dirname(__file__), "..", ".."))


def parent(path):
    return os.path.dirname(os.path.abspath(path))


def shown_path(path):
    """A path as a person reads it: relative below the working directory, else from ~."""
    rel = os.path.relpath(path)
    if not rel.startswith(".."):
        return rel
    home = os.path.expanduser("~")
    return "~" + path[len(home):] if path.startswith(home + os.sep) else path


def typed_path(path):
    """A path for a command a person copies: as shown_path writes it, quoted where it must be,
    a leading ~/ left outside the quotes so the shell still expands it."""
    shown = shown_path(os.path.abspath(path))
    if shown.startswith("~/"):
        return "~/" + shlex.quote(shown[2:])
    return shlex.quote(shown)


# a command a message of the command line names, from where it begins to the end (`kiwi-server link X --invite`); not the
# program's name with its version ("kiwi-server 2.362.0"), not "sudo on every target"
COMMAND = re.compile(r"[\s:;,(]*\b(?:sudo (?!on\b)|kiwi-server (?=[a-z])|kiwi-stack (?=[a-z])|journalctl\s|systemctl\s).*$", re.S)


def without_command(text):
    """A message of the command line as the control page and Kiwi say it: the command it names left out (the owner,
    7 Dec 2026: people get words, codes or buttons, never a command to type), a bracket it opened closed again."""
    out = COMMAND.sub("", str(text or "")).rstrip()
    return out + ")" * max(0, out.count("(") - out.count(")"))


def in_words(e):
    """An error as the control page and Kiwi say it: its page text where it has one (Worded, NamedError's page), else its
    message with the command it names left out (without_command: the last way, for one that has no words yet)."""
    return getattr(e, "page", None) or without_command(str(e))


def failed(text, what, most=300):
    """What a command that failed said, as the control page and Kiwi say it, a NamedError with its name when it gave one
    (KIWI_NAMES=1 asked): the last line of `text` (its stderr, or its output), without `error: `, else `what`. The
    control node runs its commands as an app does, so a message that names a command comes in words (NamedError's
    page); one that still names a command (an older kiwi-server, a warning) loses it (without_command)."""
    told = said(text or "")
    lines = [x.strip() for x in told.splitlines() if x.strip()]
    line = lines[-1] if lines else what
    if line.startswith("error: "):
        line = line[len("error: "):]
    return NamedError(told.names[-1] if told.names else None, (without_command(line) or what)[:most])


# ---- the time ----------------------------------------------------------------------------------
_network = {"path": None, "read": None, "zone": None}      # the fleet file whose defaults.timezone counts, as last read


def network_zone(path):
    """Which network's time zone `at` uses: the one in this fleet file. Set by the control service, a command and the app."""
    if path != _network["path"]:
        _network.update(path=path, read=None, zone=None)


def zone_named(name):
    """The time zone of that name, or None."""
    import zoneinfo
    try:
        return zoneinfo.ZoneInfo(str(name or ""))
    except (OSError, ValueError, zoneinfo.ZoneInfoNotFoundError):
        return None


def zone():
    """The network's time zone; None (this computer's own) without one in the file, or with a name nobody knows. A file that
    is not there now (the secret store is closed): the zone it had."""
    if not _network["path"]:
        return None
    import yaml
    path = os.path.realpath(_network["path"])
    try:
        st = os.stat(path)
        read = (path, st.st_mtime_ns, st.st_size)
        if _network["read"] != read:
            found = None
            try:
                data = yaml.safe_load(read_text(path)) or {}
                found = zone_named((data.get("defaults") or {}).get("timezone"))
            except (ValueError, AttributeError, yaml.YAMLError):
                pass
            _network.update(zone=found, read=read)
    except (OSError, KiwiError):
        pass
    return _network["zone"]


def local(t, tz=None):
    """A moment (seconds) as the network's clocks have it: a datetime. `tz`: its zone, where its file is not to be had."""
    return datetime.datetime.fromtimestamp(t, tz or zone())


def at(t, form="%H:%M", tz=None):
    """A moment (seconds) as people read it, in the network's time zone. Every time shown goes through here: the control
    node's container runs in UTC, and a restart of 09:32 stood at 08:32 on its page (20 Dec 2026)."""
    return local(t, tz).strftime(form)


def bracketed(address):
    """An address as it stands before a port: an IPv6 one in brackets, a name or an IPv4 one as it is."""
    text = str(address)
    return "[%s]" % text if ":" in text and not text.startswith("[") else text


def count(n, word, many=None):
    """1 day, 2 days: a number with its word, never "1 days"."""
    n = int(n)
    return "%d %s" % (n, word if n == 1 else (many or word + "s"))
