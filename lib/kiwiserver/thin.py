"""Install media that take no room: a finished image as its difference from a file that lies here anyway.

An image made with `coreos-installer iso customize` (Fedora CoreOS, uCore, a master in RAM) is the stock ISO with three ranges
of 64 KB changed. A control node keeps media in its memory, since they hold a machine's keys, and 939 MB each left room for one
on a machine of 2 GB (17 Dec 2026). So it keeps the changed ranges alone, in NAME.iso.thin: JSON with the stock file's path, its
size and time, the image's size and SHA-256, and the ranges. Whoever reads the media goes through `find` and `open_media`, and
gets the same bytes as from a whole file.

The stock ISO is public and stays in the cache on the disk; nothing of the machine is written there. Is it gone or another one,
the media are none (`find`), and are made again. The SHA-256 is the one taken while the image was made, so whoever fetches the
media sees a stock file that was changed since."""
import base64
import fcntl
import hashlib
import io
import json
import os
import subprocess

from . import util
from .util import KiwiError

END = ".thin"
STEP = 1 << 16


def wanted():
    """Are media kept thin here? On a control node (KIWI_MEDIA_DIR: they live in its memory). A controller keeps whole files:
    a person writes them to a stick."""
    return bool(os.environ.get("KIWI_MEDIA_DIR"))


_seen = {}      # path -> (its size and time, what it says): the page asks at every look


def _stamp(path):
    st = os.stat(path)
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns


def stamp(path):
    """A replacement of either file, even one the same size and age, needs a new check of the bytes."""
    own = _stamp(path)
    data = _read(path) if path.endswith(END) else None
    return own + _stamp(data["base"]) if data else own


def _read(path):
    try:
        mark = _stamp(path)
        have = _seen.get(path)
        if not have or have[0] != mark:
            for gone in [p for p in _seen if not os.path.exists(p)]:
                _seen.pop(gone, None)
            have = _seen[path] = (mark, json.loads(util.read_text(path)))
        d = have[1]
        return d if isinstance(d, dict) and d.get("base") and isinstance(d.get("ranges"), list) else None
    except (OSError, ValueError):
        return None


def _good(d):
    """Is the stock file still the one this image was made from?"""
    try:
        st = os.stat(d["base"])
    except OSError:
        return False
    return [st.st_size, st.st_mtime_ns] == d.get("stock")


def find(path):
    """The file that holds the media `path` (NAME.iso): itself, or its thin one while the stock file it needs is there; or None."""
    if os.path.isfile(path):
        return path
    d = _read(path + END) if os.path.isfile(path + END) else None
    return path + END if d and _good(d) else None


def name_of(path):
    """What the media are called to a person: NAME.iso, however they lie here."""
    n = os.path.basename(path)
    return n[:-len(END)] if n.endswith(END) else n


def size(path):
    """How big the media are when somebody fetches them."""
    if path.endswith(END):
        return int((_read(path) or {}).get("size") or 0)
    return os.path.getsize(path)


def room(path):
    """How much room they take here."""
    return os.path.getsize(path)


def sha256(path):
    """The SHA-256 (hex) kept with thin media, or None: a whole file's has to be taken."""
    return (_read(path) or {}).get("sha256") if path.endswith(END) else None


def drop(path):
    """The media NAME.iso away, however they lie here. -> was there any?"""
    had = False
    for p in (path, path + END):
        if os.path.isfile(p):
            os.remove(p)
            had = True
    return had


class Thin(io.RawIOBase):
    """The whole image to read: the stock file, and over it what is the machine's own."""

    def __init__(self, path):
        super().__init__()
        self._base = None
        self._source = shared_file(path)
        try:
            d = _read(path)
            if not d or not _good(d):
                raise KiwiError("%s: the stock image these install media were made from is gone or another one now: make them again"
                                % name_of(path))
            self.name = path
            self._base = open(d["base"], "rb")
            self._size = int(d["size"])
            self._own = [(int(at), base64.b64decode(b)) for at, b in d["ranges"]]
            self._at = 0
        except BaseException:
            self.close()
            raise

    def readable(self):
        return True

    def seekable(self):
        return True

    def seek(self, offset, whence=os.SEEK_SET):
        self._at = max(0, offset + {os.SEEK_SET: 0, os.SEEK_CUR: self._at, os.SEEK_END: self._size}[whence])
        return self._at

    def tell(self):
        return self._at

    def readinto(self, b):
        n = max(0, min(len(b), self._size - self._at))
        if not n:
            return 0
        self._base.seek(self._at)
        data = bytearray(self._base.read(n))
        data += bytes(n - len(data))            # (an image longer than its stock file: what is past it is all its own)
        for at, own in self._own:
            lo, hi = max(at, self._at), min(at + len(own), self._at + n)
            if lo < hi:
                data[lo - self._at:hi - self._at] = own[lo - at:hi - at]
        b[:n] = data
        self._at += n
        return n

    def close(self):
        if self._base is not None:
            self._base.close()
        if getattr(self, "_source", None):
            self._source.close()
        super().close()


def shared_file(path):
    # Expiry needs an exclusive lock on the same inode, including while a response is streamed.
    f = open(path, "rb")
    try:
        fcntl.flock(f, fcntl.LOCK_SH)
        return f
    except BaseException:
        f.close()
        raise


def open_media(path):
    """The media to read from, thin or whole: read, seek, close."""
    return io.BufferedReader(Thin(path), 1 << 20) if path.endswith(END) else shared_file(path)


def write(argv, base, out, popen=subprocess.Popen):
    """`argv` writes an image made from `base` to its standard output: kept as `out`.thin (0600). Nothing of it touches a disk."""
    st = os.stat(base)
    whole, ranges, at = hashlib.sha256(), [], 0
    proc = popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    with open(base, "rb") as stock:
        while True:
            a, b = proc.stdout.read(STEP), stock.read(STEP)
            if not a:
                break
            whole.update(a)
            if a != b:
                if ranges and ranges[-1][0] + len(ranges[-1][1]) == at:
                    ranges[-1][1] += a
                else:
                    ranges.append([at, bytearray(a)])
            at += len(a)
            if sum(len(r[1]) for r in ranges) > 64 << 20:
                proc.kill()
                raise KiwiError("%s differs from its stock image nearly everywhere: not kept thin" % name_of(out))
    said = proc.stderr.read().decode(errors="replace").strip()
    if proc.wait() != 0 or not at:
        raise KiwiError("%s failed (exit %d)\n  %s" % (argv[0], proc.returncode, "\n  ".join(said.splitlines()[-5:])))
    drop(out)
    util.write_text(out + END, json.dumps({
        "base": os.path.abspath(base), "stock": [st.st_size, st.st_mtime_ns], "size": at, "sha256": whole.hexdigest(),
        "ranges": [[r[0], base64.b64encode(bytes(r[1])).decode()] for r in ranges]}) + "\n", 0o600)
    return out + END
