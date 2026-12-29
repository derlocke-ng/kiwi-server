"""A ZIP that is written as it is sent (Download of several files out of a backup, openbackup.py): nothing of it lies on a disk, and in
memory no more than a piece of a file and 100 to 200 bytes an entry. Its length is known before its first byte, so a browser shows how far
it is, and a download that breaks is short of it and never looks whole.

The files go in as they are (stored: pictures and videos do not get smaller). A file's checksum is known only after its last
byte, so it stands behind the file and in the list at the end, as the ZIP format has it for this. ZIP64 where a file, the whole or the number
of entries needs it. The names are the caller's to clean (`Names`)."""
import calendar
import re
import struct
import time
import unicodedata
import zlib

BIG = 0xFFFFFFFF
NAME_MOST = 0xFFFF             # bytes, also in ZIP64
DAY_ONE = calendar.timegm((1980, 1, 1, 0, 0, 0))       # (the format knows no earlier time)
DAY_LAST = calendar.timegm((2107, 12, 31, 23, 59, 58))


class Names:
    """Names in a ZIP that every system can unpack: nothing that leads out of the folder it is unpacked in, and none that is there
    already, also where capitals or the way an accent is written do not count (Windows, macOS)."""

    def __init__(self):
        self.taken = set()

    def free(self, folder, name, end=""):
        """`name` in `folder` ("" or "a/b/"), changed where it has to be; `end`: "/" for a folder."""
        name, n = clean(name), 1
        stem, dot, ext = name.rpartition(".")
        stem, ext = (stem, dot + ext) if stem and not end else (name, "")
        while True:
            said = folder + (name if n == 1 else "%s (%d)%s" % (stem, n, ext))
            key = unicodedata.normalize("NFC", unicodedata.normalize("NFC", said).casefold())
            if key not in self.taken:
                self.taken.add(key)
                return said + end
            n += 1


def clean(name, visible=False):
    """One step of a path as a name for any system: no separator, no drive or stream (:), no control character, never "." or ".."."""
    name = re.sub(r'[/\\:*?"<>|\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069\ufffd\ud800-\udfff]', "_", name)
    name = name.rstrip(". ") or "_" * len(name) or "_"
    if visible:
        name = name.lstrip(". ")
    if re.fullmatch(r"(?i)con|prn|aux|nul|conin\$|conout\$|(?:com|lpt)[0-9¹²³]", name.partition(".")[0].rstrip(" ")):
        name = "_" + name
    return name


class Entry:
    """One file or folder of a ZIP: its name (a folder's ends in /), its size and its time (seconds since 1970, or None), with
    what the clock was ahead of UTC then (the format's own time is a clock on the wall)."""
    __slots__ = ("name", "size", "at", "ahead")

    def __init__(self, name, size=0, at=None, ahead=0):
        self.name, self.size, self.at, self.ahead = name, size, at, ahead


def _parts(e):
    """What an entry's two headers have in common: (the name's bytes, flags, DOS time and date, its time as an extra field)."""
    at = int(min(max(e.at if e.at else DAY_ONE, DAY_ONE), DAY_LAST))
    y, mo, d, h, mi, s = time.gmtime(min(max(at + e.ahead, DAY_ONE), DAY_LAST))[:6]
    name = e.name.encode("utf-8")
    if len(name) > NAME_MOST:
        raise ValueError("ZIP path too long")
    return (name, 0x0800 | (0 if e.name.endswith("/") else 0x0008), h << 11 | mi << 5 | s // 2,
            (y - 1980) << 9 | mo << 5 | d, struct.pack("<HHBi", 0x5455, 5, 1, at) if at < 1 << 31 else b"")


def _head(e):
    name, flags, clock, day, extra = _parts(e)
    big = e.size >= BIG
    if big:
        extra = struct.pack("<HHQQ", 1, 16, e.size, e.size) + extra
    size = BIG if big else e.size
    return struct.pack("<4s5H3L2H", b"PK\3\4", 45 if big else 20, flags, 0, clock, day, 0, size, size, len(name), len(extra)) + name + extra


def _tail(e, crc):
    if e.name.endswith("/"):
        return b""
    return struct.pack("<4sLQQ" if e.size >= BIG else "<4sLLL", b"PK\7\x08", crc, e.size, e.size)


def _listed(e, crc, start):
    name, flags, clock, day, extra = _parts(e)
    big = [x for x in ((e.size, e.size) if e.size >= BIG else ()) + ((start,) if start >= BIG else ())]
    if big:
        extra = struct.pack("<HH%dQ" % len(big), 1, 8 * len(big), *big) + extra
    size, folder = min(e.size, BIG), e.name.endswith("/")
    return struct.pack("<4s6H3L5H2L", b"PK\1\2", 3 << 8 | (45 if big else 20), 45 if big else 20, flags, 0, clock, day, crc, size, size, len(name),
                       len(extra), 0, 0, 0, (0o40755 << 16 | 0x10) if folder else 0o100644 << 16, min(start, BIG)) + name + extra


def _end(count, size, start):
    out = b""
    if count >= 0xFFFF or size >= BIG or start >= BIG:
        out = struct.pack("<4sQ2H2L4Q", b"PK\6\6", 44, 3 << 8 | 45, 45, 0, 0, count, count, size, start) + struct.pack("<4sLQL", b"PK\6\7", 0, start + size, 1)
    return out + struct.pack("<4s4H2LH", b"PK\5\6", 0, 0, min(count, 0xFFFF), min(count, 0xFFFF), min(size, BIG), min(start, BIG), 0)


def length(entries):
    """The bytes the whole ZIP will have."""
    at = listed = 0
    for e in entries:
        listed += len(_listed(e, 0, at))
        at += len(_head(e)) + e.size + len(_tail(e, 0))
    return at + listed + len(_end(len(entries), listed, at))


def write(entries, body, done=lambda: None):
    """The ZIP, piece by piece. `body(entry)`: the bytes of a file, piece by piece; ValueError where they are not as many as its
    size says. `done()` before the list at its end, without which no program opens it: raises where the files are not whole."""
    at, listed = 0, []
    for e in entries:
        start, crc, got = at, 0, 0
        head = _head(e)
        yield head
        if not e.name.endswith("/"):
            for piece in body(e):
                crc, got = zlib.crc32(piece, crc), got + len(piece)
                yield piece
        if got != e.size:
            raise ValueError("%d bytes, not %d" % (got, e.size))
        tail = _tail(e, crc)
        if tail:
            yield tail
        listed.append((crc, start))        # keep only what cannot be read from the entries
        at += len(head) + got + len(tail)
    done()
    size = 0
    for i in range(0, len(listed), 256):
        block = b"".join(_listed(e, *where) for e, where in zip(entries[i:i + 256], listed[i:i + 256]))
        size += len(block)
        yield block
    yield _end(len(entries), size, at)
