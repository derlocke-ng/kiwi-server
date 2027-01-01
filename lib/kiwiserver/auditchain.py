"""The control node's audit log, so that a change shows (GoBD Rz. 107–111, BSI OPS.1.1.5; docs/design/compliance.md,
proposal 2). Each entry names the SHA-256 of the line before it (`prev`), and while the secret store is open it is
signed with a key derived from the network's seed (`mac`, HMAC-SHA256 over the entry without its mac, keys sorted).
Changing or removing a line in the middle breaks the chain at the next one; a changed signed line no longer matches
its mac. Lines dropped from the front by privacy.audit_days are allowed: the first kept line's `prev` is taken as
given. Lines before this existed have no `prev` and are counted, not checked. A power cut can leave the end of the log
half written or as zero bytes: it stays as it is, and the next entry says so (`torn`, its bytes), signed like the rest.
"""
import contextlib
import fcntl
import hashlib
import hmac
import json
import os
import time

from . import util

KEY_INFO = b"kiwi-server audit log"


def line_hash(raw):
    """The SHA-256 of a line as written, without its newline."""
    if isinstance(raw, str):
        raw = raw.encode()
    return hashlib.sha256(raw.rstrip(b"\n")).hexdigest()


def key_of(seed):
    """The key a seed signs with."""
    return hmac.new(seed.strip(), KEY_INFO, hashlib.sha256).digest()


def key_from_seed(fleet_dir):
    """The signing key, from the network's seed while the store is open; None while it is closed."""
    try:
        with open(os.path.join(fleet_dir, "secrets", "seed"), "rb") as fh:
            seed = fh.read().strip()
    except OSError:
        return None
    return key_of(seed) if seed else None


def keys(fleet_dir):
    """The signing keys, oldest first: those of the seeds before this one (secrets/pins.json, .audit/…: rotate.seed_begin),
    then today's. [] while the store is closed."""
    now = key_from_seed(fleet_dir)
    try:
        with open(os.path.join(fleet_dir, "secrets", "pins.json"), encoding="utf-8") as fh:
            pins = json.load(fh)
        before = [bytes.fromhex(v) for k, v in sorted(pins.items()) if k.startswith(".audit/")]
    except (OSError, ValueError, AttributeError, TypeError):
        before = []
    return [k for k in before if k != now] + [now] if now else []


def _mac(key, entry):
    body = json.dumps({k: v for k, v in entry.items() if k != "mac"}, sort_keys=True, separators=(",", ":"))
    return hmac.new(key, body.encode(), hashlib.sha256).hexdigest()


def last_hash(path):
    """The hash of the last line of the log, "" when it is empty or missing."""
    try:
        with open(path, "rb") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            back = min(size, 65536)
            while True:
                fh.seek(size - back)
                lines = fh.read().split(b"\n")
                # The first line of the piece may have its beginning further back.
                if back == size or any(x.strip() for x in lines[1:]):
                    break
                back = min(size, back * 2)
    except FileNotFoundError:
        return ""
    return next((line_hash(x) for x in reversed(lines) if x.strip()), "")


def entry(fields, prev, key=None):
    """The line to write: the fields, the previous line's hash and, with a key, its signature."""
    e = dict(fields, prev=prev)
    if key:
        e["mac"] = _mac(key, e)
    return json.dumps(e)


@contextlib.contextmanager
def alone(path):
    """One writer at a time, across processes: a command beside the control node writes the same log, and two that read the same last
    line break the chain. The log itself is locked, and looked at again when somebody replaced it meanwhile (the old lines dropped).
    Nobody holds it longer than one line takes: after five seconds the line is written all the same. Gives whether nobody else writes."""
    end = time.monotonic() + 5
    while True:
        fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            mine = False
            with contextlib.suppress(OSError):
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                mine = os.fstat(fd).st_ino == os.stat(path).st_ino
            if mine or time.monotonic() > end:
                yield mine
                return
        finally:
            os.close(fd)
        time.sleep(0.02)


def append(path, fields, key):
    """One line under the writer's lock, also for Kiwi Server on a network without a control node. It is on the disk before
    this returns: a power cut of the control node took the newest entries with it (lab, 29 Dec 2026)."""
    with alone(path) as mine:
        torn = _torn(path)
        text = entry(dict(fields, torn=torn) if torn else fields, last_hash(path), key)
        data = (("\n" if torn else "") + text + "\n").encode()
        with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600), "ab", buffering=0) as fh:
            start = fh.tell()
            if fh.write(data) != len(data):
                if mine:            # (else another one's line may stand behind it: the next entry says what is unfinished)
                    fh.truncate(start)
                raise OSError("The audit log could not be updated.")
            os.fsync(fh.fileno())


def _torn(path):
    """The bytes after the log's last newline: a line that a power cut left unfinished. 0: it ends as it should."""
    try:
        with open(path, "rb") as fh:
            size = at = fh.seek(0, os.SEEK_END)
            while at:
                begin = max(0, at - 65536)
                fh.seek(begin)
                found = fh.read(at - begin).rfind(b"\n")
                if found >= 0:
                    return size - (begin + found + 1)
                at = begin
            return size
    except FileNotFoundError:
        return 0


def verify(path, keys=()):
    """{lines, chained, signed, since, broken: [(line number, why)], torn: [line numbers]}: what of the log can be shown
    unchanged. `keys`: the signing keys, oldest first. After a line signed with one, none before it counts any more: a removed
    controller knows it. `torn`: the ends that a power cut left unfinished, as the entry after each says."""
    out = {"lines": 0, "chained": 0, "signed": 0, "since": "", "broken": [], "torn": []}
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError:
        return out
    raw = [x for x in data.split(b"\n") if x.strip()]
    before, at, odd = None, 0, 0            # (odd: the line before, when it is no entry)
    for n, x in enumerate(raw, 1):
        out["lines"] += 1
        try:
            e = json.loads(x)
        except ValueError:
            e = None
        if odd:
            if isinstance(e, dict) and e.get("torn") == len(before) and e.get("prev") == line_hash(before):
                out["torn"].append(odd)
            else:
                out["broken"].append((odd, "not an entry"))
            odd = 0
        if not isinstance(e, dict):
            before, odd = x, n
            continue
        if "prev" in e:
            if out["chained"] and before is not None and e["prev"] != line_hash(before):
                out["broken"].append((n, "the line before it was changed or removed"))
            if not out["chained"]:
                out["since"] = str(e.get("time") or "")
            out["chained"] += 1
            if "mac" in e:
                out["signed"] += 1
                fits = [i for i, k in enumerate(keys) if i >= at and util.same_mark(e["mac"], _mac(k, e))]
                if fits:
                    at = fits[0]
                elif keys:
                    out["broken"].append((n, "changed after it was written"))
        elif out["chained"]:
            out["broken"].append((n, "an entry without its chain"))
        before = x
    if odd and not data.endswith(b"\n"):        # (nothing was written since the power cut)
        out["torn"].append(odd)
    elif odd:
        out["broken"].append((odd, "not an entry"))
    return out
