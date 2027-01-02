"""Lifetime of local install media. Only a successful writer can add files to a build's note.

Keep names relative to the open output directory. Never walk a tree or follow a link, including
in a thin image (its base belongs to the publisher). A replaced file is no longer ours.
"""
import contextlib
import fcntl
import hashlib
import json
import math
import os
import re
import stat
import time

from . import util

END = ".kiwi-media.json"
DAY = 86400
DEFAULT = 7
_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
_READ = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
_NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*")
_IMAGES = (".iso", ".iso.thin", ".img", ".img.xz")
# every wording Kiwi ever wrote beside an ISO (the third stood on a control node's ISO of 13 Dec 2026, which was kept for ever)
_BARE = ("this ISO carries no role and none of its secrets\n",
         "This ISO carries no role. It has the SSH host key and the administrator password hash.\n",
         "this ISO carries no role and none of its secrets, only the machine's SSH host key\n",
         "This ISO carries no role. It has the SSH host key and its own console password hash.\n")


@contextlib.contextmanager
def _directory(root, host=""):
    # O_NOFOLLOW applies to the last component. Only the parents of the output folder may be links.
    fd = os.open(os.path.abspath(root), _DIR)
    try:
        if host:
            child = os.open(host, _DIR, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def _stamp(st):
    # Same identity as thin.stamp, without looking up a thin image's base.
    if stat.S_ISREG(st.st_mode) and st.st_nlink == 1:
        return [st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns]


def _identity(fd, name):
    try:
        return _stamp(os.stat(name, dir_fd=fd, follow_symlinks=False))
    except FileNotFoundError:
        return None


# An inode can be reused within one tick of a coarse filesystem clock. Check contents too.
# Read small files in full and two bounded samples for disk images, never gigabytes at startup.
_SAMPLE = 32768


def _fingerprint(fd, name):
    stamp = _identity(fd, name)
    if not stamp:
        return None
    with os.fdopen(os.open(name, _READ, dir_fd=fd), "rb") as f:
        if _stamp(os.fstat(f.fileno())) != stamp:
            return None
        data = f.read(_SAMPLE)
        if stamp[2] > 2 * _SAMPLE:
            f.seek(-_SAMPLE, os.SEEK_END)
        data += f.read(_SAMPLE)
        return stamp + [hashlib.sha256(data).hexdigest()]


def _matches(fd, name, saved):
    current = _identity(fd, name)
    # The device number can change on remount. Keep it for checks between open files.
    if not current or current[1:3] != saved[1:3]:
        return False
    # Ignore a touch only when we can check every byte. Writing changes the modification time too; the other one alone changes with
    # the owner, the mode or an SELinux label (restorecon), and the image would stay for good.
    if current[3] != saved[3] and current[2] > 2 * _SAMPLE:
        return False
    actual = _fingerprint(fd, name)
    return actual and actual[-1] == saved[-1] and _identity(fd, name) == current


def _read(fd, name):
    if not _identity(fd, name):
        raise ValueError
    with os.fdopen(os.open(name, _READ, dir_fd=fd), "rb") as f:
        if not _stamp(os.fstat(f.fileno())) or os.fstat(f.fileno()).st_size > 65536:
            raise ValueError
        return f.read(65537).decode()


def _save(fd, note, data):
    tmp = ".kiwi-" + os.urandom(12).hex()
    f = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600, dir_fd=fd)
    try:
        with os.fdopen(f, "w") as out:
            json.dump(data, out)
            out.write("\n")
            out.flush()
            os.fsync(out.fileno())      # (an empty note after a power cut: nobody would know the image's date any more)
        os.replace(tmp, note, src_dir_fd=fd, dst_dir_fd=fd)
        os.fsync(fd)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp, dir_fd=fd)
        raise


def _allowed(host, image, flat, name, export=False):
    if not _NAME.fullmatch(host):
        return False
    if export is True:   # An explicit --out or --output can choose a filename, never any companions.
        return name == image and bool(image) and "/" not in image and not image.startswith(".") and not image.endswith(END)
    if not _NAME.fullmatch(image):
        return False
    if flat:
        return name == image and (image.endswith(".tar") or image.startswith(host + "-") and image.endswith(".iso"))
    if image.endswith(".tar"):
        return name == image
    if image not in (host + end for end in _IMAGES + (".bu", ".preseed.cfg")):
        return False
    if name == image:
        return True
    if image.endswith((".img", ".img.xz")):
        return name in (image + ".sha256", image + ".bare", image + ".id")
    if image.startswith(host + ".iso") and name in (host + ".iso" + s for s in (".id", ".install", ".bare")):
        return True
    return (name in (host + ".bu", host + ".ign", host + ".preseed.cfg") or
            name.startswith(host + ".kiwi-server/") and bool(_NAME.fullmatch(name.split("/", 1)[1])))


def _time(value):
    return type(value) in (float, int) and 0 < value < 253402214400 and math.isfinite(value)


def _legacy_markers(image, files):
    """Only keep markers written within a day of the image."""
    base = image.removesuffix(".thin")
    for marker in (base + ".bare", base + ".id"):
        if marker in files and abs(files[marker][3] - files[image][3]) > DAY * 1_000_000_000:
            del files[marker]
    return base + ".bare" in files or base + ".id" in files


def _load(fd, image, folder, *, replacing=False):
    data = json.loads(_read(fd, image + END))
    files = data["files"]
    host = data["host"]
    if (type(data["kiwi"]) is not int or data["kiwi"] != 1 or folder and folder != host
            or not _time(data["made"]) or not _time(data["seen"]) or "wait" in data and not _time(data["wait"])
            or type(data["days"]) is not int or not 0 <= data["days"] <= 90
            or not isinstance(files, dict) or image not in files
            or not all(_allowed(host, image, not folder, n, data.get("export")) and isinstance(s, list) and len(s) == 6
                       and all(type(i) is int for i in s[:5]) and re.fullmatch("[0-9a-f]{64}", s[5]) for n, s in files.items())):
        raise ValueError
    # Only notes made on first discovery lack the export field. Check earlier notes too.
    if not replacing and "export" not in data:
        current = _identity(fd, image)
        if not current or current[1:4] != files[image][1:4] or not _legacy_markers(image, files):
            raise ValueError
    return data


def _cut_off(fd, image):
    """Whether the image's note is the beginning of one of ours and no more: a power cut while it was written. Anything else with that
    name is left alone."""
    text = ""
    try:
        text = _read(fd, image + END)
        json.loads(text)
    except json.JSONDecodeError:
        text, ours = text.strip("\0"), '{"kiwi": 1,'
        return text.startswith(ours) or ours.startswith(text)
    except (ValueError, OSError, RecursionError):
        pass
    return False


@contextlib.contextmanager
def _parent(fd, name):
    if "/" not in name:
        yield fd, name
        return
    folder, file = name.split("/")
    child = os.open(folder, _DIR, dir_fd=fd)
    try:
        yield child, file
    finally:
        os.close(child)


def _same(a, b):
    """One folder under two names: /home is a link to /var/home on an image system. A link in the folder's own place counts as another one."""
    try:
        return a == b or not (os.path.islink(a) or os.path.islink(b)) and os.path.samefile(a, b)
    except OSError:
        return False


def inside(root, host, path):
    """Whether this file lies in the output folder or in this machine's folder there: "" or the machine's name, None for elsewhere."""
    folder = os.path.dirname(os.path.abspath(path))
    return next((name for name in ("", host) if _same(folder, os.path.join(root, name) if name else root)), None)


def check_export(root, path, inputs):
    """Keep the installer archive separate from the files used to make it."""
    folder, image = os.path.split(os.path.abspath(path))
    target = os.path.realpath(path)
    if os.path.islink(path) or image.endswith(END) or target in map(os.path.realpath, inputs):
        raise util.KiwiError("Choose a separate file for the installer with --out.")
    if _same(folder, root) or _same(os.path.dirname(folder), root):
        if os.path.islink(root) or os.path.islink(folder):
            raise util.KiwiError("Choose a folder without a symbolic link for --out.")
    if os.path.lexists(path + END):
        try:
            with _directory(folder) as fd:
                if _load(fd, image, "", replacing=True).get("export") is True:
                    return
        except (OSError, KeyError, TypeError, ValueError, RecursionError):
            pass
        raise util.KiwiError("This file already has a media record. Choose another file with --out.")


def record(root, host, path, files=(), made=None, keep=DEFAULT, *, export=False):
    """Call under the build lock. Only include the paths actually produced by this invocation."""
    folder, image = os.path.split(os.path.abspath(path))
    root = os.path.abspath(root)
    at = inside(root, host, path)
    if at is None or not _allowed(host, image, not at, image, export):
        return
    try:
        with _directory(root, at) as fd:
            note = image + END
            try:
                os.stat(note, dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                if not _cut_off(fd, image):         # (that one is written anew)
                    _load(fd, image, at, replacing=True)
            stamp = _fingerprint(fd, image)
            if not stamp:
                return
            owned = {image: stamp}
            for p in files:
                name = os.path.relpath(p, folder)
                if _allowed(host, image, not at, name, export):
                    with _parent(fd, name) as (parent, file):
                        other = _fingerprint(parent, file)
                        if other:
                            owned[name] = other
            now = time.time()
            keep = keep if type(keep) is int and 0 <= keep <= 90 else DEFAULT
            _save(fd, note, dict(kiwi=1, host=host, made=made if _time(made) else now, seen=now,
                                 days=keep, files=owned, export=export))
            return True
    except (OSError, KeyError, TypeError, ValueError, RecursionError) as e:
        util.warn("Kiwi could not date %s (%s)." % (path, str(e) or "invalid note"))


def created(path, root=None):
    folder, image = os.path.split(os.path.abspath(path))
    parent, host = os.path.split(folder)
    if root is not None:
        root = os.path.abspath(root)
        if _same(folder, root):
            parent, host = root, ""
        elif not _same(parent, root):
            return
    try:
        # Without an explicit root, check both folders even for a custom export name.
        with _directory(parent, host) as fd:
            data = _load(fd, image, host if root is not None or image.startswith(host + ".") else "")
            saved = data["files"][image]
            if _identity(fd, image) == saved[:5] or _matches(fd, image, saved):
                return data["made"]
    except (OSError, KeyError, TypeError, ValueError, RecursionError):
        pass


@contextlib.contextmanager
def _unused(fd, image):
    """Match the download, stick and SD card readers on the open file, before adoption or removal."""
    try:
        st = os.stat(image, dir_fd=fd, follow_symlinks=False)
    except FileNotFoundError:
        yield None  # Early removal of an ISO can leave its Ignition or preseed behind.
        return
    if not _stamp(st):
        raise ValueError
    with os.fdopen(os.open(image, _READ, dir_fd=fd), "rb") as source:
        fcntl.flock(source, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if _stamp(os.fstat(source.fileno())) != _stamp(st):
            raise ValueError
        yield source


def _legacy_record(fd, host, image, stamp):
    """An existing install record must match this copy of the ISO."""
    from . import targets
    iso = host + ".iso"
    rec = json.loads(_read(fd, iso + ".install"))
    mid = _read(fd, iso + ".id").strip()
    system = targets.get(rec["target"])
    if (system is targets.NONE or not system.media.RECORDED or not isinstance(rec["erase"], list)
            or not isinstance(rec["mirror"], list) or not isinstance(rec["stamp"], list)
            or len(rec["stamp"]) != (5 if image == iso else 10)
            or rec["name"] != host or rec["id"] != mid or not re.fullmatch("[0-9a-f]{16}", mid)
            or not re.fullmatch("[0-9a-f]{64}", rec["sha256"]) or not isinstance(rec["bare"], bool)
            or type(rec["stamp"][0]) is not int or rec["stamp"][1:5] != stamp[1:]):
        raise ValueError
    return rec


def _legacy(fd, host, image, now, days):
    stamp = _identity(fd, image)
    if not stamp:
        return
    base = image.removesuffix(".thin")
    record, mid, bare = base + ".install", base + ".id", base + ".bare"
    try:
        os.stat(record, dir_fd=fd, follow_symlinks=False)
    except FileNotFoundError:
        rec = None
        markers = []
        with contextlib.suppress(ValueError):
            if re.fullmatch(r"[0-9a-fA-F]{16}\n?", _read(fd, mid)):
                markers.append(mid)
    else:
        if base != host + ".iso":
            return
        rec = _legacy_record(fd, host, image, stamp)
        markers = [record, mid]
    with contextlib.suppress(ValueError):
        if (not rec or rec["bare"]) and _read(fd, bare) in _BARE:
            markers.append(bare)
    if not markers:
        return
    with _unused(fd, image) as source:
        if not source:
            return
        files = {p: _fingerprint(fd, p) for p in [image, *markers]}
        if not all(files.values()) or files[image][:5] != stamp or not _legacy_markers(image, files):
            return
        if rec and image == base and stamp[2] <= 2 * _SAMPLE and files[image][-1] != rec["sha256"]:
            return
        _save(fd, image + END, dict(kiwi=1, host=host, made=now, seen=now, days=days, files=files))


def _due(fd, note, data, now, days):
    changed = days is not None and days != data["days"]
    if changed:
        data["days"] = days
    elapsed = now - data["seen"]
    deadline = data["made"] + data["days"] * DAY
    if data["days"] and now >= deadline:
        # Only a look after the deadline can start the hour.
        wait = data.get("wait", 0)
        if elapsed >= 0 and wait - 3600 >= deadline:
            return now >= wait
        if 0 <= elapsed <= DAY and not wait:
            return True
        data["wait"] = now + 3600
    else:
        data.pop("wait", None)
    if changed or elapsed:
        data["seen"] = now
        _save(fd, note, data)
    return False


@contextlib.contextmanager
def _idle(root, host):
    """Take util.dir_lock's build lock without creating a file, following a link or re-entering a writer."""
    name = ".build-" + host
    try:
        lock = os.open(name, _READ, dir_fd=root)
    except FileNotFoundError:
        # The first writer locks the directory before creating the lock file.
        lock = os.open(".", _DIR, dir_fd=root)
        name = None
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if name is None and _identity(root, ".build-" + host):
            raise BlockingIOError
        yield
    finally:
        os.close(lock)


def _expire(fd, folder, image, data, removed):
    files = data["files"]
    note = image + END
    note_stamp = _identity(fd, note)
    with _unused(fd, image) as source:
        if source and not _matches(fd, image, files[image]):
            return
        deleted = False
        # The primary stays until all owned companions are gone, so an error is retryable.
        for name, saved in files.items():
            if name == image:
                continue
            try:
                with _parent(fd, name) as (parent, file):
                    if _matches(parent, file, saved):
                        os.unlink(file, dir_fd=parent)
                        deleted = True
            except (FileNotFoundError, NotADirectoryError):
                continue  # the installer directory went away or became a link
            except OSError as e:
                util.warn("Kiwi could not remove %s (%s)." % (os.path.join(folder, name), e))
                return
        if source:
            if _identity(fd, image) != _stamp(os.fstat(source.fileno())):
                return
            try:
                os.unlink(image, dir_fd=fd)
            except OSError as e:
                util.warn("Kiwi could not remove %s (%s)." % (os.path.join(folder, image), e))
                return
            deleted = True
        if deleted:
            removed(data["host"])
        if note_stamp and note_stamp == _identity(fd, note):
            os.unlink(note, dir_fd=fd)


def _candidates(fd, folder, until, busy, host=""):
    """Read only the output folder and its immediate machine folders, within the PC's startup budget."""
    with os.scandir(fd) as entries:
        for entry in entries:
            if until is not None and time.monotonic() >= until:
                break
            name = entry.name
            if name.endswith(END):
                yield fd, folder, host, name
            elif host:
                if name in (host + end for end in _IMAGES):
                    yield fd, folder, host, name
            elif name not in busy and _NAME.fullmatch(name) and entry.is_dir(follow_symlinks=False):
                try:
                    sub = os.open(name, _DIR, dir_fd=fd)
                    try:
                        yield from _candidates(sub, os.path.join(folder, name), until, busy, name)
                    finally:
                        os.close(sub)
                except (NotADirectoryError, FileNotFoundError):
                    continue


def sweep(root, days=DEFAULT, now=None, removed=lambda name: None, busy=(), until=None, audit_lock=contextlib.nullcontext):
    if days is not None and (type(days) is not int or not 0 <= days <= 90):
        return
    now = time.time() if now is None else now
    if not _time(now):
        return
    try:
        with _directory(root) as top:
            for fd, folder, host, note in _candidates(top, root, until, busy):
                try:
                    if not note.endswith(END):
                        with _idle(top, host):
                            try:
                                os.stat(note + END, dir_fd=fd, follow_symlinks=False)
                            except FileNotFoundError:
                                _legacy(fd, host, note, now, days or 0)  # locked and no setting yet: start the clock and keep it
                        continue
                    image = note[:-len(END)]
                    if host and host not in busy and _cut_off(fd, image):
                        with _idle(top, host):
                            if _cut_off(fd, image):
                                os.unlink(note, dir_fd=fd)      # the next look dates the image anew, when it is surely one of ours
                        continue
                    owner = host or _load(fd, image, host)["host"]
                    if owner in busy:
                        continue
                    with _idle(top, owner):
                        data = _load(fd, image, host)
                        if owner == data["host"] and _due(fd, note, data, now, days):
                            with audit_lock():
                                _expire(fd, folder, image, data, removed)
                except (ValueError, KeyError, TypeError, RecursionError, BlockingIOError, util.LockBusy):
                    continue
                except OSError as e:
                    util.warn("Kiwi could not clean up %s (%s)." % (os.path.join(folder, note), e))
    except FileNotFoundError:
        pass
    except OSError as e:
        util.warn("Kiwi could not check %s (%s)." % (root, e))


def days(defaults):
    value = defaults.get("install_media_days", DEFAULT)
    if type(value) is not int or not 0 <= value <= 90:
        raise ValueError("Set defaults.install_media_days to a whole number from 0 to 90.")
    return value


def setting(path):
    """Read only the network file. It can be absent while the control node's store is locked."""
    import yaml
    try:
        data = yaml.load(util.read_text(path), Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader))
        return days(data.get("defaults") or {})
    except FileNotFoundError:
        return None
    except (OSError, ValueError, AttributeError, yaml.YAMLError, RecursionError):
        return 0  # keep everything until the settings are readable


def line(made, days):
    if not _time(made) or type(days) is not int or not 0 <= days <= 90:
        return ""
    return "It will be deleted on %s." % util.at(made + days * DAY, "%-d %b") if days else "Kiwi keeps this file."


def announce(fleet, path, root=None):
    text = line(created(path, root), fleet.defaults.get("install_media_days", DEFAULT))
    if text:
        util.say(text)


def local(path, root, now=None):
    """The PC's audit uses the same chain as a login shown from the command line."""
    from . import auditchain
    import getpass
    folder = os.path.dirname(os.path.abspath(path))
    directory = os.path.join(folder, "control")

    def removed(name):
        auditchain.append(os.path.join(directory, "audit.jsonl"), {
            "time": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "user": getpass.getuser(),
            "what": "install media removed", "hosts": [name]}, auditchain.key_from_seed(folder))

    try:
        until = time.monotonic() + 0.075
        with _directory(root):
            keep = setting(path)
        sweep(root, keep, now, removed, until=until, audit_lock=lambda: util.dir_lock(directory, timeout=0))
    except (FileNotFoundError, NotADirectoryError):
        pass
    except Exception as e:  # Cleanup cannot prevent a command or the app from starting.
        util.warn("Kiwi could not check %s (%s)." % (root, e))
