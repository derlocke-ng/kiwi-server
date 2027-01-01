"""Install media onto a USB stick, as image writers do it (GNOME Disks, Fedora Media Writer): the stick opened for
writing through UDisks2 on the system bus, polkit asking the person at the computer where it wants to. The same in
the installed app and in the Flatpak (its permission: org.freedesktop.UDisks2 on the system bus), and no sudo dd.

Only a whole drive on USB (or one the system calls removable) is written, never a partition and never a disk the
system runs from or one in use. Only desktop mounts are unmounted (UDisks2 refuses to open a drive in use for writing). The drive
written is the one that was asked about: a stick pulled and another one plugged in under its name is refused."""
import hashlib
import json
import os
import re
import subprocess

from . import card, thin, util
from .util import KiwiError

UDISKS = "org.freedesktop.UDisks2"
ROOT = "/org/freedesktop/UDisks2"
BLOCK, DRIVE, FS, PART = (UDISKS + "." + i for i in ("Block", "Drive", "Filesystem", "Partition"))
CHUNK = 4 * 1024 * 1024
# a D-Bus call waits this long (ms): polkit's dialog waits for the person at the computer, and the bus's own 25 s cut
# the first real write off while the password was typed (the trial of 26 Dec 2026)
A_PERSON = 2 ** 31 - 1
A_MOMENT = 30 * 1000    # what asks nobody (the list of drives): a UDisks2 that hangs is an error, not a wait
SWAP = UDISKS + ".Swapspace"
# mount points of the running system: a drive that holds one is the computer's own, wherever it is plugged in
SYSTEM_MOUNTS = re.compile(r"/(boot|efi|usr|var|etc|home|opt|srv|sysroot|root)?(/.*)?")


def usb_sticks():
    """[(device, size and model)] of the USB drives plugged in right now (the computer's lsblk); None where they could
    not be listed (no lsblk, no answer): that is not the same as none plugged in."""
    try:
        r = subprocess.run(util.on_host(["lsblk", "-dnpo", "NAME,TRAN,RM,SIZE,MODEL"]), capture_output=True, text=True,
                           timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if r.returncode != 0:
        return None
    out = []
    for line in r.stdout.splitlines():
        f = line.split(None, 4)
        if len(f) >= 4 and f[1] == "usb":
            out.append((f[0], " ".join(f[3:])))
    return out


def _text(v):
    """A UDisks2 byte string (ay, NUL-terminated) as text."""
    return bytes(v or b"").rstrip(b"\0").decode(errors="replace") if not isinstance(v, str) else v


class Bus:
    """UDisks2 on the system bus, through Gio (the app's GObject, also in the Flatpak)."""

    def __init__(self):
        try:
            import gi
            gi.require_version("Gio", "2.0")
            from gi.repository import Gio, GLib
        except (ImportError, ValueError):
            raise KiwiError("writing a USB stick needs python3-gobject (the app's GTK for Python): install it, or "
                            "write the file with an image writer (Fedora Media Writer, GNOME Disks)")
        self.Gio, self.GLib = Gio, GLib
        try:
            self.conn = Gio.bus_get_sync(Gio.BusType.SYSTEM, None)
        except GLib.Error as e:
            raise KiwiError("the system bus does not answer: %s" % e.message)

    def _call(self, path, iface, method, signature, args, reply, fds=False, wait=A_PERSON):
        Gio, GLib = self.Gio, self.GLib
        flags = Gio.DBusCallFlags.ALLOW_INTERACTIVE_AUTHORIZATION      # polkit may ask the person at the computer
        try:
            if fds:
                v, got = self.conn.call_with_unix_fd_list_sync(UDISKS, path, iface, method, GLib.Variant(signature, args),
                                                                GLib.VariantType(reply), flags, wait, None, None)
                return v.unpack(), (got.steal_fds() if got else [])
            return self.conn.call_sync(UDISKS, path, iface, method, GLib.Variant(signature, args) if signature else None,
                                       GLib.VariantType(reply), flags, wait, None).unpack()
        except GLib.Error as e:
            if "NotAuthorized" in (Gio.DBusError.get_remote_error(e) or ""):
                raise util.NamedError("not-allowed", "the computer did not allow writing the stick (its password dialog "
                                      "was closed or refused)")
            raise KiwiError("UDisks2: %s" % said(e.message))

    def objects(self):
        """{object path: {interface: {property: value}}}, as UDisks2's object manager has them."""
        return self._call(ROOT, "org.freedesktop.DBus.ObjectManager", "GetManagedObjects", None, None,
                          "(a{oa{sa{sv}}})", wait=A_MOMENT)[0]

    def unmount(self, path):
        self._call(path, FS, "Unmount", "(a{sv})", ({},), "()")

    def open_for_writing(self, path, mode="w"):
        """The block device open for writing, as a file descriptor of this process (O_EXCL: refused while in use); `mode`
        "rw" to read it back too (an SD card, card.py)."""
        GLib = self.GLib
        flags = GLib.Variant("i", os.O_EXCL | os.O_CLOEXEC)
        (index,), fds = self._call(path, BLOCK, "OpenDevice", "(sa{sv})", (mode, {"flags": flags}), "(h)", fds=True)
        fd = fds[index]
        for other in fds:
            if other != fd:
                os.close(other)
        return fd


def said(message):
    """UDisks2's error without D-Bus's prefix (Gio's strip_remote_error answers True, not the text)."""
    return re.sub(r"^GDBus\.Error:[\w.-]+:\s*", "", message or "") or "failed"


def _drive_of(objects, device):
    """(block object, its block properties, its drive's properties) of the device path, or a KiwiError why not."""
    real = os.path.realpath(device)
    for path, ifaces in objects.items():
        b = ifaces.get(BLOCK)
        if not b:
            continue
        names = {_text(b.get("Device")), _text(b.get("PreferredDevice"))} | {_text(s) for s in b.get("Symlinks") or []}
        if device in names or real in names:
            if PART in ifaces:
                raise KiwiError("%s is a partition: name the whole stick (%s without its number)" % (device, device))
            drive = (objects.get(b.get("Drive")) or {}).get(DRIVE) or {}
            return path, b, drive
    raise KiwiError("%s: no such drive on this computer" % device)


def _lsblk(b):
    """lsblk's entry of a drive (its block properties), or None: what the kernel has now. UDisks2 follows a moment later."""
    dev = _text(b.get("Device"))
    try:
        text, _links = card.here() or ("", {})
        return next(d for d in json.loads(text)["blockdevices"] if (d.get("path") or "/dev/" + d["name"]) == dev)
    except (ValueError, KeyError, TypeError, StopIteration):
        return None


def _parts(disk, mounted=False):
    """The parts of lsblk's entry that hold something, as _content: its partitions, else the whole of it with a file system on it
    (`mounted`: also one whose kind nobody knows)."""
    parts = [x for x in list(card._walk(disk))[1:] if x.get("type") == "part"] if disk else []
    return parts or ([disk] if disk and (disk.get("fstype") or mounted and card._mounts(disk)) else [])


def check(objects, device, size):
    """The block object to write `size` bytes to, after the checks; a KiwiError says why not."""
    path, b, drive = _drive_of(objects, device)
    if drive.get("ConnectionBus") != "usb" and not drive.get("Removable") and not drive.get("MediaRemovable"):
        raise KiwiError("%s is not a USB stick: only a USB or removable drive is written" % device)
    runs = _runs_the_system(objects, b.get("Drive"))
    if b.get("HintSystem") or (runs and runs != "swap"):
        raise KiwiError("%s holds this computer's system%s: it is not written" % (device, " (%s)" % runs if runs else ""))
    if int(b.get("Size") or 0) < size:
        raise KiwiError("%s holds %d MB, the file has %d MB" % (device, int(b.get("Size") or 0) // 10 ** 6, size // 10 ** 6))
    # UDisks knows the current mounts. lsblk sees the holders even when the desktop has no driver for them.
    disk = _lsblk(b)
    if disk is None:
        raise KiwiError("%s: could not check the drive with lsblk. Check the drive and try again" % device)
    everything = list(card._walk(disk))
    mounts = [m for x in everything for m in card._mounts(x)]
    mounts.extend(_text(m) for fs in mounted_on(objects, path) for m in objects[fs][FS]["MountPoints"])
    if runs == "swap":
        mounts.append("[SWAP]")
    _why, todo = card.in_use(everything, mounts, members=False)
    if todo:
        raise KiwiError("%s: %s" % (device, todo))
    return path


def _runs_the_system(objects, drive):
    """A mount point of the running system, or swap in use, on that drive (any of its partitions), or ''."""
    for path, ifaces in sorted(objects.items()):
        b = ifaces.get(BLOCK)
        if not b or not drive or drive == "/" or b.get("Drive") != drive:
            continue
        for m in (ifaces.get(FS) or {}).get("MountPoints") or []:
            if SYSTEM_MOUNTS.fullmatch(_text(m)):
                return _text(m)
        if (ifaces.get(SWAP) or {}).get("Active"):
            return "swap"
    return ""


def _looks(objects, path, mounted=True):
    """What UDisks2 and what lsblk find on a drive, two lists of (block, label, kind): its partitions, else the whole of it with a file
    system on it (`mounted`: also one whose kind nobody knows, which only its mount shows)."""
    b = (objects.get(path) or {}).get(BLOCK) or {}
    return [(os.path.basename(_text(x.get("Device"))), x.get("IdLabel") or "", x.get("IdType") or "")
            for x in _content(objects, path) or ([b] if mounted and mounted_on(objects, path) else [])], \
        [(x.get("name") or "", x.get("label") or "", x.get("fstype") or "") for x in _parts(_lsblk(b), mounted)]


def which(objects, path, mounted=True):
    """What tells the drive of this block object from the next one plugged in under its name, a stick of the same make without a
    serial number too: its drive, its size, and since when it (its card, in a reader) is there. And what is on it, for UDisks2 and for
    lsblk (_looks): a drive that was empty when a person was asked is not written once its partitions show (udev was not through yet), or got
    some meanwhile. `mounted` False: without what only its mount shows, for the looks after it is unmounted."""
    b = (objects.get(path) or {}).get(BLOCK) or {}
    drive = (objects.get(b.get("Drive")) or {}).get(DRIVE) or {}
    said = [b.get("Drive"), b.get("Size"), drive.get("TimeDetected"), drive.get("TimeMediaDetected"), *_looks(objects, path, mounted)]
    return hashlib.sha256(repr(said).encode()).hexdigest()[:16]


def pin(objects, device):
    """(which drive it is, the device's stable name, its /dev name): the stable name (/dev/disk/by-id/…) is
    the stick's own, not the next one's that gets its /dev/sdX."""
    path, b, _drive = _drive_of(objects, device)
    links = sorted(_text(s) for s in b.get("Symlinks") or [] if _text(s).startswith("/dev/disk/by-id/"))
    stable = ([s for s in links if "/usb-" in s] or links or [device])[0]
    return which(objects, path), stable, _text(b.get("Device")) or device


def not_removable(objects, device):
    """'500 GB Samsung T7' (its size and model) of a drive the system does not call removable (a USB disk), or ''."""
    _path, b, drive = _drive_of(objects, device)
    if drive.get("Removable") or drive.get("MediaRemovable"):
        return ""
    model = " ".join(x for x in (drive.get("Vendor"), drive.get("Model")) if x and x.strip()) or "no model name"
    return "%d GB %s" % (round(int(b.get("Size") or 0) / 10 ** 9), model)


def _content(objects, path):
    """The blocks of a drive that hold something: its partitions, else the whole of it when that is one file system."""
    b = (objects.get(path) or {}).get(BLOCK) or {}
    same = b.get("Drive") or "/"
    found = [i[BLOCK] for p, i in sorted(objects.items()) if BLOCK in i and p != path
             and ((i.get(PART) or {}).get("Table") == path or same != "/" and i[BLOCK].get("Drive") == same)]
    return found or ([b] if b.get("IdUsage") or b.get("IdType") else [])


def on_it(objects, device):
    """What is on the drive, ["KIWI (vfat)", "sdb2 (ext4)", …]: its partitions, or a file system on the whole of it (also a mounted one
    whose kind nobody knows). UDisks2 and lsblk can differ for a moment: what either of them finds is on it. [] is empty."""
    path, _b, _drive = _drive_of(objects, device)
    found = {}
    for look in _looks(objects, path):          # (lsblk's second: the kernel's word is the newer one)
        for name, label, kind in look:
            was = found.get(name, ("", ""))
            found[name] = (label or was[0], kind or was[1])
    return ["%s (%s)" % (label or name, kind or "no file system") for name, (label, kind) in found.items()]


def about(devices, bus=None):
    """{/dev/sdX: (its stable name, its not_removable line, which drive it is, what is on it)} of these devices, as UDisks2 has
    them now; {} where it cannot say."""
    try:
        objects = (bus or Bus()).objects()
    except KiwiError:
        return {}
    out = {}
    for d in devices:
        try:
            drive, stable, _shown = pin(objects, d)
            out[d] = (stable, not_removable(objects, d), drive, on_it(objects, d))
        except KiwiError:
            pass
    return out


def mounted_on(objects, block_path):
    """The file systems of that drive that are mounted (the drive's own, its partitions')."""
    drive = (objects.get(block_path) or {}).get(BLOCK, {}).get("Drive")
    out = []
    for path, ifaces in sorted(objects.items()):
        fs, b = ifaces.get(FS), ifaces.get(BLOCK)
        if fs and b and b.get("Drive") == drive and fs.get("MountPoints"):
            out.append(path)
    return out


def _source(image, sha256=None):
    src = thin.shared_file(image)
    try:
        verify(src, sha256)
        return src
    except BaseException:
        src.close()
        raise


RECORDS = (((".iso",), ".install"), ((".img", ".img.xz"), ".sha256"))        # which files have one, and what it is called (verify)


def recorded(image):
    """Whether a build left the sum of this file beside it."""
    return any(image.endswith(kinds) and os.path.lexists(image + beside) for kinds, beside in RECORDS)


def verify(src, sha256=None):
    """The open file is what its build record, or `sha256`, says: read once, and back at its start."""
    from . import install
    image = src.name
    # A starter stick or a file downloaded on its own has no build record. Never lose the sum the app sent.
    if image.endswith(".iso") and os.path.lexists(image + ".install"):
        rec = install.built(image)
        if not rec or sha256 is not None and sha256 != rec["sha256"]:
            raise KiwiError(install.MAKE_AGAIN)
        sha256 = rec["sha256"]
    if image.endswith((".img", ".img.xz")) and os.path.lexists(image + ".sha256"):
        recorded = card.build_sum(image)
        if sha256 is not None and sha256.lower() != recorded:
            raise KiwiError(install.MAKE_AGAIN)
        sha256 = recorded
    if sha256 is not None:
        src.seek(0)
        digest = hashlib.sha256()
        for chunk in iter(lambda: src.read(CHUNK), b""):
            digest.update(chunk)
        if digest.hexdigest() != sha256.lower():
            raise KiwiError(install.MAKE_AGAIN)
        src.seek(0)


def write(image, device, bus=None, progress=None, drive=None):
    """`image` onto the USB stick `device` (/dev/sdX): everything on it is erased. `progress(done, total)` now and
    then. `drive`: the drive (pin) the person was asked about; another one under that name is refused. Returns the
    bytes written."""
    with _source(image) as src:
        return write_open(src, device, bus, progress, drive)


def write_open(src, device, bus=None, progress=None, drive=None):
    # The size check and the write must use the same file, even across the password dialog.
    image, total = src.name, os.fstat(src.fileno()).st_size
    if not total:
        raise KiwiError("%s is empty: nothing written" % image)
    bus = bus or Bus()
    objects = bus.objects()
    path = check(objects, device, total)
    drive = which(objects, path) if drive is None else drive
    changed = KiwiError("%s is another drive now than the one asked about (a stick was changed, or what is on it): nothing written" % device)
    if which(objects, path) != drive:
        raise changed
    drive = which(objects, path, mounted=False)
    for fs in mounted_on(objects, path):
        # Another partition may have been mounted by hand while the desktop asked about the first one, or something on it opened.
        objects = bus.objects()
        if check(objects, device, total) != path or which(objects, path, mounted=False) != drive or fs not in mounted_on(objects, path):
            raise changed
        bus.unmount(fs)
    fd = bus.open_for_writing(path)
    done, step = 0, max(total // 10, CHUNK)
    try:
        objects = bus.objects()
        if check(objects, device, total) != path or which(objects, path, mounted=False) != drive:
            raise changed
        while done < total:
            chunk = src.read(min(CHUNK, total - done))
            if not chunk:
                break
            view = memoryview(chunk)
            while view:
                n = os.write(fd, view)
                view = view[n:]
            before, done = done, done + len(chunk)
            if progress and (done // step != before // step or done == total):
                progress(done, total)
        if done != total or os.fstat(src.fileno()).st_size != total:
            raise KiwiError("%s changed while it was written (%d of %d MB): the stick is not usable; write it "
                            "again" % (image, done // 10 ** 6, total // 10 ** 6))
        os.fsync(fd)        # on the stick, not in the computer's cache, before it is said to be done
    finally:
        os.close(fd)
    return done
