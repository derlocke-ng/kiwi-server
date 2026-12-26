"""Install media onto a USB stick, as image writers do it (GNOME Disks, Fedora Media Writer): the stick opened for
writing through UDisks2 on the system bus, polkit asking the person at the computer where it wants to. The same in
the installed app and in the Flatpak (its permission: org.freedesktop.UDisks2 on the system bus), and no sudo dd.

Only a whole drive on USB (or one the system calls removable) is written, never a partition and never a disk the
system runs from; its file systems are unmounted first (UDisks2 refuses to open a drive in use for writing)."""
import os
import subprocess

from . import util
from .util import KiwiError

UDISKS = "org.freedesktop.UDisks2"
ROOT = "/org/freedesktop/UDisks2"
BLOCK, DRIVE, FS, PART = (UDISKS + "." + i for i in ("Block", "Drive", "Filesystem", "Partition"))
CHUNK = 4 * 1024 * 1024
# a D-Bus call waits this long (ms): polkit's dialog waits for the person at the computer, and the bus's own 25 s cut
# the first real write off while the password was typed (the trial of 26 Dec 2026)
A_PERSON = 2 ** 31 - 1


def usb_sticks():
    """[(device, size and model)] of the USB drives plugged in right now (the computer's lsblk)."""
    try:
        r = subprocess.run(util.on_host(["lsblk", "-dnpo", "NAME,TRAN,RM,SIZE,MODEL"]), capture_output=True, text=True,
                           timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return []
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

    def _call(self, path, iface, method, signature, args, reply, fds=False):
        Gio, GLib = self.Gio, self.GLib
        flags = Gio.DBusCallFlags.ALLOW_INTERACTIVE_AUTHORIZATION      # polkit may ask the person at the computer
        try:
            if fds:
                v, got = self.conn.call_with_unix_fd_list_sync(UDISKS, path, iface, method, GLib.Variant(signature, args),
                                                                GLib.VariantType(reply), flags, A_PERSON, None, None)
                return v.unpack(), (got.steal_fds() if got else [])
            return self.conn.call_sync(UDISKS, path, iface, method, GLib.Variant(signature, args) if signature else None,
                                       GLib.VariantType(reply), flags, A_PERSON, None).unpack()
        except GLib.Error as e:
            if "NotAuthorized" in (Gio.DBusError.get_remote_error(e) or ""):
                raise util.NamedError("not-allowed", "the computer did not allow writing the stick (its password dialog "
                                      "was closed or refused)")
            raise KiwiError("UDisks2: %s" % (Gio.DBusError.strip_remote_error(e) or e.message))

    def objects(self):
        """{object path: {interface: {property: value}}}, as UDisks2's object manager has them."""
        return self._call(ROOT, "org.freedesktop.DBus.ObjectManager", "GetManagedObjects", None, None,
                          "(a{oa{sa{sv}}})")[0]

    def unmount(self, path):
        self._call(path, FS, "Unmount", "(a{sv})", ({},), "()")

    def open_for_writing(self, path):
        """The block device open for writing, as a file descriptor of this process (O_EXCL: refused while in use)."""
        GLib = self.GLib
        flags = GLib.Variant("i", os.O_EXCL | os.O_CLOEXEC)
        (index,), fds = self._call(path, BLOCK, "OpenDevice", "(sa{sv})", ("w", {"flags": flags}), "(h)", fds=True)
        fd = fds[index]
        for other in fds:
            if other != fd:
                os.close(other)
        return fd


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


def check(objects, device, size):
    """The block object to write `size` bytes to, after the checks; a KiwiError says why not."""
    path, b, drive = _drive_of(objects, device)
    if drive.get("ConnectionBus") != "usb" and not drive.get("Removable") and not drive.get("MediaRemovable"):
        raise KiwiError("%s is not a USB stick: only a USB or removable drive is written" % device)
    if int(b.get("Size") or 0) < size:
        raise KiwiError("%s holds %d MB, the file has %d MB" % (device, int(b.get("Size") or 0) // 10 ** 6, size // 10 ** 6))
    return path


def mounted_on(objects, block_path):
    """The file systems of that drive that are mounted (the drive's own, its partitions')."""
    drive = (objects.get(block_path) or {}).get(BLOCK, {}).get("Drive")
    out = []
    for path, ifaces in sorted(objects.items()):
        fs, b = ifaces.get(FS), ifaces.get(BLOCK)
        if fs and b and b.get("Drive") == drive and fs.get("MountPoints"):
            out.append(path)
    return out


def write(image, device, bus=None, progress=None):
    """`image` onto the USB stick `device` (/dev/sdX): everything on it is erased. `progress(done, total)` now and
    then. Returns the bytes written."""
    total = os.path.getsize(image)
    bus = bus or Bus()
    objects = bus.objects()
    path = check(objects, device, total)
    for fs in mounted_on(objects, path):
        bus.unmount(fs)
    fd = bus.open_for_writing(path)
    done, step = 0, max(total // 10, CHUNK)
    try:
        with open(image, "rb") as src:
            while True:
                chunk = src.read(CHUNK)
                if not chunk:
                    break
                view = memoryview(chunk)
                while view:
                    n = os.write(fd, view)
                    view = view[n:]
                before, done = done, done + len(chunk)
                if progress and (done // step != before // step or done == total):
                    progress(done, total)
        os.fsync(fd)        # on the stick, not in the computer's cache, before it is said to be done
    finally:
        os.close(fd)
    return done
