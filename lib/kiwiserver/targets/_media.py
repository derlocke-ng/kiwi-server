"""Shared disk installer operations and the read-only defaults for an unset target."""
import os

CONFIG = "bu"
ROLE_ON = "CoreOS/uCore"
TYPES = {"iso": "application/x-iso9660-image"}
LOCAL_SUFFIX = ".iso"
RECORDED = True
DONE = (0, "done — this install media wipes its machine's disk on boot; label it")


def suffix(host):
    return LOCAL_SUFFIX


def ignition(o):
    return os.path.isfile(o.ign)


def prepare(host, o, thin_iso=False):
    """Check before replacing any previous ISO."""
    from .. import iso, thin, util
    if not host.cfg.get("disk"):
        raise util.KiwiError("%s: disk: is required to build an ISO (it is wiped on boot)" % host.name)
    util.make_folder(o.media, 0o777)
    iso.room_for(os.path.dirname(o.media), host.name, iso.THIN_ROOM if thin_iso and thin.wanted() else iso.MEDIA_ROOM)
    thin.drop(o.iso)


def disk_instructions(host, disk):
    return ["%s.iso" % host.name,
            "    Boot it and walk away: it installs to %s WITHOUT ASKING, reboots, and" % disk,
            "    the role runs on first boot. Write it with:",
            "        kiwi-server stick %s.iso /dev/sdX" % host.name, "",
            "On the machine:",
            "    journalctl -u kiwi-role -f            follow the first boot",
            "    cat /var/lib/kiwi-server/role.done    when it finished",
            "From this controller:",
            "    kiwi-server apply <network> %s    run the role again (the machine keeps no copy of it: its secrets)" % host.name, ""]


def disks(h):
    return {"scratch": "", "erase": [], "mirror": []}


def describe(host):
    return dict(builder="", kernel_build=False, scratch_disk="", disk=host.cfg.get("disk"),
                on_done=(host.cfg.get("install") or {}).get("on_done", "poweroff"))
