"""The live image has no first-boot role or installer."""
from ..coreos import media
from ..coreos.media import CONFIG, ENDS, FILES, LOCAL_SUFFIX, RECORDED, TOOLS, TYPES, ROLE_ON, convert, ignition, suffix  # noqa: F401

DONE = (2, "done — boot from it every time; kiwi-server ram-watch (or apply) applies the role after every boot")


def check_offline():
    from . import live
    live.check_offline()


def render(renderer, host, script, version):
    from . import live
    media.prepare_ignition(renderer, host)
    return {"bu": (live.render(host), 0o600)}


def build(tc, host, o, cache_dir, produced):
    from ... import util
    from . import live
    from ..coreos.iso import require_ignition
    require_ignition(host, o, produced)
    util.make_folder(o.media, 0o777)
    live.iso(tc, host, o.ign, o.iso, cache_dir)
    return "This ISO carries no role. It has the SSH host key and the administrator password hash.\n"


def instructions(host, disk):
    return ["%s.bu / %s.ign" % (host.name, host.name),
            "    Butane and Ignition of the live system. " + boot_words(disks(host)["scratch"]),
            "    It carries the SSH host key and the administrator password hash. Find the password in Logins.", "",
            "%s.iso" % host.name,
            "    The whole system: boot from it every time (a hosting provider's CD-ROM, a USB stick).",
            "    After every boot it waits; kiwi-server ram-watch (or apply) applies its role.",
            "    A new OS image is the OS update: kiwi-server update makes it and starts the master from it.", ""]


def disks(h):
    from . import live
    return {"scratch": live.settings(h)["scratch_disk"], "erase": [], "mirror": []}


def new_id():
    # There is no installer to make one. Never inherit a disk installer's id.
    import os
    return os.urandom(8).hex()


def boot_words(scratch):
    """A RAM master starts from its image. A scratch disk (targets/coreos_ram/live.py) is the one disk it does erase."""
    if scratch:
        return "It starts from its OS image in RAM. The scratch disk %s is erased at every boot." % scratch
    return "It starts from its OS image in RAM and its disk stays as it is."


def describe(host):
    from .. import _media
    return dict(_media.describe(host), scratch_disk=disks(host)["scratch"])
