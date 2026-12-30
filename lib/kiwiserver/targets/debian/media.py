"""The answers and files embedded in the Debian installer."""
from .. import _media
from .._media import DONE, LOCAL_SUFFIX, RECORDED, TYPES, describe, disks, suffix  # noqa: F401

CONFIG = "preseed"
ROLE_ON = "Debian"
TOOLS = ("xorriso",)
FILES = {"preseed": ".preseed.cfg", "files": ".kiwi-server"}
ENDS = (LOCAL_SUFFIX,)


def install_cache(here):
    """The first apt proxy with a known address on the installer's LAN."""
    return next(("http://%s:3142" % c[5] for c in here if c[3] and c[5]), None)


def ignition(o):
    return False


def render(renderer, host, script, version):
    from . import install
    return {"preseed": (install.preseed(host, version), 0o600),
            "files": (install.iso_files(host, script), 0o700)}


def build(tc, host, o, cache_dir, produced):
    from ... import iso
    _media.prepare(host, o)
    base = iso.debian_base_iso(tc, host.cfg["debian"], cache_dir)
    iso.debian_iso(tc, host, o.preseed, o.files, o.iso, base, o.work)


def instructions(host, disk):
    return ["%s.preseed.cfg + %s.kiwi-server/" % (host.name, host.name),
            "    What the Debian installer reads. The preseed is written for the ISO:",
            "    its late command copies the files from /cdrom/kiwi-server.", ""] + _media.disk_instructions(host, disk)


def netboot(tc, host, o, produced, cache_dir, mac, https, ca_pem):
    from ... import VERSION, netboot
    from . import install
    return netboot.debian_piece(tc, host, install.preseed(host, VERSION, poweroff=False), o.files, cache_dir, mac, https, ca_pem)
