"""Subiquity reads autoinstall.yaml from the root of the live-server ISO."""
from .. import _media
from .._media import DONE, LOCAL_SUFFIX, RECORDED, TYPES, describe, disks, suffix  # noqa: F401
from ..debian.media import ignition  # noqa: F401

VPN_JOIN = False
CONFIG = "autoinstall"
ROLE_ON = "Ubuntu Server"
TOOLS = ("xorriso",)
FILES = {CONFIG: ".autoinstall.yaml", "files": ".kiwi-server"}
ENDS = (LOCAL_SUFFIX,)


def render(renderer, host, script, version):
    from . import install
    answers = install.answers(host)
    return {CONFIG: (answers, 0o600), "files": (install.payload(host, script, answers), 0o700)}


def build(tc, host, o, cache_dir, produced):
    from . import iso
    _media.prepare(host, o)
    iso.build(tc, host, o, cache_dir)


def instructions(host, disk):
    end = "switches off" if describe(host)["on_done"] == "poweroff" else "reboots"
    return ["%s.iso installs Ubuntu Server and erases %s without asking." % (host.name, disk),
            "The installer %s when it finishes. Remove the ISO and start from the disk." % end,
            "Keep the ISO, %s.autoinstall.yaml and %s.kiwi-server/ private." % (host.name, host.name),
            "Use the console for recovery. Remote unlock is untried on real hardware.",
            "Run kiwi-server apply <network> %s after the first boot." % host.name, ""]
