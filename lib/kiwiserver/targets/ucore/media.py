"""uCore installs Fedora CoreOS first, then rebases before its role runs."""
from ..coreos import media
from ..coreos.media import (CONFIG, DONE, ENDS, FILES, LOCAL_SUFFIX, RECORDED, TOOLS, TYPES, ROLE_ON, build, convert,  # noqa: F401
                            describe, disks, ignition, netboot, render, suffix)


def instructions(host, disk):
    return media.instructions(host, disk, [
        "    First boot rebases to %s (unsigned, reboot," % host.cfg["ucore"]["image"],
        "    then signed, reboot); the role runs on the third boot."])
