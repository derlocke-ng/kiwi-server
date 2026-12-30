"""Fedora CoreOS in RAM: the live system with its Ignition, started from its media every time (live.py). Masters only."""
from .._nftables import FIREWALL, baseline_lines, baseline_settings  # noqa: F401
from .. import _boot as boot
from .. import _iso_actions as actions  # noqa: F401
from . import disk, media, recovery, renewal  # noqa: F401

NAME = "coreos-ram"
ADD = ()
ORDER = 50
LABEL = "Fedora CoreOS in RAM"
ABOUT = "Fedora CoreOS live, in RAM: every boot starts from the OS image, nothing stays on a disk (masters)"
COMPLIANCE = {
    "en": ("Fedora CoreOS, in RAM", "the control node makes the new image and restarts the machine from it in the window"),
    "de": ("Fedora CoreOS, im Arbeitsspeicher", "der Control Node erstellt das neue Image und startet die Maschine im Wartungsfenster damit neu"),
}
BLOCK = "ram"
MEDIA = "live"
INSTALLS = False
NETBOOT = hasattr(media, "netboot")
ADOPT = ""
PASSPHRASE = PASSWORD_ON_MEDIA = False
BOOT = boot.NAME
BOOT_SSH_PORT = boot.SSH_PORT
UPDATES = "image"
UPDATE_SERVICES = ()
RUNTIME = "image"
IN_RAM = True
SWITCHES = ROLLBACK = False
LIKE = "coreos"


def persistence():
    """The fleet keeps this machine's identity and selected state between boots."""
    from . import live
    return live


def encrypted(cfg):
    return True         # nothing rests on a disk


def one_time_password(cfg):
    return False


def noswap(cfg):
    return True


def window_files(host):
    return []           # the boot from a new image is its update


def os_updates(host):
    return "", []


BLOCK_ORDER = 30
MAPPING = False
EXTEND = ()
DEFAULTS = {
    # target coreos-ram (docs/design/ram-master.md)
    "copy_to_ram": False,    # the image into RAM too (about 900 MB more, 3 GiB at least); off: read from the medium
    "scratch_disk": "",      # a disk wiped at every boot, encrypted with a key only RAM holds: the container images there
}


def validate_disk(host):
    if host.target != NAME:
        return []
    from . import live
    return live.problems(host)


SECTION = "RAM"
EXTRA_BLOCK = "coreos"
ADVANCED = True
SHORT_SECTION = ""


def fields():
    from .. import editor_fields
    return editor_fields(
        BLOCK, DEFAULTS,
        copy_to_ram=dict(type="bool", label="OS in RAM",
                         help="On: image copied to RAM (+900 MB, min 3 GiB), medium removable. Off: medium stays attached.",
                         doc="docs/design/ram-master.md"),
        scratch_disk=dict(type="string", label="Scratch disk",
                          help="e.g. /dev/vda: wiped and re-encrypted every boot; holds container images. Empty: RAM only.",
                          doc="docs/design/ram-master.md"),
    )


def extend_role(role):
    """Only masters and roles without a stack can run from the live image."""
    if LIKE in role.targets and (role.node_type == "master" or not role.stack) and NAME not in role.targets:
        role.targets.append(NAME)
