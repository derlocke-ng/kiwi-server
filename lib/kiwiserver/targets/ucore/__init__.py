"""uCore: installed as Fedora CoreOS (../coreos/install.py), it switches to its own image with two restarts."""
from ..coreos import boot, disk, encrypted, first_on_site, noswap, one_time_password, window_files  # noqa: F401

from .. import _iso_actions as actions  # noqa: F401
from . import media  # noqa: F401

NAME = "ucore"
ADD = ("home", "choice", "default")
ORDER = 20
LABEL = "uCore"
ABOUT = "uCore — Fedora CoreOS that rebases itself onto a ghcr.io/ublue-os/ucore image"
COMPLIANCE = {
    "en": ("uCore (Fedora CoreOS)", "rpm-ostree stages the new image; it starts with the next restart in the window"),
    "de": ("uCore (Fedora CoreOS)", "rpm-ostree legt das neue Image bereit; es startet mit dem nächsten Neustart im Wartungsfenster"),
}
BLOCK = "ucore"
MEDIA = "ignition"
INSTALLS = True
NETBOOT = hasattr(media, "netboot")
ADOPT = ""
PASSPHRASE = PASSWORD_ON_MEDIA = False
BOOT = boot.NAME
BOOT_SSH_PORT = boot.SSH_PORT
UPDATES = "rpm-ostree"
FIREWALL = "firewalld"
RUNTIME = "image"
ROLLBACK = True
SWITCHES = True
IN_RAM = False
LIKE = ""


def wait_for_install(name, tgt):
    from ..coreos import install
    install.wait_for_ucore(name, tgt)


def os_updates(host):
    return "rpm-ostree", []


BLOCK_ORDER = 20
MAPPING = True
EXTEND = ()
DEFAULTS = {
    "image": "ghcr.io/ublue-os/ucore:stable",
}


def validate_image(host):
    errs = []
    if host.target == NAME and "/" not in str(host.cfg[BLOCK].get("image") or ""):
        errs.append("ucore.image must be a full image reference like ghcr.io/ublue-os/ucore:stable")
    return errs


SECTION = LABEL
EXTRA_BLOCK = "coreos"
ADVANCED = True
SHORT_SECTION = ""


def fields():
    from .. import editor_fields
    return editor_fields(
        BLOCK, DEFAULTS,
        image=dict(type="string", label="OS image",
                   help="ucore-minimal, ucore, ucore-hci — with -nvidia / -zfs variants; :stable or :testing"),
    )


ADD_LABEL = LABEL
SETUP_LABEL = "uCore (updates itself, rolls back)"
ADD_HELP = "uCore updates itself and rolls back an update that fails."


def setup_fields(network, ring, *, as_is, **options):
    from .. import coreos
    lines, serves = coreos.setup_fields(network, ring, **options)
    return ([] if as_is else ["    disk: auto"]) + lines, serves
