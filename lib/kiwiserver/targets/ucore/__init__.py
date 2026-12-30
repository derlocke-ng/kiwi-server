"""uCore: installed as Fedora CoreOS (../coreos/install.py), it switches to its own image with two restarts."""
from .. import _recovery as recovery  # noqa: F401
from ..debian import firmware_restart  # noqa: F401
from ..coreos import UPDATE_SERVICES, boot, disk, encrypted, first_on_site, noswap, one_time_password, rollback  # noqa: F401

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


def baseline_settings(host, bundle):
    """kiwi-stack opens application ports. The role also opens personal ports and the Tang list port."""
    from ... import baseline
    from ...roles import _q
    ports = baseline.open_ports(host, bundle)
    apps = ["%s:%s" % tuple(what.split(" ", 1)) for what, who in ports[1:] if " " in what and not who.startswith("open_ports")]
    own = list(dict.fromkeys(baseline.own_ports(host) + [tuple(what.split(" ", 1)) for what, who in ports if who == baseline.LISTS]))
    return ["KS_BASELINE_PORTS=%s" % _q(" ".join("%s/%s" % (n, proto) for proto, n in own)),
            "KS_BASELINE_OPEN=%s" % _q(" ".join(apps))]


def baseline_lines():
    from ... import roles
    return roles.baseline_lines(firewalld=True)


def wait_for_install(name, tgt):
    from ..coreos import install
    install.wait_for_ucore(name, tgt)


def window_files(host):
    """uCore already has the staged reboot service. Only refresh the timer and its script."""
    from ..coreos import install
    timer = next(u["contents"] for u in install.staged_reboot_units(host) if u["name"] == "kiwi-staged-reboot.timer")
    return [("/etc/systemd/system/kiwi-staged-reboot.timer", timer, 0o644, "kiwi-staged-reboot.timer", ""),
            (install.STAGED_REBOOT_SCRIPT, install.staged_reboot_sh(host), 0o755, "", "")]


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
