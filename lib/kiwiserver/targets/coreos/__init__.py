"""Fedora CoreOS: Butane, converted to Ignition, in its own installer (install.py; uCore's too)."""
from .. import _recovery as recovery  # noqa: F401
from .._nftables import FIREWALL, baseline_lines, baseline_settings  # noqa: F401
from .. import _iso_actions as actions  # noqa: F401
from . import boot, disk, media, rollback  # noqa: F401

NAME = "coreos"
ADD = ("home", "starter", "provider")
ORDER = 10
LABEL = "Fedora CoreOS"
ABOUT = "Fedora CoreOS, stable stream — Zincati applies updates in your maintenance window"
COMPLIANCE = {
    "en": (LABEL, "Zincati fetches and stages updates; it restarts only in the window"),
    "de": (LABEL, "Zincati holt Updates und legt sie bereit; Neustart nur im Wartungsfenster"),
}
BLOCK = "coreos"
MEDIA = "ignition"
INSTALLS = True
NETBOOT = hasattr(media, "netboot")
ADOPT = "starter"
PASSPHRASE = PASSWORD_ON_MEDIA = False
BOOT = boot.NAME
BOOT_SSH_PORT = boot.SSH_PORT
UPDATES = "zincati"
UPDATE_SERVICES = ("rpm-ostreed-automatic", "zincati")
RUNTIME = "image"
ROLLBACK = True
IN_RAM = SWITCHES = False
LIKE = ""


def encrypted(cfg):
    return cfg.get("encryption", True) is not False


def one_time_password(cfg):
    return False


def noswap(cfg):
    return True


def firmware_restart(how, words):
    # With no reported timer we have always described Zincati, even for a machine that stages.
    if words:
        return "They are finished at its next reboot: its maintenance window reboots it for a new OS image only.", False


def prepare_restart(script):
    """Refresh an old staged reboot script wherever it is installed, including on uCore."""
    from .. import WINDOW_MARK
    from . import install
    return ("f=%(staged)s\n"
            "if [ -f \"$f\" ] && ! grep -q '%(mark)s' \"$f\"; then\n"
            "    put \"$f\" <<'KIWI_EOF'\n%(script)sKIWI_EOF\n"
            "fi\n") % {"staged": install.STAGED_REBOOT_SCRIPT, "mark": WINDOW_MARK, "script": script}


def window_files(host):
    from . import install
    return install.window_files(host)


def os_updates(host):
    from . import install
    return ("instead-of-zincati" if install.stages(host) else ""), []


BLOCK_ORDER = 10
MAPPING = True
EXTEND = ("kernel_arguments", "services", "files", "directories", "units")
DEFAULTS = {
    "stream": "stable",
    "console": None,
    "kernel_arguments": [],
    "services": [],
    "files": [],
    "directories": [],
    "units": [],
    "boot_device": None,
    "luks": None,
}


def validate_image(host):
    errs = []
    for key in ("files", "directories", "units"):
        if not isinstance(host.cfg[BLOCK].get(key) or [], list):
            errs.append("coreos.%s must be a list" % key)
    if "systemd_units" in host.cfg[BLOCK]:
        errs.append("coreos.systemd_units: the key is coreos.units")
    return errs


SECTION = "CoreOS (advanced)"
EXTRA_BLOCK = ""
ADVANCED = True
SHORT_SECTION = "CoreOS"


def fields():
    from .. import editor_fields
    return editor_fields(
        BLOCK, DEFAULTS,
        stream=dict(type="string", label="Stream", help="Fedora CoreOS' update stream: stable, testing or next"),
        kernel_arguments=dict(type="list", label="Kernel arguments", help="Added to the kernel command line, space separated, e.g. mitigations=auto"),
        services=dict(type="list", label="Units to enable",
                      help="docker podman cockpit tailscale nfs samba libvirtd, or any systemd unit"),
        console=dict(type="string", label="Console", help="e.g. ttyS0,115200n8"),
    )


def setup_fields(network, ring, *, accept_plain, **options):
    # A starter is already installed. With no ring, send its password over the LAN.
    lines = list(network)
    if ring:
        lines.append("    unlock: { rings: [%s] }" % ring)
    elif network and not accept_plain:
        lines.append("    unlock: { ssh: true }")
    return lines, True


def add_fields(picker, name, asked_gateway):
    from ...addflow import _f, at_boot_field
    return [_f("address", "IP address", required=True, placeholder="192.168.1.40"),
            _f("code", "Setup code", required=True, placeholder="abcd-1234",
               help="The code on the machine's screen: it shows that you are at that machine.")] + picker + [name, at_boot_field()] + asked_gateway


def new_master(host):
    """The provider reinstalls from its stock system. Boot SSH is available from the start."""
    host["unlock"] = {"ssh": True}


def first_on_site(host):
    """Without a Tang server, send the disk password over SSH after a power cut."""
    if not (host.get("unlock") or {}).get("rings"):
        host["unlock"] = dict(host.get("unlock") or {}, ssh=True)


def adopt_files(host, role_script, root_encrypted=False):
    from . import adopt
    return adopt.coreos_files(host, role_script, root_encrypted)
