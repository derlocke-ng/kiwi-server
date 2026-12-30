"""Ubuntu Server from a live-server ISO. No takeover or network installer."""
import ipaddress
import re

from .. import _iso_actions as actions, _recovery as recovery  # noqa: F401
from .._nftables import FIREWALL, baseline_lines, baseline_settings  # noqa: F401
from ..debian import UPDATE_SERVICES, firmware_restart  # noqa: F401
from . import boot, disk, media  # noqa: F401

NAME = BLOCK = "ubuntu"
ORDER = BLOCK_ORDER = 60
ADD = ("home", "choice")
UNTESTED = True
SECTION = "Ubuntu Server 26.04 LTS"
LABEL = ADD_LABEL = SETUP_LABEL = SECTION + " (untried on real hardware)"
ABOUT = LABEL + " uses the amd64 live-server ISO and autoinstall."
COMPLIANCE = {lang: (SECTION, "unattended-upgrades") for lang in ("en", "de")}
ADVANCED = MAPPING = INSTALLS = PASSPHRASE = PASSWORD_ON_MEDIA = True
NETBOOT = IN_RAM = SWITCHES = ROLLBACK = False
ADOPT = EXTRA_BLOCK = SHORT_SECTION = ""
MEDIA = "autoinstall"
BOOT = boot.NAME
BOOT_SSH_PORT = boot.SSH_PORT
UPDATES = "apt"
RUNTIME = "packages"
LIKE = "debian"
CHECK_STAGED = False
ROLE_FIELDS = {
    "docker_source": dict(label="Docker packages", default="distro", targets=(),
                          help="Use Ubuntu packages by default. Docker CE for this release is unverified."),
    "packages": dict(help="Kiwi installs these packages on first boot.", targets=()),
}
EXTEND = ("packages",)
DEFAULTS = dict(release="26.04", arch="amd64", packages=[], encrypt=True, passphrase=None, reencrypt=None,
                iso_url=None, iso_sha256=None, keyring="/usr/share/keyrings/ubuntu-archive-keyring.gpg")
ROOT_ERROR = "Choose an admin user other than root. Ubuntu disables root login."
PLAIN_RINGS_ERROR = "Turn on ubuntu.encrypt before choosing Tang servers."


def encrypted(cfg):
    return bool((cfg.get(BLOCK) or {}).get("encrypt", DEFAULTS["encrypt"]))


def one_time_password(cfg):
    return encrypted(cfg) and not (cfg.get(BLOCK) or {}).get("passphrase")


def noswap(cfg):
    # The archive's Podman and kernel combination still needs a mount test.
    return False


def extend_role(role):
    for names in [role.targets] + [s.targets for s in role.settings]:
        if LIKE in names and NAME not in names:
            names.append(NAME)


def new_install(host):
    host[BLOCK] = {"encrypt": True}
    host["unlock"] = {"ssh": True, **(host.get("unlock") or {})}


def setup_fields(network, ring, *, as_is, **options):
    from .. import unlock_line
    from ...util import KiwiError
    if options.get("arch") and options["arch"] != "amd64":
        raise KiwiError("Choose Ubuntu Server 26.04 LTS for amd64.")
    if as_is:
        raise KiwiError("Ubuntu needs a new installation from its ISO.")
    return ["    disk: auto", *network, "    ubuntu: { encrypt: true }", unlock_line(ring)], True


def fields():
    from .. import editor_fields
    return editor_fields(
        BLOCK, DEFAULTS,
        encrypt=dict(type="bool", label="LUKS encryption",
                     help="Kiwi installs LVM inside LUKS2. Boot SSH and Tang unlock are untried on real hardware. Keep the console and recovery password available."),
        passphrase=dict(type="secret", label="LUKS password",
                        help="Leave this empty for a one-time password that Kiwi replaces at the first apply. A password you enter stays on the disk and install media."),
        packages=dict(type="list", label="Extra packages", help="Separate package names with spaces."),
        iso_url=dict(type="string", label="Live server ISO", help="Enter a local path or HTTPS URL for the amd64 ISO. Supply its SHA256 checksum too."),
        iso_sha256=dict(type="string", label="ISO checksum", help="Use the SHA256 checksum from a verified copy of Ubuntu’s SHA256SUMS."),
        keyring=dict(type="string", label="Signing keys", help="For the standard ISO, give the path to a trusted keyring with Ubuntu’s CD signing key."),
    )


def validate_disk(host):
    if host.target != NAME:
        return []
    from ... import luks
    c = host.cfg
    d = c[BLOCK]
    errors = []
    if d["arch"] != "amd64" or str(d["release"]) != "26.04":
        errors.append("Choose Ubuntu Server 26.04 LTS for amd64.")
    if not isinstance(d["encrypt"], bool):
        errors.append("Set ubuntu.encrypt to true or false.")
    if d["passphrase"]:
        if luks.untypable(str(d["passphrase"])):
            errors.append("Choose an ubuntu.passphrase that you can type at the boot console.")
        host.warnings.append("The fleet file and the ISO keep ubuntu.passphrase in plain text. Kiwi will not replace it.")
    disk = c.get("disk")
    if disk and disk != "auto" and not re.fullmatch(r"/dev/(?:disk/by-(?:id|path)/)?[A-Za-z0-9][A-Za-z0-9._:+-]*", str(disk)):
        errors.append("Choose one whole disk by its device path or set disk to auto.")
    if not isinstance(d["packages"], list) or any(not isinstance(p, str) or not re.fullmatch(r"[a-z0-9][a-z0-9.+-]*", p) for p in d["packages"]):
        errors.append("Give ubuntu.packages as a list of package names.")
    if d["iso_url"] or d["iso_sha256"]:
        if not isinstance(d["iso_url"], str) or not d["iso_url"] or not re.fullmatch("[0-9a-fA-F]{64}", str(d["iso_sha256"])):
            errors.append("Give both ubuntu.iso_url and its SHA256 checksum in ubuntu.iso_sha256.")
    iface = c["network"].get("interface")
    if iface == "kiwi-auto" or iface and not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}", str(iface)):
        errors.append("Give the name of one network interface.")
    net = host.static_network()
    if net:
        try:
            ipaddress.IPv4Interface(net["address"])
            ipaddress.IPv4Address(net["gateway"])
        except (ValueError, TypeError):
            errors.append("Give an IPv4 address with its prefix and an IPv4 gateway.")
    return errors


def window_files(host):
    from . import updates
    return updates.window_files(host)


def os_updates(host):
    from . import updates
    return "apt", updates.apt_files(host)


def settle_address(host, tgt, say, warn, wait, sleep):
    from . import network
    return network.settle(host, tgt, say, warn, wait, sleep)
