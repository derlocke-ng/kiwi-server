"""Debian stable: its installer reads a preseed (install.py) and encrypts the disk with the LUKS password it is given."""
from .. import _recovery as recovery  # noqa: F401
from .._nftables import FIREWALL, baseline_lines, baseline_settings  # noqa: F401
from .. import _iso_actions as actions  # noqa: F401
from . import boot, disk, media  # noqa: F401

NAME = "debian"
ADD = ("home", "choice", "takeover", "master")
ORDER = 30
LABEL = "Debian"
ABOUT = "Debian stable (trixie) netinst with a preseed — unattended-upgrades"
COMPLIANCE = {
    "en": (LABEL, "unattended-upgrades"),
    "de": (LABEL, "unattended-upgrades"),
}
BLOCK = "debian"
MEDIA = "preseed"
INSTALLS = True
NETBOOT = hasattr(media, "netboot")
ADOPT = "ssh"
PASSPHRASE = True
PASSWORD_ON_MEDIA = True
BOOT = boot.NAME
BOOT_SSH_PORT = boot.SSH_PORT
UPDATES = "apt"
UPDATE_SERVICES = ("apt-daily-upgrade",)
REBOOT_UNIT = "/etc/systemd/system/kiwi-reboot-if-required.service"
RUNTIME = "packages"
IN_RAM = SWITCHES = ROLLBACK = False
LIKE = ""

# Debian before 13 (trixie): its kernel or its podman has no noswap (netboot.takes_noswap)
OLD = ("bookworm", "bullseye", "buster", "stretch", "oldstable", "oldoldstable", "12", "11", "10", "9")


def _block(cfg):
    d = cfg.get("debian")
    return d if isinstance(d, dict) else {}


def encrypted(cfg):
    d = _block(cfg)
    return bool(d.get("encrypt") or d.get("partitioning") == "crypto")


def one_time_password(cfg):
    return encrypted(cfg) and not _block(cfg).get("passphrase")


def noswap(cfg):
    return str(_block(cfg).get("release") or "trixie").lower() not in OLD


def firmware_restart(how, words):
    """Assume the Kiwi timer only if the machine did not report how it restarts."""
    from ... import firmware
    if not how and words:
        return firmware.window_restart(words)


def prepare_restart(script):
    """Bring an existing reboot unit and its script up to date together."""
    from .. import WINDOW_MARK, WINDOW_SCRIPT
    from . import install
    return ("u=%(path)s\n"
            "if [ -f \"$u\" ]; then\n"
            "    if ! grep -q '%(mark)s' %(window)s 2>/dev/null; then\n"
            "        put %(window)s <<'KIWI_EOF'\n%(script)sKIWI_EOF\n"
            "    fi\n"
            "    if ! grep -q %(window)s \"$u\"; then\n"
            "        cat > \"$u.new\" <<'KIWI_EOF'\n%(unit)sKIWI_EOF\n"
            "        mv -f \"$u.new\" \"$u\" && systemctl daemon-reload\n"
            "    fi\n"
            "fi\n") % {"path": REBOOT_UNIT, "mark": WINDOW_MARK, "script": script,
                       "window": WINDOW_SCRIPT, "unit": install.REBOOT_SERVICE}


def window_files(host):
    from . import install
    return install.window_files(host)


def os_updates(host):
    from . import install
    return "apt", install.update_files(host)


BLOCK_ORDER = 40
MAPPING = True
EXTEND = ("packages", "kernel_arguments")
DEFAULTS = {
    "release": "trixie",
    "arch": "amd64",         # arm64: the arm64 netinst (UEFI machines) or `adopt` on a board's own Debian
    "mirror": "deb.debian.org",
    "directory": "/debian",
    "proxy": "",
    "packages": [],
    "partitioning": "lvm",
    "encrypt": False,
    "passphrase": None,      # empty: a one-time key, replaced at the first apply
    "reencrypt": None,       # a new volume key at that apply; empty: on a master
    "kernel_arguments": [],
    "non_free_firmware": True,
    "iso_url": None,
    "iso_sha256": None,
}
ROOT_ERROR = "admin.user must not be root on debian (root login is disabled by the preseed)"
SSH_FROM_ERROR = "unlock.ssh_from works on CoreOS only: Dropbear has no from= and ignores a key that names it"
PLAIN_RINGS_ERROR = "unlock.rings is set but debian.encrypt is off: there is no disk to bind"


def validate_disk(host):
    errs = []
    d = host.cfg[BLOCK]
    if d.get("partitioning") not in ("regular", "lvm", "crypto"):
        errs.append("debian.partitioning must be regular, lvm or crypto")
    if d.get("arch") not in ARCHES:
        errs.append("debian.arch must be amd64 or arm64")
    if encrypted(host.cfg) and d.get("passphrase"):
        host.warnings.append("debian.passphrase is a LUKS password in the fleet file and on all install media, and nothing replaces it: "
                             "without it kiwi-server makes a one-time LUKS password and replaces it at the first apply")
    return errs


SECTION = LABEL
EXTRA_BLOCK = ""
ADVANCED = True
SHORT_SECTION = ""


def fields():
    from .. import editor_fields
    return editor_fields(
        BLOCK, DEFAULTS,
        release=dict(type="string", label="Release", help="The Debian release the installer installs, e.g. trixie"),
        mirror=dict(type="string", label="Mirror", help="Where packages come from; deb.debian.org picks a near one"),
        partitioning=dict(type="enum", label="Partitioning", options=["regular", "lvm", "crypto"],
                          labels={"regular": "Regular", "lvm": "LVM", "crypto": "LVM in LUKS"},
                          help="LVM: volumes that can grow later. Regular: plain partitions. LVM in LUKS: as LUKS encryption does"),
        encrypt=dict(type="bool", label="LUKS encryption", help="LUKS with a one-time password, replaced at first apply; unlocked by its Tang servers (NBDE) or its LUKS password."),
        passphrase=dict(type="secret", label="LUKS password", help="Empty: a one-time LUKS password from the network, replaced at the first apply. Set: this LUKS password stays"),
        packages=dict(type="list", label="Extra packages", help="Space separated"),
        proxy=dict(type="string", label="APT proxy", help="An HTTP proxy for the installer's downloads, e.g. http://192.168.1.5:3142. Empty: none"),
    )


ADD_LABEL = SETUP_LABEL = "Debian 13"
ARCHES = ("amd64", "arm64")
ENCRYPT_LINE = "    debian: { encrypt: true }"


def new_install(host):
    # A one-time key for the first boot, handed to the boot system over SSH.
    host[BLOCK] = {"encrypt": True}
    if not (host.get("unlock") or {}).get("rings"):
        host["unlock"] = dict({"ssh": True}, **(host.get("unlock") or {}))


new_master = new_install


def setup_fields(network, ring, *, as_is, inherited_disk, arch, **options):
    from .. import unlock_line
    from ...util import KiwiError
    if not as_is:
        return ["    disk: auto"] + network + [ENCRYPT_LINE, unlock_line(ring)], True
    # Taking over an installed system must clear any disk inherited from the fleet.
    lines = (['    disk: ""'] if inherited_disk else []) + network
    if arch:
        if arch not in ARCHES:
            raise KiwiError("its processor is amd64 or arm64")
        lines.append("    debian: { arch: %s }" % arch)
    return lines, False


def add_fields(picker, name, router):
    from ...addflow import _f, at_boot_field, PLAIN_DISK
    return [_f("address", "IP address", required=True, placeholder="192.168.1.40", help="It keeps it as its static IP address."),
            _f("login", "User name", required=True, default="root"),
            _f("password", "Password", "password", "Leave blank with an SSH key and passwordless sudo. Used once and never kept.")] + picker + [name,
            _f("gateway", "Default gateway", default=router if router and router != "?" else "", placeholder="192.168.1.1",
               help="The router of the LAN it is in now, filled in with your network's."),
            _f("plain", "Accept unencrypted disk", "check", default=False, info=PLAIN_DISK), at_boot_field()]


def adopt_files(host, lock_root=False):
    from . import adopt
    return adopt.bundle_files(host, lock_root)
