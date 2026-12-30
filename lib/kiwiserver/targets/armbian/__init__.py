"""Armbian on a board: the board's own disk image with the first boot written in (image.py), or built encrypted on another
machine of the network (build.py). Once it runs it is a Debian: its window, its updates and its adoption are Debian's."""
import os
import re

from .. import _recovery as recovery  # noqa: F401
from .._nftables import FIREWALL, baseline_lines, baseline_settings  # noqa: F401
from ..debian import (COMPLIANCE as _DEBIAN_WORDS, ROOT_ERROR, SSH_FROM_ERROR, UPDATE_SERVICES,  # noqa: F401
                      adopt_files, boot, firmware_restart, os_updates, window_files)

from . import actions, disk, media  # noqa: F401

NAME = "armbian"
ADD = ("home", "board")
ORDER = 40
LABEL = "Armbian"
ABOUT = "Armbian on a board (Odroid, Banana Pi): the board's own disk image with the first boot written in"
COMPLIANCE = {lang: (LABEL, updates) for lang, (_, updates) in _DEBIAN_WORDS.items()}
BLOCK = "armbian"
MEDIA = "board"
INSTALLS = False
NETBOOT = hasattr(media, "netboot")
ADOPT = "ssh"
PASSPHRASE = True
PASSWORD_ON_MEDIA = False
BOOT = boot.NAME
BOOT_SSH_PORT = boot.SSH_PORT
UPDATES = "apt"
RUNTIME = "packages"
IN_RAM = SWITCHES = ROLLBACK = False
LIKE = "debian"


def _block(cfg):
    a = cfg.get("armbian")
    return a if isinstance(a, dict) else {}


def encrypted(cfg):
    return bool(_block(cfg).get("encrypt"))


def one_time_password(cfg):
    return encrypted(cfg) and bool(_block(cfg).get("builder"))     # build.image always uses luks.install_key


def noswap(cfg):
    return False


BLOCK_ORDER = 50
MAPPING = False
EXTEND = ()
DEFAULTS = {
    "board": None,           # its name at dl.armbian.com: odroidn2, odroidm1, uefi-arm64, ...
    "release": "trixie",
    "branch": "current",
    "variant": "minimal",    # minimal or server
    "image_url": None,       # another .img.xz
    "image_sha256": None,
    # its root is in LUKS: an image built with Armbian's build framework (CRYPTROOT_ENABLE), its
    # key in secrets/luks/<host>.key. Then unlock.rings binds it as a Debian machine's disk.
    "encrypt": False,
    # where kiwi-server builds that image: the SSH name of a machine with Docker (build.py).
    # It gets the board's one-time disk key on a tmpfs and public keys only.
    "builder": None,
    "builder_dir": "/var/tmp/kiwi-armbian-build",
    "build_ref": "release",  # the build framework's branch, tag or full commit id; release: its newest release branch
    "kernel_build": False,   # true: a kernel Armbian's cache does not have is compiled on the builder (hours); false: the build stops
    # A password on record for a board installed by hand. The builder always uses the one-time LUKS password.
    "passphrase": None,
    "reencrypt": None,       # a new volume key when replacing the builder's one-time password, by default on a master
}


def armbian_builder_problem(folder):
    if folder:
        path = str(folder)
        if not os.path.isabs(path):
            return "armbian.builder_dir needs an absolute path on the builder"
        if not os.path.normpath(path).strip("/"):
            return "armbian.builder_dir cannot be the root folder (/)"
        if ":" in path:
            return "armbian.builder_dir cannot contain ':' because it separates the folders in a container mount"
    return ""


def armbian_build_ref(ref):
    """One name for git fetch, never an option or a refspec. A short commit id cannot be fetched by id."""
    if not isinstance(ref, str) or not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_./+-]*", ref):
        return False
    if re.fullmatch(r"[a-fA-F0-9]{7,}", ref):
        return len(ref) == 40
    return ".." not in ref and not ref.endswith(".") and all(p and not p.startswith(".") and not p.endswith(".lock")
                                                             for p in ref.split("/"))


def validate_disk(host):
    if host.target != NAME:
        return []
    c, errs = host.cfg, []
    ab = c[BLOCK]
    if not isinstance(ab, dict):
        errs.append("armbian must be a mapping with the board's settings")
    else:
        why = armbian_builder_problem(ab.get("builder_dir"))
        if why:
            host.warnings.append(why)
        if not (ab.get("board") or ab.get("image_url")):
            errs.append("armbian.board is missing (its name at dl.armbian.com, e.g. odroidn2 or odroidm1)")
        if ab.get("variant") not in ("minimal", "server"):
            errs.append("armbian.variant must be minimal or server")
        if not armbian_build_ref(ab.get("build_ref")):
            errs.append("armbian.build_ref must be a branch, a tag or a full commit ID (40 hex digits)")
        if not isinstance(ab.get("kernel_build"), bool):
            errs.append("armbian.kernel_build must be true or false")
        if not isinstance(ab.get("encrypt", False), bool):
            errs.append("armbian.encrypt must be true or false")
        elif ab.get("builder") and not re.fullmatch(r"[A-Za-z0-9._@-]+", str(ab["builder"])):
            errs.append("armbian.builder is `control`, a machine of the network, or an SSH name like sh3 or user@sh3")
        elif ab.get("builder") and not ab.get("encrypt"):
            errs.append("armbian.builder builds an encrypted disk image: armbian.encrypt: true, or no builder")
        elif (c["unlock"].get("rings") or []) and not ab.get("encrypt"):
            errs.append("unlock.rings: this board's disk is not encrypted (armbian.encrypt: true says its disk image was "
                        "built encrypted)")
        if ab.get("encrypt") and ab.get("passphrase"):
            from ... import luks
            why = luks.untypable(str(ab["passphrase"]))
            if why:
                host.warnings.append("armbian.passphrase cannot be typed at a boot screen: %s" % why)
            if ab.get("builder"):
                host.warnings.append("armbian.passphrase is in plain text in the fleet file. The builder uses a one-time LUKS "
                                     "password in secrets/luks/%s.once, and the board's first apply puts armbian.passphrase in its "
                                     "place. Later, LUKS password… in the machine's menu changes it." % host.name)
            else:
                host.warnings.append("armbian.passphrase puts the LUKS password in plain text in the fleet file")
    return errs


SECTION = LABEL
EXTRA_BLOCK = ""
ADVANCED = False
SHORT_SECTION = ""


def fields():
    from .. import editor_fields
    return editor_fields(
        BLOCK, DEFAULTS,
        board=dict(type="string", label="Board", help="Its name at Armbian, like orangepi4-lts"),
        encrypt=dict(type="bool", label="LUKS encryption",
                     help="Its image built encrypted on the machine below; unlocked by its Tang servers (NBDE) or its LUKS password."),
        builder=dict(type="string", label="Built on",
                     help="The machine of the network that builds its encrypted image: 4 GB RAM, 30 GB free. Needs LUKS encryption."),
        build_ref=dict(type="string", label="Build version",
                       help="release is Armbian's newest release, main its development version. A branch, a tag or a full commit ID works too."),
        kernel_build=dict(type="bool", label="Build kernel",
                          help="The default build tries earlier commits on the same release branch. Turn this on to compile a missing kernel. This can take hours."),
    )


# the boards the page's Board field suggests: their names in Armbian's build framework, as dl.armbian.com has them (any
# other name is taken too)
ARCH = "arm64"
CARD_LABEL = "Armbian for its SD card"
TAKEOVER_LABEL = "Armbian or Debian"
BOARDS = ("odroidm1", "odroidn2", "odroidc4", "odroidhc4", "rockpi-e", "rockpi-4b", "rock-5b", "orangepi4-lts", "orangepi5", "rpi4b")
PLAIN_CARD = ("On: Armbian's own image, not encrypted. Whoever takes the SD card can read its passwords and keys. Off: "
              "encrypted (LUKS).")
# what a machine needs to build a board's encrypted image (Armbian's build framework in a container): measured on sh3,
# 26 Dec 2026, its folder took 24 GB with its cache after one board; RAM as Armbian asks
BUILD_MEMORY_GB, BUILD_DISK_GB = 4, 30


def builders(hosts, said, control=""):
    """The machines of the network that can build a board's encrypted image (targets/armbian/build.py): set up, on site (no
    master: a rented server's provider reads its disk), with a disk of its own and the room, as they last reported it:
    [{value, label, sub}], the control node's machine (`control`) last, so that it builds only when it has the room and no other
    machine does. `hosts`: `list --porcelain`'s rows; `said`: {machine: its facts}."""
    from .. import get
    out = []
    for h in hosts or []:
        f = said.get(h.get("name")) or {}
        if h.get("phase") != "applied" or h.get("role") == "master" or h.get("standby_of") or get(h.get("target")).IN_RAM:
            continue
        mem = int((f.get("memory") or {}).get("total") or 0) / 1048576.0          # kB, as /proc/meminfo
        disk = next((d for d in f.get("disks") or [] if d.get("mount") == "/var"), None) or next(iter(f.get("disks") or []), None)
        free = (int(disk.get("size") or 0) - int(disk.get("used") or 0)) >> 20 if disk else 0      # kB, as df -k
        if mem >= BUILD_MEMORY_GB - 0.5 and free >= BUILD_DISK_GB:          # (4 GB RAM shows as 3.7 GiB)
            out.append({"value": h["name"], "label": h["name"], "sub": "%d GB RAM · %d GB free" % (round(mem), free),
                        "free": free, "control": h["name"] == control})
    out.sort(key=lambda b: (b.pop("control"), -b.pop("free")))
    return out


def check_builder(board, builder, accept_plain):
    from ...util import KiwiError
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{1,40}", board or ""):
        raise KiwiError("which board? Its name at dl.armbian.com, like odroidm1 or rockpi-e")
    builder = (builder or "").strip().lower()
    if not accept_plain and not re.fullmatch(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?", builder):
        raise KiwiError("Which machine builds its encrypted image? One with %d GB RAM and %d GB free, set up; or "
                        "accept an unencrypted SD card." % (BUILD_MEMORY_GB, BUILD_DISK_GB))
    return builder


def check_available(builder, can):
    """Check the builder against the machines with enough space reported to the control node."""
    from ...util import KiwiError
    if not builder:
        raise KiwiError("Which machine builds its encrypted image? None of this network has %d GB RAM and %d GB "
                        "free yet: accept an unencrypted SD card, or add such a machine first." % (
                            BUILD_MEMORY_GB, BUILD_DISK_GB) if not can else
                        "Which machine builds its encrypted image? %s can." % " or ".join(can))
    if builder not in can:
        raise KiwiError("%s cannot build its encrypted image: it needs %d GB RAM and %d GB free, as it last "
                        "reported.%s" % (builder, BUILD_MEMORY_GB, BUILD_DISK_GB,
                                         " %s can." % " or ".join(can) if can else ""))


def setup_fields(network, ring, *, board, builder, accept_plain, **options):
    from .. import unlock_line
    if accept_plain:
        return ["    armbian: { board: %s }" % board] + network, False
    return (["    armbian: { board: %s, encrypt: true, builder: %s }" % (board, builder)]
            + network + [unlock_line(ring)]), False


def add_fields(picker, name, router, board):
    from ...addflow import _f, at_boot_field, STATIC
    # encrypted, as every machine (7 Dec 2026): its image is built on a machine of the network that has the room, its
    # disk unlocked as Disk unlock says; Armbian's own image only with the tick (backlog 539)
    b = board or {}
    made = b.get("builders") or [{"value": "", "label": "No machine can",
                                  "sub": "One needs %d GB RAM and %d GB free" % (BUILD_MEMORY_GB, BUILD_DISK_GB)}]
    gateway = b.get("gateway") or (router if router and router != "?" else "")
    return [_f("board", "Board", required=True, placeholder="orangepi4-lts", help="Its name at Armbian, like orangepi4-lts.",
               suggestions=list(BOARDS))] + picker + [
            _f("address", "Static IP address", help=STATIC),
            _f("gateway", "Default gateway", default=gateway, placeholder="192.168.1.1",
               help="Your router's address, filled in with your network's."),
            _f("dns", "DNS server", default=b.get("dns") or "", placeholder=gateway or "192.168.1.1",
               help="Filled in with the site's gateway: it answers your network's names. Empty: the default gateway."),
            name,
            _f("builder", "Built on", "choice", default=made[0]["value"], choices=made,
               help="The machine that builds its encrypted image, in a container. It needs %d GB RAM and %d GB free."
               % (BUILD_MEMORY_GB, BUILD_DISK_GB)),
            # (what its disk gets and how it unlocks: this switch's, not the builder's)
            _f("plain", "Accept unencrypted SD", "check", default=False, info=PLAIN_CARD,
               sub="Off: encrypted (LUKS), unlocked by %s" % (b.get("unlock") or "you in Kiwi")), at_boot_field()]


def extend_role(role):
    """Debian settings, including a bare machine's extra packages, also apply to the board."""
    for names in [role.targets] + [s.targets for s in role.settings]:
        if LIKE in names and NAME not in names:
            names.insert(names.index(LIKE) + 1, NAME)
