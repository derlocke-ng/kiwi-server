"""Armbian on a board: the board's own disk image with the first boot written in (image.py), or built encrypted on another
machine of the network (build.py). Once it runs it is a Debian: its window, its updates and its adoption are Debian's."""
from ..debian import os_updates, window_files  # noqa: F401

NAME = "armbian"
ORDER = 40
LABEL = "Armbian"
ABOUT = "Armbian on a board (Odroid, Banana Pi): the board's own disk image with the first boot written in"
BLOCK = "armbian"
MEDIA = "board"
INSTALLS = False
NETBOOT = False
ADOPT = "ssh"
PASSPHRASE = True
PASSWORD_ON_MEDIA = False
BOOT = "initramfs-tools"
BOOT_SSH_PORT = 2222
UPDATES = "apt"
FIREWALL = "nftables"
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
