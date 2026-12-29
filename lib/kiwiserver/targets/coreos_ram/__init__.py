"""Fedora CoreOS in RAM: the live system with its Ignition, started from its media every time (live.py). Masters only."""
NAME = "coreos-ram"
ORDER = 50
LABEL = "Fedora CoreOS in RAM"
ABOUT = "Fedora CoreOS live, in RAM: every boot starts from the OS image, nothing stays on a disk (masters)"
BLOCK = "ram"
MEDIA = "live"
INSTALLS = NETBOOT = False
ADOPT = ""
PASSPHRASE = PASSWORD_ON_MEDIA = False
BOOT = ""
BOOT_SSH_PORT = 22
UPDATES = "image"
FIREWALL = "nftables"
RUNTIME = "image"
IN_RAM = True
SWITCHES = ROLLBACK = False
LIKE = "coreos"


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
