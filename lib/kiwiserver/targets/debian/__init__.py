"""Debian stable: its installer reads a preseed (install.py) and encrypts the disk with the LUKS password it is given."""
NAME = "debian"
ORDER = 30
LABEL = "Debian"
ABOUT = "Debian stable (trixie) netinst with a preseed — unattended-upgrades"
BLOCK = "debian"
MEDIA = "preseed"
INSTALLS = True
NETBOOT = True
ADOPT = "ssh"
PASSPHRASE = True
PASSWORD_ON_MEDIA = True
BOOT = "initramfs-tools"
BOOT_SSH_PORT = 2222
UPDATES = "apt"
FIREWALL = "nftables"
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


def window_files(host):
    from . import install
    return install.window_files(host)


def os_updates(host):
    from . import install
    return "apt", install.update_files(host)
