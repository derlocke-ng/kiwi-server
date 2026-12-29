"""Fedora CoreOS: Butane, converted to Ignition, in its own installer (install.py; uCore's too)."""
NAME = "coreos"
ORDER = 10
LABEL = "Fedora CoreOS"
ABOUT = "Fedora CoreOS, stable stream — Zincati applies updates in your maintenance window"
BLOCK = "coreos"
MEDIA = "ignition"
INSTALLS = True
NETBOOT = True
ADOPT = "starter"
PASSPHRASE = PASSWORD_ON_MEDIA = False
BOOT = "dracut"
BOOT_SSH_PORT = 22
UPDATES = "zincati"
FIREWALL = "nftables"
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


def window_files(host):
    from . import install
    return install.window_files(host)


def os_updates(host):
    from . import install
    return ("instead-of-zincati" if install.stages(host) else ""), []
