"""uCore: installed as Fedora CoreOS (../coreos/install.py), it switches to its own image with two restarts."""
from ..coreos import encrypted, noswap, one_time_password, window_files  # noqa: F401

NAME = "ucore"
ORDER = 20
LABEL = "uCore"
ABOUT = "uCore — Fedora CoreOS that rebases itself onto a ghcr.io/ublue-os/ucore image"
BLOCK = "ucore"
MEDIA = "ignition"
INSTALLS = True
NETBOOT = True
ADOPT = ""
PASSPHRASE = PASSWORD_ON_MEDIA = False
BOOT = "dracut"
BOOT_SSH_PORT = 22
UPDATES = "rpm-ostree"
FIREWALL = "firewalld"
RUNTIME = "image"
ROLLBACK = True
SWITCHES = True
IN_RAM = False
LIKE = ""


def os_updates(host):
    return "rpm-ostree", []
