"""Common boot protocol constants and defaults for a system with no disk to unlock."""
CONNECTED = "kiwi-unlock-connected"
NAME = SERVER = ""
SSH_PORT = 22
SEPARATE_PORT = False
RETRY = 20  # seconds between dials to the masters


def ssh_nets(fleet, host):
    return []


def self_unlock():
    return ""


def removal_warning(host, out):
    """Report a purge failure whenever a machine says it, even after a change of target."""
    from .. import util
    purge = next((ln[len("purge failed "):] for ln in out.decode(errors="replace").splitlines() if ln.startswith("purge failed ")), None)
    if purge is not None:       # (its hook still there: nothing else was changed)
        util.warn("%s: its Boot SSH is off, but dropbear-initramfs was not purged (%s)%s. The next apply tries again"
                  % (host.name, purge[:120], "" if b"image " in out else ": it is still in its boot systems"))
    return purge
