"""The initramfs-tools boot system shared by Debian and Armbian."""
import re

from .._boot import removal_warning, ssh_nets  # noqa: F401
from .._bootssh import (DEVICE, DROPBEAR_COMMAND as COMMAND, dropbear_controller as controller_line,  # noqa: F401
                        dropbear_line, dropbear_opener as opener_line, dropbear_options)

NAME = "initramfs-tools"
SERVER = "dropbear"
SSH_PORT = 2222
SEPARATE_PORT = True


def authorized_line(host, public, forwards):
    return dropbear_line(public, forwards)


def dropbear_conf(host):
    from ... import bootopen, unlock
    options = dropbear_options(unlock.ssh_port(host), forwards=unlock._forwarded_rings(host))
    return 'DROPBEAR_OPTIONS="%s"\n%s' % (options, bootopen.DROPBEAR)


# Kiwi's SSH takes hybrid post-quantum key exchange only (the owner, 13 Dec 2026: "post quantum+asymmetric algos
# combined"): sntrup761x25519-sha512 since dropbear 2022.83 (Debian 12), mlkem768x25519-sha256 since 2025.88
PQ_DROPBEAR = (2022, 83)


def pq_kex(version):
    """Does a dropbear of this version ("2025.89") offer a hybrid post-quantum key exchange? None: not known."""
    m = re.match(r"(\d{4})\.(\d+)", str(version or ""))
    return None if not m else (int(m.group(1)), int(m.group(2))) >= PQ_DROPBEAR


def _ip_setting(host):
    from ... import unlock
    me = unlock._lan(host)
    if me is None:
        # the device by name, not "dhcp" alone: clevis-initramfs (20) takes field 6 of IP= as the
        # device to wait for, and `cut -d: -f6` of a value without colons is the whole value
        return ":::::IFACE:dhcp"
    return "%s::%s:%s::IFACE:off" % (me.ip, host.cfg["network"].get("gateway") or "", me.netmask)


def self_unlock():
    from . import initramfs
    return initramfs.BOOT_IMAGES + initramfs.PREPARE_TPM


def prepare(host, relay):
    from ... import bootrelay, unlock
    from . import initramfs as it
    return it.BOOT_IMAGES + it.PREPARE_DROPBEAR % (
        unlock.dropbear_conf(host), it.LOOPBACK_PATH, it.LOOPBACK_HOOK, bootrelay.debian_part(host, relay))


def install_ssh(host, tgt, script, keys, images):
    from ... import unlock
    raw = unlock._boot_run(host, tgt, script, keys)
    return raw, unlock.images_said(host, raw, images)[0]


def remove(host, tgt, images, first=""):
    from ... import bootrelay, unlock
    from . import initramfs as it
    script = (it.REMOVE_DROPBEAR.replace("@ON_MACHINE@", bootrelay.ON_MACHINE)
              .replace("@LOOPBACK@", it.LOOPBACK_PATH).replace("@POST_UPDATE@", bootrelay.POST_UPDATE_PATH))
    out = unlock._boot_run(host, tgt, first + script)
    if b"bound-anew" in out.splitlines():       # (nothing was looked at)
        return out, []
    purge = removal_warning(host, out)
    left, default = unlock.images_said(host, out, images) if b"image " in out else (["-"] if purge is not None else [], True)
    host._boot_left = (left or (["dropbear-initramfs"] if purge is not None else []), default)
    return out, unlock.images_left(host)[0]


def removal_note(out):
    return ""


def before_bind(host, tgt, said):
    from ... import unlock, util
    from .initramfs import PREPARE_DEBIAN
    iface = str((host.cfg.get("network") or {}).get("interface") or "")     # a board with two ports: the one named
    out = unlock._boot_run(host, tgt, PREPARE_DEBIAN, (unlock._ip_setting(host) + "\n" + iface + "\n").encode())
    if not unlock.images_said(host, out, said)[0] and b"updated" in out:
        util.say("%s: the initramfs now brings up the network at boot" % host.name)
