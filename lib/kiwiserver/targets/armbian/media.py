"""A board uses a raw image or the builder's compressed encrypted image."""
import os
import re

from .._media import disks, ignition  # noqa: F401
from ..debian.media import ROLE_ON  # noqa: F401

CONFIG = "script"
TOOLS = ()   # no board-specific tool in the choice of where to build
FILES = {}
TYPES = {"img": "application/octet-stream", "img.xz": "application/x-xz"}
LOCAL_SUFFIX = ".img"
ENDS = tuple("." + kind for kind in TYPES)
RECORDED = False
DONE = (1, "done — write the image to the board's SD card or eMMC with any image writer and start it")


def builder(host):
    a = host.cfg.get("armbian") or {}
    return a.get("encrypt") and a.get("builder")


def suffix(host):
    return ".img.xz" if builder(host) else LOCAL_SUFFIX


def render(renderer, host, script, version):
    return {}   # the image is made at build time from the role script


def build(tc, host, o, cache_dir, produced):
    from ... import card, iso, thin, util
    from . import build as encrypted, image
    remote = builder(host)
    util.make_folder(o.media, 0o777)
    iso.room_for(os.path.dirname(o.media), host.name, iso.MEDIA_ROOM)
    if remote:
        # The builder verifies the download before replacing the old image.
        encrypted.image(host, o.iso)
    # A board's image of the other kind, encrypted or not, would be found first.
    for end in ENDS:
        previous = os.path.join(o.media, host.name + end)
        if remote and previous == o.iso:
            continue
        thin.drop(previous)
        if os.path.isfile(previous + ".sha256"):
            os.unlink(previous + ".sha256")
    if not remote:
        base = image.base_image(tc, host.cfg["armbian"], cache_dir)
        image.image(tc, host, util.read_text(o.script), base, o.iso, o.work)
    util.write_text(o.iso + ".sha256", card.file_sum(o.iso) + "\n", 0o600)


def instructions(host, disk):
    if builder(host):
        return ["%s.img.xz" % host.name,
                "    The board's encrypted Armbian (%s), built on %s. Write it to the SD card with any image writer" % (
                    host.cfg["armbian"].get("board"), host.cfg["armbian"].get("builder")),
                "    (balenaEtcher, Raspberry Pi Imager, GNOME Disks) or:",
                "        xzcat %s.img.xz | sudo dd of=/dev/sdX bs=4M status=progress conv=fsync" % host.name,
                "    Its first start waits for its LUKS password: kiwi-server next sets it up (unlock, adopt, apply).", ""]
    return ["%s.img" % host.name,
            "    The board's Armbian (%s) with the first boot written in. Flash it to the SD card" % host.cfg["armbian"].get("board"),
            "    or the eMMC and boot: it makes the local admin user with the network's SSH keys, then the role runs.",
            "        kiwi-server stick %s.img /dev/sdX" % host.name, "",
            "On the board:",
            "    journalctl -u kiwi-adopt -u kiwi-role -f   follow the first boot", ""]


def describe(host):
    # A board starts from its SD card. No install ends and no disk is installed on.
    return dict(builder=str(builder(host) or ""), kernel_build=host.cfg["armbian"].get("kernel_build") is True,
                scratch_disk="", disk=None, on_done="")


def card_image(status):
    """The built image on this computer, if the file is still there."""
    path = status.get("iso") or ""
    if (status.get("status") or {}).get("iso") and os.path.isfile(path):
        return {"path": path, "file": os.path.basename(path), "size": os.path.getsize(path)}


def adopt_login(h, addr, tgt, first, proven=None):
    """The builder's image starts with the network's key for root and no admin yet.
    A known SSH host key or a working admin login identifies an installed board. `proven`: the port where it showed its key.
    """
    from ... import remote, unlock
    if not first:
        port = proven or remote.ssh_port(h)
        if remote.shows_key_from(addr, port, remote.KNOWN_HOSTS, names=unlock.boot_names(h, addr, port)) \
                or remote.run_ok(tgt if proven else remote.target(h, tgt)):
            return ""
    return remote.with_port("root@%s" % addr, proven or 22)


_BOTH_KEYS = """[ -f /etc/kiwi-server/setup_host_key ] || exit 0
ssh-keygen -y -P '' -f /etc/kiwi-server/setup_host_key | cut -d' ' -f1,2
cut -d' ' -f1,2 /etc/ssh/ssh_host_ed25519_key.pub
"""


def trust_own_key(host, tgt, lock):
    """The image's SSH host key was made on another computer and lay in an image file. Once the board has shown its own key at a login, only
    that one counts for it. The board goes on offering both: a controller that still has the image's key on record reaches it as before.
    Not in the middle of a first setup, which writes down the key it began with: the next apply does it."""
    from ... import remote, util
    if not remote.KNOWN_HOSTS or not os.path.isfile(remote.KNOWN_HOSTS) or remote.setup_opts(tgt):
        return
    others = {a for h in host.fleet.hosts.values() if h.name != host.name for a in remote.addresses(h)}
    at = remote.address_of(tgt)
    mine = [a for a in dict.fromkeys(remote.addresses(host) + [at]) if a not in others]
    names = [n for a in mine for n in [a] + ["[%s]:%d" % (a, p) for p in {22, remote.ssh_port(host), remote.port_of(tgt)}]]
    known = {k for n in names for k in remote._keys_at(n)}
    if not any(k.startswith("ecdsa-sha2-nistp256 ") for k in known):       # (its kind: no board is asked for nothing)
        return
    both = remote.run(tgt, _BOTH_KEYS).decode(errors="replace").splitlines()
    if len(both) != 2 or both[0] not in known or not re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/=]+", both[1]):
        return
    if not remote.proves(tgt, both[1]):
        raise util.KiwiError("The board did not show its own SSH host key at a login.")
    with lock:
        remote.replace_key(names, *both)
