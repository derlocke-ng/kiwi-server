"""The installed system's Ignition and the installer that puts it on disk."""
import os
import uuid

from .. import _media
from .._media import CONFIG, DONE, LOCAL_SUFFIX, RECORDED, TYPES, ROLE_ON, describe, ignition, suffix  # noqa: F401

TOOLS = ("butane", "coreos-installer")
FILES = {"bu": ".bu", "ign": ".ign"}
ENDS = (LOCAL_SUFFIX, ".iso.thin")


def prepare_ignition(renderer, host):
    from .. import get
    from ... import luks, providers, reinstall, roles, unlock, util
    from ...util import KiwiError
    system = get(host.target)
    host.unlock_standin, host.unlock_once = False, None
    if system.INSTALLS and providers.reinstalls(host.provider()):
        # no TPM there, and no Tang server at home that it reaches: the first apply makes the binding
        host.unlock_pins = None
        host.unlock_once = {"number": reinstall.make_number(host), "uuid": str(uuid.uuid4()),
                            "key": luks.install_key(host) if luks.opens_itself_once(host) else ""}
    elif unlock.wanted(host):      # the thumbprints go into the Ignition: Ignition binds the disk
        renderer.scan()             # a ring at another site: through the master's relay (unlock.via filled in)
        # uCore restarts twice before its first apply (ucore_units), and only that apply brings the Boot SSH a Tang
        # server is forwarded through: bound to it now, it waited at its first restart for good. Its TPM until then
        alone = system.SWITCHES and unlock.forwarded(host)
        try:
            if alone:
                raise KiwiError("a Tang server is forwarded to it only after its first apply")
            host.unlock_pins = unlock.pins(host, unlock.ring_servers(
                renderer.fleet, lambda x: roles.resolve_settings(renderer.roles[x.role], x, renderer.ms)))
        except KiwiError as e:
            # its rings do not answer yet (the machine serving them is installed later): the
            # machine's TPM opens the disk until the first apply binds them
            host.unlock_pins = None
            host.unlock_standin = system.INSTALLS
            if not host.unlock_standin:
                raise
            util.warn("%s: %s: its TPM unlocks the disk until the first apply makes its Clevis binding to them"
                      % (host.name, e if alone else "its Tang servers do not answer yet (%s)" % e))
    elif host.cfg.get("encryption", True) and system.INSTALLS:
        # encrypted as every machine is: no ring yet, so the TPM until the first apply leaves the
        # key for its screen instead (docs/design/encryption.md)
        host.unlock_standin = True


def render(renderer, host, script, version):
    from . import install
    prepare_ignition(renderer, host)
    return {"bu": (install.render(host, script), 0o600)}


def convert(tc, host, o):
    from . import install
    from ... import util
    how, why = tc.how("butane")
    if how:
        install.to_ignition(tc, o.bu, o.ign)
        os.chmod(o.ign, 0o600)
        return [o.ign]
    if tc.image_missing("butane"):
        util.tell("tools-missing")      # the app offers to build them
    util.warn("%s: Ignition not generated — %s" % (host.name, why))
    return []


def build(tc, host, o, cache_dir, produced):
    from ... import iso
    from .iso import require_ignition
    require_ignition(host, o, produced)
    _media.prepare(host, o, thin_iso=True)
    iso.coreos_iso(tc, host, o.ign, o.iso, cache_dir)


def instructions(host, disk, extra=()):
    return ["%s.bu / %s.ign" % (host.name, host.name),
            "    Butane and Ignition. The ISO embeds the Ignition for the installed system."] + list(extra) + [""] + _media.disk_instructions(host, disk)


def netboot(tc, host, o, produced, cache_dir, mac, https, ca_pem):
    from ... import netboot
    from .iso import require_ignition
    require_ignition(host, o, produced, pxe=True)
    return netboot.coreos_piece(tc, host, o.ign, cache_dir, mac, https, ca_pem)


def disks(h):
    # Ignition can erase whole devices too. Keep only their names here, never the keys from the LUKS settings.
    co = h.cfg["coreos"]
    luks = co.get("luks") or []
    volumes = luks if isinstance(luks, list) else [luks]
    erase = [v["device"] for v in volumes if isinstance(v, dict) and v.get("wipe_volume") and v.get("device")]
    mirror = (co.get("boot_device") or {}).get("mirror") or {}
    return {"scratch": "", "erase": erase, "mirror": mirror.get("devices") or []}
