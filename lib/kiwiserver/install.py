"""What an install at a hosting provider would do. The same question goes to the terminal, the control page
and Kiwi Server. Its answer travels with the command, also while it waits in a queue."""
import functools
import hashlib
import json
import os
import shlex

from . import config, fleetstate, join, providers, remote, thin, util
from .targets import ram

MAKE_AGAIN = "These install media do not match the machine's settings or cannot be checked. Make them again."
REPLACEMENT = "First set vps.server to the replacement server's number. Check the number and address before you confirm."


def disks(h):
    # Ignition can erase whole devices too. Keep only their names here, never the keys from the LUKS settings.
    co = h.cfg["coreos"] if h.target in ("coreos", "ucore") else {}
    luks = co.get("luks") or []
    volumes = luks if isinstance(luks, list) else [luks]
    erase = [v["device"] for v in volumes if isinstance(v, dict) and v.get("wipe_volume") and v.get("device")]
    mirror = (co.get("boot_device") or {}).get("mirror") or {}
    # The installer also has to recognise the data disks it must leave alone (datadisk.media_sh).
    return {"name": h.name, "target": h.target, "disk": h.cfg.get("disk") or "",
            "scratch": ram.settings(h)["scratch_disk"] if h.target == "coreos-ram" else "",
            "erase": erase, "mirror": mirror.get("devices") or [],
            "data": sorted(dev for dev, *_ in config.mounts_of(h.cfg))}


def matches(h, image):
    # (a record from before these two were noted: nothing was said about them)
    return all((image.get(k) or [] if k in ("erase", "mirror") else image.get(k)) == v for k, v in disks(h).items())


def media_id(iso):
    try:
        return util.read_text(iso + ".id").strip()
    except (OSError, ValueError):
        return ""


def made(h, iso):
    """The settings that actually went into these bytes, alongside the id that the installer leaves on disk."""
    path = thin.find(iso)
    if h.target == "coreos-ram":           # no installer to make one; never inherit a disk installer's id
        util.write_text(iso + ".id", (getattr(h, "ram_id", None) or os.urandom(8).hex()) + "\n")
    record = dict(disks(h), id=media_id(iso), bare=os.path.isfile(iso + ".bare"), sha256=thin.sha256(path) or util.sha256_file(path))
    if h.target == "coreos-ram":
        record["ram_console"] = True     # an older ISO may carry the network password hash: rebuild it before uploading
    keep(iso, record)


def keep(iso, record):
    # The settings and sum travel with a download. The file's identity, size and times belong to this copy.
    util.write_text(iso + ".install", json.dumps(dict(record, stamp=thin.stamp(thin.find(iso)))) + "\n", 0o600)


def built(iso, stamp=None):
    try:
        rec = json.loads(util.read_text(iso + ".install"))
    except (OSError, ValueError):
        return {}
    # (an installer whose record does not name every disk it wipes is none to ask about: made again. A RAM image wipes only its scratch disk)
    if (isinstance(rec, dict) and rec.get("id") and rec["id"] == media_id(iso) and rec.get("sha256") and isinstance(rec.get("bare"), bool)
            and (rec.get("target") == "coreos-ram" or isinstance(rec.get("erase"), list) and isinstance(rec.get("mirror"), list))):
        saved = rec.pop("stamp", None)
        if stamp is None or saved == list(stamp):
            return rec
    return {}


def digest(path):
    with thin.open_media(path) as f:
        sha = hashlib.sha256()
        for chunk in iter(lambda: f.read(1 << 20), b""):
            sha.update(chunk)
        return sha.hexdigest()


@functools.lru_cache(maxsize=32)
def _sum(path, stamp):
    return digest(path)


def checked_media(path, sha):
    # A download can come just as a new build replaces the file. Hold the file whose sum we checked.
    stamp = thin.stamp(path)
    f = thin.open_media(path)
    try:
        if _sum(path, stamp) != sha or thin.stamp(path) != stamp:
            raise util.KiwiError(MAKE_AGAIN)
        return f
    except BaseException:
        f.close()
        raise


def can_upload(h, image):
    # Leave an attached image bootable and a local stick usable. An old RAM image must not be uploaded again.
    return matches(h, image) and (h.target != "coreos-ram" or image.get("ram_console") is True)


def manual(h, iso, sha=False):
    """Setup steps need only the build record. Check the bytes when handing out the image."""
    path = thin.find(iso)
    try:
        if path:
            stamp = thin.stamp(path)
            rec = built(iso, stamp)
            if can_upload(h, rec) and (not sha or rec["sha256"] == _sum(path, stamp)):
                return rec
    except (OSError, util.KiwiError):
        pass
    return {}


def saved_media(path, name, iso, sha=False):
    try:
        h = config.Fleet.load(path).hosts.get(name)
        if h and iso:
            return manual(h, iso, sha)
    except (OSError, util.KiwiError):
        pass
    return {}


def reference(h, override=None):
    return str(override or (h.cfg.get("vps") or {}).get("server") or remote.public_address(h) or h.name)


def record(state, name, sid):
    return {"installed": state.get("installed_media", {}).get(name), "applied": state.get("applied", {}).get(name),
            "server": state.get("server_installs", {}).get("netcup:%s" % sid)}


def number(state, name, ref):
    # Pages, the app and the queue use only what this network knows. A name can have had several servers.
    if ref.isdecimal():
        return int(ref)
    known = [int(server.split(":")[1]) for server, rec in state.get("server_installs", {}).items() if rec["name"] == name]
    return known[0] if len(known) == 1 else None


def used(before, image):
    server = before["server"] or {}
    return image and image.get("target") != "coreos-ram" and image["id"] in (
        before["installed"], server.get("media"), (server.get("finished") or {}).get("media"), *(server.get("tried") or []))


def plan(h, folder, sid=None, override=None):
    """An existing image by id and sum, or a new build for exactly these disks. Keep the old image in the
    comparison even when rebuilding: an image that came in while a job waited belongs to somebody else."""
    ref = reference(h, override)
    state = fleetstate.read(h.fleet.dir, strict=True)
    if sid is None:
        sid = number(state, h.name, ref)
    before = record(state, h.name, sid)
    iso = os.path.join(folder, h.name, h.name + ".iso")
    path = thin.find(iso)
    image = built(iso) if path else {}
    # The sum is checked against the bytes before upload. Even a replacement with the same filename and
    # side files invalidates a question that is still open.
    stamp = [thin.stamp(path), media_id(iso)] if path else None
    net = h.cfg.get("network") or {}
    address = remote.public_address(h) or (str(net.get("address") or "").split("/")[0] if not net.get("dhcp", True) else "")
    return dict(disks(h), provider=h.provider(), ref=ref, address=address, sid=sid, before=before, image=image, stamp=stamp,
                bare=os.path.isfile(iso + ".bare") and image.get("bare") is not False,
                build=not can_upload(h, image) or bool(used(before, image)), join=join.wanted(h) and not os.path.isfile(join.path(h.fleet, h)))


def resolved(h, folder, p, sid):
    """The job can fill in a missing number. It cannot change a number or add an install to the question."""
    if p["sid"] == sid:
        return p
    actual = plan(h, folder, sid, p["ref"])
    if p["sid"] is not None or actual["before"]["server"]:
        raise util.NamedError("install-changed", "Check vps.server and ask again. " + question(actual))
    return dict(p, sid=sid)


def ram_image(old, key):
    # The last update may have replaced the image of the last install. A failed install may have left either in place.
    for image in (old, old.get("updated"), old.get("fallback")):
        if image and image["key"] == key and image["target"] == "coreos-ram":
            return image
    return None


def check_ram(fleet, image, sid=None):
    # (`sid`, the server it is about: an install with --server NUMBER noted the number, not the name in the settings)
    h = config.Fleet.load(fleet.path).hosts.get(image["name"])
    if image["target"] != "coreos-ram" or not h or not matches(h, image) or image.get("ref") not in (reference(h), str(sid)):
        raise util.KiwiError("The OS image %s no longer matches the machine or its disks. Check the settings before restarting." % image["key"])


def attached(fleet, client, sid, restart=False):
    """Under the server lock, before replacing its record or starting it. A RAM image is the system
    itself, so a restart is safe only while its disk settings still match."""
    old = fleetstate.read(fleet.dir, strict=True).get("server_installs", {}).get("netcup:%s" % sid)
    if not old or not old["pending"] and not (restart and (old["target"] == "coreos-ram" or old.get("updated"))):
        return None
    key = client.attached_iso(sid)
    image = ram_image(old, key) if restart else None
    if image:
        try:
            check_ram(fleet, image, sid)
        except util.KiwiError:
            if image is old and old["pending"]:
                return key       # keep the instructions for detaching an interrupted install
            raise
        return None
    return key if old["pending"] and old["key"] == key else None


def check_attached(fleet, client, sid, restart=False):
    key = attached(fleet, client, sid, restart)
    if key:
        raise util.KiwiError("The install media %s are still attached to netcup server %s. Wait for the install to finish. "
                             "If it stopped, detach the ISO from that server at netcup." % (key, sid) +
                             util.do("", " Or run kiwi-server vps detach %s %s --name %s" % (util.typed_path(fleet.path), sid, shlex.quote(key))))


def saved(path, name, folder=None, **kw):
    fleet = config.Fleet.load(path)
    h = fleet.select([name])[0]
    return plan(h, folder or os.environ.get("KIWI_MEDIA_DIR") or fleet.resolve_path("output"), **kw)


def confirmed(p):
    """Nothing secret, and short enough for a form, a job and a command line."""
    return hashlib.sha256(json.dumps(p, sort_keys=True).encode()).hexdigest()


def check(p, answer):
    if answer != confirmed(p):
        raise util.NamedError("install-changed", "The server, its disks or its install media changed. Check the install again. " + question(p))


def previous(p):
    old = p["before"]["server"]
    if not old:
        return ""
    if old["pending"]:
        return ("An install of %s on netcup server %s started. Kiwi Server did not see it finish. "
                "Check whether %s is still attached at netcup. Let the install finish before restarting." % (old["name"], p["sid"], old["key"]))
    return "An install of %s on netcup server %s finished." % (old["name"], p["sid"])


def ask(question, name):
    said = input("%s Type yes or %s to go ahead: " % (question, name)).strip()
    return said.lower() == "yes" or said == name and name not in ("n", "no")        # (a machine can have that name)


def question(p, loud=False):
    media = "new install media" if p["build"] else "install media %s" % p["image"]["id"]
    name = p["address"] if p["ref"].isdecimal() else p["ref"]
    server = "%s (%s)" % (p["sid"], name) if p["sid"] and name else p["ref"]
    media_settings = p if p["build"] else p["image"]
    target = media_settings["target"]
    warning = "Everything on that server is erased."
    disk = providers.ram_boot(media_settings["scratch"]) if target == "coreos-ram" else "Disk %s. %s" % (
        media_settings["disk"], warning.upper() if loud else warning)
    if media_settings.get("erase"):
        disk += " Setting up LUKS erases %s." % ", ".join(media_settings["erase"])
    if media_settings.get("mirror"):
        disk += " Mirroring the system disk erases %s." % ", ".join(media_settings["mirror"])
    if media_settings["data"]:
        disk += " Data disks: %s." % ", ".join(media_settings["data"])
    return (previous(p) + " %s %s on %s server %s with %s (%s)? %s" % (
        "Restart" if target == "coreos-ram" else "Install", p["name"], providers.installs(p["provider"]) or "netcup", server, media, target, disk)).strip()
