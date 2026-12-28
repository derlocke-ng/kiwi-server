"""What an install at a hosting provider would do. The same question goes to the terminal, the control page
and Kiwi Server. Its answer travels with the command, also while it waits in a queue."""
import hashlib
import json
import os

from . import config, fleetstate, join, netcup, providers, remote, thin, util
from .targets import ram


def disks(h):
    # The installer also has to recognise the data disks it must leave alone (datadisk.media_sh).
    return {"name": h.name, "target": h.target, "disk": h.cfg.get("disk") or "",
            "scratch": ram.settings(h)["scratch_disk"] if h.target == "coreos-ram" else "",
            "data": sorted(dev for dev, *_ in config.mounts_of(h.cfg))}


def media_id(iso):
    try:
        return util.read_text(iso + ".id").strip()
    except (OSError, ValueError):
        return ""


def made(h, iso):
    """The settings that actually went into these bytes, alongside the id that the installer leaves on disk."""
    path = thin.find(iso)
    if h.target == "coreos-ram":           # no installer to make one; never inherit a disk installer's id
        util.write_text(iso + ".id", os.urandom(8).hex() + "\n")
    record = dict(disks(h), id=media_id(iso), bare=os.path.isfile(iso + ".bare"), sha256=thin.sha256(path) or util.sha256_file(path))
    util.write_text(iso + ".install", json.dumps(record) + "\n", 0o600)


def built(iso):
    try:
        rec = json.loads(util.read_text(iso + ".install"))
    except (OSError, ValueError):
        return {}
    if (isinstance(rec, dict) and rec.get("id") and rec["id"] == media_id(iso) and rec.get("sha256")
            and isinstance(rec.get("bare"), bool)):
        return rec
    return {}


def reference(h, override=None):
    return str(override or (h.cfg.get("vps") or {}).get("server") or remote.public_address(h) or h.name)


def record(state, name, sid):
    return {"installed": state.get("installed_media", {}).get(name), "applied": state.get("applied", {}).get(name),
            "server": state.get("server_installs", {}).get("netcup:%s" % sid)}


def plan(h, folder, sid=None, override=None, resolve=True):
    """An existing image by id and sum, or a new build for exactly these disks. Keep the old image in the
    comparison even when rebuilding: an image that came in while a job waited belongs to somebody else."""
    ref = reference(h, override)
    state = fleetstate.read(h.fleet.dir, strict=True)
    if sid is None:
        if ref.isdigit():
            sid = int(ref)
        elif resolve:
            token = h.fleet.resolve_path("secrets/netcup.token")
            if os.path.isfile(token):
                sid = netcup.Netcup(token, os.environ.get("KIWI_NETCUP_API") or netcup.BASE).find(ref)["id"]
        else:
            # Set up and a dry run also explain a start which broke off, without needing a login.
            for server, rec in state.get("server_installs", {}).items():
                if rec["name"] == h.name and rec["pending"]:
                    sid = int(server.split(":")[1])
                    break
    before = record(state, h.name, sid)
    iso = os.path.join(folder, h.name, h.name + ".iso")
    path = thin.find(iso)
    image = built(iso) if path else {}
    spec = disks(h)
    used = h.target != "coreos-ram" and image and image["id"] in (before["installed"], (before["server"] or {}).get("media"))
    matches = all(image.get(k) == v for k, v in spec.items())
    # The sum is checked against the bytes before upload. Even a replacement with the same filename and
    # side files invalidates a question that is still open.
    stamp = None
    if path:
        st = os.stat(path)
        stamp = [st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns, media_id(iso)]
    return dict(spec, provider=h.provider(), ref=ref, sid=sid, before=before, image=image, stamp=stamp,
                bare=os.path.isfile(iso + ".bare") and image.get("bare") is not False,
                build=bool(used or not matches), join=join.wanted(h) and not os.path.isfile(join.path(h.fleet, h)))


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


def question(p, loud=False):
    media = "new install media" if p["build"] else "install media %s" % p["image"]["id"]
    server = p["ref"] if not p["sid"] or str(p["sid"]) == p["ref"] else "%s (%s)" % (p["sid"], p["ref"])
    media_settings = p if p["build"] else p["image"]
    target = media_settings["target"]
    warning = "Everything on that server is erased."
    disk = providers.ram_boot(media_settings["scratch"]) if target == "coreos-ram" else "Disk %s. %s" % (
        media_settings["disk"], warning.upper() if loud else warning)
    if media_settings["data"]:
        disk += " Data disks: %s." % ", ".join(media_settings["data"])
    return (previous(p) + " %s %s on %s server %s with %s (%s)? %s" % (
        "Restart" if target == "coreos-ram" else "Install", p["name"], providers.installs(p["provider"]) or "netcup", server, media, target, disk)).strip()
