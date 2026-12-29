"""What an install at a hosting provider would do. The same question goes to the terminal, the control page
and Kiwi Server. Its answer travels with the command, also while it waits in a queue."""
import functools
import hashlib
import json
import os
import shlex
import time

from . import targets as systems
from . import config, fleetstate, join, providers, remote, thin, util
from .targets.coreos_ram import live as ram
from .util import KiwiError

POLL_SECONDS = 15
INSTALL_TIMEOUT = 3600

MAKE_AGAIN = "These install media do not match the machine's settings or cannot be checked. Make them again."
REPLACEMENT = "First set vps.server to the replacement server's number. Check the number and address before you confirm."


def disks(h):
    # Ignition can erase whole devices too. Keep only their names here, never the keys from the LUKS settings.
    co = h.cfg["coreos"] if systems.get(h.target).MEDIA == "ignition" else {}
    luks = co.get("luks") or []
    volumes = luks if isinstance(luks, list) else [luks]
    erase = [v["device"] for v in volumes if isinstance(v, dict) and v.get("wipe_volume") and v.get("device")]
    mirror = (co.get("boot_device") or {}).get("mirror") or {}
    # The installer also has to recognise the data disks it must leave alone (datadisk.media_sh).
    return {"name": h.name, "target": h.target, "disk": h.cfg.get("disk") or "",
            "scratch": ram.settings(h)["scratch_disk"] if systems.get(h.target).IN_RAM else "",
            "erase": erase, "mirror": mirror.get("devices") or [],
            "data": sorted(dev for dev, *_ in config.mounts_of(h.cfg))}


def matches(h, image):
    from . import reinstall
    # (a record from before these two were noted: nothing was said about them)
    return (image.get("first") or {}) == reinstall.carries(h) and all((image.get(k) or [] if k in ("erase", "mirror") else image.get(k)) == v for k, v in disks(h).items())


def media_id(iso):
    try:
        return util.read_text(iso + ".id").strip()
    except (OSError, ValueError):
        return ""


def made(h, iso):
    """The settings that actually went into these bytes, alongside the id that the installer leaves on disk."""
    path = thin.find(iso)
    if systems.get(h.target).IN_RAM:           # no installer to make one; never inherit a disk installer's id
        util.write_text(iso + ".id", os.urandom(8).hex() + "\n")
    from . import reinstall
    first = reinstall.carries(h)
    record = dict(disks(h), **({"first": first} if first else {}), id=media_id(iso), bare=os.path.isfile(iso + ".bare"), sha256=thin.sha256(path) or util.sha256_file(path))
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
            and (systems.get(rec.get("target")).IN_RAM or isinstance(rec.get("erase"), list) and isinstance(rec.get("mirror"), list))):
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


def manual(h, iso, sha=False):
    """Setup steps need only the build record. Check the bytes when handing out the image."""
    path = thin.find(iso)
    try:
        if path:
            stamp = thin.stamp(path)
            rec = built(iso, stamp)
            if matches(h, rec) and (not sha or rec["sha256"] == _sum(path, stamp)):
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


def record(state, name, sid, provider=providers.DEFAULT):
    return {"installed": state.get("installed_media", {}).get(name), "applied": state.get("applied", {}).get(name),
            "server": state.get("server_installs", {}).get(providers.server_key(provider, sid))}


def number(state, name, ref, provider=providers.DEFAULT):
    who = providers.PROVIDERS.get(provider or providers.DEFAULT)
    if who and ref and who.is_id(ref):
        return who.number(ref)
    known = providers.recorded(state, name, provider)
    if who and len(known) == 1:
        return who.number(known[0])


def used(before, image):
    server = before["server"] or {}
    return image and not systems.get(image.get("target")).IN_RAM and image["id"] in (
        before["installed"], server.get("media"), (server.get("finished") or {}).get("media"), *(server.get("tried") or []))


def plan(h, folder, sid=None, override=None, resolve=False):
    """An existing image by id and sum, or a new build for exactly these disks. Keep the old image in the
    comparison even when rebuilding: an image that came in while a job waited belongs to somebody else."""
    ref = providers.reference(h, override)
    state = fleetstate.read(h.fleet.dir, strict=True)
    if sid is None:
        if resolve:
            _where, sid = providers.identity(h, providers.for_host(h), ref)
        else:
            sid = number(state, h.name, ref, h.provider())
    if str(sid).isdecimal():
        sid = providers.get(h.provider() or providers.DEFAULT).number(sid)
    before = record(state, h.name, sid, h.provider())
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
                build=not matches(h, image) or bool(used(before, image)), join=join.wanted(h) and not os.path.isfile(join.path(h.fleet, h)))


def ram_image(old, key):
    # The last update may have replaced the image of the last install. A failed install may have left either in place.
    for image in (old, old.get("updated"), old.get("fallback")):
        if image and image["key"] == key and systems.get(image["target"]).IN_RAM:
            return image
    return None


def check_ram(fleet, image, sid=None, provider=providers.DEFAULT, restore=False):
    # (`sid`, the server it is about: an install with --server NUMBER noted the number, not the name in the settings)
    h = config.Fleet.load(fleet.path).hosts.get(image["name"])
    # On rollback we know which drive we took it out of. Today's settings can still rule out its disks.
    if (not systems.get(image["target"]).IN_RAM or not h or not matches(h, image) or not restore and
            ((h.provider() or providers.DEFAULT) != provider or
             providers.plain(provider, image.get("ref")) not in (providers.reference(h), providers.plain(provider, sid)))):
        raise util.KiwiError("The OS image %s no longer matches the machine or its disks. Check the settings before restarting." % image["key"])


def attached(fleet, client, sid, restart=False):
    """Under the server lock, before replacing its record or starting it. A RAM image is the system
    itself, so a restart is safe only while its disk settings still match."""
    client = providers.using(client)
    if providers.reinstalls(client.id):
        return None                 # no media are attached there: an install again erases the server and starts from the beginning
    old = fleetstate.read(fleet.dir, strict=True).get("server_installs", {}).get(providers.server_key(client.id, sid))
    if not old or not old["pending"] and not (restart and (systems.get(old["target"]).IN_RAM or old.get("updated"))):
        return None
    if "media" not in client.can:
        raise KiwiError("Check the install media at %s before starting server %s." % (client.name, sid))
    key = client.attached(str(sid))
    image = ram_image(old, key) if restart else None
    if image:
        try:
            check_ram(fleet, image, sid, client.id)
        except util.KiwiError:
            if image is old and old["pending"]:
                return key       # keep the instructions for detaching an interrupted install
            raise
        return None
    return key if old["pending"] and old["key"] == key else None


def check_attached(fleet, client, sid, restart=False):
    key = attached(fleet, client, sid, restart)
    if key:
        raise util.KiwiError("The install media %s are still attached to %s server %s. Wait for the install to finish. "
                             "If it stopped, detach the ISO from that server at %s." % (key, client.name, sid, client.name) +
                             util.do("", " Or run kiwi-server vps detach %s %s --name %s" % (util.typed_path(fleet.path), sid, shlex.quote(key))))


def saved(path, name, folder=None, **kw):
    fleet = config.Fleet.load(path)
    h = fleet.select([name])[0]
    return plan(h, folder or os.environ.get("KIWI_MEDIA_DIR") or fleet.resolve_path("output"), **kw)


def confirmed(p):
    """Nothing secret, and short enough for a form, a job and a command line."""
    return hashlib.sha256(json.dumps(p, sort_keys=True).encode()).hexdigest()


def check(p, answer):
    if answer == confirmed(p):
        return
    # A local question can lack a number. It cannot cover a previous install it did not show.
    if not p["before"]["server"] and not providers.get(p["provider"] or providers.DEFAULT).is_id(p["ref"]):
        if answer == confirmed(dict(p, sid=None)):
            return
    # (a machine that was installed on several servers: the question cannot say which one a nickname means, and asked again it is the same)
    unnamed = (p["before"]["server"] or {}).get("name") == p["name"] and answer == confirmed(
        dict(p, sid=None, before=dict(p["before"], server=None)))
    raise util.NamedError("install-changed", ("%s is server %s, where %s was installed before. Set vps.server to %s, then install again. "
                          % (p["ref"], p["sid"], p["name"], p["sid"]) if unnamed else
                          "The server, its disks or its install media changed. Check the install again. ") + question(p))


def previous(p):
    old = p["before"]["server"]
    if not old:
        return ""
    at = providers.called(p["provider"])
    if old["pending"] and providers.reinstalls(p["provider"]):
        return ("An install of %s on %s server %s started. Kiwi Server did not see it finish. The server may run a temporary system, "
                "and it costs money until you delete it there." % (old["name"], at, p["sid"]))
    if old["pending"]:
        return ("An install of %s on %s server %s started. Kiwi Server did not see it finish. "
                "Check whether %s is still attached at %s. Let the install finish before restarting." % (old["name"], at, p["sid"], old["key"], at))
    return "An install of %s on %s server %s finished." % (old["name"], at, p["sid"])


def ask(question, name):
    said = input("%s Type yes or %s to go ahead: " % (question, name)).strip()
    return said.lower() == "yes" or said == name and name not in ("n", "no")        # (a machine can have that name)


def question(p, loud=False):
    media = "new install media" if p["build"] else "install media %s" % p["image"]["id"]
    name = p["address"] if p["ref"] == str(p["sid"]) or p["ref"].isdecimal() else p["ref"]
    server = str(p["sid"]) if p["sid"] is not None else p["ref"]
    if name and name != server:
        server += " (%s)" % name
    media_settings = p if p["build"] else p["image"]
    target = media_settings["target"]
    warning = "Everything on that server is erased."
    disk = providers.ram_boot(media_settings["scratch"]) if systems.get(target).IN_RAM else "Disk %s. %s" % (
        media_settings["disk"], warning.upper() if loud else warning)
    if media_settings.get("erase"):
        disk += " Setting up LUKS erases %s." % ", ".join(media_settings["erase"])
    if media_settings.get("mirror"):
        disk += " Mirroring the system disk erases %s." % ", ".join(media_settings["mirror"])
    if media_settings["data"]:
        disk += " Data disks: %s." % ", ".join(media_settings["data"])
    disk = " ".join(x for x in (disk, providers.reinstall_words(p["provider"])) if x)
    return (previous(p) + " %s %s on %s server %s with %s (%s)? %s" % (
        "Restart" if systems.get(target).IN_RAM else "Install", p["name"], providers.called(p["provider"]), server, media, target, disk)).strip()


def _check_attached(client, sid, key):
    if client.attached(sid) != key:
        if key is None:
            raise KiwiError("An ISO is still attached to server %s. Check it at %s before starting it." % (sid, client.name))
        raise KiwiError("Server %s no longer has %s attached. Check its install media at %s before starting it." % (sid, key, client.name))


def _boot(client, server, iso_path, key, say, check, sha256, check_provider, live=False, previous=None):
    providers.protect(server)
    sid = server["id"]
    order = server.get("bootorder") or ["HDD", "CDROM", "NETWORK"]
    say("uploading %s (%d MB)" % (thin.name_of(iso_path), thin.size(iso_path) >> 20))
    client.upload(key, iso_path, sha256=sha256)
    old = client.attached(sid)
    state = client.state(sid)
    check_provider()
    check()
    providers.protect(server)
    if state != "off":
        say("powering off")
        client.power(sid, False)
    try:
        client.attach(sid, key)
        if not live:
            say("booting the installer")
        check_provider()
        _check_attached(client, sid, key)
        check()         # a sync can arrive even while the provider answers the last question
    except (KiwiError, OSError, KeyboardInterrupt):
        # A later power-on must not start an image we just rejected. Leave anybody else's ISO alone.
        try:
            providers.protect(server)
            attached = client.attached(sid)
            if attached == key:
                client.detach(sid)
                attached = client.attached(sid)
            if old == key or old not in (None, previous) or attached not in (None, old):
                raise KiwiError("Check the previous ISO at %s." % client.name)
            if old and not attached:
                client.attach(sid, old)
            client.boot_order(sid, order)
            if state == "on" and old:
                check_provider(old)         # (its settings; asks the provider nothing: a lookup that fails now keeps no server off)
            _check_attached(client, sid, old)
            if state == "on":
                client.power_back(sid)
        except providers.Protected:
            say(providers.off(sid))
        except (KiwiError, OSError) as e:
            say("The server is off. Check the attached ISO before starting the server. %s may still be attached (%s)." % (key, e))
        raise
    # A lost power-on reply can mean the installer or the RAM master is running. Both still need their ISO.
    client.power(sid, True)
    return order, old


def boot_live(client, server, iso_path, key, say, check, sha256, previous, check_provider=lambda restore=None: None):
    """A RAM master: its image stays attached and is what it boots, every time. A new image
    replaces the one attached before. Remove only an image we put there. It could be a person's own rescue ISO."""
    _order, old = _boot(client, server, iso_path, key, say, check, sha256, check_provider, live=True, previous=previous)
    say("booting the OS image from RAM")
    if old and old == previous and old != key:
        try:
            client.delete_media(old)
        except KiwiError as e:
            say("the OS image before (%s) stays in %s's storage: %s" % (old, client.name, e))


def install(client, server, iso_path, key, say, check=lambda: None, sha256=None, check_provider=lambda restore=None: None):
    """Upload, attach, boot from it, wait for the installer's power-off, detach,
    the disk first in the boot order again, the ISO out of the provider's store, power on.
    The caller has recorded the install already: even a lost answer to attach can leave a bootable installer."""
    sid = server["id"]
    order, _old = _boot(client, server, iso_path, key, say, check, sha256, check_provider)
    started, ran = time.time(), False
    while time.time() - started < INSTALL_TIMEOUT:
        time.sleep(POLL_SECONDS)
        state = client.state(sid)
        ran = ran or state == "on"
        if ran and state == "off":
            break
    else:
        raise KiwiError("the installer did not power off within %d minutes; the ISO is still attached, as %s in %s's storage"
                        % (INSTALL_TIMEOUT / 60, key, client.name))
    say("installed in %d minutes: detaching the ISO, booting from the disk" % ((time.time() - started) / 60))
    _check_attached(client, sid, key)
    client.detach(sid)
    client.boot_order(sid, ["HDD"] + [b for b in order if b != "HDD"])
    client.delete_media(key)
    # The installer has finished. Its local file and settings can be gone. Only the disk should boot now.
    _check_attached(client, sid, None)
    client.power(sid, True)
