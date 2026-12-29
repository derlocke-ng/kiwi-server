"""One class per hosting provider. Only a login's file name crosses the boundary.
The registry holds no sessions: two networks may use the same provider at once."""
import copy
import functools
import os
import re

from . import netcup, util
from .util import KiwiError


class Provider:
    id = ""             # the word in the fleet file and on the command line
    name = ""           # how people call it
    can = ()
    numeric_ids = False
    login_lasts = ""

    def listed(self):
        return self.servers()

    def token_file(self):
        """Where a fleet keeps this provider's login, below the fleet's directory."""
        return os.path.join("secrets", "%s.token" % self.id)

    def sign_in(self, code=None):
        """First {show, code}, then {token} with the path of the saved login."""
        raise NotImplementedError

    def account(self):
        raise NotImplementedError

    def servers(self):
        """[{id, name, address, label}] of the servers the signed-in account has."""
        raise NotImplementedError

    def server(self, sid):
        raise NotImplementedError

    def find(self, word):
        raise NotImplementedError

    def disks(self, sid):
        raise NotImplementedError

    def format_disk(self, sid, name):
        raise NotImplementedError

    def state(self, sid):
        raise NotImplementedError

    def power(self, sid, on):
        raise NotImplementedError

    def boot_order(self, sid, order):
        raise NotImplementedError

    def upload(self, key, file, sha256):
        raise NotImplementedError

    def stored(self):
        raise NotImplementedError

    def attach(self, sid, key):
        raise NotImplementedError

    def attached(self, sid):
        raise NotImplementedError

    def detach(self, sid):
        raise NotImplementedError

    def delete_media(self, key):
        raise NotImplementedError

    def snapshots(self, sid):
        raise NotImplementedError

    def snapshot(self, sid, name, description, online):
        raise NotImplementedError

    def snapshot_problems(self, sid, online):
        raise NotImplementedError

    def revert(self, sid, name):
        raise NotImplementedError

    def delete_snapshot(self, sid, name):
        raise NotImplementedError

    def rescue(self, sid):
        raise NotImplementedError

    def rescue_on(self, sid):
        raise NotImplementedError

    def rescue_off(self, sid):
        raise NotImplementedError

    def offers(self):
        raise NotImplementedError

    def create(self, name, offer, place, user_data, ssh_key):
        raise NotImplementedError

    def delete(self, sid):
        raise NotImplementedError


def _state(word):
    return {"RUNNING": "on", "SHUTOFF": "off"}.get(word, word)


def _server(raw):
    live = raw.get("serverLiveInfo") or {}
    return {"id": str(raw["id"]), "name": raw.get("name"), "nickname": raw.get("nickname"), "hostname": raw.get("hostname"),
            "addresses": [a.get("ip") for a in raw.get("ipv4Addresses") or []], "state": _state(live.get("state")), "state_word": live.get("state"),
            "arch": raw.get("architecture"), "memory_mb": live.get("maxServerMemoryInMiB"), "bootorder": live.get("bootorder"),
            "uefi": live.get("uefi"), "rescue": raw.get("rescueSystemActive"), "cpus": live.get("cpuCount"), "raw": raw}


class Netcup(Provider):
    id, name = "netcup", "netcup"
    can = ("servers", "disks", "power", "media", "snapshots", "rescue")
    numeric_ids = True
    login_lasts = " and lasts while it is used once in 30 days"

    @functools.cached_property
    def _api(self):
        return netcup.Netcup(self.token_path, self.base or os.environ.get("KIWI_NETCUP_API") or netcup.BASE)

    def sign_in(self, code=None):
        if code is None:
            self._login = self._api.login()
            return next(self._login)
        try:
            return next(self._login)
        finally:
            # Listing the account uses the login we kept, as it does from a separate command.
            del self._login, self._api

    def account(self):
        return self._api.user_id()

    def listed(self):
        # vps list also shows servers without an address, exactly as listed.
        return self._api.servers()

    def servers(self):
        rows = []
        for s in self._api.servers():
            d = _server(self._api.server(s["id"]))
            if d["addresses"]:
                ip = d["addresses"][0]
                rows.append({"id": d["id"], "name": str(d["nickname"] or d["name"] or d["id"]), "address": ip,
                             "label": " · ".join(str(x) for x in (d["nickname"], d["name"], ip) if x)})
        return rows

    def server(self, sid):
        d = _server(self._api.server(int(sid)))
        return dict(d, disks=self.disks(d["id"]))

    def find(self, word):
        # Look up the server before asking for any disks. KIWI_NEVER gets the first say.
        return _server(self._api.find(word))

    def disks(self, sid):
        return [{"name": d.get("name"), "size_gb": (d.get("capacityInMiB") or 0) / 1024, "key": [list(x) for x in netcup.disk_key(d)],
                 "mib": d.get("capacityInMiB"), "identity": {"id": d.get("id"), "uuid": d.get("uuid")},
                 "driver": d.get("storageDriver"), "device": netcup.device_for(d)} for d in self._api.disks(int(sid))]

    def format_disk(self, sid, name):
        self._api.format_disk(int(sid), name)

    def state(self, sid):
        return _state(self._api.state(int(sid)))

    def power(self, sid, on):
        try:
            self._api.power(int(sid), on)
        except KiwiError as e:
            if re.match(r"netcup PATCH /servers/%s: (?:4[0-9][0-9]|503) " % int(sid), str(e)):
                e.kind = "refused"
            raise

    def boot_order(self, sid, order):
        self._api.boot_order(int(sid), order)

    def upload(self, key, file, sha256):
        try:
            self._api.upload_iso(key, file, sha256=sha256, say=self._say)
        except KiwiError as e:
            if re.match(r"netcup POST\b.*?: 4[0-9][0-9] ", str(e)):
                e.kind = "refused"
            raise

    def stored(self):
        return self._api.stored_isos()

    def attach(self, sid, key):
        self._api.attach_iso(int(sid), key)

    def attached(self, sid):
        try:
            return self._api.attached_iso(int(sid))
        except KiwiError as e:
            if re.match(r"netcup GET /servers/\d+/iso: 404 ", str(e)):
                e.kind = "not-found"
            raise

    def detach(self, sid):
        self._api.detach_iso(int(sid))

    def delete_media(self, key):
        try:
            self._api.delete_iso(key)
        except KiwiError as e:
            if re.match(r"netcup DELETE \S+: 404 ", str(e)):
                e.kind = "not-found"
            raise

    def snapshots(self, sid):
        return self._api.snapshots(int(sid))

    def snapshot(self, sid, name, description, online):
        self._api.snapshot(int(sid), name, description, online)

    def snapshot_problems(self, sid, online):
        return self._api.snapshot_problems(int(sid), online)

    def revert(self, sid, name):
        self._api.revert(int(sid), name)

    def delete_snapshot(self, sid, name):
        self._api.delete_snapshot(int(sid), name)

    def rescue(self, sid):
        return self._api.rescue(int(sid))

    def rescue_on(self, sid):
        self._api.rescue_on(int(sid))

    def rescue_off(self, sid):
        self._api.rescue_off(int(sid))


PROVIDERS = {p.id: p for p in (Netcup(),)}
DEFAULT = Netcup.id             # vps.server without vps.provider, and a server named directly
NEVER = netcup.NEVER
INSTALL = ("servers", "power", "media", "disks")
VPS = {"login": (), "list": ("servers",), "probe": ("servers",), "install": INSTALL, "detach": ("servers", "media"),
       "restart": ("servers", "power"), "snapshot": ("servers", "snapshots"), "snapshots": ("servers", "snapshots"),
       "revert": ("servers", "snapshots"), "rescue": ("servers", "power", "rescue")}


def hosters():
    """Where the wizard and Add can list the account's servers."""
    return {p.id: p for p in PROVIDERS.values() if "servers" in p.can}


def supports(name, *groups):
    return name in PROVIDERS and all(g in PROVIDERS[name].can for g in groups)


def allows(name, action):
    if action == "server":      # one page for the two groups
        return allows(name, "snapshots") or allows(name, "rescue")
    return action in VPS and supports(name, *VPS[action])


def require(name, action):
    who = get(name)
    if not allows(name, action):
        raise KiwiError("Kiwi cannot %s at %s" % (action, who.name))
    return who


def installs(name):
    """Where Kiwi can install by itself. Else the machine gets its media made and is started by hand."""
    return name if supports(name, *INSTALL) else ""


def session(who, token_path, base=None):
    p = copy.copy(who)
    p.token_path, p.base = token_path, base
    p._say = util.say
    return p


def using(client, say=util.say):
    """An existing API connection, also used by the standalone install drill."""
    if isinstance(client, Provider):
        if say is util.say:
            return client
        p = copy.copy(client)
    else:
        p = Netcup()
        p._api = client
    p._say = say
    return p


def login(p, show, code=None):
    first = p.sign_in()
    if code:
        code(first["code"])
    show(first["show"])
    p.sign_in(first["code"])


def choices(p):
    rows = p.servers()
    return [dict(s, id=int(s["id"])) for s in rows] if p.numeric_ids else rows


def untouchable(server):
    return netcup.untouchable(server.get("raw") or server) or bool(netcup.never().intersection([str(server["id"]), *server.get("addresses", [])]))


def probe(p, s):
    """The public answer of vps probe, including the provider's own spelling of the state."""
    sid = s["id"]
    disks = p.disks(sid) if "disks" in p.can else []
    return {"id": int(sid) if p.numeric_ids else sid, "name": s.get("name"), "hostname": s.get("hostname"), "nickname": s.get("nickname"),
            "state": s.get("state_word", s.get("state")), "architecture": s.get("arch"), "uefi": s.get("uefi"), "rescue": s.get("rescue"),
            "cpus": s.get("cpus"), "memory_mib": s.get("memory_mb"), "bootorder": s.get("bootorder"), "addresses": s.get("addresses", []),
            "disks": [{k: d.get(k) for k in ("name", "mib", "driver", "device")} for d in disks],
            "iso": p.attached(sid) if "media" in p.can else None}


def server_key(name, sid):
    return "%s:%s" % (name or DEFAULT, sid) if sid is not None else None


def valid_key(key):
    if not isinstance(key, str):
        return False
    name, _, sid = key.partition(":")
    return name in PROVIDERS and bool(sid) and (not PROVIDERS[name].numeric_ids or sid.isascii() and sid.isdigit())


def ram_boot(scratch):
    """A RAM master starts from its image. A scratch disk (targets/ram.py) is the one disk it does erase."""
    if scratch:
        return "It starts from its OS image in RAM. The scratch disk %s is erased at every boot." % scratch
    return "It starts from its OS image in RAM and its disk stays as it is."


def get(name):
    if name not in PROVIDERS:
        raise KiwiError("%r is no hosting provider kiwi-server knows (it knows: %s)" % (name, ", ".join(PROVIDERS)))
    return PROVIDERS[name]
