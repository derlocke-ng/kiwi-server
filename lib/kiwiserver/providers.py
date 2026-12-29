"""One class per hosting provider. Only a login's file name crosses the boundary.
The registry holds no sessions: two networks may use the same provider at once."""
import copy
import ipaddress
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
    list_fields = ("id", "name", "address", "label")
    login_lasts = ""

    def is_id(self, word):
        # A provider with text ids that also accepts nicknames can say how to tell them apart.
        return not self.numeric_ids or word.isdecimal()

    def number(self, word):
        return netcup.server_id(word) if self.numeric_ids else word

    def public(self, value):
        return value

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

    def power_back(self, sid):
        if netcup.never():
            protect({"id": sid})
            before(None, self, sid)
        self.power(sid, True)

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
    return {"id": str(netcup.server_id(raw.get("id"))), "name": raw.get("name"), "nickname": raw.get("nickname"), "hostname": raw.get("hostname"),
            "addresses": netcup.addresses(raw),
            "state": _state(live.get("state")), "state_word": live.get("state"),
            "arch": raw.get("architecture"), "memory_mb": live.get("maxServerMemoryInMiB"), "bootorder": live.get("bootorder"),
            "uefi": live.get("uefi"), "rescue": raw.get("rescueSystemActive"), "cpus": live.get("cpuCount"), "raw": raw}


class Netcup(Provider):
    id, name = "netcup", "netcup"
    can = ("servers", "disks", "power", "media", "snapshots", "rescue")
    numeric_ids = True
    list_fields = ("id", "name", "hostname", "nickname")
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
            del self._login
            self._api.access = None

    def account(self):
        return self._api.user_id()

    def public(self, value):
        return self._api.public(value) if isinstance(value, str) else value

    def listed(self):
        # vps list also shows servers without an address.
        return [dict(s, id=netcup.server_id(s.get("id"))) for s in self._api.servers()]

    def servers(self):
        rows = []
        for s in self._api.servers():
            sid = netcup.server_id(s.get("id"))
            d = _server(self._api.server(sid))
            identity(None, self, str(sid), d)
            # A network prefix protects a server, but is no address to install a master at.
            ip = next((a.get("ip") for a in d["raw"].get("ipv4Addresses") or [] if a.get("ip")), None)
            if ip:
                names = public_row(self, d, ("name", "nickname"))
                rows.append({"id": d["id"], "name": names["nickname"] or names["name"] or d["id"], "address": ip,
                             "label": " · ".join(str(x) for x in (names["nickname"], names["name"], ip) if x)})
        return rows

    def server(self, sid):
        d = _server(self._api.server(int(sid)))
        identity(None, self, str(sid), d)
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


def public_row(p, row, fields):
    # The API can add fields at any time. Even a field we show is no place for a whole nested reply.
    return {k: p.public(v) if isinstance(v, (str, int, float)) else None for k, v in row.items() if k in fields}


def label(p, server):
    row = public_row(p, server, ("nickname", "name"))
    return row.get("nickname") or row.get("name") or str(server["id"])


def choices(p):
    rows = [public_row(p, s, ("id", "name", "address", "label")) for s in p.servers()]
    return [dict(s, id=netcup.server_id(s.get("id"))) for s in rows] if p.numeric_ids else rows


def off(sid):
    return "Server %s is off. Start it at the provider." % sid


class Protected(KiwiError):
    """A refusal also rules out erasing the machine over SSH."""


class Changed(KiwiError):
    """A lookup that names another server is no reason to try another way either."""


def reference(h, override=None):
    from . import remote
    ref = str(override or (h.cfg.get("vps") or {}).get("server") or remote.public_address(h) or h.name)
    return plain(h.provider(), ref)


def for_host(h):
    who = get(h.provider() or DEFAULT)
    return session(who, h.fleet.resolve_path(who.token_file()))


def check_provider(h, p):
    if h and (h.provider() or DEFAULT) != p.id:
        raise Changed("The hosting provider of %s changed. Check the server again." % h.name)


def recorded(state, name, provider):
    return [sid for key, rec in state.get("server_installs", {}).items()
            for at, _, sid in [key.partition(":")] if at == (provider or DEFAULT) and rec["name"] == name]


def identity(h, p, ref, server=None):
    """The provider and its permanent server id. An explicit id needs no login to ask the question.
    A name does. Once the provider answers, even an explicit id has to agree with the answer."""
    check_provider(h, p)
    ref = str(ref)
    explicit = p.is_id(ref)
    if server is None and not explicit:
        server = p.find(ref)
    sid = server.get("id") if server is not None else ref
    if p.numeric_ids:
        sid = str(p.number(sid))
        ref = netcup.plain(ref)
    if not isinstance(sid, str) or not sid:
        raise Changed("%s did not give a server id" % p.name)
    if explicit and sid != ref:
        raise Changed("%s returned server %s for %s. Check the server again." % (p.name, sid, ref))
    if h and not explicit:
        from . import fleetstate
        try:
            state = fleetstate.read(h.fleet.dir, strict=True)
        except KiwiError as e:
            raise Changed(str(e)) from e
        known = recorded(state, h.name, p.id)       # (a machine that moved has had several)
        if known and sid not in known:
            raise Changed("%s was installed on %s server %s. %s now names server %s. Check the settings again."
                          % (h.name, p.name, " and ".join(known), ref, sid))
    return p.id, sid


def confirmed(path, name):
    from . import config
    h = config.Fleet.load(path).select([name])[0]
    return server_key(*identity(h, for_host(h), reference(h)))


def called(path, name, key):
    """What a question calls the server: the name or address the settings give it, its address, and its permanent id."""
    from . import config, remote
    h = config.Fleet.load(path).select([name])[0]
    ref, address = str(reference(h)), str(remote.public_address(h) or "")
    try:
        ipaddress.ip_address(address)
    except ValueError:                  # (a name, which says nothing beside its id)
        address = ""
    said = ["" if for_host(h).is_id(ref) else ref, address, key]
    return ", ".join(x for x in dict.fromkeys(said) if x and x != name)


def known(path, name):
    """The permanent id of the server as the settings or its install have it, "" where only its provider can say which one its address or
    name means. That one is not asked here: a page is drawn while it is away too. A question waits for the answer (confirmed)."""
    from . import config, fleetstate
    h = config.Fleet.load(path).select([name])[0]
    p, ref = for_host(h), reference(h)
    if p.is_id(str(ref)):
        return server_key(*identity(h, p, ref))
    ones = recorded(fleetstate.read(h.fleet.dir, strict=True), name, p.id)
    return server_key(p.id, ones[0]) if len(ones) == 1 else ""


def agrees(answer, key):
    """Does the answer to a question still mean the server `key`? It names the permanent id: a name or an address can be another server's by now."""
    return canonical_key(answer) == key


def lookup(h, client, ref, expected=None):
    check_provider(h, client)
    expected = canonical_key(expected)
    if expected and client.is_id(ref) and server_key(*identity(h, client, ref)) != expected:
        raise Changed("The server changed from %s to %s. Check it again." % (expected, ref))
    server = client.find(ref)
    where, sid = identity(h, client, ref, server)
    if expected is not None and server_key(where, sid) != expected:
        raise Changed("%s now names %s server %s. You chose %s. Check the server again." % (ref, where, sid, expected))
    return dict(server, id=sid)


def before(h, client, sid, override=None):
    """Right before changing the server. The fleet may have been replaced while a job waited."""
    if h:
        from . import config
        h = config.Fleet.load(h.fleet.path).select([h.name])[0]
    server = lookup(h, client, reference(h, override) if h else override or sid, server_key(client.id, sid))
    protect(server)
    return server


def protect(server):
    if untouchable(server):
        raise Protected("Server %s is listed in %s. Nothing was changed there." % (server["id"], NEVER))


def untouchable(server):
    return netcup.untouchable(server.get("raw") or server) or bool(netcup.never().intersection([str(server["id"]), *server.get("addresses", [])]))


def probe(p, s):
    """The public answer of vps probe, including the provider's own spelling of the state."""
    sid = s["id"]
    disks = p.disks(sid) if "disks" in p.can else []
    details = {"id": int(sid) if p.numeric_ids else sid, "name": s.get("name"), "hostname": s.get("hostname"), "nickname": s.get("nickname"),
               "state": s.get("state_word", s.get("state")), "architecture": s.get("arch"), "uefi": s.get("uefi"), "rescue": s.get("rescue"),
               "cpus": s.get("cpus"), "memory_mib": s.get("memory_mb"), "iso": p.attached(sid) if "media" in p.can else None}
    out = public_row(p, details, details)
    out["disks"] = [public_row(p, d, ("name", "mib", "driver", "device")) for d in disks]
    for k, default in (("bootorder", None), ("addresses", [])):
        out[k] = [p.public(x) for x in s[k] if isinstance(x, str)] if isinstance(s.get(k), list) else default
    return out


def plain(name, word):
    p = PROVIDERS.get(name or DEFAULT)
    return netcup.plain(word) if p and p.numeric_ids else str(word)


def server_key(name, sid):
    return "%s:%s" % (name or DEFAULT, plain(name, sid)) if sid is not None else None


def canonical_key(key):
    return server_key(*key.split(":", 1)) if valid_key(key) else key


def valid_key(key):
    if not isinstance(key, str):
        return False
    name, _, sid = key.partition(":")
    return name in PROVIDERS and bool(sid) and (not PROVIDERS[name].numeric_ids or sid.isascii() and sid.isdigit())


def ram_boot(scratch):
    """A RAM master starts from its image. A scratch disk (targets/coreos_ram/live.py) is the one disk it does erase."""
    if scratch:
        return "It starts from its OS image in RAM. The scratch disk %s is erased at every boot." % scratch
    return "It starts from its OS image in RAM and its disk stays as it is."


def get(name):
    if name not in PROVIDERS:
        raise KiwiError("%r is no hosting provider kiwi-server knows (it knows: %s)" % (name, ", ".join(PROVIDERS)))
    return PROVIDERS[name]
