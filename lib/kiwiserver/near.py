"""Direct connections at one site (docs/design/one-address.md; backlog 237): the machines that report from the same
place are each other's WireGuard peers, at the LAN address each has now, DHCP included.

The control node names each machine its neighbours. It knows them from the agents' reports (which router a machine
sees, the LAN address it has, the port its mesh app listens on: `kiwi-engine site PORT ADDRESS`) and from the
network's data (its WireGuard public key, its one VPN address, the access rules). Its answer to a report carries the
line `near SUM AT SIGNATURE`, signed with the machine's key as the `names` line is; SUM is `-` when it has none. The
machine's agent fetches the piece (`/api/pieces/near`), sealed with its key as its secrets bundle is, because each
line holds the pair's pre-shared key, and keeps it where the mesh app reads it (machineagent.SCRIPT's near_take;
kiwi-modules' mesh.sh). A line of the piece:

    NAME PUBLIC-KEY PRE-SHARED-KEY VPN-ADDRESS LAN-ADDRESS:PORT

Who is a neighbour of whom:
- both run the mesh app with direct connections on (their reports name a port), and reported within FRESH seconds;
- both see the same router (facts' `place`), or one is the other's router (`here`): machtable.where's rule;
- neither is a master or a standby master: a master is reached at its own address through its own tunnel;
- the access rules let each reach all of the other: a pair one of whose groups (VPN or LAN) is given less than the whole
  machine, or may not reach other peers (`peers: false`), gets no direct connection. What a group may reach by port is
  the master's firewall alone; a direct connection passes only the node's own rules, so it exists only where the master
  lets everything of the pair through.
A wrong LAN address does no harm: WireGuard answers nobody without the key.

A PC at home (one-address.md, "A PC at home"; backlog 389): a desktop whose agent checked the LAN it is on makes each node
of that site a WireGuard peer in the VPN connection it has. The answer to its report says `near SUM`, and it fetches what
SUM is of, signed as its profile is (Control.client_near). First the places that are this site, then a line for each node:

    at PLACE ...
    NAME PUBLIC-KEY PRE-SHARED-KEY VPN-ADDRESS[,ADDRESS-IN-THE-SECOND-MASTER'S-RANGE] LAN-ADDRESS:PORT

A node gets the PC in its own piece, with `-` as its LAN address: the PC connects, never the node. (The mesh app drops the
PCs when the control node has not named them for an hour.) Both only
- while the PC's last report said that it checked the LAN of this site (`near on`; its agent is NEAR_AGENT or later and
  Auto-connect is on), and came within DESK_FRESH;
- while the access rules give the PC's group all of that node, and the node's own groups everything (may_desk). A rule that
  cannot be read, a removal that is under way: none.
"""
import ipaddress
import os
import re

from . import machineagent, pieces, util, wgeasy
from .util import KiwiError

KIND = "near"
NONE = "-"
FRESH = machineagent.FRESH
NEAR_AGENT = 54                 # the first desktop agent that connects to the nodes at its site
DESK_FRESH = 12 * 3600          # seconds a desktop stays named to the nodes after its last report: one that slept is direct at once
ON_MACHINE = "/var/lib/kiwi-server/engine/site/peers"   # where a machine's agent keeps it (the mesh app's KIWI_MESH_NEAR)
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]*$")
_PLACE = re.compile(r"^[0-9a-f]{16}$")
# where a LAN's addresses lie: a machine is never told to connect to an address of the Internet as a neighbour
_LANS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10")]


def signature(key_text, name, total, at):
    """What signs the neighbours a machine is told to take: the line `near SUM AT SIGNATURE`. 'near' first: no other
    signed line passes for it."""
    import hashlib
    import hmac
    return hmac.new(key_text.encode(), ("near\n%s\n%s\n%s" % (name, total, at)).encode(), hashlib.sha256).hexdigest()


def said(body):
    """What a machine's report says for its neighbours: {port, lan, place, here, ways}. `port`, `lan`: where its mesh app
    listens for them (None: it does not); `place`, `here`: its router's card and its own, summed (facts); `ways`: {name:
    "direct" or "master"}, how it reaches each neighbour now."""
    out = {"port": None, "lan": "", "place": "", "here": "", "ways": {}}
    for line in (body.decode(errors="replace") if isinstance(body, bytes) else str(body or "")).splitlines():
        if line.startswith("place=") or line.startswith("here="):
            key, _, value = line.partition("=")
            if _PLACE.match(value.strip()):
                out[key] = value.strip()
            continue
        parts = line.split()
        if len(parts) < 4 or parts[0] != "kiwi-engine":
            continue
        if parts[1] == "site" and parts[2].isdigit() and 1024 <= int(parts[2]) <= 65535:
            try:
                lan = ipaddress.IPv4Address(parts[3])
            except ValueError:
                continue
            if any(lan in net for net in _LANS):
                out["port"], out["lan"] = int(parts[2]), str(lan)
        elif parts[1] == "near" and _NAME.match(parts[2]) and parts[3] in ("direct", "master"):
            out["ways"][parts[2]] = parts[3]
    return out


def places(told):
    """{machine: its place}: machines with the same place stand at one site (machtable.where: what sees the same router,
    and what has a machine as its router stands where that machine stands). `told`: {machine: said()}."""
    parent = {}

    def find(p):
        parent.setdefault(p, p)
        while parent[p] != p:
            parent[p] = parent[parent[p]]
            p = parent[p]
        return p
    for s in told.values():
        if s["place"]:
            find(s["place"])
            if s["here"] and s["here"] != s["place"]:
                parent[find(s["here"])] = find(s["place"])
    return {n: find(s["place"]) for n, s in told.items() if s["place"]}


def psk(fleet, a, b):
    """The pair's pre-shared key, from the seed: the same for both, another one for every pair, and a new one when a
    machine was removed and one of its name added again (config.Fleet.name_mark). As WireGuard writes a key."""
    from kiwimodules import modules as kmod
    lo, hi = sorted((a, b), key=lambda h: h.hostname)
    return kmod.wg_key(fleet.derive_secret("mesh", "site", lo.hostname, hi.hostname, *fleet.name_mark("machine", lo.hostname),
                                           *fleet.name_mark("machine", hi.hostname)))


def identity(fleet, host):
    """(its WireGuard public key, its one VPN address) from the config the network's first master issued, or None for a
    machine that is not on the VPN yet. The key may be named there only: it was made on the machine (machinekey.py)."""
    try:
        text = util.read_text(fleet.resolve_path("secrets/%s.conf" % host.hostname))
        public = wgeasy.config_public(text)
    except (OSError, KiwiError, ValueError):
        return None
    m = re.search(r"^\s*Address\s*=\s*([0-9.]+)", text, re.M)
    try:
        return (public, str(ipaddress.IPv4Address(m.group(1)))) if m and wgeasy.is_public_key(public) else None
    except ValueError:
        return None


def _whole(group, other):
    """Does the master let everything of this group through to the machine `other`? Its reach gives all of it (access.py's
    words: all, nodes, its name), and the group may reach other peers: without `peers` the master drops its pings."""
    reach = [str(e).lower() for e in ((group or {}).get("reach", ["all"]) or [])]
    if not (group or {}).get("peers", True):
        return False
    return "all" in reach or "nodes" in reach or other.name.lower() in reach or other.hostname.lower() in reach


def _in(address, subnet):
    try:
        return ipaddress.ip_address(address) in ipaddress.ip_network(str(subnet), strict=False)
    except ValueError:
        return False


def may(groups, lan_groups, a, b):
    """May `a` and `b` have a direct connection? Each a (host, VPN address, LAN address). No, when a group one of them is
    in, by its VPN address or by its LAN address, is given less than the whole of the other: on a direct connection the
    masters' rules, which keep that group to what it was given, would not see the packets."""
    for (host, vpn, lan), (other, _v, _l) in ((a, b), (b, a)):
        for g in (groups or {}).values():
            if (g or {}).get("subnet") and _in(vpn, g["subnet"]) and not _whole(g, other):
                return False
        for g in (lan_groups or {}).values():
            if (g or {}).get("subnet") and _in(lan, g["subnet"]) and not _whole(g, other):
                return False
    return True


def neighbours(fleet, told, name, groups=None, lan_groups=None):
    """The lines of `name`'s piece, sorted: its neighbours now. `told`: {machine: said()} of the machines whose reports
    are fresh; `groups`: the VPN groups (vpn_groups); `lan_groups`: defaults' lan.groups."""
    me, mine = fleet.hosts.get(name), told.get(name)
    if me is None or not mine or not mine["port"] or me.role == "master" or me.standby_of:
        return []
    own = identity(fleet, me)
    at = places(told)
    if own is None or name not in at:
        return []
    lines = []
    for other, s in sorted(told.items()):
        h = fleet.hosts.get(other)
        if other == name or h is None or h.role == "master" or h.standby_of or not s["port"] or at.get(other) != at[name] \
                or not _NAME.match(other):
            continue
        theirs = identity(fleet, h)
        if theirs is None or theirs[1] == own[1] or theirs[0] == own[0]:
            continue
        if not may(groups, lan_groups, (me, own[1], mine["lan"]), (h, theirs[1], s["lan"])):
            continue
        lines.append("%s %s %s %s %s:%d" % (other, theirs[0], psk(fleet, me, h), theirs[1], s["lan"], s["port"]))
    return lines


def text(lines):
    """The piece as it rests on the machine; "" without a neighbour."""
    return "".join(x + "\n" for x in lines)


def total(piece_text):
    """The checksum the line names; `-` without a neighbour."""
    return pieces.checksum(piece_text.encode()) if piece_text else NONE


def fresh(reports, now, hosts):
    """{machine: said()} of the machines in `hosts` whose last report came within FRESH seconds, and that did not say
    since that they go down."""
    out = {}
    for name in hosts:
        got = machineagent.fresh_report_at(reports, name, now)
        if got:
            out[name] = said(got[0])
    return out


# ---- a PC at home ---------------------------------------------------------------------------------------------------------
def desk_identity(fleet, name):
    """(its WireGuard public key, its one VPN address) from the config a desktop's first connection was made with, or None
    for one without a place on the VPN."""
    from . import access, clientagent
    try:
        text = util.read_text(clientagent.vpn_conf_path(fleet, name))
        public = wgeasy.config_public(text)
        address = str(ipaddress.IPv4Address(access.device_address(text, fleet.mesh_default())))
    except (OSError, KiwiError, ValueError, AttributeError):
        return None
    return (public, address) if wgeasy.is_public_key(public) else None


def vpn_groups(servers):
    """The VPN groups that direct connections go by: those of every master's `vpn-server:` block, as it is set up with them
    (the module's own where the network's file names none), and a group for each older `isolated_subnet`, whose devices reach
    no other peer. The narrowest one counts (may, may_desk)."""
    out = {}
    for i, vs in enumerate(servers):
        for n, g in ((vs or {}).get("groups") or {}).items():
            out["%d/%s" % (i, n)] = g
        if (vs or {}).get("isolated_subnet"):
            out["%d/isolated_subnet" % i] = {"subnet": vs["isolated_subnet"], "reach": ["nodes"], "peers": False}
    return out


def _touches(address, subnet):
    """Is the address in the group's subnet? One that cannot be read counts as yes: the group's limit is unknown then."""
    try:
        return ipaddress.ip_address(address) in ipaddress.ip_network(str(subnet), strict=False)
    except ValueError:
        return True


def may_desk(groups, lan_groups, address, host, vpn, lan):
    """May the desktop with this VPN address and `host` (its VPN and its LAN address) have a direct connection? Only when the
    masters let everything of the pair through, both ways: the desktop's groups reach all of that node, and every group the
    node is in reaches everything (a desktop is none of `nodes`). A group that is no group: no."""
    for table, mine in ((groups, address), (lan_groups, None)):
        for g in (table or {}).values():
            if not isinstance(g, dict):
                return False
            if not g.get("subnet"):
                continue
            if mine and _touches(mine, g["subnet"]) and not _whole(g, host):
                return False
            if _touches(vpn if mine else lan, g["subnet"]) and not (
                    "all" in [str(e).lower() for e in g.get("reach", ["all"]) or []] and g.get("peers", True)):
                return False
    return True


def desk_told(facts):
    """Did this desktop's report say that it checked the LAN it is on, and where that is? Its place, or ""."""
    agent, place = str((facts or {}).get("agent") or ""), str((facts or {}).get("place") or "")
    ok = agent.isdigit() and int(agent) >= NEAR_AGENT and (facts or {}).get("near") == "on" and _PLACE.match(place)
    return place if ok else ""


def desk_psk(fleet, desk, host):
    """The pre-shared key of a desktop and a node, from the seed: a new one when either was removed and one of its name added
    again. ("desktop" in it: no machine's pair has it)."""
    from kiwimodules import modules as kmod
    return kmod.wg_key(fleet.derive_secret("mesh", "site", "desktop", desk, host.hostname, *fleet.name_mark("desktop", desk),
                                           *fleet.name_mark("machine", host.hostname)))


def _nodes(fleet, told):
    """{name: (host, its said(), public key, VPN address, its place)} of the nodes that listen for others at their site."""
    at, out = places(told), {}
    for n, s in told.items():
        h = fleet.hosts.get(n)
        if h is None or h.role == "master" or h.standby_of or not s["port"] or n not in at or not _NAME.match(n):
            continue
        got = identity(fleet, h)
        if got:
            out[n] = (h, s, got[0], got[1], at[n])
    return out


def _stands(told, place):
    """The site (places) a router's card with this sum belongs to, or None."""
    at = places(told)
    return next((at[n] for n, s in told.items() if n in at and place in (s["place"], s["here"])), None)


def desk_lines(fleet, told, desk, place, groups=None, lan_groups=None, phones=""):
    """What a desktop at `place` is told: the places of that site, then its nodes; [] without one. `phones`: the second
    master's range, in which that master gives a node's name an address too."""
    me, site = desk_identity(fleet, desk), _stands(told, place) if place else None
    if me is None or site is None:
        return []
    lines = []
    for n, (h, s, public, vpn, where) in sorted(_nodes(fleet, told).items()):
        if where != site or vpn == me[1] or public == me[0] or not may_desk(groups, lan_groups, me[1], h, vpn, s["lan"]):
            continue
        other = _parallel(vpn, fleet.mesh_default(), phones)
        lines.append("%s %s %s %s %s:%d" % (n, public, desk_psk(fleet, desk, h), vpn + (("," + other) if other else ""), s["lan"], s["port"]))
    if not lines:
        return []
    at = places(told)
    here = sorted({p for n, s in told.items() if at.get(n) == site for p in (s["place"], s["here"]) if p})
    return ["at " + " ".join(here)] + lines


def _parallel(address, mesh, phones):
    """An address of the VPN subnet at its place in the second master's range (10.8.0.5: 10.9.0.5), or ""."""
    try:
        a, b = ipaddress.ip_network(str(mesh), strict=False), ipaddress.ip_network(str(phones), strict=False)
        ip = ipaddress.ip_address(address)
    except ValueError:
        return ""
    if a == b or a.prefixlen != b.prefixlen or ip not in a:
        return ""
    return str(b.network_address + (int(ip) - int(a.network_address)))


def desks_of(fleet, told, name, desks, groups=None, lan_groups=None):
    """The lines a node's piece has for the desktops at its site. `desks`: {desktop: its place} (desk_told)."""
    mine = _nodes(fleet, told).get(name)
    if mine is None:
        return []
    h, s, public, vpn, site = mine
    lines = []
    for d, place in sorted(desks.items()):
        them = desk_identity(fleet, d) if place and _stands(told, place) == site else None
        if them is None or d in fleet.hosts or them[1] == vpn or them[0] == public \
                or not may_desk(groups, lan_groups, them[1], h, vpn, s["lan"]):
            continue
        lines.append("%s %s %s %s -" % (d, them[0], desk_psk(fleet, d, h), them[1]))
    return lines
