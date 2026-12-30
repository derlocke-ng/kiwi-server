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
    @master VPN-ADDRESS LAN-ADDRESS:PORT          a master in use that stands at this site (masters_here): where it is dialled
                                                  in the LAN instead of at its public endpoint (docs/design/master-at-home.md)

Who is a neighbour of whom:
- both run the mesh app with direct connections on (their reports name a port), and reported within FRESH seconds;
- both see the same router (facts' `place`), or one is the other's router (`here`): machtable.where's rule;
- neither is a master or a standby master: a master is reached at its own address through its own tunnel;
- the access rules let each reach all of the other: a pair one of whose groups (VPN or LAN) is given less than the whole
  machine, or may not reach other peers (`peers: false`), gets no direct connection. What a group may reach by port is
  the master's firewall alone; a direct connection passes only the node's own rules, so it exists only where the master
  lets everything of the pair through.
A wrong LAN address does no harm: WireGuard answers nobody without the key.

A PC at home (docs/design/pc-at-home.md; backlog 389): its site's gateway node is the other end of its VPN. The answer to its
report says `near SUM`, and it fetches what SUM is of, signed as its profile is (Control.client_near): a line for each node,

    NAME PUBLIC-KEY PRE-SHARED-KEY VPN-ADDRESS[,ADDRESS-IN-THE-SECOND-MASTER'S-RANGE] LAN-ADDRESS:PORT [ROUTER]

with ROUTER every gateway node of the network, wherever the PC is; without, the nodes at the site where a gateway node carries it now
(its report's `home NAME`) that its group is given whole: those are its direct peers. The nodes' own pieces have besides:

    PC PUBLIC-KEY PRE-SHARED-KEY VPN-ADDRESS -                        a PC that is this node's direct peer (it connects, never the node)
    PC PUBLIC-KEY PRE-SHARED-KEY VPN-ADDRESS - full|split NODE,...    on a gateway node: every PC of the network. `full`: its Internet too. NODE:
                                                                      the VPN addresses of the nodes at this site that take it from here
    -A ...                                                            on a gateway node: what the PCs' groups may reach (carried_rules)
    GATEWAY ... LAN-ADDRESS:PORT PC,...                               on such a node: the PCs that come from that gateway node

A PC is one of them while Auto-connect is on, its last report said `near on` (its agent is HOME_AGENT or later) and no removal of it is
under way. The mesh app drops the PCs when the control node has not named them for an hour. A rule that cannot be read: none.

A phone at home (the same document, "Other devices") sends no reports. It asks (`GET /api/device/near`), signed with the pre-shared key of
its own WireGuard config, and is one of the above for DESK_FRESH seconds after that. It has no direct peers: it goes through the gateway
node alone, and every node at the site takes it from there.
"""
import base64
import hashlib
import hmac
import ipaddress
import os
import re

from . import facts, machineagent, pieces, util, wgconf
from .util import KiwiError

KIND = "near"
NONE = "-"
FRESH = machineagent.FRESH
HOME_AGENT = 55                 # the first desktop agent whose VPN goes to its site's gateway node
SITE_PORT = 51830               # the mesh app's own, where a node's settings name none (its module.yaml, site_port)
DESK_FRESH = 12 * 3600          # seconds a desktop stays named to the nodes it reaches directly after its last report: one that slept is direct at once
ON_MACHINE = "/var/lib/kiwi-server/engine/site/peers"   # where a machine's agent keeps it (the mesh app's KIWI_MESH_NEAR)
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]*$")
_PLACE = re.compile(r"^[0-9a-f]{16}$")
_WORD = re.compile(r"^[A-Za-z0-9./:,!_-]+$")
# where a LAN's addresses lie: a machine is never told to connect to an address of the Internet as a neighbour
_LANS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10")]


def signature(key_text, name, total, at):
    """What signs the neighbours a machine is told to take: the line `near SUM AT SIGNATURE`. 'near' first: no other
    signed line passes for it."""
    return hmac.new(key_text.encode(), ("near\n%s\n%s\n%s" % (name, total, at)).encode(), hashlib.sha256).hexdigest()


def said(body):
    """What a machine's report says for its neighbours: {port, lan, place, here, ways, address}. `port`, `lan`: where its mesh
    app listens for them (None: it does not); `place`, `here`: its router's card and its own, summed (facts); `ways`: {name:
    "direct" or "master"}, how it reaches each neighbour now; `address`: its own LAN address (facts' `lan`, a private one), ""
    without."""
    out = {"port": None, "lan": "", "place": "", "here": "", "ways": {}, "address": ""}
    body = facts.directives(body or "")
    for line in (body.decode(errors="replace") if isinstance(body, bytes) else str(body or "")).splitlines():
        if line.startswith("place=") or line.startswith("here="):
            key, _, value = line.partition("=")
            if _PLACE.match(value.strip()):
                out[key] = value.strip()
            continue
        if line.startswith("lan="):
            out["address"] = _private(line[4:].strip())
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


def _private(text):
    """The IPv4 address in `text` when it is one of a LAN, else ""."""
    try:
        address = ipaddress.IPv4Address(text)
    except ValueError:
        return ""
    return str(address) if any(address in net for net in _LANS) else ""


def masters_here(fleet, told, name, masters):
    """The lines `@master VPN-ADDRESS LAN-ADDRESS:PORT` of `name`'s piece: each master in use that stands at its site, by the
    sums of the two reports (places: never by an address), at the LAN address its own report gives and its WireGuard port
    (vpn-server.wg_port). The machine dials it there while it answers there, else at its public endpoint (backlog 476). None
    for a master or a standby master, and none of a master whose public endpoint is that LAN address already or whose VPN
    server listens on one address only (vpn-server.public_ip). `masters`: cli.masters_seen."""
    me = fleet.hosts.get(name)
    if me is None or me.role == "master" or me.standby_of or name not in told:
        return []
    at = places(told)
    if name not in at:
        return []
    lines = []
    for x in masters:
        m, s = fleet.hosts.get(x["name"]), told.get(x["name"])
        if m is None or not s or not s["address"] or at.get(x["name"]) != at[name] \
                or not re.fullmatch(r"[0-9]{1,3}(\.[0-9]{1,3}){3}", str(x.get("address") or "")):
            continue
        raw = getattr(m, "module_settings", None) or {}
        vs = raw.get("vpn-server") if isinstance(raw.get("vpn-server"), dict) else ((m.role_settings_raw or {}).get("vpn-server") or {})
        port, bound = vs.get("wg_port") or 51820, str(vs.get("public_ip") or "").strip()
        if str(x.get("wg_host") or "").strip() == s["address"] or (bound and bound != s["address"]):
            continue
        try:
            port = int(port)
        except (TypeError, ValueError):
            continue
        if 1 <= port <= 65535:
            lines.append("@master %s %s:%d" % (x["address"], s["address"], port))
    return lines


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
        public = wgconf.config_public(text)
    except (OSError, KiwiError, ValueError):
        return None
    m = re.search(r"^\s*Address\s*=\s*([0-9.]+)", text, re.M)
    try:
        return (public, str(ipaddress.IPv4Address(m.group(1)))) if m and wgconf.is_public_key(public) else None
    except ValueError:
        return None


def _whole(group, other):
    """Does the master let everything of this group through to the machine `other`? Its reach gives all of it (access.py's
    words: all, nodes, its name), and the group may reach other peers: without `peers` the master drops its pings."""
    reach = [str(e).lower() for e in ((group or {}).get("reach", ["all"]) or [])]
    if not (group or {}).get("peers", True) or (group or {}).get("block"):
        return False
    return "all" in reach or "nodes" in reach or other.name.lower() in reach or other.hostname.lower() in reach


def _in(address, subnet):
    try:
        return ipaddress.ip_address(address) in ipaddress.ip_network(str(subnet), strict=False)
    except ValueError:
        return False


def _counts(groups, address, inside):
    """The groups that count for an address, by `inside` (_in, _touches): an entry for that one device (`of`: what its groups give
    together, kiwimodules.modules.vpn_devices) stands for the ranges it is in, as at the masters."""
    got = [(n, g) for n, g in (groups or {}).items() if not isinstance(g, dict) or (g.get("subnet") and inside(address, g["subnet"]))]
    own = {n.partition("/")[0] for n, g in got if isinstance(g, dict) and "of" in g}
    return [g for n, g in got if not isinstance(g, dict) or n.partition("/")[0] not in own or "of" in g or n.endswith("/isolated_subnet")]


def may(groups, lan_groups, a, b):
    """May `a` and `b` have a direct connection? Each a (host, VPN address, LAN address). No, when a group one of them is
    in, by its VPN address or by its LAN address, is given less than the whole of the other: on a direct connection the
    masters' rules, which keep that group to what it was given, would not see the packets."""
    for (host, vpn, lan), (other, _v, _l) in ((a, b), (b, a)):
        if any(isinstance(g, dict) and not _whole(g, other) for g in _counts(groups, vpn, _in)):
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
def device_public(fleet, name, text):
    """The WireGuard public key of a device or a desktop with this config: the one kept beside it (a phone made the key: its config here
    has none), else the config's own. "" for neither."""
    try:
        return util.read_text(fleet.resolve_path("secrets/devices/%s.pub" % name)).strip()
    except OSError:
        return wgconf.config_public(text)


def desk_identity(fleet, name):
    """(its WireGuard public key, its one VPN address) from the config a desktop's first connection was made with, or a phone's, or None
    for one without a place on the VPN."""
    from . import access, clientagent
    try:
        text = util.read_text(clientagent.vpn_conf_path(fleet, name))
        public = device_public(fleet, name, text)
        address = str(ipaddress.IPv4Address(access.device_address(text, fleet.mesh_default())))
    except (OSError, KiwiError, ValueError, AttributeError):
        return None
    return (public, address) if wgconf.is_public_key(public) else None


def vpn_groups(servers):
    """The VPN groups that direct connections go by: those of every master's `vpn-server:` block, as it is set up with them
    (the module's own where the network's file names none), and a group for each older `isolated_subnet`, whose devices reach
    no other peer. The narrowest one counts (may, may_desk)."""
    from kiwimodules import modules as modmod
    out = {}
    for i, vs in enumerate(servers):
        vs = vs or {}
        groups = {n: g for n, g in (vs.get("groups") or {}).items()}
        if all(isinstance(g, dict) for g in groups.values()):       # (one that is none: no direct connection, may_desk)
            groups = modmod.vpn_devices(groups, vs.get("member_of"), vs.get("device_ips"), None, vs.get("no_group_subnet") or "")
        for n, g in groups.items():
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
        if any(not isinstance(g, dict) for g in (table or {}).values()):
            return False
        if mine and any(not _whole(g, host) for g in _counts(table, mine, _touches)):
            return False
        for g in _counts(table, vpn if mine else lan, _touches):
            if not ("all" in [str(e).lower() for e in g.get("reach", ["all"]) or []] and g.get("peers", True)) or g.get("block"):
                return False
    return True


def desk_told(facts):
    """Does this desktop go by the nodes at a site, as its last report says? None, or the gateway node that carries it now ("": none)."""
    agent, home = str((facts or {}).get("agent") or ""), str((facts or {}).get("home") or "")
    if not (agent.isdigit() and int(agent) >= HOME_AGENT and (facts or {}).get("near") == "on"):
        return None
    return home if _NAME.match(home) else ""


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


def carriers(fleet):
    """The names of the gateway nodes, which carry the PCs at their site: the gateway app beside the mesh app, by a node's own apps or
    its preset's when it names none."""
    from . import setup as setupmod
    out, presets = set(), {}
    for h in fleet.hosts.values():
        if h.role != "node" or h.standby_of:
            continue
        node = h.role_settings_raw or {}
        apps, preset = node.get("modules"), node.get("preset")
        if not apps and preset:
            if preset not in presets:
                try:
                    presets[preset] = setupmod.preset_modules(preset)
                except (KeyError, OSError, TypeError):
                    presets[preset] = []
            apps = presets[preset]
        if {"gateway", "mesh"} <= set(apps or []):
            out.add(h.name)
    return out


def gateways(fleet, nodes):
    """{site: [the names of its gateway nodes]} of _nodes()."""
    out = {}
    for n in sorted(carriers(fleet) & set(nodes)):
        out.setdefault(nodes[n][4], []).append(n)
    return out


def _router(host):
    """The LAN's router as the network's file names it for this node, or "-" (docs/design/pc-at-home.md)."""
    net = (getattr(host, "cfg", None) or {}).get("network") or {}
    try:
        return "-" if net.get("dhcp", True) else str(ipaddress.IPv4Address(str(net.get("gateway") or "")))
    except ValueError:
        return "-"


def with_gateways(fleet, told, had):
    """`told` with every gateway node of the network, also one that is silent now: as its last report had it (`had`, {name: said()},
    kept up here), else at its fixed LAN address. For what a desktop is told (desk_lines, tickets), not for the machines: a desktop
    that no longer heard of a node that was off found it again only a minute and more after it was back (drill, 24 Dec 2026). A
    node that is not there costs a handshake that nobody answers."""
    out = dict(told)
    for n in carriers(fleet):
        s = told.get(n)
        if s and s["port"] and s["place"]:
            had[n] = s
            continue
        s = had.get(n)
        if not s:
            h = fleet.hosts[n]
            lan, mesh = machineagent.lan_address(h), (h.role_settings_raw or {}).get("mesh") or {}
            port = str(mesh.get("site_port") or SITE_PORT)
            if lan is None or not port.isdigit() or not any(lan.ip in net for net in _LANS) or mesh.get("direct") is False:
                continue
            s = {"port": int(port), "lan": str(lan.ip), "place": "at " + n, "here": "", "ways": {}}         # (a site of its own: nothing says which)
        out[n] = s
    return out


def desk_lines(fleet, told, desk, home, groups=None, lan_groups=None, phones="", phone=False):
    """What a desktop is told: every gateway node of the network, and the nodes it reaches directly at the site of `home`, the gateway
    node that carries it now (""). `phones`: the second master's range, in which that master gives a node's name an address too.
    `phone`: it is told the gateway nodes alone, without the pairs' keys: it works them out (phone_psk)."""
    me, nodes, carry = desk_identity(fleet, desk), _nodes(fleet, told), carriers(fleet)
    if me is None:
        return []
    site = nodes[home][4] if home in nodes and home in carry else None
    lines = []
    for n, (h, s, public, vpn, where) in sorted(nodes.items()):
        carries = n in carry
        if vpn == me[1] or public == me[0] or not (carries or not phone and where == site and may_desk(groups, lan_groups, me[1], h, vpn, s["lan"])):
            continue
        other = _parallel(vpn, fleet.mesh_default(), phones)
        lines.append("%s %s %s %s %s:%d%s" % (n, public, NONE if phone else desk_psk(fleet, desk, h), vpn + (("," + other) if other else ""), s["lan"], s["port"],
                                              " " + _router(h) if carries else ""))
    return lines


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


def with_desks(fleet, told, name, lines, desks, groups=None, lan_groups=None, rules=(), phones=None):
    """A node's piece with the desktops: `lines` (neighbours) and what this node has to know of them. `desks`: {desktop: (the gateway
    node that carries it now or "", full: may its Internet go through here, is its last report within DESK_FRESH)}; `rules`: the
    lines of carried_rules, without which no gateway node carries anybody. `phones`: {phone: (full, the pre-shared key it asked with)}.

    At each site one gateway node, the first by name, passes PCs on to the nodes there over the LAN: WireGuard takes an address from one
    peer. Not to a node that the PC's group is given whole: there the PC is a peer itself (a phone never is). What the other gateway nodes
    carry goes to the nodes at the site through a master."""
    nodes = _nodes(fleet, told)
    mine = nodes.get(name)
    if mine is None:
        return lines
    h, s, public, vpn, site = mine
    carry, there, phones = carriers(fleet), {}, phones or {}
    desks = dict(desks, **{d: ("", full, False) for d, (full, _p) in phones.items()})

    def direct(d, address, host, theirs, lan):
        return d not in phones and may_desk(groups, lan_groups, address, host, theirs, lan)
    for d in sorted(desks):
        them = desk_identity(fleet, d) if d not in fleet.hosts and _NAME.match(d) else None
        if them and all(them[1] != x[3] and them[0] != x[2] for x in nodes.values()):
            there[d] = them
    first = (gateways(fleet, nodes).get(site) or [""])[0] if rules else ""
    beside = {x.split()[0] for x in lines}          # the neighbours it has a direct connection to
    out = []
    for x in lines:
        if first and x.split()[0] == first and name not in carry:       # (a gateway node has every PC as its own peer)
            come = [a for d, (_p, a) in there.items() if not direct(d, a, h, vpn, s["lan"])]
            x += " " + ",".join(come) if come else ""
        out.append(x)
    for d, (key, address) in there.items():
        home, full, fresh_ = desks[d]
        line = "%s %s %s %s -" % (d, key, phone_psk(phones[d][1], public) if d in phones else desk_psk(fleet, d, h), address)
        if name in carry:
            over = [nodes[n][3] for n in sorted(beside) if n in nodes and name == first and n not in carry
                    and not direct(d, address, nodes[n][0], nodes[n][3], nodes[n][1]["lan"])]
            if rules:
                out.append("%s %s %s" % (line, "full" if full else "split", ",".join(over) or "-"))
        elif fresh_ and home in carry and home in nodes and nodes[home][4] == site and direct(d, address, h, vpn, s["lan"]):
            out.append(line)
    return out + (own_rules(vpn, rules) if name in carry and there and rules else [])


def carried_rules(groups_rules, masters, phones=""):
    """What the PCs' groups may reach, for the gateway nodes: the lines for packets passed on in the first master's own groups.rules, as the
    mesh app loads them into a chain of its own. What a master itself is asked, and the second master's range, is that master's to decide:
    everything a gateway node sends there passes its rules as well."""
    out = ["-A -d %s -j RETURN" % a for a in list(masters) + ([str(phones)] if phones else [])]
    for line in groups_rules.splitlines():
        words = line.split()
        if words[:2] != ["-A", "KIWI_GROUPS_FWD"] or "-o" in words:         # (-o eth0: how that master sends them to the Internet)
            continue
        verdict = words[words.index("-j") + 1] if "-j" in words[:-1] else ""
        if verdict not in ("ACCEPT", "DROP", "RETURN") or not all(_WORD.match(w) for w in words):
            raise KiwiError("a rule of the VPN groups that a gateway node cannot keep to: %s" % line)
        rest = " ".join(words[2:-2] + ["-j", "DROP" if verdict == "DROP" else "RETURN"])
        out.append("-A " + rest)
        if "conntrack" in words:            # (a gateway node keeps no state of what it passes on: an answer to a ping by its kind)
            out.append("-A -d %s -p icmp --icmp-type echo-reply -j RETURN" % words[words.index("-d") + 1])
    return out


def own_rules(vpn, rules):
    """carried_rules for one gateway node: before them its own DNS server and its own answer to a ping, which every group has."""
    return ["-A -d %s -p udp --dport 53 -j RETURN" % vpn, "-A -d %s -p tcp --dport 53 -j RETURN" % vpn,
            "-A -d %s -p icmp --icmp-type echo-request -j RETURN" % vpn] + list(rules)


# ---- a phone at home --------------------------------------------------------------------------------------------------------
ASK_SKEW = 300                  # seconds a phone's clock may be off, either way
_ASK_TIME, _ASK_NONCE, _ASK_SIGN = re.compile(r"[1-9][0-9]{9}"), re.compile(r"[0-9a-f]{32}"), re.compile(r"[0-9a-f]{64}")


def phone(text, masters, mesh):
    """What a phone's config says of it: {one, full, keys}. `one`: it has one address, the same on every master; another one stays with the
    masters. `full`: its Internet goes through the VPN. `keys`: [(master, the pre-shared key they share, 32 bytes)], one for each peer.
    `masters`: cli.masters_seen, `mesh`: the VPN subnet."""
    plain, secs = wgconf.described(text, masters, mesh), wgconf._sections(text)
    peers = [dict(p) for n, p in secs if n == "Peer"]
    addresses = [a for n, p in secs if n == "Interface" for k, v in p if k == "Address" for a in v.split(",")]
    keys = []
    for says, peer in zip(plain["masters"], peers):
        try:
            key = base64.b64decode(peer.get("PresharedKey") or "", validate=True)
        except ValueError:
            continue
        if len(key) == 32:
            keys.append((says["name"], key))
    return {"one": len(addresses) == 1 and _in(plain["address"], plain["vpn_subnet"]) and any(m["name"] for m in plain["masters"]),
            "full": any("0.0.0.0/0" in [a.strip() for a in (p.get("AllowedIPs") or "").split(",")] for p in peers), "keys": keys}


def _mac(key, *words):
    return hmac.new(key, "\n".join(words).encode(), hashlib.sha256)


def phone_key(shared):
    """The key a phone's question and its answer are signed with, from a pre-shared key of its config."""
    return _mac(shared, "kiwi-near").digest()


def phone_psk(shared, node_public):
    """The pre-shared key of a phone and a gateway node, as WireGuard writes a key: the phone works out the same, it is never sent."""
    return base64.b64encode(_mac(shared, "kiwi-near-psk", node_public).digest()).decode()


def ask_signature(key, public, when, nonce):
    return _mac(key, "kiwi-near-ask", public, when, nonce).hexdigest()


def answer_signature(key, nonce, body):
    return _mac(key, "kiwi-near-answer", nonce, hashlib.sha256(body).hexdigest()).hexdigest()


def asked_well(public, when, nonce, sign, now):
    """Do a question's headers have their form, and is its time about now?"""
    return bool(wgconf.is_public_key(public) and _ASK_TIME.fullmatch(when) and _ASK_NONCE.fullmatch(nonce) and _ASK_SIGN.fullmatch(sign)
                and abs(int(when) - now) <= ASK_SKEW)


def asked_with(keys, public, when, nonce, sign):
    """The one of phone()'s keys that signed this question, or None. Every one is tried, whichever it is."""
    found = None
    for master, shared in keys:
        if hmac.compare_digest(ask_signature(phone_key(shared), public, when, nonce), sign):
            found = (master, shared)
    return found


# ---- the tickets ------------------------------------------------------------------------------------------------------------
TICKET_LIFE = 3600


def home_key(fleet, master):
    """The key a master checks the PCs' tickets with, from the seed: its own (its standby master has the same), 64 characters."""
    return fleet.derive_secret("mesh", "home", fleet.hosts[master].hostname, length=64)


def tickets(fleet, told, desk, now, masters):
    """The lines `home ASK PC UNTIL NODES SIGNATURE` for a desktop or a phone: for each master in use and each site with a gateway node
    (docs/design/pc-at-home.md, "The ticket"). `masters`: cli.masters_seen. ASK is where a plain WireGuard config reaches the master, and what
    the ticket is found by; through a gateway node the same ticket is handed over at the master's own address."""
    me, nodes, out = desk_identity(fleet, desk), _nodes(fleet, told), []
    if me is None:
        return []
    until = int(now) + TICKET_LIFE
    for m in masters:
        for _site, names in sorted(gateways(fleet, nodes).items(), key=lambda x: x[1]):
            over = ",".join(nodes[n][3] for n in names[:32])
            said_ = "kiwi-home\n%s\n%s\n%d\n%s" % (m["address"], me[1], until, over)
            out.append("home %s %s %d %s %s" % (m["dns"] or m["address"], me[1], until, over,
                                                hmac.new(home_key(fleet, m["name"]).encode(), said_.encode(), hashlib.sha256).hexdigest()))
    return out
