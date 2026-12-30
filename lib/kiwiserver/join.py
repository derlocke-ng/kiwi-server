"""A machine at another site that joins over the VPN first (`install.over_vpn`).

Behind someone else's router nothing at home reaches a freshly installed machine, so its first
apply cannot come over SSH from home. With `install: { over_vpn: true }` its install media carry
a WireGuard config for a one-time join peer on the master (its own key and address, not the
machine's VPN identity; in a group that reaches nothing): the bare system comes up on the mesh with it, the control node or
kiwi-server applies it there, and once the machine answers at its own mesh address the join
tunnel goes and the peer is removed from the master. A stick lost after that opens nothing.

The join tunnel routes only what comes from its own address (a table of its own): the role
points the machine's mesh route at its real VPN client in the middle of the apply, and the
apply's session must not follow it.
"""
import ipaddress
import os
import re
import time
import types

from . import machineagent, remote, util, wgconf, wgplain
from .util import KiwiError

TABLE = 4242
CONF = "/etc/wireguard/kiwi-join.conf"
UNIT = "wg-quick@kiwi-join.service"
# Off for good at once (not started again by a reboot, its key off the disk), and down detached: the session that runs this
# goes over the tunnel it takes down. Without its file wg-quick cannot take it down, so the interface and its rule go by
# name. The mesh app's way in for the tunnel (kiwi-modules' mesh 0.10.1) goes with it: its set is emptied. A step that fails
# ends with an error, and the one-time key stays on the masters until an apply after it (cli._drop_join)
OFF = ("systemctl disable %s >/dev/null 2>&1 && rm -f %s && "
       "{ systemd-run --collect --on-active=10 --unit=kiwi-join-off sh -c "
       "'systemctl stop %s; ip link del kiwi-join; ip -4 rule del priority %d table %d; nft flush set inet kiwi_mesh join; true' "
       ">/dev/null 2>&1 || systemctl is-active -q kiwi-join-off.timer; }"
       % (UNIT, CONF, UNIT, TABLE, TABLE))


def wanted(host):
    return bool((host.cfg.get("install") or {}).get("over_vpn"))


def path(fleet, host):
    return fleet.resolve_path("secrets/join/%s.conf" % host.hostname)


def peer_name(host):
    return "join-" + host.hostname.split(".", 1)[0]


def address(text):
    """The join peer's address on the mesh, from its config."""
    m = re.search(r"^\s*Address\s*=\s*([0-9.]+)", str(text or ""), re.M)
    return m.group(1) if m else ""


def tunnel_config(text, mesh):
    """The config for the join peer as the bare machine uses it: the mesh only, its address
    alone, no DNS (a bare Debian has no resolvconf for wg-quick), 1280 bytes (an unknown line at
    another site), and a routing table of its own for what comes from its address."""
    text = wgconf.split_tunnel(text, mesh)
    text = wgconf.with_mtu(text, wgconf.DEVICE_MTU)
    lines = [ln for ln in text.splitlines() if not re.match(r"\s*DNS\s*=", ln)]
    addr = address(text)
    # its address alone (/32): a /24 would put the mesh's first /24 on the join tunnel in the
    # main table, ahead of the machine's own VPN client, and its own address would never answer
    # (kumquat, 19 Nov 2026)
    lines = [re.sub(r"^(\s*Address\s*=\s*)([0-9.]+)/\d+", r"\g<1>\2/32", ln) for ln in lines]
    out = []
    for ln in lines:
        out.append(ln)
        if ln.strip() == "[Interface]":
            out += ["Table = %d" % TABLE,
                    "PostUp = ip -4 rule add from %s table %d priority 4242" % (addr, TABLE),
                    "PreDown = ip -4 rule del from %s table %d priority 4242" % (addr, TABLE)]
    return "# kiwi-server: a one-time way onto the VPN for the first apply (install.over_vpn)\n" + "\n".join(out) + "\n"


def closed_group(groups):
    """The subnet of a group that reaches nothing, not even the Internet through the master, or "". A join peer needs nothing: the
    control node comes to it, and it answers (the VPN server's rules let every group answer the control node, kiwi-modules
    0.189.0). In no group it would reach everything, with a stick lost in the post too; in a group with the Internet it could use
    the master as its exit (a new network's `pentest` has it: the key goes into access.JOIN_GROUP then)."""
    for _name, g in sorted((groups or {}).items()):
        if isinstance(g, dict) and g.get("subnet") and not g.get("reach", ["all"]) and not g.get("peers", True) and not g.get("admin") \
                and g.get("internet", True) is False:
            return str(g["subnet"])
    return ""


def its_group(groups):
    """The subnet a machine's one-time VPN key gets: a group that reaches nothing, else the group of the phones' one-time keys
    (access.JOIN_GROUP: the control page and nothing else), else "" (no group: it reaches what the plain VPN reaches)."""
    from . import access
    join = (groups or {}).get(access.JOIN_GROUP)
    return closed_group(groups) or (str(join["subnet"]) if isinstance(join, dict) and join.get("subnet") else "")


# a machine's one-time VPN key made where no group is there for it (groupless): the words of the docs too (network-reference.md)
NO_GROUP = ("%s: its one-time VPN key is in no VPN group and reaches everything on the VPN until the machine is set up; the "
            "control page's Install media puts it into a group")


# made on a computer that has not joined the network's control node (cli.join_on_node hands the others' to it): its copy may be
# older than the control node's, whose masters may have peers it does not know. Said, nothing refused
STALE = ("%s: its one-time VPN key's address comes from this computer's copy of the network, which may be older than the control "
         "node's: an address in use there may be given again. The control page's Install media makes it there")


def groupless(fleet, master):
    """A network with a control node whose master has no group for a machine's one-time VPN key (its_group): the control node
    makes access.JOIN_GROUP for it when it makes the install media, as for the first phone code (Control.media_join_group); a
    computer that joined it has them made there (cli.join_on_node); one it does not know makes them as ever, with NO_GROUP said.
    Without a control node a controller applies the machine, whose answers a group drops: no group then, as ever."""
    return machineagent.control_host(fleet) is not None and not its_group(_groups(master))


def _elsewhere(fleet):
    """Made on a computer, not on the network's control node (STALE): one that has not joined it, or one that has and makes it
    here all the same (--self-contained)."""
    return not os.environ.get("KIWI_CONTROL_HOST") and machineagent.control_host(fleet) is not None


def _within(address_, subnet):
    try:
        return ipaddress.ip_address(str(address_ or "").split("/")[0]) in ipaddress.ip_network(str(subnet), strict=False)
    except ValueError:
        return False


def _groups(master):
    return ((getattr(master, "module_settings", None) or {}).get("vpn-server") or {}).get("groups") or {}


def _taken(fleet, master):
    try:
        return [c.get("address") for c in wgplain.Peers(fleet, master).clients()]
    except KiwiError:
        return []


def _peer(fleet, master, host, subnet, taken=()):
    """The join peer made on the master, with an address in `subnet` ("": the master's own choice) that no peer of it nor any in
    `taken` (the other masters') has: its WireGuard config."""
    from . import cli
    taken = list(taken) + [cli.master_address(fleet, m) for m in fleet.masters()]     # (a master's own address is no peer's)

    peers = wgplain.Peers(fleet, master)
    c = peers.client(peer_name(host)) or peers.create(peer_name(host))
    # (also one that an attempt before left without its address: outside every group it would reach everything)
    at = str(c.get("address") or "").split("/")[0]
    if subnet and (not _within(at, subnet) or at in taken):
        peers.set_address(c["id"], wgconf.next_address(subnet, [x.get("address") for x in peers.clients()] + taken))
    elif not subnet and at in taken:        # the master's own choice, but another master's address or one of its peers'
        plain_net = str(((master.module_settings or {}).get("vpn-server") or {}).get("wg_subnet") or "10.8.0.0/24")
        peers.set_address(c["id"], wgconf.next_address(plain_net, [x.get("address") for x in peers.clients()] + taken))
    raw = peers.configuration(c["id"])
    wgplain.push_all(fleet, master)
    return raw


def _also(fleet, master, host, address_, private):
    """The join peer on another master in use too, with the same key and address: as a phone's one-time key and every machine's
    own (one-address.md), so that the masters' link carries the address, which it does only between peers of both masters'
    own wg0 (two-masters.md). The machine dials the first master; the control node may be behind the other one."""
    peers = wgplain.Peers(fleet, master)
    other = [c.get("name") for c in peers.clients() if c.get("name") != peer_name(host)
             and str(c.get("address") or "").split("/")[0] == address_]
    if other:           # (two peers at one address: WireGuard gives it to the newer, and the other one loses its way)
        raise KiwiError("%s has %s at %s already" % (master.name, other[0], address_))
    c = peers.client(peer_name(host)) or peers.create(peer_name(host))
    if c.get("address") != address_:
        peers.set_address(c["id"], address_)
    peers.give_key(peer_name(host), private, wgconf.public_key(private))
    wgplain.push_all(fleet, master)


def make(fleet, master, mesh, host):
    """The join peer on the master (made once, in a group that reaches nothing, or the phones' one-time group, where the network
    has one: its_group), the same on every other master in use (_also), and its config in the fleet's secrets. Its text."""
    dest = path(fleet, host)
    if os.path.isfile(dest):
        return util.read_text(dest)
    if groupless(fleet, master):        # (a computer the control node does not know: as ever, and said)
        util.warn(NO_GROUP % host.name)
    if _elsewhere(fleet):
        util.warn(STALE % host.name)
    others = [m for m in fleet.masters() if m.name != master.name]
    taken = [a for m in others for a in _taken(fleet, m)]
    # (without a control node a controller on the VPN applies it, whose answers a closed group drops)
    raw = _peer(fleet, master, host, its_group(_groups(master)) if machineagent.control_host(fleet) is not None else "",
                taken=[str(a).split("/")[0] for a in taken if a])
    text = tunnel_config(raw, mesh)
    if not address(text):
        raise KiwiError("%s: its one-time WireGuard config has no address" % host.name)
    util.write_text(dest, text, 0o600)      # (first: whatever else fails, drop finds it and takes it off every master)
    _also_all(fleet, others, host, text)
    util.say("%s: a one-time VPN key for its first apply (%s at %s); its install media carry it "
             "until then" % (host.name, peer_name(host), address(text)))
    return text


def _also_all(fleet, others, host, text):
    """The one-time key on the other masters in use too (_also). One that cannot have it is said: the machine dials the first
    master, and a control node behind that one reaches it; one behind the other does not until it has it."""
    for m in others:
        try:
            _also(fleet, m, host, address(text), wgconf.private_key(text))
            util.say("%s: its one-time VPN key is on %s too, at the same address" % (host.name, m.name))
        except KiwiError as e:
            util.warn("%s: its one-time VPN key is not on %s (%s): a control node behind %s does not reach the machine over it"
                      % (host.name, m.name, str(e).splitlines()[0] if str(e) else "?", m.name))


# ---- a desktop at a place where nothing of the network stands (`install.over_vpn` in its block; 17 Dec 2026)
# Its first start has to reach the control node, and then its agent brings its own VPN connection. Until then a one-time peer does,
# in the desktop's own VPN group, as a NetworkManager connection that leads to the control node and nowhere else. Whoever finds the
# media can use the key otherwise: it reaches what that group reaches, so a desktop in no group gets none, and the key ends with the
# enrolment code (DESK_DAYS) when nobody has used it.
DESK = "kiwi-join"
DESK_DAYS = 14


def desk_made(text):
    """When a desktop's join peer was made (its config's first line), or 0."""
    m = re.match(r"# made ([0-9]+)$", str(text or "").split("\n", 1)[0])
    return int(m.group(1)) if m else 0


def desk(name):
    """A desktop as the functions here take a machine: its peer is join-NAME, its config secrets/join/NAME.desktop.conf."""
    return types.SimpleNamespace(name=name, hostname=name + ".desktop")


def group_subnet(groups, address_):
    """The subnet of the group an address is in, or ""."""
    return next((str(g["subnet"]) for g in (groups or {}).values() if isinstance(g, dict) and g.get("subnet")
                 and _within(address_, g["subnet"])), "")


def desk_subnet(fleet, master, name, address_):
    """The subnet a desktop's one-time key gets, or "" for none: its group's; with groups of its own (vpn-server.member_of) the first one's,
    and where one of them blocks something the phones' one-time group (the control page and nothing else): a key is no device, the
    blocks of a second group would not count for it."""
    from . import access
    groups, mine = _groups(master), fleet.member_of().get(name)
    if mine is None:
        return group_subnet(groups, address_)
    named = [groups[g] for g in mine if isinstance(groups.get(g), dict) and groups[g].get("subnet")]
    if any(g.get("block") for g in named):
        named = [g for g in [groups.get(access.JOIN_GROUP)] if isinstance(g, dict) and g.get("subnet")]
    return str(named[0]["subnet"]) if named else ""


def make_desk(fleet, master, name, control_ip):
    """A desktop's join peer (made once) as NetworkManager's keyfile, for its install media."""
    own = fleet.resolve_path("secrets/devices/%s.conf" % name)
    if not os.path.isfile(own):
        raise KiwiError("%s has no place on the VPN: add it with the VPN on, or switch Install over VPN off" % name)
    if not control_ip:
        raise KiwiError("the control node has no VPN address: a desktop can only be installed over the VPN when it has one")
    subnet = desk_subnet(fleet, master, name, address(util.read_text(own)))
    if not subnet:
        raise KiwiError("%s is in no VPN group, so the one-time key on its install media would open the whole network: give it a "
                        "group first" % name)
    host = desk(name)
    dest = path(fleet, host)
    if not os.path.isfile(dest) and _elsewhere(fleet):
        util.warn(STALE % name)
    if os.path.isfile(dest):            # media made again: the key lives as long as the new enrolment code
        raw = re.sub(r"\A# made [0-9]+\n", "", util.read_text(dest))
        util.write_text(dest, "# made %d\n%s" % (time.time(), raw), 0o600)
    else:
        others = [m for m in fleet.masters() if m.name != master.name]
        taken = [str(a).split("/")[0] for m in others for a in _taken(fleet, m) if a]
        raw = _peer(fleet, master, host, subnet, taken=taken)
        util.write_text(dest, "# made %d\n%s" % (time.time(), raw), 0o600)
        _also_all(fleet, others, host, raw)     # (as a machine's: a control node behind the second master)
        util.say("%s: a one-time VPN key for its first start (%s); its install media carry it until then" % (name, peer_name(host)))
    return keyfile(util.read_text(dest), control_ip)


def keyfile(text, control_ip):
    """A WireGuard config as a NetworkManager connection that carries nothing but the way to the control node."""
    got = {k.lower(): v for k, v in re.findall(r"^\s*(PrivateKey|Address|PublicKey|PresharedKey|Endpoint)\s*=\s*(\S+)", str(text or ""), re.M)}
    missing = [k for k in ("privatekey", "address", "publickey", "endpoint") if not got.get(k)]
    if missing:
        raise KiwiError("the one-time WireGuard config has no %s" % ", ".join(missing))
    psk = "preshared-key=%s\npreshared-key-flags=0\n" % got["presharedkey"] if got.get("presharedkey") else ""
    return ("[connection]\nid=%(id)s\ntype=wireguard\ninterface-name=%(id)s\nautoconnect=true\n\n[wireguard]\nprivate-key=%(key)s\nmtu=1280\n\n"
            "[wireguard-peer.%(peer)s]\nendpoint=%(endpoint)s\n%(psk)spersistent-keepalive=25\nallowed-ips=%(to)s/32;\n\n"
            "[ipv4]\nmethod=manual\naddress1=%(address)s/32\nnever-default=true\n\n[ipv6]\nmethod=disabled\n"
            % {"id": DESK, "key": got["privatekey"], "peer": got["publickey"], "endpoint": got["endpoint"], "psk": psk,
               "to": ipaddress.ip_address(str(control_ip)), "address": got["address"].split("/")[0].rstrip(",")})


def drop(fleet, master, host, ssh=None):
    """The join peer off the master and off every other master in use (make: _also), and its config out of the fleet. `ssh` is the first master's.
    A master that is not reached keeps it until its next apply or update, which takes it out: said,
    and noted with its public key (cli.note_vpn_off, as a removed machine's); never said to be off then. [masters not reached]"""
    from . import cli as climod
    name, late = peer_name(host), []
    for m in [master] + [m for m in fleet.masters() if m.name != master.name]:
        mine = m is master
        try:
            peers = wgplain.Peers(fleet, m)
            c = peers.client(name)
            if c is None:
                continue
            climod.note_vpn_off(fleet, m, [name])
            peers.delete(c["id"])
            if wgplain.push_all(fleet, m, ssh if mine else None, off=host.hostname):
                late.append(m.name)         # (said there)
                continue
            climod.note_vpn_off(fleet, m, [name], done=True)
        except KiwiError as e:
            late.append(m.name)
            util.warn("%s does not answer: it accepts the one-time VPN key of %s until its next apply, which takes it out (%s)"
                      % (m.name, host.name, str(e).splitlines()[0] if str(e) else "?"))
    if os.path.isfile(path(fleet, host)):
        os.remove(path(fleet, host))
    if late:
        util.warn("%s: its one-time VPN key is still on %s; it is on the VPN with its own VPN address" % (host.name, ", ".join(late)))
    else:
        util.say("%s: its one-time VPN key is off the VPN; it is on the VPN with its own VPN address" % host.name)
    return late


def joined_at(fleet, host):
    """Its join address, when it has a join peer that has not been removed yet."""
    p = path(fleet, host)
    return address(util.read_text(p)) if os.path.isfile(p) else ""


def on_its_own(host, mesh_ip, answers=None):
    """Does it answer at its own mesh address? Only then the join tunnel may go."""
    answers = answers or remote._answers
    try:
        ipaddress.ip_address(str(mesh_ip))
    except ValueError:
        return False
    return any(answers(str(mesh_ip), p) for p in dict.fromkeys([remote.ssh_port(host), 22]))
