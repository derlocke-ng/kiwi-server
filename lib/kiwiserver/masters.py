"""The masters of a network (docs/design/two-masters.md): the masters in use and their standby masters, and a
standby master made a second master in use (backlog 60, 18 Dec 2026).

A standby master is its master on a second machine: the same name on the VPN, the same VPN server keys, the same VPN
subnet (docs/design/standby.md). A second master in use is a master beside the first: its own name, its own VPN server
keys, a range of its own for phones, and every machine, desktop and device has its one VPN address on each
(docs/design/one-address.md). `in_use` makes the one the other
in the fleet file; the machines follow with their applies and a place on the new master each.

`kiwi-server masters <network>` lists them; `kiwi-server masters <network> <standby> --in-use` is the change. The way
back (a second master in use to a standby master again) is not built: the places every machine, desktop and device has
on it, the phones' configs that name it and the groups whose exit it is would have to go with it.
"""
import copy
import ipaddress
import re
import json
import os
import sys

import yaml

from . import access as accessmod, config, federation as fedmod, fleettext, form as formmod, setup as setupmod, util
from .util import KiwiError

# a first master's VPN server settings a second master does not take: the links to other networks and the Tang servers
# published there are the first master's (its standby master leaves them out too), the listen address is its public IP
NOT_TAKEN = ("federation", "local_rings", "public_ip")
# the most masters in use the design is for
MOST = 2
LINK_PORT = 51823       # where each of them listens for the other one (vpn-server.masters_port)
# the ranges of LANs: a VPN server there is reached from that LAN only
LANS = [ipaddress.ip_network(x) for x in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16",
                                          "fc00::/7", "fe80::/10")]


def standbys(fleet):
    """[{name, standby_of, endpoint}]: the network's standby masters, by name."""
    return [{"name": h.name, "standby_of": h.standby_of, "endpoint": h.standby_endpoint or ""}
            for h in sorted(fleet.hosts.values(), key=lambda x: x.name) if h.standby_of]


# ---- a second master's range for phones ---------------------------------------------------------------------------------------------
def used(fleet, others=True):
    """[(what, ip_network)]: what a second master's VPN subnet keeps out of: every range the network uses
    (Fleet.ranges_in_use: the masters' VPN subnets, the VPN groups, Docker's), its machines' LANs and VLANs, its LAN
    groups, the linked networks' VPN subnets as seen here, and with `others` the VPN subnets of the other networks on
    this computer (they may link with this one some day: setup.free_mesh)."""
    out = list(fleet.ranges_in_use())

    def add(what, net):
        try:
            n = ipaddress.ip_network(str(net).strip(), strict=False)
        except ValueError:
            return
        if n.version == 4:
            out.append((what, n))
    for h in sorted(fleet.hosts.values(), key=lambda x: x.name):
        net = h.cfg.get("network") or {}
        if net.get("address"):
            add("the LAN of %s" % h.name, net["address"])
        for v in net.get("vlans") or []:
            if isinstance(v, dict) and v.get("address"):
                add("VLAN %s of %s" % (v.get("id"), h.name), v["address"])
    lan = (fleet.defaults.get("lan") or {}).get("groups") or {}
    for name, g in sorted(lan.items()) if isinstance(lan, dict) else []:
        if isinstance(g, dict) and g.get("subnet"):
            add("the LAN group %s" % name, g["subnet"])
    try:
        partners = fedmod.partners(fleet.dir)
    except KiwiError:
        partners = {}
    for name, p in sorted(partners.items()):
        add("the linked network %s" % name, fedmod.seen(p)[0])
    if others:
        for x in sorted(setupmod.meshes_in_use()):
            add("the VPN subnet of another network on this computer", "10.%d.0.0/16" % x)
    return out


def free_subnet(fleet, after):
    """The next 10.X.0.0/16 after `after` (the first master's VPN subnet) that nothing of `used` overlaps: 10.8 gives
    10.9, as the design has it. Past 10.250 it starts again at 10.10 (setup.MESH_LOW: below sit 10.8 and many routers')."""
    taken = [n for _w, n in used(fleet)]
    try:
        net = ipaddress.ip_network(str(after), strict=False)
        x0 = net.network_address.packed[1] if net.version == 4 and net.network_address.packed[0] == 10 else setupmod.MESH_LOW - 1
    except ValueError:
        x0 = setupmod.MESH_LOW - 1
    for x in list(range(x0 + 1, setupmod.MESH_HIGH + 1)) + list(range(setupmod.MESH_LOW, x0)):
        n = ipaddress.ip_network("10.%d.0.0/16" % x)
        if not any(n.overlaps(t) for t in taken):
            return str(n)
    raise util.NamedError("no-free-subnet", "no /16 in 10.0.0.0/8 is free for a VPN subnet: name one (--vpn-subnet)",
                          page="no /16 in 10.0.0.0/8 is free for a VPN subnet: name one")


def check_subnet(fleet, subnet):
    """A VPN subnet named for a second master: a private /16 that overlaps nothing the network uses. Its text."""
    try:
        net = ipaddress.ip_network(str(subnet).strip(), strict=True)
    except ValueError:
        raise KiwiError("%s is not a VPN subnet like 10.11.0.0/16" % subnet)
    if net.version != 4 or net.prefixlen != 16 or not net.is_private:
        raise KiwiError("a VPN subnet is a private /16 like 10.11.0.0/16 (got %s)" % net)
    hit = next(((w, n) for w, n in used(fleet, others=False) if net.overlaps(n)), None)
    if hit:
        raise KiwiError("%s overlaps %s (%s)" % (net, hit[0], hit[1]))
    return str(net)


def on_vpn(host):
    """Whether a machine has a place on the masters' VPN: every one but a master, a standby and a bare machine (the roles
    node-gw and node-cloud too), unless it is off the VPN (vpn: false)."""
    return host.role not in ("master", "bare", "") and not host.standby_of and (host.role_settings_raw or {}).get("vpn") is not False


def addresses(fleet):
    """{VPN address: [who has it]} of the machines, desktops and devices, from the network's data (vpn_ip, the WireGuard
    configs the masters issued). The masters' own are not among them."""
    from . import remote
    out = {}

    def add(who, address):
        if address and who not in out.setdefault(str(address), []):
            out[str(address)].append(who)
    every = fleet.masters()
    for h in fleet.hosts.values():
        if not on_vpn(h):
            continue
        add(h.name, remote._mesh_address(h))
        for m in every[1:]:
            add(h.name, _address_in(fleet.resolve_path("secrets/%s@%s.conf" % (h.hostname, m.name))))
    d = fleet.resolve_path("secrets/devices")
    for f in sorted(os.listdir(d)) if os.path.isdir(d) else []:
        if f.endswith(".conf"):
            add(f[:-len(".conf")].split("@")[0], _address_in(os.path.join(d, f)))
    return out


def _address_in(path):
    try:
        m = re.search(r"^\s*Address\s*=\s*([0-9.]+)", util.read_text(path), re.M)
    except (OSError, ValueError):
        return ""
    return m.group(1) if m else ""


def address_problems(fleet):
    """Each master has a VPN address nobody else has, and nobody has one in the boot names' range (docs/design/one-address.md):
    what is wrong with that, in sentences. A second master written into the fleet file by hand gets the address after the
    first one's, which a machine may have."""
    from . import bootrelay, cli
    out, had, taken, boot = [], {}, None, bootrelay.boot_range(fleet)
    for m in fleet.masters():
        a = cli.master_address(fleet, m)
        if not a:
            continue
        taken = addresses(fleet) if taken is None else taken
        others = ([had[a]] if a in had else []) + taken.get(a, [])
        if others:
            free = free_address(fleet, fleet.masters()[0])
            out.append("%s and %s have the same VPN address, %s: give %s another one (hosts.%s.master.vpn-server.server_ip%s)"
                       % (m.name, " and ".join(others), a, m.name, m.name, ", for example %s" % free if free else ""))
        had.setdefault(a, m.name)
    for a, who in sorted(list((taken or {}).items()) + [(a, [m]) for a, m in had.items()]) if boot is not None else []:
        try:
            inside = ipaddress.ip_address(a) in boot
        except ValueError:
            continue
        if inside:
            out.append("%s has the VPN address %s, which lies in %s: there machines that wait at boot and the masters' DNS "
                       "servers answer. Give it another one" % (" and ".join(who), a, boot))
    return out


def refuse_address(fleet, name, address):
    """--address for a machine or device, before a master is asked: an address of the VPN subnet that no master, no boot
    system and nobody else has."""
    from . import bootrelay, cli
    try:
        ip, net = ipaddress.ip_address(str(address)), ipaddress.ip_network(fleet.mesh_default(), strict=False)
    except ValueError:
        raise KiwiError("--address %s: a VPN address like 10.8.0.20" % address)
    if ip not in net or ip in (net.network_address, net.broadcast_address):
        raise KiwiError("--address %s is not in the VPN subnet %s" % (ip, net))
    boot = bootrelay.boot_range(fleet)
    if boot is not None and ip in boot:
        raise KiwiError("--address %s lies in %s, where machines that wait at boot and the masters' DNS servers answer: choose one outside it" % (ip, boot))
    whose = [m.name for m in fleet.masters() if cli.master_address(fleet, m) == str(ip)] \
        + [n for n in addresses(fleet).get(str(ip), []) if n != name]
    if whose:
        raise KiwiError("--address %s is %s's: each machine and device has a VPN address of its own" % (ip, whose[0]))


def free_address(fleet, first):
    """An address in the network's VPN subnet for a second master's own VPN server: the first one after the first
    master's that no machine and no device has (the configs the first master issued). "" when none is known."""
    from . import cli
    try:
        base = ipaddress.ip_address(cli.master_address(fleet, first))
        net = ipaddress.ip_network(fleet.mesh_default(), strict=False)
    except ValueError:
        return ""
    taken = set(addresses(fleet)) | {cli.master_address(fleet, first)}
    folder = fleet.resolve_path("secrets")          # (a config of a machine no longer in the file: its peer may still be there)
    for f in os.listdir(folder) if os.path.isdir(folder) else []:
        if f.endswith(".conf"):
            taken.add(_address_in(os.path.join(folder, f)))
    for i in range(1, 250):
        if base + i in net and str(base + i) not in taken:
            return str(base + i)
    return ""


# ---- a standby master made a second master in use ---------------------------------------------------------------------
def _block(fleet, h, first, prim, sb, subnet, endpoint):
    """The second master's own block, from what its standby master ran with: its first master's settings as written
    (setup, disk and the like stay its own: Fleet.STANDBY_OWN) with its own on top, its name its own, its VPN server at
    its own address (wg_host) and the first master's settings of its VPN subnet at the same places in its own. What a
    standby master leaves out stays out (the ring, Tor at home); the VPN groups are left to the defaults."""
    from . import cli
    role = h.role
    base = {k: copy.deepcopy(v) for k, v in prim.items() if k not in config.Fleet.STANDBY_OWN and k != "hostname"}
    mine = {k: copy.deepcopy(v) for k, v in sb.items() if k not in ("endpoint", "hostname")}
    merged = config.deep_merge(base, mine)
    block = dict({"role": role}, **{k: v for k, v in merged.items() if k != "role"})
    rb = dict(block.get(role) or {})
    own = sb.get(role) if isinstance(sb.get(role), dict) else {}
    # one VPN subnet for both masters (docs/design/one-address.md): the peers' range, the isolated subnet and Tor's allow
    # list stay as the first master has them. Its address there is its own, the one after the first master's
    # (cli.master_address), so the first one's is not taken along
    if isinstance(rb.get("vpn-server"), dict):
        s, mine_s = dict(rb["vpn-server"]), own.get("vpn-server") if isinstance(own.get("vpn-server"), dict) else {}
        for k in NOT_TAKEN + ("groups", "server_ip"):
            if k not in mine_s:
                s.pop(k, None)
        if "server_ip" not in mine_s:       # written down: it must not move when a machine or device comes or goes
            free = free_address(fleet, first)
            if free:
                s["server_ip"] = free
        rb["vpn-server"] = s
    rb["vpn-server"] = dict(rb.get("vpn-server") or {}, wg_host=endpoint)
    rb.pop("tang", None)                # a ring has one place: its first master's
    raw = h.role_settings_raw or {}     # what it ran with as a standby master (Fleet._add_standby)
    inherited = config.deep_merge(fleet.defaults.get(role) or {}, rb)
    if raw.get("at_home") and not inherited.get("at_home"):
        rb["at_home"] = True            # at home: no Tor, as before
        for m in ("tor", "onion"):
            rb.pop(m, None)
    if isinstance(raw.get("modules"), list) and inherited.get("modules") != raw["modules"]:
        rb["modules"] = list(raw["modules"])
    rb["mesh_subnet"] = subnet
    block[role] = rb
    return block


def _texts(text, first, name, role, block, last, groups):
    """The fleet file's text with the change, its comments kept, or None where the text is not laid out so plainly:
    the standby master's lines out of its first master's block, its own block after that one, and the first master's
    own VPN groups into the defaults."""
    out = fleettext.drop(text, ["hosts", first, "standby"] if last else ["hosts", first, "standby", name])
    if out is None:
        return None
    lines = out.split("\n")
    at = accessmod._block(lines, ["hosts", first])
    if not at:
        return None
    _start, end, indent = at
    body = yaml.safe_dump({name: block}, sort_keys=False, default_flow_style=None, width=1000, allow_unicode=True)
    out = "\n".join(lines[:end] + [(" " * indent + x) if x else x for x in body.rstrip("\n").split("\n")] + lines[end:])
    if groups is not None:
        data = yaml.safe_load(out) or {}
        vs = ((data["hosts"][first] or {}).get(role) or {}).get("vpn-server") or {}
        out = fleettext.drop(out, ["hosts", first, role, "vpn-server"] if set(vs) == {"groups"} else
                             ["hosts", first, role, "vpn-server", "groups"])
        if out is None:
            return None
        # under the deepest block of defaults.master.vpn-server the file has, the rest of the way written with them
        path, node, j = ["defaults", role, "vpn-server", "groups"], yaml.safe_load(out) or {}, 0
        while j < len(path) - 1 and isinstance(node.get(path[j]), dict):
            node, j = node[path[j]], j + 1
        value = groups
        for k in reversed(path[j + 1:]):
            value = {k: value}
        out = fleettext.put(out, path[:j + 1], value)
    return out


def in_use(fleet, name, subnet=""):
    """The standby master `name` made a second master in use, written into the fleet file (_change says what changes)."""
    text, _after, done = _change(fleet, name, subnet)
    util.write_text(os.path.realpath(fleet.path), text, 0o600)
    return done


def preview(fleet, roles, ms, name, subnet=""):
    """What in_use would do, with what comes after it (report), from the fleet file as it would be. Writes nothing."""
    _text, after, done = _change(fleet, name, subnet)
    after.make_seed = False         # (a preview makes no secret of the network either)
    return report(after, roles, ms, done)


def _change(fleet, name, subnet=""):
    """The standby master `name` made a second master in use (docs/design/two-masters.md, backlog 60): its block moves
    out of its first master's `standby:` to a machine of its own (role master) with the settings it ran with, but its
    own name (hostname), its own VPN server at its standby address (vpn-server.wg_host), its own address in the VPN
    subnet (free_address), and a range of its own for phones (master.mesh_subnet): `subnet`, else the next free /16
    (free_subnet). The first master's settings of the VPN subnet stay as they are; VPN groups in the first master's own block go to the defaults, so both masters have them. Its VPN server keys are made
    at its next apply (backup.put_back_wireguard takes the first master's state off it).

    Refused: no such machine; not a standby master; the network has two masters in use already (the design is for
    two); no address of its own (its devices would reach the first master). The first master's other standby
    masters stay its standby masters. The fleet file is written in place where its layout allows (its comments
    kept), else anew; what does not validate is refused.

    Returns the file's new text, the network as it says it, and {name, first, subnet, wg_host, groups_moved, standby_left (its
    first master has another standby master), comments_kept}."""
    h = fleet.hosts.get(name)
    if h is None:
        raise util.NamedError("no-such-machine", "there is no machine called %s" % name)
    every = fleet.masters()
    if not h.standby_of:
        if h in every:
            raise KiwiError("%s is a master in use already" % name)
        raise KiwiError("%s is no standby master: only a standby master becomes a second master in use" % name)
    if len(every) >= MOST:
        raise KiwiError("the network has %d masters in use already (%s), the most it can have"
                        % (len(every), ", ".join(m.name for m in every)))
    first = fleet.hosts[h.standby_of]
    path = os.path.realpath(fleet.path)
    before = util.read_text(path)
    data = yaml.safe_load(before) or {}
    prim = data["hosts"][first.name] or {}
    sb = (prim.get("standby") or {}).get(name) or {}
    role = h.role
    own = ((sb.get(role) or {}).get("vpn-server") or {}) if isinstance(sb.get(role), dict) else {}
    endpoint = str(own.get("wg_host") or h.standby_endpoint or "").strip()
    if not endpoint:
        raise util.NamedError("standby-no-address", "%s has no address of its own for its VPN server: give it endpoint (its "
                                                    "public IP address) in its standby block first" % name,
                              page="%s has no address of its own for its VPN server: set its public IP address first" % name)
    subnet = check_subnet(fleet, subnet) if subnet else free_subnet(fleet, fleet.mesh_of(first))
    block = _block(fleet, h, first, prim, sb, subnet, endpoint)
    vs = (prim.get(role) or {}).get("vpn-server") if isinstance(prim.get(role), dict) else None
    groups = vs.get("groups") if isinstance(vs, dict) and isinstance(vs.get("groups"), dict) else None
    # what the file is to say: its first master without the standby master, the second master after it
    want = copy.deepcopy(data)
    p = want["hosts"][first.name]
    last = set(p["standby"]) == {name}
    if last:
        del p["standby"]
    else:
        del p["standby"][name]
    want["hosts"] = {k2: v2 for k, v in want["hosts"].items() for k2, v2 in ([(k, v), (name, block)] if k == first.name else [(k, v)])}
    if groups is not None:
        accessmod.put(want, first.name, role, groups, everywhere=True)
        pv = want["hosts"][first.name][role]
        if not pv.get("vpn-server"):
            del pv["vpn-server"]
    text = _texts(before, first.name, name, role, block, last, groups)
    try:
        kept = text is not None and yaml.safe_load(text) == want
    except yaml.YAMLError:
        kept = False
    if not kept:                # laid out in a way the text edit does not follow: from the data, comments lost
        text = formmod.Doc(want).dump()
    try:
        data = yaml.safe_load(text)
        fedmod.inject(os.path.dirname(os.path.abspath(fleet.path)), data)        # (as Fleet.load reads the file)
        after = config.Fleet(fleet.path, data)
        errs = list(after.errors)
        if not errs and [m.name for m in after.masters()][:1] != [first.name]:
            # the first master stays the first (its machines' configs are NAME.conf): it is the one on the network's own VPN
            # subnet, and one written in its own block only would have the second master sort first by its name
            errs = ["%s's VPN subnet is in its own block: put it into the defaults first (defaults.master.mesh_subnet: %s)"
                    % (first.name, fleet.mesh_of(first))]
    except KiwiError as e:
        errs = [str(e)]
    if errs:
        raise KiwiError(errs[0])
    return text, after, {"name": name, "first": first.name, "subnet": subnet, "first_subnet": fleet.mesh_of(first), "wg_host": endpoint,
            "groups_moved": groups is not None, "standby_left": not last, "comments_kept": kept or not any(
                x.lstrip().startswith("#") for x in before.splitlines()[2:])}


# ---- what comes next ------------------------------------------------------------------------------------------------
def home(fleet, host):
    """The key with which a master (and its standby master) checks the tickets of the PCs that come through their site's gateway node
    (vpn-server.home_key; near.py, docs/design/pc-at-home.md). None in a network without a gateway node that carries PCs."""
    from . import near
    vs = (getattr(host, "module_settings", None) or {}).get("vpn-server")
    name = host.standby_of or host.name
    if isinstance(vs, dict) and name in fleet.hosts and any(near.is_gateway(h) for h in fleet.hosts.values()):
        vs["home_key"] = near.home_key(fleet, name)


def link(fleet, host):
    """The link between two masters in use (docs/design/two-masters.md): what this one's VPN server knows of the other
    (vpn-server.other_master): its name, VPN address, endpoint and WireGuard public key, and the second key it answers
    with while that one is rotated; and the pair's pre-shared key, from the seed. Over it goes what only the other one
    hears. Nothing with one master, for a standby master (it has its master's key: the two would take the session from
    each other), and until the network has the other one's key. What its own block says wins."""
    from . import cli, near, rotate, wgeasy
    every = fleet.masters()
    vs = (getattr(host, "module_settings", None) or {}).get("vpn-server")
    if len(every) != MOST or host.standby_of or host.name not in [m.name for m in every] or not isinstance(vs, dict):
        return
    if "other_master" in ((host.overrides.get(host.role) or {}).get("vpn-server") or {}):
        return
    other = next(m for m in every if m.name != host.name)
    seen = next(x for x in cli.masters_seen(fleet) if x["name"] == other.name)
    try:
        key = json.loads(util.read_text(fleet.resolve_path("secrets/wg-easy/%s.json" % other.name)))["server"]["publicKey"]
    except (OSError, ValueError, KeyError, TypeError, KiwiError):
        return
    if not wgeasy.is_public_key(key) or not seen["address"] or not seen["wg_host"]:
        return
    turn = rotate.wireguard_under_way(fleet).get(other.name) or {}
    theirs = (getattr(other, "module_settings", None) or {}).get("vpn-server") or (other.role_settings_raw or {}).get("vpn-server") or {}
    vs["other_master"] = {"name": other.name, "address": seen["address"], "public_key": key,
                          "endpoint": "%s:%d" % (seen["wg_host"], int(theirs.get("masters_port") or LINK_PORT)),
                          "next_key": next((k for k in (turn.get("new"), turn.get("old")) if k and k != key), "")}
    vs["other_master_psk"] = near.psk(fleet, host, other)


def places_wanted(fleet, master):
    """What needs a place on `master` (a new second master in use): {machines, desktops, devices}, by name, those that
    have none there yet (no NAME@MASTER.conf). A machine off the VPN (vpn: false), a master and a standby have none."""
    from . import cli, clientagent
    out = {"machines": [], "desktops": [], "devices": []}
    for h in sorted(fleet.hosts.values(), key=lambda x: x.name):
        if not on_vpn(h):
            continue
        if not os.path.isfile(fleet.resolve_path("secrets/%s.conf" % cli.conf_stem(fleet, master, h.hostname))):
            out["machines"].append(h.name)
    try:
        desktops = sorted(clientagent.names(fleet))
    except KiwiError:
        desktops = []
    d = fleet.resolve_path("secrets/devices")
    for n in desktops:
        if not os.path.isfile(os.path.join(d, "%s.conf" % cli.conf_stem(fleet, master, n))):
            out["desktops"].append(n)
    for f in sorted(os.listdir(d)) if os.path.isdir(d) else []:
        n = f[:-len(".conf")]
        if not f.endswith(".conf") or "@" in n or n.endswith("-join") or n in desktops or n in fleet.hosts:
            continue
        if not os.path.isfile(os.path.join(d, "%s.conf" % cli.conf_stem(fleet, master, n))):
            out["devices"].append(n)
    return out


def give_places(fleet, args, master_name):
    """Every machine, desktop and device without a place on the second master in use `master_name` gets one, with
    the WireGuard key it has (`kiwi-server device add NETWORK NAME --reuse-peer` for each, as places_wanted lists
    them): what was printed as a step after --in-use, done by the control node (backlog 60, 18 Dec 2026). A phone with
    a key of its own keeps it. {done: [...], failed: [{name, error}]}; one that fails does not stop the others."""
    from . import cli
    master = fleet.hosts.get(master_name)
    if master is None or master.role != "master" or master.standby_of:
        raise KiwiError("%s is no master in use" % master_name)
    if len(fleet.masters()) < 2:
        raise KiwiError("one master in use: nothing to give a place on a second one")
    want = places_wanted(fleet, master)
    done, failed = [], []
    for kind in ("machines", "desktops", "devices"):
        for name in want[kind]:
            one = copy.copy(args)
            for k, v in (("name", name), ("existing", True), ("master", None), ("remove", False), ("group", None),
                         ("address", None), ("split", False), ("mtu", None), ("qr", False), ("public_key", None),
                         ("api", None), ("ssh", getattr(args, "ssh", None)), ("same_key", None)):
                setattr(one, k, v)
            try:
                cli.cmd_enroll(one)
                done.append(name)
            except (KiwiError, OSError) as e:
                failed.append({"name": name, "error": str(e).splitlines()[-1][:300] if str(e) else type(e).__name__})
    return {"done": done, "failed": failed}


def without_mesh(fleet):
    """The nodes on the VPN that reach the first master only: vpn-client without the mesh app, from their apps as
    resolved (a preset adds some). Before resolve_settings ran, from what is written. Not among them: one with an app that
    keeps it on the VPN client (vpn_client_for), which the mesh app cannot help."""
    out = []
    for h in sorted(fleet.hosts.values(), key=lambda x: x.name):
        if not on_vpn(h):
            continue
        mods = h.modules or (h.role_settings_raw or {}).get("modules") or []
        if "vpn-client" in mods and "mesh" not in mods and not getattr(h, "vpn_client_for", None):
            out.append(h.name)
    return out


def report(fleet, roles, ms, done):
    """`done` (what in_use returned) with what comes next, from the fleet file as it is now: {..., address (its VPN
    address), places (places_wanted), mesh (without_mesh), warnings (validate's about two masters)}."""
    from . import cli
    out = dict(done)
    m = fleet.hosts[done["name"]]
    try:
        cli._master_of(fleet, roles, ms, m.name)
    except KiwiError:
        cli.master_range_settings(fleet, m)
    out["address"] = next((x["address"] for x in cli.masters_seen(fleet) if x["name"] == m.name), "")
    out["places"] = places_wanted(fleet, m)
    for h in fleet.hosts.values():
        if h.role not in ("master", "bare", "") and not h.standby_of:
            cli.settings_errors(roles, ms, h)       # its apps as resolved: the warnings and the list below read them
    out["mesh"] = without_mesh(fleet)
    warnings = []
    for h in sorted(fleet.hosts.values(), key=lambda x: x.name):
        had = list(h.warnings)
        cli.warn_control_on_one(h)          # validate's words for the control node and a gateway
        cli.warn_gateway_on_one(h)
        cli.warn_provider_key_shared(h)
        warnings += [{"machine": h.name, "text": w} for w in h.warnings if w not in had]
    out["warnings"] = warnings + [{"machine": "", "text": w} for w in fleet.warnings if done["name"] in w or done["first"] in w]
    return out


def say(rep, path, dry=False):
    """The change and the steps after it, for a terminal. `dry`: what it would be (--dry-run)."""
    net = util.typed_path(path)
    if dry:
        util.say("nothing is changed: this is what --in-use would do")
    util.say("%s: a master in use beside %s%s, no longer its standby master" % (rep["name"], rep["first"], "" if dry else " now"))
    util.say("  range for phones %s (the VPN subnet: %s), VPN address %s, public endpoint %s"
             % (rep["subnet"], rep["first_subnet"], rep.get("address") or "?", rep["wg_host"]))
    if rep.get("groups_moved"):
        util.say("  the VPN groups of %s are in the defaults now: both masters have them" % rep["first"])
    if not rep.get("comments_kept"):
        util.say("%s %s anew: the comments in it are not kept" % (os.path.basename(path), "would be written" if dry else "was written"))
    try:
        private = any(ipaddress.ip_address(rep["wg_host"]) in n for n in LANS)
    except ValueError:
        private = False
    if private:
        util.say("  %s is a private address: devices away from its LAN reach %s at a public name or address only "
                 "(its vpn-server.wg_host)" % (rep["wg_host"], rep["name"]))
    warned = set()
    for w in rep.get("warnings") or []:
        util.warn("%s: %s" % (w["machine"], w["text"]) if w["machine"] else w["text"])
        warned.add(w["machine"])
    steps = ["kiwi-server apply %s %s      its own VPN server keys; the network's VPN subnet" % (net, rep["name"]),
             "kiwi-server apply %s %s      the link between the two (UDP %d open at one of them at least)" % (net, rep["first"], LINK_PORT)]
    places = rep.get("places") or {}
    named = ["%s (%s)" % (", ".join(v), k) for k, v in places.items() if v]
    if named:
        steps.append("a place on the VPN of %s for each, with the key it has: kiwi-server masters %s %s --places (%s)"
                     % (rep["name"], net, rep["name"], "; ".join(named)))
    rest = [n for n in rep.get("mesh") or [] if n not in warned]
    if rest:
        steps.append("%s: on the VPN of %s only. Give %s the `mesh` app instead of `vpn-client`, so %s on the VPN of %s "
                     "too" % (", ".join(rest), rep["first"], "it" if len(rest) == 1 else "them",
                              "it is" if len(rest) == 1 else "they are", rep["name"]))
    nodes = sorted(set(places.get("machines") or []) | set(rep.get("mesh") or []))
    if nodes:               # (they also drop it as the first master's standby address)
        steps.append("kiwi-server apply %s %s" % (net, " ".join(nodes)))
    if places.get("devices"):
        steps.append("each phone and tablet: its WireGuard config again (its QR code), one config with both masters")
    util.say("next:")
    for i, s in enumerate(steps, 1):
        util.say("  %d. %s" % (i, s))


def listing(fleet, roles, ms):
    """{masters: [{name, mesh, address, wg_host}], standbys: [{name, standby_of, endpoint}]}: the masters in use, the
    network's first first, their addresses as their renders have them."""
    from . import cli
    for m in fleet.masters():
        try:
            cli._master_of(fleet, roles, ms, m.name)
        except KiwiError:
            cli.master_range_settings(fleet, m)
    return {"masters": cli.masters_seen(fleet), "standbys": standbys(fleet)}


def cmd(args):
    """`kiwi-server masters <network> [standby --in-use [--vpn-subnet S] [--dry-run] [--yes]] [--porcelain]`."""
    from . import cli
    places = getattr(args, "places", False)
    if args.name and not args.in_use and not places:
        raise KiwiError("--in-use makes %s a second master in use; without it, leave the name out" % args.name)
    dry = getattr(args, "dry_run", False)
    if dry and not args.in_use:
        raise KiwiError("--dry-run goes with --in-use")
    if places and (args.in_use or not args.name):
        raise KiwiError("--places gives every machine, desktop and device a place on a master in use: its name, without --in-use")
    if args.in_use and not args.name:
        raise KiwiError("--in-use needs the name of a standby master")
    if args.vpn_subnet and not args.in_use:
        raise KiwiError("--vpn-subnet goes with --in-use")
    if args.porcelain:
        util.QUIET = True           # (a line said on the way, a CA made, is no JSON)
    fleet, roles, ms = cli.load(args)
    if places:
        got = give_places(fleet, args, args.name)
        if args.porcelain:
            print(json.dumps(got, indent=1))
        else:
            util.say("%s: %d have a place now%s" % (args.name, len(got["done"]), "".join(
                "\n  %s: %s" % (x["name"], x["error"]) for x in got["failed"])))
        if got["failed"]:
            raise KiwiError("%d without a place on %s: %s" % (len(got["failed"]), args.name,
                                                               ", ".join(x["name"] for x in got["failed"])))
        return
    if args.in_use:
        if dry:
            rep = preview(fleet, roles, ms, args.name, args.vpn_subnet or "")
        else:
            if not getattr(args, "yes", False) and not args.porcelain and sys.stdin.isatty():      # a person at a terminal: looked at first
                say(preview(fleet, roles, ms, args.name, args.vpn_subnet or ""), fleet.path, True)
                if input("Put %s in use as a master? [y/N] " % args.name).strip().lower() not in ("y", "yes"):
                    raise KiwiError("nothing is changed")
            done = in_use(fleet, args.name, args.vpn_subnet or "")
            fleet, roles, ms = cli.load(args)
            rep = report(fleet, roles, ms, done)
        if args.porcelain:
            print(json.dumps(rep, indent=1))
        else:
            say(rep, fleet.path, dry)
        return
    got = listing(fleet, roles, ms)
    if args.porcelain:
        print(json.dumps(got, indent=1))
        return
    for x in got["masters"]:
        print("%-14s master in use     VPN subnet %-15s %-12s %s" % (x["name"], x["mesh"], x["address"], x["wg_host"]))
    for x in got["standbys"]:
        print("%-14s standby master of %-26s %s" % (x["name"], x["standby_of"], x["endpoint"]))
    if len(got["masters"]) < MOST and got["standbys"]:
        print("\nA standby master becomes a second master in use, with its own VPN server keys and a range for phones: "
              "kiwi-server masters %s %s --in-use" % (util.typed_path(fleet.path), got["standbys"][0]["name"]))
