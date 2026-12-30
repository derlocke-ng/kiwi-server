"""The masters of a network (docs/design/two-masters.md): the masters in use and their standby masters, and a
standby master made a second master in use (backlog 60, 18 Dec 2026).

A standby master is its master on a second machine: the same name on the VPN, the same VPN server keys, the same VPN
subnet (docs/design/standby.md). A second master in use is a master beside the first: its own name, its own VPN server
keys, a range of its own for phones, and every machine, desktop and device has its one VPN address on each
(docs/design/one-address.md). `in_use` makes the one the other
in the fleet file; the machines follow with their applies and a place on the new master each.

`kiwi-server masters <network>` lists them; `kiwi-server masters <network> <standby> --in-use` is the change, and
`kiwi-server masters <network> <second master> --standby` the way back (stand_by; backlog 204): the places every machine,
desktop and device has on it, the phones' configs that name it and the groups whose exit it is go with it.
"""
import contextlib
import copy
import hashlib
import ipaddress
import re
import json
import os
import sys
import time

import yaml

from . import access as accessmod, config, federation as fedmod, fleettext, form as formmod, setup as setupmod, util, wgplain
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
        for k in NOT_TAKEN + ("groups", "member_of", "server_ip"):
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
    """The standby master `name` made a second master in use, written into the fleet file (_change says what changes). One that was
    on its way back stays one: before its first master carried the network alone only the mark goes; after that, until its next
    apply, it still runs with the keys it had, and the network's data still has them (left_behind), so it keeps them."""
    text, after, done = _change(fleet, name, subnet)
    util.write_text(os.path.realpath(fleet.path), text, 0o600)
    if os.path.isfile(wgplain.conf_path(fleet, name)):      # (until now its first master's: the pieces its agent fetches carry it)
        if _peers(fleet, name) is None:
            wgplain.Peers(after, after.hosts[name], new=True).save()      # its own key and address, no peer yet
        else:
            wgplain.write_confs(after, after.hosts[name])
    return done


def preview(fleet, roles, ms, name, subnet=""):
    """What in_use would do, with what comes after it (report), from the fleet file as it would be. Writes nothing."""
    _text, after, done = _change(fleet, name, subnet)
    after.make_seed = False         # (a preview makes no secret of the network either)
    return report(after, roles, ms, done)


def _stays(fleet, h, first):
    """The second master in use `h` was on its way back (stand_by) and stays in use: the mark goes, as _change returns it."""
    before = util.read_text(os.path.realpath(fleet.path))
    want = yaml.safe_load(before) or {}
    del want["hosts"][h.name]["becomes_standby"]
    text, kept = _back_text(before, want, [lambda t: fleettext.drop(t, ["hosts", h.name, "becomes_standby"])])
    after = config.Fleet(fleet.path, _as_read(fleet, text))
    return text, after, {"name": h.name, "first": first.name, "subnet": fleet.mesh_of(h), "first_subnet": fleet.mesh_of(first),
                         "wg_host": str(((h.role_settings_raw or {}).get("vpn-server") or {}).get("wg_host") or ""), "groups_moved": False,
                         "standby_left": bool(fleet.standbys(first.name)), "comments_kept": kept, "stays": True}


def _as_read(fleet, text):
    """The fleet file's data, as Fleet.load reads it."""
    data = yaml.safe_load(text)
    fedmod.inject(os.path.dirname(os.path.abspath(fleet.path)), data)
    return data


def _change(fleet, name, subnet=""):
    """The standby master `name` made a second master in use (docs/design/two-masters.md, backlog 60): its block moves
    out of its first master's `standby:` to a machine of its own (role master) with the settings it ran with, but its
    own name (hostname), its own VPN server at its standby address (vpn-server.wg_host), its own address in the VPN
    subnet (free_address), and a range of its own for phones (master.mesh_subnet): `subnet`, else the next free /16
    (free_subnet). The first master's settings of the VPN subnet stay as they are; VPN groups in the first master's own block go to the defaults, so both masters have them. Its VPN server gets its own keys and peers.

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
        if h in every and h is fleet.going_back():
            return _stays(fleet, h, every[0])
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
    members = vs.get("member_of") if isinstance(vs, dict) else None
    if members:             # the groups of single devices: beside the groups, for both masters
        accessmod.put_members(want, first.name, role, members, everywhere=True)
        text = text and accessmod.rewrite_members(text, first.name, role, members, everywhere=True)[0]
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


# ---- the way back: a second master in use a standby master again (backlog 204) ------------------------------------------
# What a standby master keeps of its own block, whatever its first master has
KEPT = ("target",) + tuple(k for k in config.Fleet.STANDBY_OWN if k != "standby")


def device_files(fleet):
    """[(name, path)]: the one config of each device and desktop (secrets/devices/NAME.conf), not the ones a second master issued."""
    d = fleet.resolve_path("secrets/devices")
    return [(f[:-len(".conf")], os.path.join(d, f)) for f in (sorted(os.listdir(d)) if os.path.isdir(d) else [])
            if f.endswith(".conf") and not f.startswith(".") and "@" not in f]


def _led_by(fleet, text):
    """The master whose peer comes first in a device's one config (its Internet goes there), None for a config with one peer."""
    from . import wgconf
    every = fleet.masters()
    if len(every) < 2 or text.count("[Peer]") < 2:
        return None
    meshes = [fleet.mesh_of(m) for m in every]
    return next((m for m in every if wgconf.exit_first(text, meshes, fleet.mesh_of(m)) == text), None)


def exit_note(fleet, device, master):
    """The file that says of a device: a config with this second master's peer first was issued to it, and nothing shows yet that it
    uses another one. A plain WireGuard app knows only the config it scanned, not the one kept here since."""
    return fleet.resolve_path("secrets/devices/%s@%s.exit" % (device, master))


def note_exit(fleet, device, was):
    """Before (or as) the device's config `was` is written over: the second master its Internet went to is remembered (exit_note)."""
    try:
        led = _led_by(fleet, was)
    except KiwiError:           # (none that kiwi-server made)
        return
    if led is not None and led is not fleet.masters()[0]:
        util.write_text(exit_note(fleet, device, led.name), "", 0o600)


def forget_exit(fleet, device):
    """A device that is removed, or has another WireGuard key: what it scanned before works nowhere."""
    d = fleet.resolve_path("secrets/devices")
    for f in os.listdir(d) if os.path.isdir(d) else []:
        if f.endswith(".exit") and f[:-len(".exit")].split("@")[0] == device:
            os.remove(os.path.join(d, f))


def led_there(fleet, name):
    """The devices that may still send their Internet through the second master `name`, by the config they have: the one kept here
    names it first, or an earlier one did (exit_note)."""
    out = []
    for n, path in device_files(fleet):
        try:
            led = _led_by(fleet, util.read_text(path))
        except KiwiError:
            led = None
        if (led is not None and led.name == name) or os.path.isfile(exit_note(fleet, n, name)):
            out.append(n)
    return out


def issued_before(fleet, device):
    """The configs that second masters in use issued to a device which may still use the one with their peer first (exit_note)."""
    out = []
    for m in fleet.masters()[1:]:
        path = fleet.resolve_path("secrets/devices/%s@%s.conf" % (device, m.name))
        if os.path.isfile(exit_note(fleet, device, m.name)) and os.path.isfile(path):
            out.append(util.read_text(path))
    return out


def left_behind(fleet, name):
    """What the network's data still has of `name` as a master of its own: the configs it issued (NAME@MASTER.conf), a phone's
    public key kept for it, its VPN server's keys and peers. After its way back it runs with them until its next apply, so they
    stay until then: a device that is cut off or removed has to go there too (cut_left)."""
    out = []
    for folder in ("secrets", "secrets/devices"):
        d = fleet.resolve_path(folder)
        out += [os.path.join(d, f) for f in (sorted(os.listdir(d)) if os.path.isdir(d) else [])
                if f.endswith(("@%s.conf" % name, "@%s.pub" % name, "@%s.exit" % name))]
    d = fleet.resolve_path("secrets/wg-easy")
    out += [os.path.join(d, f) for f in (sorted(os.listdir(d)) if os.path.isdir(d) else [])
            if f.startswith(name + ".") and f.endswith(".key")]
    own = os.path.join(d, name + ".json")
    return out + ([own] if os.path.isfile(own) else [])


def settle(fleet, name):
    """The network's data after the fleet file has `name` as a standby master again: the devices' configs without it, and its
    first master's peers for it."""
    from . import wgconf
    for n, path in device_files(fleet):
        text = util.read_text(path)
        alone = wgconf.first_alone(text)
        if alone != text:
            util.write_text(path, alone, 0o600)
    first = fleet.hosts[fleet.hosts[name].standby_of]
    if os.path.isfile(wgplain.conf_path(fleet, first.name)):        # plain WireGuard: it carries its first master's peers
        wgplain.write_confs(fleet, first)


def files_of(fleet, name):
    """What the network's data has of a master that leaves the network: left_behind, and the wg0.conf made for it."""
    conf = wgplain.conf_path(fleet, name)
    return left_behind(fleet, name) + ([conf] if os.path.isfile(conf) else [])


def taken_out(fleet, files):
    """The network's data after a second or standby master is out of the fleet file (`fleet`: without it): its key and every device's place
    there (`files`, files_of) are gone. A new master of its name would take that key, which the removed machine still has. With one
    master left the devices' configs are without its peer, as after its way back to standby (settle)."""
    from . import wgconf
    if len(fleet.masters()) == 1:
        for _n, path in device_files(fleet):
            text = util.read_text(path)
            alone = wgconf.first_alone(text)
            if alone != text:
                util.write_text(path, alone, 0o600)
    for path in files:
        with contextlib.suppress(FileNotFoundError):
            os.remove(path)


def changing(fleet):
    """The standby masters that were masters in use and still run with the keys of that time, as far as is known: the network's
    data keeps them until their next apply (left_behind)."""
    return [s for m in fleet.masters() for s in fleet.standbys(m.name) if _peers(fleet, s.name) is not None]


def key_left(fleet, name, device):
    """The public key of a machine, desktop or device on `name` (changing), "" where it has none there."""
    return next((str(c.get("publicKey") or "") for c in _peers(fleet, name) or [] if c.get("name") == device), "")


def drop_left(fleet, name, device):
    """A device that is removed out of what is left of `name` as a master of its own too: should it stay in use after all
    (in_use), it does not take that device again."""
    path = wgplain.state_path(fleet, name)
    state = json.loads(util.read_text(path))
    clients = {k: c for k, c in (state.get("clients") or {}).items() if not (isinstance(c, dict) and c.get("name") == device)}
    if clients != state.get("clients"):
        util.write_text(path, json.dumps(dict(state, clients=clients), indent=2) + "\n", 0o600)
    for end in ("conf", "pub", "exit"):
        with contextlib.suppress(FileNotFoundError):
            os.remove(fleet.resolve_path("secrets/devices/%s@%s.%s" % (device, name, end)))


def _peers(fleet, name):
    """[{name, publicKey, ...}] of a master's VPN server, from the network's data; None when it has no copy."""
    try:
        clients = json.loads(util.read_text(wgplain.state_path(fleet, name)))["clients"]
        return [c for c in clients.values() if isinstance(c, dict)]
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return None


def _owners(fleet):
    from . import clientagent, join
    known = set(fleet.names())
    for h in fleet.hosts.values():
        known.update((h.hostname, join.peer_name(h)))
    for desktop in clientagent.names(fleet):
        known.update((desktop, join.peer_name(join.desk(desktop))))
    return known


def _device_places(fleet):
    """The devices' files, open one-time places and phones still joining. A phone code may end before
    the master's timer. A second master can have the only config (NAME@MASTER)."""
    from . import addone, control
    now = time.time()
    folder = fleet.resolve_path("secrets/devices")
    try:
        files = set(os.listdir(folder))
    except FileNotFoundError:
        files = set()
    stems = {f.rsplit(".", 1)[0] for f in files if f.endswith((".pub", ".conf")) and not f.startswith(".")}
    path = fleet.resolve_path("control/phone-codes.json")
    codes = json.loads(util.read_text(path)) if util.there(path) else {}
    joins = {n for n, code in codes.items() if code["until"] > now}
    for stem in stems:
        n = stem.partition("@")[0]
        if n.endswith(addone.JOIN_SUFFIX):
            if n not in codes and stem + ".conf" in files:
                joins.add(n)
            if n + ".ends" in files and int(util.read_text(os.path.join(folder, n + ".ends"))) <= now:
                joins.discard(n)
    # The control node's copy is for a closed store. Never let an older copy undo a removal.
    # kiwi-phones.json says who asked for gateway nodes and which master keys they heard of, even after they left.
    phones = []
    for path in ("secrets/" + control.Control.WHOSE, "control/controller-persons.json"):
        if util.there(fleet.resolve_path(path)):
            for controller in json.loads(util.read_text(fleet.resolve_path(path)))["controllers"].values():
                if "device" in controller:
                    device = controller["device"]
                    # (`until` is for making its place; one that has a key keeps it until it is removed, which sets 0)
                    if device.get("until", 0) > now or "key" in device and device.get("until") != 0:
                        phones.append(device)
            break
    return files, {s for s in stems if not s.partition("@")[0].endswith(addone.JOIN_SUFFIX) or s.partition("@")[0] in joins}, joins, phones


def unknown_peers(fleet, name):
    """Names on this master's VPN that belong to nothing in the network. A rotation gives one named peer two keys."""
    from . import addone
    path = fleet.resolve_path("secrets/wg-easy/%s.json" % name)
    try:
        with config.vpn_lock(fleet.path, reading=True):
            if not util.there(path):       # a master that has yet to start
                return []
            names = [c["name"] for c in json.loads(util.read_text(path))["clients"].values()]
            _files, devices, joins, phones = _device_places(fleet)
        peers = {n for n in names if n.strip()}
        known = {s.partition("@")[0] for s in devices} | {d["name"] for d in phones}
        known = {n for n in known if not n.endswith(addone.JOIN_SUFFIX)} | joins | _owners(fleet) | _link_names(fleet)
    except (KiwiError, OSError, ValueError, KeyError, TypeError, AttributeError):
        raise KiwiError("VPN peer check failed. Could not read the peer names or their owners.") from None
    return sorted(peers - known)


def _known_keys(fleet, name, remote=None):
    """What the network has a use for, on any master. A name in a master's list alone is no owner: it may be a
    machine that left. Read the lists without making any (wgplain.Peers), including the master's own at removal."""
    from kiwimodules import resolver
    from . import addone, cli, fleetstate, join, machinekey, rotate, wgconf, wgplain
    keys = set()
    source = "the fleet file"

    class Disagreement(Exception):
        pass

    def public(key):
        if not wgconf.is_public_key(key):
            raise ValueError
        return key

    def agree(values):
        if len(set(values)) != 1:
            raise Disagreement("WireGuard keys disagree in %s" % source)
        keys.update(values)

    devices = {}

    def belongs(owner, pair):
        if owner in names:              # (a machine may be called paper-join)
            return True
        if owner.endswith(addone.JOIN_SUFFIX):
            return False
        # A name can be issued again. A device with a key owns that key and its rotation pair,
        # not another peer of the same name left on a master that did not answer.
        return bool(devices.get(owner, set()).intersection(pair))

    def config_keys(text, side=None, listed=None):
        # WireGuard ignores case and comments. A damaged header must not make a whole peer disappear.
        own = [] if side is None else [public(side)]
        section = ""
        peer = private = False
        named = []
        for line in text.splitlines():
            if listed is not None:
                # A plain master has only wg0.conf. Its generated comments name the client and the second
                # key of a rotation. Unnamed additions by hand still go through the same ownership check.
                # (the id as run.sh reads it; a comment by hand below the label does not hide who it is)
                label = re.fullmatch(r"# (?:Client: )?(.+) \(([0-9A-Za-z._-]+)\)", line)
                if label:
                    named.append(label.groups())
                if line.startswith("# Next = "):
                    old, new, address = line[9:].split()
                    public(new)
                    if public(old) in keys or new in keys:
                        keys.update((old, new))
            if re.match(r"^\s*#\s*PublicKey\s*=", line, re.I):
                own.append(public(line.partition("=")[2].partition("#")[0].strip()))
            line = line.partition("#")[0].strip()
            if not line:
                continue
            if line.startswith("["):
                if section == "peer" and not peer:
                    raise ValueError
                if line.lower() == "[interface]" and not section:
                    section = "interface"
                elif line.lower() == "[peer]" and private:
                    section, peer = "peer", False
                else:
                    raise ValueError
                continue
            field, sep, value = line.partition("=")
            field, value = field.strip().lower(), value.strip()
            if not section or not sep or not field.isalpha():
                raise ValueError
            if field == "privatekey":
                if private or section != "interface":
                    raise ValueError
                private = True
                if value:
                    own.append(wgconf.public_key(value))
            elif field == "publickey":
                if peer or section != "peer":
                    raise ValueError
                peer = True
                public(value)
                if listed is None:
                    keys.add(value)
                else:
                    for owner, cid in named:
                        if cid in listed and (listed[cid][0] != owner or listed[cid][1][0] != value):
                            raise Disagreement("The VPN peer records in %s and in the network data disagree" % source)
                        if belongs(owner, [value]):
                            keys.add(value)
                    named = []
        if not private or not own or section == "peer" and not peer:
            raise ValueError
        agree(own)
        return own[0]

    def records(saved):
        server = saved["server"]
        server_key = public(server["publicKey"])
        agree([server_key] + ([wgconf.public_key(server["privateKey"])] if server.get("privateKey") else []))
        by_id, by_key, by_owner = {}, {}, {}
        for cid, c in saved["clients"].items():
            owner = c["name"]
            if not cid or not isinstance(owner, str) or not owner.strip():
                raise ValueError
            pair = [public(c["publicKey"])]
            if c.get("privateKey") and wgconf.public_key(c["privateKey"]) != pair[0]:
                raise Disagreement("WireGuard keys disagree in %s" % source)
            if "next" in c:
                pair.append(public(c["next"]["publicKey"]))
            by_id[cid] = (owner, pair)
            for k in pair:
                if k in by_key:
                    raise Disagreement("Two VPN peers have the same WireGuard key in %s" % source)
                by_key[k] = (owner, pair)
            if belongs(owner, pair):
                if by_owner.setdefault(owner, pair) != pair:
                    raise Disagreement("WireGuard keys disagree in %s" % source)
                keys.update(pair)
        return server_key, by_id, by_key, by_owner

    try:
        if fleet.errors:
            raise ValueError
        names = _owners(fleet)
        declared = set()
        every = fleet.masters()
        for m in list(every):
            for standby in fleet.standbys(m.name):
                source = "%s.json" % standby.name
                if util.there(wgplain.state_path(fleet, standby.name)):   # still running with its own keys (left_behind)
                    every.append(standby)
        # Resolve only the VPN keys, also for machines outside this status request. Resolving a whole
        # machine here could create a seed or fetch a provider's config just to read the peer list.
        roles = cli.rolesmod.discover()
        settings = [s for s in cli.modset().get("vpn-client").settings if s.key in ("wireguard_private_key", "wireguard_public_key")]
        for h in fleet.hosts.values():
            source = "%s's VPN settings" % h.name
            raw, role = h.role_settings_raw, roles[h.role]
            client = dict(role.defaults_for("vpn-client", raw), **(raw.get("vpn-client") or {}))
            current = resolver._resolve_block(settings, client, h, source, {}, "vpn-client/")
            actual = h.module_settings.get("vpn-client") or {}
            inline = [wgconf.public_key(x["wireguard_private_key"]) for x in (current, actual) if x.get("wireguard_private_key")]
            if inline:
                agree(inline)
            endpoints = [public(x["wireguard_public_key"]) for x in (current, actual) if x.get("wireguard_public_key")]
            if endpoints:
                agree(endpoints)
            files = set()
            for app, field in (("mesh", "config_a"), ("mesh", "config_b"), ("vpn-client", "wireguard_config"), ("vpn-server", "server_config")):
                path = (raw.get(app) or {}).get(field, role.defaults_for(app, raw).get(field))
                if path:
                    files.add(fleet.resolve_path(path))
                    if app == "vpn-server":
                        declared.add(os.path.realpath(fleet.resolve_path(path)))
                # The server's generated copy is not a declaration of ownership.
                data = h.module_files.get(app + "/" + field)
                if data is not None and app != "vpn-server":
                    config_keys(data.decode())
            for m in every:
                stem = h.hostname + "@" + m.name if m.standby_of else cli.conf_stem(fleet, m, h.hostname)
                path = fleet.resolve_path("secrets/%s.conf" % stem)
                if util.there(path):
                    files.add(path)
            for path in sorted(files):
                source = os.path.basename(path)
                config_keys(util.read_text(path))

        source = "phone-codes.json or the device records"
        files, stems, joins, phones = _device_places(fleet)
        for folder in ("secrets/devices", "secrets/join"):
            source = folder
            path = fleet.resolve_path(folder)
            if folder == "secrets/join":
                try:
                    files = set(os.listdir(path))
                except FileNotFoundError:
                    continue
                stems = {f.rsplit(".", 1)[0] for f in files if f.endswith((".pub", ".conf")) and not f.startswith(".")}
            for stem in sorted(stems):
                n = stem.partition("@")[0]
                source = stem + ".pub"
                side = public(util.read_text(os.path.join(path, source)).strip()) if source in files else None
                if side:
                    keys.add(side)
                source = stem + ".conf"
                if source in files:
                    side = config_keys(util.read_text(os.path.join(path, source)), side)
                if folder == "secrets/devices":
                    devices.setdefault(n, set()).add(side)
                else:
                    names.add(join.peer_name(join.desk(n)))

        source = "the controllers' devices"
        pending = []
        for device in phones:
            n = device["name"]
            if n.endswith(addone.JOIN_SUFFIX):
                continue
            if "key" in device:
                key = public(device["key"])
                if n not in devices:
                    devices[n] = {key}
                    keys.add(key)
                elif key not in devices[n]:
                    pending.append((n, key))
            elif n not in devices:
                names.add(n)       # its place is open and the master may already have made the peer
        names.update(joins - devices.keys())

        source = fedmod.FILE
        links = fedmod.partners(fleet.dir) if util.there(os.path.join(fleet.dir, source)) else {}
        names.update(links)
        keys.update(public(link["public_key"]) for link in links.values())
        for m in every:
            source = "%s's VPN settings" % m.name
            for settings in (m.role_settings_raw, m.module_settings):
                vs = settings.get("vpn-server") or {}
                for n, link in (vs.get("federation") or {}).items():
                    names.add(n)
                    keys.add(public(link["public_key"]))
                other = vs.get("other_master")
                if other:
                    names.add(other["name"])
                    keys.add(public(other["public_key"]))
                    if other.get("next_key"):
                        keys.add(public(other["next_key"]))

        source = "rotation.json"
        state = rotate.load(fleet)
        changes = rotate.wireguard_under_way(fleet, state)
        pairs = [change["at"] for change in machinekey.under_way(state).values()]
        pairs.extend(state.get(machinekey.WHAT, {}).get("both", {}).values())
        for group in [changes] + pairs:
            for pair in group.values():
                keys.update((public(pair["old"]), public(pair["new"])))
                if pair.get("private"):
                    agree([pair["new"], wgconf.public_key(pair["private"])])
        for m in every:
            for which, field in (("next", "new"), ("old", "old")):
                path = rotate._wg_key(fleet, m.name, which)
                source = os.path.basename(path)
                if util.there(path):
                    key = wgconf.public_key(util.read_text(path).strip())
                    agree([key, changes.get(m.name, {}).get(field, key)])

        source = fleetstate.FILE
        path = fleetstate.path(fleet.dir)
        kept = json.loads(util.read_text(path)) if util.there(path) else {}
        for waiting in kept.get("vpn_off", {}).values():
            keys.update(public(k) for k in waiting.values())
        for m in every:
            source = "%s.json" % m.name
            path = wgplain.state_path(fleet, m.name)
            if m.name != name and m.name not in (kept.get("applied") or {}) and not util.there(path) and not util.there(wgplain.conf_path(fleet, m.name)):
                continue           # a master that has yet to start
            here = records(json.loads(util.read_text(path)))
            # A generated file is evidence only for peers with an owner. The standby may have the
            # last copy of a machine's key. Its own former state, if any, is checked separately.
            if not m.standby_of:
                for h in [m] + fleet.standbys(m.name):
                    source = "%s.conf" % h.name
                    path = wgplain.conf_path(fleet, h.name)
                    if util.there(path) and os.path.realpath(path) not in declared:
                        server = config_keys(util.read_text(path), listed=here[1] if h is m else {})
                        if server != here[0] and (h is m or h not in every or server != json.loads(util.read_text(wgplain.state_path(fleet, h.name)))["server"]["publicKey"]):
                            raise Disagreement("WireGuard keys disagree in %s" % source)
            if m.name == name and remote:
                source = "wg0.conf on %s" % name
                config_keys(remote.decode(), here[0], here[1])
        for n, key in pending:
            if key not in keys:     # either key of a rotation may be the one the phone already has
                raise Disagreement("The WireGuard keys of %s disagree" % n)
        return keys
    except Disagreement as e:
        raise KiwiError("VPN peer check failed. %s." % e) from None
    except (KiwiError, OSError, ValueError, KeyError, TypeError, AttributeError):
        raise KiwiError("VPN peer check failed. Could not read the WireGuard keys in %s." % source) from None


def unknown_running(fleet, name, peers, remote=None):
    """Each key is owned or unowned. If we cannot tell, report why instead of returning an empty list."""
    if name not in [m.name for m in fleet.masters()] and not (remote and name in [m.name for m in changing(fleet)]):
        return []
    # A master can already have the new peer before enroll writes its config.
    try:
        with config.vpn_lock(fleet.path, reading=True):
            known = _known_keys(fleet, name, remote)
    except OSError:
        raise KiwiError("VPN peer check failed. Could not check whether a device is joining.") from None
    return [p for p in peers if p["key"] not in known]


def _own(mine, theirs, path=()):
    """What of the mapping `mine` is not the same in `theirs`, nested as it is there. Of a list that adds to the inherited one
    (config.EXTEND_LISTS) the entries that are not there."""
    out = {}
    for k, v in mine.items():
        if isinstance(v, dict) and isinstance(theirs.get(k), dict):
            v = _own(v, theirs[k], path + (k,))
            if v:
                out[k] = v
        elif isinstance(v, list) and isinstance(theirs.get(k), list) and path + (k,) in config.EXTEND_LISTS:
            v = [x for x in v if x not in theirs[k]]
            if v:
                out[k] = copy.deepcopy(v)
        elif k not in theirs or theirs[k] != v:
            out[k] = copy.deepcopy(v)
    return out


def _paths(tree, path=()):
    """The settings of a nested mapping, as `dns.pihole_password`: names only, never a value."""
    return [x for k, v in tree.items() for x in (_paths(v, path + (str(k),)) if isinstance(v, dict) and v else [".".join(path + (str(k),))])]


def _standby_block(fleet, h, first, prim, block):
    """(the standby block of a second master in use, [the settings it keeps of its own], [those that go]): what it has beside its
    first master's settings. It is that master again on its own machine, so its VPN server's settings, its range and its address
    go; everything else that differs stays and is said, for nobody can tell a wish from a leftover."""
    role = h.role
    theirs = config.deep_merge(fleet.defaults, prim)
    mine = {k: v for k, v in block.items() if k not in ("role", "hostname", "standby", "becomes_standby", role)}
    sb = {k: copy.deepcopy(v) for k, v in mine.items() if k in KEPT}
    more = _own({k: v for k, v in mine.items() if k not in KEPT}, theirs)
    rb, base = dict(block.get(role) or {}), theirs.get(role) or {}
    for k in ("mesh_subnet", "at_home", "tang"):
        rb.pop(k, None)
    vs = rb.pop("vpn-server", None)
    raw = (h.role_settings_raw or {}).get("vpn-server") or {}
    endpoint = str(raw.get("wg_host") or "").strip()
    goes = [x for x in _paths(_own(vs if isinstance(vs, dict) else {}, base.get("vpn-server") or {}))
            if x not in ("wg_host", "server_ip", "public_ip")]
    try:
        home = ipaddress.ip_address(endpoint).is_private
    except ValueError:
        home = False
    if isinstance(rb.get("modules"), list):         # (what a standby master runs of its first master's apps: Fleet._add_standby)
        had = (first.role_settings_raw or {}).get("modules")
        had = [m for m in had if m != "tang" and not (home and m in ("tor", "onion"))] if isinstance(had, list) else None
        if had == rb["modules"]:
            del rb["modules"]
    own = _own(rb, base)
    if isinstance(vs, dict) and vs.get("public_ip") and vs["public_ip"] != (base.get("vpn-server") or {}).get("public_ip"):
        own["vpn-server"] = {"public_ip": vs["public_ip"]}          # (its own machine's address)
    kept = _paths(more) + _paths(own)
    if own:
        more[role] = own
    lan = str(((block.get("network") or {}).get("address")) or "").split("/")[0]
    if endpoint and endpoint != lan:
        sb["endpoint"] = endpoint
    return dict(sb, **more), kept, ["vpn-server.%s" % x for x in goes]


def _without_exit(data, name):
    """The places in the fleet file's data that name `name` as a VPN group's exit: [path to the group]."""
    out = []
    for path in [("defaults",)] + [("hosts", h) for h in data.get("hosts") or {}]:
        d = data
        for k in path + ("master", "vpn-server", "groups"):
            d = d.get(k) if isinstance(d, dict) else None
        out += [path + ("master", "vpn-server", "groups", g) for g, v in (d.items() if isinstance(d, dict) else ())
                if isinstance(v, dict) and v.get("exit") == name]
    return out


def _at(data, path):
    for k in path:
        data = data[k]
    return data


def _back_text(before, want, steps):
    """`before` with `steps` (each a function of the text, None where it cannot) when that says `want`, its comments kept; else
    written anew from the data. (the text, whether its comments are kept)"""
    text = before
    for step in steps:
        text = step(text) if text is not None else None
    try:
        kept = text is not None and yaml.safe_load(text) == want
    except yaml.YAMLError:
        kept = False
    return (text if kept else formmod.Doc(want).dump()), kept or not any(x.lstrip().startswith("#") for x in before.splitlines()[2:])


def _errors(fleet, roles):
    """What makes a network invalid beside a machine's own settings (as cli.check has it)."""
    from . import partstandby, runbook
    out = list(fleet.errors) + partstandby.errors(fleet, roles) + runbook.errors(fleet)
    for h in fleet.hosts.values():
        out += h.validate(roles)
    return out


def _unlocks(fleet, roles, ms, h):
    """The machines and desktops a Tang server on this master unlocks, or whose secret store it opens; a standby master runs none."""
    from . import cli, clientagent, rings as ringsmod, unlock
    from .roles import resolve_settings
    servers = unlock.ring_servers(fleet, lambda x: resolve_settings(roles[x.role], x, ms))
    mine = sorted(r for r, (s, _p) in servers.items() if s is h)
    if not mine:
        return [], []
    cli.master_range_settings(fleet, h)
    out, words = ringsmod.without(fleet, h, servers)
    desks = [n for n, b in clientagent.names(fleet).items() if set(mine) & {str(r) for r in (b.get("unlock") or {}).get("rings") or []}]
    return mine, sorted(out) + sorted(desks) or words


def plan(fleet, roles, ms, name):
    """What `--standby` does to the second master in use `name` now, and what it writes: {name, first, stage, endpoint, groups,
    devices, waiting, configs, places, kept, goes, comments_kept, text}. Changes nothing.

    The first run marks it (`becomes_standby`). It stays a master in use, with its own keys and peers, until the first master was
    seen to carry the network without it; every surface that renders, pushes or applies follows the fleet file, so that is the
    one place where it is decided (waits). `stage`, by what the network's data says, so a run that was cut off goes on where it was:
    "devices": `devices` have a config with its peer first, or had one, and still a peer for it: their config names the first
        master alone from now on. Their groups' exit (`groups`) goes to the first master.
    "first": the link between the two goes from the first master (link), once nobody's Internet goes through this one any more.
        `waiting`: the devices of which nothing shows yet that they have the config with the first master alone (exit_note).
    "standby": the first master runs without the link. The fleet file has `name` as its standby master again.
    "rest": `name` was applied as a standby master: its own keys and places go out of the network's data (left_behind)."""
    from . import clientagent, rotate, wgconf
    h = fleet.hosts.get(name)
    if h is None:
        raise util.NamedError("no-such-machine", "there is no machine called %s" % name)
    out = {"name": name, "first": h.standby_of or "", "stage": "rest", "endpoint": h.standby_endpoint or "", "groups": [], "devices": [],
           "waiting": [], "configs": [], "places": {"machines": [], "desktops": [], "devices": []}, "kept": [], "goes": [],
           "comments_kept": True, "text": None}
    if h.standby_of:
        if not left_behind(fleet, name):
            raise KiwiError("%s is a standby master already, of %s" % (name, h.standby_of))
        return out
    every = fleet.masters()
    if h not in every:
        raise KiwiError("%s is no master in use: only a second master in use becomes a standby master again" % name)
    if len(every) < 2:
        raise KiwiError("%s is the network's only master in use" % name)
    first = every[0]
    if h is first:
        raise KiwiError("%s is the network's first master, on the network's own VPN subnet: only the second one, %s, becomes a "
                        "standby master" % (name, every[1].name))
    own = [s.name for s in fleet.standbys(name)]
    if own:
        raise KiwiError("%s has a standby master of its own, %s: remove that one first" % (name, ", ".join(own)))
    if name in rotate.wireguard_under_way(fleet) or first.name in rotate.wireguard_under_way(fleet):
        raise KiwiError("the WireGuard keys of the masters are being rotated: finish that first")
    rings, whose = _unlocks(fleet, roles, ms, h)
    if whose:
        raise KiwiError("%s runs the Tang server %s, and a standby master runs none: %s would wait for the LUKS password at boot. "
                        "Move it to another machine first" % (name, ", ".join(rings), ", ".join(whose)))
    # who has a place there, and who has none anywhere else
    try:
        desktops = set(clientagent.names(fleet))
    except KiwiError:
        desktops = set()
    peers, of_first, noted = _peers(fleet, name) or [], _peers(fleet, first.name), set(led_there(fleet, name))
    machines, files = {x.hostname: x.name for x in fleet.hosts.values() if on_vpn(x)}, dict(device_files(fleet))
    issued = set()
    for path in left_behind(fleet, name):
        if path.endswith("@%s.conf" % name):
            issued.add(os.path.basename(path)[:-len("@%s.conf" % name)])
    here = issued | {str(c.get("name")) for c in peers}
    known = {c.get("name") for c in of_first or []}     # (no copy of its peers: a machine's config may have any name)
    alone = sorted(machines.get(n, n) for n in here if n not in known and n not in files and not (of_first is None and n in machines)
                   and not os.path.isfile(fleet.resolve_path("secrets/%s.conf" % n)))
    if alone:
        raise util.Worded("%s: on the VPN of %s only. A place on %s first: kiwi-server device add %s NAME --master %s"
                          % (", ".join(alone), name, first.name, util.typed_path(fleet.path), first.name),
                          "%s: on the VPN of %s only. Add it again first: it gets a place on both masters" % (", ".join(alone), name))
    for n in sorted(here):
        kind = "machines" if n in machines else "desktops" if n in desktops else "devices"
        out["places"][kind].append(machines.get(n, n))
    meshes = [fleet.mesh_of(m) for m in every]
    for n, path in sorted(files.items()):
        text = util.read_text(path)
        try:
            wgconf.exit_first(text, meshes, meshes[0])
            single = wgconf.first_alone(text) == text
        except KiwiError as e:
            raise util.Worded("%s: its WireGuard config is none that kiwi-server made (%s): kiwi-server device add %s %s --reuse-peer "
                              "makes it anew" % (n, e, util.typed_path(fleet.path), n),
                              "%s: its WireGuard config is none that Kiwi made (%s). Remove it and add it again" % (n, e))
        if n in noted:
            out["waiting" if single else "devices"].append(n)
        elif not single:
            out["configs"].append(n)

    path = os.path.realpath(fleet.path)
    before = util.read_text(path)
    data = yaml.safe_load(before) or {}
    exits = _without_exit(data, name)
    want = copy.deepcopy(data)
    for p in exits:
        del _at(want, p)["exit"]
    marked = h is fleet.going_back()

    def no_exit(p):
        value = {k: v for k, v in _at(data, p).items() if k != "exit"}
        return lambda text: fleettext.drop(text, p + ("exit",)) or fleettext.put(text, list(p), value)
    steps = [no_exit(p) for p in exits if p[:2] != ("hosts", name)]
    out.update(first=first.name, groups=sorted({p[-1] for p in exits}),
               stage="devices" if out["devices"] else "standby" if marked and not out["waiting"] else "first")
    block, out["kept"], out["goes"] = _standby_block(fleet, h, first, data["hosts"][first.name] or {}, data["hosts"][name] or {})
    out["endpoint"] = str(block.get("endpoint") or ((block.get("network") or {}).get("address")) or "").split("/")[0]
    if out["stage"] == "standby":
        had = dict((want["hosts"][first.name] or {}).get("standby") or {})
        del want["hosts"][name]
        want["hosts"][first.name] = dict(want["hosts"][first.name] or {}, standby=dict(had, **{name: block}))
        steps.append(lambda text: fleettext.drop(text, ["hosts", name]))
        steps.append(lambda text: _add_block(text, first.name, name, block, bool(had)))
    else:
        want["hosts"][name] = dict(want["hosts"][name], becomes_standby=True)
        steps = [no_exit(p) for p in exits] + [lambda text: fleettext.put(text, ["hosts", name, "becomes_standby"], True)]
    out["text"], out["comments_kept"] = _back_text(before, want, steps)
    try:
        after = config.Fleet(fleet.path, _as_read(fleet, out["text"]))
        had = _errors(fleet, roles)
        errs = [e for e in _errors(after, roles) if e not in had]
    except KiwiError as e:
        errs = [str(e)]
    if errs:
        raise KiwiError(errs[0])
    return out


def _add_block(text, first, name, block, there):
    """The fleet file's text with the standby block of `name` under its first master."""
    lines = text.split("\n")
    path = ["hosts", first] + (["standby"] if there else [])
    at = accessmod._block(lines, path)
    if not at or lines[at[0]].split("#")[0].rstrip().split(":", 1)[1].strip():
        return None
    start, end, indent = at
    while end > start + 1 and (not lines[end - 1].strip() or lines[end - 1].lstrip().startswith("#")):
        end -= 1                # (a comment above the next machine stays with it)
    child = next((len(x) - len(x.lstrip()) for x in lines[start + 1:end] if x.strip() and not x.lstrip().startswith("#")), indent + 2)
    body = yaml.safe_dump({name: block} if there else {"standby": {name: block}}, sort_keys=False, default_flow_style=None, width=1000,
                          allow_unicode=True)
    return "\n".join(lines[:end] + [(" " * child + x) if x else x for x in body.rstrip("\n").split("\n")] + lines[end:])


USED = 600      # seconds between a device's last handshake with each master that show which config it has


def _without(first, second, mine, theirs):
    """Whether a device uses a config without the second master's peer. A device shakes hands with every peer of its config every two
    minutes: one whose last handshake with the first master is much newer than the one with the second has no peer for that one.
    `first`, `second`: careful.shook; `mine`, `theirs`: its public key on each. A second master that began to listen only
    a while before does not say."""
    (_up, one), (up, other) = first, second
    at, there = one.get(mine), other.get(theirs)
    if at is None:
        return False
    return (up if there is None else there) - at >= USED


def _not_newest(fleet, roles, ms, name):
    """Why a machine does not run what the network's data says of it now, "" when it does: its last apply, or the report of its agent
    that it runs its bundle (Control._note_runs), against its role script as it is made now."""
    from . import cli
    state = cli.fleet_state(fleet)
    told = (state.get("rendered") or {}).get(name)
    if name in (state.get("role_failed") or {}):
        return "its last apply failed"
    if not told:
        return "its apply comes first"
    try:
        script, _b = cli.Renderer(fleet, roles, cli.out_dir_for(None, fleet), None, ms).script(fleet.hosts[name])
    except KiwiError as e:
        return "its settings: %s" % str(e).splitlines()[-1][:120]
    # (another release of kiwi-server alone is no change of what the network says: cli.since_apply)
    was = cli._told_data(told, (state.get("rendered_data") or {}).get(name))
    return "" if cli._same_as_told(script, told) or (was and was == cli._data_print(script)) else "its apply comes first"


def waits(fleet, roles, ms, p):
    """What the next step of plan `p` waits for, asked on both masters now: [{machine, text, must}]. `must`: no --anyway passes it.
    The first master has to answer, and before the second one gives up its keys it has to run its newest settings, those without the
    link, and to carry the network (careful.look). Nobody may go through the second one alone: a machine or device it hears
    and the first one does not, and a device that may still have a config with its peer first. `p` gets `proven`: the
    devices that show they have a new one."""
    from . import careful, remote
    p["proven"] = []

    def why(m, text, must=False):
        return {"machine": m, "text": text, "must": must}
    if p["stage"] == "rest":
        no = _not_newest(fleet, roles, ms, p["name"])
        return [why(p["name"], no + ": it runs with its own keys until then")] if no else []
    first, second = fleet.hosts[p["first"]], fleet.hosts[p["name"]]

    def shook(m):
        tgt = remote.answering(m)
        return careful.shook(m, tgt, run=remote.run) if tgt else None
    here = shook(first)
    if here is None:
        return [why(first.name, "it does not answer: nobody would carry the VPN", True)]
    if p["stage"] == "devices":
        return []
    out = []
    if p["stage"] == "standby":
        no = _not_newest(fleet, roles, ms, first.name) or careful.look(first, remote.run, remote.reach)
        out += [why(first.name, no, True)] if no else []
    there = shook(second)
    if there is None:
        return out + [why(second.name, "it does not answer: who still goes through it is not known")]
    mine, theirs = [{c.get("name"): c.get("publicKey") for c in _peers(fleet, m.name) or []} for m in (first, second)]
    p["proven"] = [n for n in p["waiting"] if _without(here, there, mine.get(n), theirs.get(n))]
    machines = {h.hostname: h.name for h in fleet.hosts.values()}

    def heard(said, key):
        return said[1].get(key) is not None and said[1][key] < careful.HEARD_FOR
    for n in sorted(set(theirs) | set(p["waiting"])):
        if n in p["waiting"]:
            if n not in p["proven"]:
                out.append(why(n, "nothing shows yet that it uses its new WireGuard config, without %s" % second.name))
        elif heard(there, theirs[n]) and not heard(here, mine.get(n)):
            out.append(why(machines.get(n, n), "only %s hears it, %s does not" % (second.name, first.name)))
    return out


def said(p, blocked):
    """A plan as the command prints it (--porcelain), the page and Kiwi Server read it."""
    return dict({k: v for k, v in p.items() if k not in ("text", "proven")}, blocked=blocked)


def looked(fleet, roles, ms, name):
    """What the next run of stand_by would do and what it waits for, with nothing changed (--dry-run). `of`: what of the network's data
    it was worked out from (_data_sum), so that stand_by can take these answers of the masters (`asked`)."""
    p = plan(fleet, roles, ms, name)
    blocked = waits(fleet, roles, ms, p)
    return dict(said(p, blocked), proven=p["proven"], of=_data_sum(fleet))


def _data_sum(fleet):
    """A checksum of what a plan is made from: the fleet file, the devices' configs, the masters' peers, what was applied."""
    from . import cli
    state = cli.fleet_state(fleet)
    out = hashlib.sha256(json.dumps([state.get(k) for k in ("rendered", "role_failed")], sort_keys=True).encode())
    paths = [os.path.realpath(fleet.path)]
    for folder in ("secrets/devices", "secrets/wg-easy"):
        d = fleet.resolve_path(folder)
        paths += [os.path.join(d, f) for f in (sorted(os.listdir(d)) if os.path.isdir(d) else [])]
    for path in paths:
        with contextlib.suppress(OSError):
            out.update(("\0%s\0" % path).encode() + util.read_bytes(path))
    return out.hexdigest()


def stand_by(fleet, roles, ms, name, anyway=False, asked=None):
    """The second master in use `name` a standby master again, as far as it can go now (plan says what that is). Refused while
    somebody would lose the VPN by it (waits), without `anyway`; while the first master does not carry the network, always. Nothing
    is applied here. `asked`: what looked said just now, so no master is asked; refused when the network changed since."""
    from . import wgconf
    if asked is not None and asked.get("of") != _data_sum(fleet):
        raise util.NamedError("masters-changed", "the network changed meanwhile: once more")
    p = plan(fleet, roles, ms, name)
    if p["stage"] == "rest":            # (a run that was cut off right after the fleet file)
        settle(fleet, name)
    if asked is None:
        blocked = waits(fleet, roles, ms, p)
    else:
        blocked, p["proven"] = asked["blocked"], asked["proven"]
    stop = [x for x in blocked if x["must"] or not anyway]
    for n in p["proven"] if stop else p["waiting"]:     # (one that showed it once need not show it again)
        with contextlib.suppress(FileNotFoundError):
            os.remove(exit_note(fleet, n, name))
    if stop:
        who = "; ".join("%s: %s" % (x["machine"], x["text"]) for x in stop)
        must = any(x["must"] for x in stop)
        raise util.NamedError("master-carries", "not now: %s%s" % (who, "" if must else ". --anyway does it all the same"), page="Not now: %s" % who)
    if p["stage"] == "rest":
        for path in left_behind(fleet, name):
            os.remove(path)
        return said(p, [])
    if p["text"] != util.read_text(os.path.realpath(fleet.path)):
        util.write_text(os.path.realpath(fleet.path), p["text"], 0o600)
    if p["stage"] == "devices":
        meshes, files = [fleet.mesh_of(m) for m in fleet.masters()], dict(device_files(fleet))
        for n in p["devices"]:
            was = util.read_text(files[n])
            note_exit(fleet, n, was)
            util.write_text(files[n], wgconf.first_alone(wgconf.exit_first(was, meshes, meshes[0])), 0o600)
    if p["stage"] == "standby":
        settle(config.Fleet.load(fleet.path), name)
    return said(p, [])


# ---- what comes next ------------------------------------------------------------------------------------------------
def home(fleet, host):
    """The key with which a master (and its standby master) checks the tickets of the PCs that come through their site's gateway node
    (vpn-server.home_key; near.py, docs/design/pc-at-home.md). None in a network without a gateway node that carries PCs."""
    from . import near
    vs = (getattr(host, "module_settings", None) or {}).get("vpn-server")
    name = host.standby_of or host.name
    if isinstance(vs, dict) and name in fleet.hosts and near.carriers(fleet):
        vs["home_key"] = near.home_key(fleet, name)


def _link_names(fleet):
    """The links named in vpn-server. An exit uses an existing master or linked network."""
    from . import bootrelay
    names = set(fedmod.partners(fleet.dir))
    for m in fleet.masters():
        vs = bootrelay._vpn_settings(m)
        partners = vs.get("federation")       # a link can also be given in the master's own settings
        if isinstance(partners, dict):
            names.update(partners)
        other = vs.get("other_master")
        if isinstance(other, dict) and isinstance(other.get("name"), str):
            names.add(other["name"])
    return names


def link(fleet, host):
    """The link between two masters in use (docs/design/two-masters.md): what this one's VPN server knows of the other
    (vpn-server.other_master): its name, VPN address, endpoint and WireGuard public key, and the second key it answers
    with while that one is rotated; and the pair's pre-shared key, from the seed. Over it goes what only the other one
    hears. Nothing with one master, for a standby master (it has its master's key: the two would take the session from
    each other), and until the network has the other one's key. What its own block says wins."""
    from . import cli, near, rotate, wgconf
    every = fleet.masters()
    vs = (getattr(host, "module_settings", None) or {}).get("vpn-server")
    if len(every) != MOST or host.standby_of or host.name not in [m.name for m in every] or not isinstance(vs, dict):
        return
    if "other_master" in ((host.overrides.get(host.role) or {}).get("vpn-server") or {}):
        return
    back = fleet.going_back()
    if back is not None and host is every[0] and not led_there(fleet, back.name):
        return          # (that one becomes its standby master: this one carries the network without it first, waits)
    other = next(m for m in every if m.name != host.name)
    seen = next(x for x in cli.masters_seen(fleet) if x["name"] == other.name)
    try:
        key = json.loads(util.read_text(wgplain.state_path(fleet, other.name)))["server"]["publicKey"]
    except (OSError, ValueError, KeyError, TypeError, KiwiError):
        return
    if not wgconf.is_public_key(key) or not seen["address"] or not seen["wg_host"]:
        return
    turn = rotate.wireguard_under_way(fleet).get(other.name) or {}
    theirs = (getattr(other, "module_settings", None) or {}).get("vpn-server") or (other.role_settings_raw or {}).get("vpn-server") or {}
    vs["other_master"] = {"name": other.name, "address": seen["address"], "public_key": key,
                          "endpoint": "%s:%d" % (util.bracketed(seen["wg_host"]), int(theirs.get("masters_port") or LINK_PORT)),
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
        # (without one there, or its config names the first master alone: the way back was begun, stand_by)
        if not os.path.isfile(os.path.join(d, "%s.conf" % cli.conf_stem(fleet, master, n))) \
                or util.read_text(os.path.join(d, f)).count("[Peer]") < 2:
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
    files = dict(device_files(fleet))

    def split(name):
        """Whether the device's config sends only the network's subnets through the VPN: it stays so."""
        text = util.read_text(files[name]) if name in files else ""
        return "AllowedIPs" in text and "0.0.0.0/0" not in text
    done, failed = [], []
    for kind in ("machines", "desktops", "devices"):
        for name in want[kind]:
            one = copy.copy(args)
            for k, v in (("name", name), ("existing", True), ("master", None), ("remove", False), ("group", None),
                         ("address", None), ("split", kind != "machines" and split(name)), ("mtu", None), ("qr", False), ("public_key", None),
                         ("api", None), ("ssh", getattr(args, "ssh", None)), ("same_key", None)):
                setattr(one, k, v)
            try:
                cli.enroll_one(one)         # (the --porcelain of this command is its own answer)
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
    util.say("%s stays a master in use beside %s" % (rep["name"], rep["first"]) if rep.get("stays") else
             "%s: a master in use beside %s%s, no longer its standby master" % (rep["name"], rep["first"], "" if dry else " now"))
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


def ask_back(name):
    """The question before the way back."""
    return "Make %s a standby master again" % name


def say_back(rep, path, dry=False):
    """What the way back does now and the steps after it, for a terminal. `dry`: what it would do."""
    net, name, first, stage = util.typed_path(path), rep["name"], rep["first"], rep["stage"]
    again = "kiwi-server masters %s %s --standby" % (net, name)
    if dry:
        util.say("nothing is changed: this is what --standby would do now")
    if rep["groups"]:
        util.say("the Internet of the VPN group%s %s goes through %s" % ("" if len(rep["groups"]) == 1 else "s", ", ".join(rep["groups"]), first))
    if stage == "devices":
        util.say("%s: %s config names %s alone" % (", ".join(rep["devices"]), "its" if len(rep["devices"]) == 1 else "their", first))
        util.say("%s stays a master in use until they have it: they go through it with the config from before" % name)
        steps = ["on each of %s: its WireGuard config again (its QR code)" % ", ".join(rep["devices"]),
                 "%s      once more, when each of them used it for ten minutes" % again]
    elif stage == "first":
        util.say("%s carries the network without %s first: the link between the two goes" % (first, name))
        util.say("%s stays a master in use, with its own keys, until %s was seen to do so" % (name, first))
        steps = ["kiwi-server apply %s %s" % (net, first), "%s      once more: the change itself" % again]
    elif stage == "rest":
        util.say("%s runs as the standby master of %s; its own keys and places %s out of the network's data" % (
            name, first, "would go" if dry else "are"))
        steps = []
    else:
        util.say("%s: the standby master of %s%s, at %s, no master in use beside it" % (name, first, "" if dry else " again", rep["endpoint"]))
        util.say("  it runs with its own keys and peers until its next apply; a device that is removed goes there too")
        steps = ["kiwi-server apply %s %s      it takes the VPN server keys of %s" % (net, name, first)]
        if rep["places"]["machines"]:
            steps.append("kiwi-server apply %s %s      %s is their way when %s is gone" % (net, " ".join(rep["places"]["machines"]), name, first))
        if rep["configs"]:
            steps.append("%s: the VPN goes on through %s. Their QR code again when it suits: the old config still names %s" % (
                ", ".join(rep["configs"]), first, name))
    if stage != "rest":
        n = ["%d %s" % (len(v), k if len(v) > 1 else k[:-1]) for k, v in rep["places"].items() if v]
        when = "" if stage == "standby" else "in the end "
        util.say("  %sits VPN server's own keys and range for phones go%s" % (when, ", and the places on it: " + ", ".join(n) if n else ""))
        if rep["kept"]:
            util.say("  it keeps of its own: %s" % ", ".join(rep["kept"]))
        if rep["goes"]:
            util.say("  %s has its own instead of: %s" % (first, ", ".join(rep["goes"])))
    if not rep["comments_kept"]:
        util.say("%s %s anew: the comments in it are not kept" % (os.path.basename(path), "would be written" if dry else "was written"))
    for x in rep["blocked"]:
        util.warn("not now: %s: %s" % (x["machine"], x["text"]))
    if steps:
        util.say("next:")
        for i, x in enumerate(steps, 1):
            util.say("  %d. %s" % (i, x))
        util.say("cut off, the same command goes on from there. Taken back: kiwi-server masters %s %s --in-use, then --places%s" % (
            net, name, ", then each group's exit (kiwi-server access)" if rep["groups"] else ""))


def applied(fleet, hosts):
    """After an apply of `hosts` (names) on this computer: the keys and places of a second master in use of before go out of the
    network's data once it runs as a standby master; and what is next while one is on its way there."""
    for h in changing(fleet):
        if h.name in hosts:
            for path in left_behind(fleet, h.name):
                os.remove(path)
            util.say("%s runs as the standby master of %s: its own keys of before are gone" % (h.name, h.standby_of))
    back = fleet.going_back()
    if back is not None and fleet.masters()[0].name in hosts and not os.environ.get("KIWI_CONTROL_HOST"):
        util.say("%s is to be a standby master again: kiwi-server masters %s %s --standby once more" % (back.name, util.typed_path(fleet.path), back.name))


def cmd(args):
    """`kiwi-server masters <network> [standby --in-use [--vpn-subnet S] | second --standby [--anyway]] [--dry-run] [--yes] [--porcelain]`."""
    from . import cli
    places = getattr(args, "places", False)
    back = getattr(args, "standby", False)
    if getattr(args, "remove_peer", None) is not None:
        from . import controlsync, machineagent, wgconf
        if (not args.yes or not args.name or not wgconf.is_public_key(args.remove_peer) or args.dry_run
                or args.in_use or places or back or args.vpn_subnet or args.anyway or args.asked):
            raise KiwiError("Choose one master. Confirm removal of this VPN peer from every master.")
        folder = os.path.dirname(os.path.abspath(args.fleet))
        job = os.environ.get("KIWI_CONTROL_JOB")
        if not job and controlsync.remote_of(folder):
            # The control node checks its own data. Sending the copy this window looked at could undo a new enrolment.
            if not controlsync.run_api(folder, os.path.basename(args.fleet), "peer-remove", [args.name], at=args.remove_peer, bare=True, confirmed=True):
                sys.exit(1)
            return
        fleet, roles, ms = cli.load(args)
        if not job and machineagent.control_host(fleet):
            raise KiwiError("Remove this VPN peer on the control page.")
        if args.name not in [m.name for m in fleet.masters()]:
            raise KiwiError("Choose a master in use.")
        master = cli._master_of(fleet, roles, ms, args.name)
        cli.remove_peer(master, args.remove_peer, audit=not job)
        return
    if back and (args.in_use or places or args.vpn_subnet):
        raise KiwiError("--standby goes with neither --in-use, --vpn-subnet nor --places")
    if back and not args.name:
        raise KiwiError("--standby needs the name of the second master in use")
    if args.name and not args.in_use and not places and not back:
        raise KiwiError("--in-use makes %s a second master in use, --standby a standby master again; without them, leave the name out" % args.name)
    dry = getattr(args, "dry_run", False)
    if dry and not (args.in_use or back):
        raise KiwiError("--dry-run goes with --in-use or --standby")
    if getattr(args, "anyway", False) and not back:
        raise KiwiError("--anyway goes with --standby")
    if places and (args.in_use or not args.name):
        raise KiwiError("--places gives every machine, desktop and device a place on a master in use: its name, without --in-use")
    if args.in_use and not args.name:
        raise KiwiError("--in-use needs the name of a standby master")
    if args.vpn_subnet and not args.in_use:
        raise KiwiError("--vpn-subnet goes with --in-use")
    if args.porcelain:
        util.QUIET = True           # (a line said on the way, a CA made, is no JSON)
    fleet, roles, ms = cli.load(args)
    known = back and (args.anyway or args.asked)        # (a look the control node's page does not have: done here, as ever)
    there = not dry and (back or places or args.in_use) and not known and cli.to_control_node(fleet.dir)

    def send(**change):
        from . import controlsync
        body = dict(change, name=args.name)
        return controlsync.on_node(fleet.dir, os.path.basename(fleet.path), lambda: controlsync.masters_api(fleet.dir, body))

    if back:
        if dry:
            rep = looked(fleet, roles, ms, args.name)
        else:
            if not getattr(args, "yes", False) and not args.porcelain and sys.stdin.isatty():      # a person at a terminal: looked at first
                say_back(looked(fleet, roles, ms, args.name), fleet.path, True)
                if input("%s? [y/N] " % ask_back(args.name)).strip().lower() not in ("y", "yes"):
                    raise KiwiError("nothing is changed")
            rep = send(standby=True) if there else stand_by(fleet, roles, ms, args.name, getattr(args, "anyway", False),
                                                              json.load(sys.stdin) if args.asked else None)
            if known:
                cli.send_done(fleet.path)
        if args.porcelain:
            print(json.dumps(rep, indent=1))
        else:
            say_back(rep, fleet.path, dry)
        return
    if places:
        got = send(places=True) if there else give_places(fleet, args, args.name)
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
            if there:
                rep = send(in_use=True, vpn_subnet=args.vpn_subnet or "")
            else:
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
    back = fleet.going_back()
    for x in got["masters"]:
        print("%-14s master in use     VPN subnet %-15s %-12s %s" % (x["name"], x["mesh"], x["address"], x["wg_host"]))
        if back is not None and x["name"] == back.name:
            print("               becomes the standby master of %s; what that waits for: kiwi-server masters %s %s --standby --dry-run"
                  % (got["masters"][0]["name"], util.typed_path(fleet.path), back.name))
    for x in got["standbys"]:
        print("%-14s standby master of %-26s %s" % (x["name"], x["standby_of"], x["endpoint"]))
    if len(got["masters"]) == MOST and back is None:
        print("\nThe second master becomes a standby master again: kiwi-server masters %s %s --standby"
              % (util.typed_path(fleet.path), got["masters"][1]["name"]))
    if len(got["masters"]) < MOST and got["standbys"]:
        print("\nA standby master becomes a second master in use, with its own VPN server keys and a range for phones: "
              "kiwi-server masters %s %s --in-use" % (util.typed_path(fleet.path), got["standbys"][0]["name"]))
