"""Modules: the kiwi-v2 module system, rendered at build time.

A module is a directory under modules/ with a module.yaml and Jinja templates
(docker-compose.yml.j2 plus whatever config files the service needs). A
role picks a set of modules; this renders them for one host into a *stack
bundle* — a docker-compose.yml, the per-module config files, the directories
and host firewall ports they need, and the systemd units a module wants on
the host — which the role script embeds and unpacks on first boot. The
target machine needs docker and nothing else: no Python, no Jinja.

This is the kiwi-v2 renderer (scripts/kiwi-render/kiwi-render.py) ported
and finished: each module's compose fragment is parsed as YAML and merged
(instead of re-indented as text), the reverse proxy's server blocks are
aggregated from the modules' `nginx:` sections, and the modules' firewall
rules end up in the VPN client's post-rules.
"""
import base64
import ipaddress
import hashlib
import hmac
import os
import re
import shlex
import zlib

import yaml

from . import quadlet, util
from .machine import Secrets, name_records
from .schema import load_logins, load_settings
from .util import KiwiError

try:
    import jinja2
except ImportError:  # pragma: no cover - reported by doctor and at render time
    jinja2 = None

# the v1 address plan, kept so a migrated machine keeps its addresses
IP_PLAN = {
    "vpn-client": 2, "vpn-server": 3, "dns": 4, "reverse-proxy": 5, "cloud": 6,
    "vault": 7, "tor": 8, "downloader": 9, "gateway": 10, "sftp": 251, "portainer": 250,
}
DEFAULT_SUBNET = {"master": "172.64.0.0/24", "node": "172.128.0.0/24"}
NETWORK_NAME = {"master": "knet-master", "node": "knet-node"}
PREFIX = {"master": "km", "node": "kn"}
# the tunnels' MTU and the stack network's (StackSpec): WireGuard adds 60 bytes
# over IPv4 and 80 over IPv6, and the bridge carries the encrypted packets.
# WireGuard also pads a packet to a multiple of 16, as far as the *sending*
# peer's MTU allows: a peer with a bigger MTU (a commercial exit) grows a
# 1352-byte packet to 1360. 1376 is a multiple of 16, so it never grows.
DEFAULT_WG_MTU, DEFAULT_BRIDGE_MTU, WG_OVERHEAD, WG_PADDING = 1376, 1500, 80, 16


def wg_padded(wg_mtu):
    """The biggest a tunnel packet of wg_mtu gets once WireGuard has padded it."""
    return -(-int(wg_mtu) // WG_PADDING) * WG_PADDING


def wg_mtu_limit(bridge_mtu):
    """The biggest wg_mtu whose padded, encrypted packets fit the bridge."""
    return (int(bridge_mtu) - WG_OVERHEAD) // WG_PADDING * WG_PADDING
_VAR = re.compile(r"\$\{([A-Za-z0-9_]+)\}")


def modules_dir():
    return util.modules_root()


JAIL_KEYS = ("name", "container", "file", "match", "failregex", "maxretry", "when")


def load_jails(owner, raw):
    """module.yaml `fail2ban:` — a list of {name, container, file?, match, failregex, maxretry?, when?}."""
    jails = []
    for j in raw or []:
        if not isinstance(j, dict):
            raise KiwiError("%s: fail2ban: each entry is a mapping" % owner)
        unknown = sorted(set(j) - set(JAIL_KEYS))
        if unknown:
            raise KiwiError("%s: fail2ban: unknown key(s): %s (known: %s)" % (owner, ", ".join(unknown), ", ".join(JAIL_KEYS)))
        for k in ("name", "container", "match", "failregex"):
            if not j.get(k):
                raise KiwiError("%s: fail2ban: %s is required" % (owner, k))
        if not re.match(r"^[a-z0-9][a-z0-9-]*$", str(j["name"])):
            raise KiwiError("%s: fail2ban: name %r: lowercase letters, digits and dashes" % (owner, j["name"]))
        jails.append(dict(j))
    return jails


PREFLIGHT_KEYS = ("service", "run")


def load_preflight(owner, raw):
    """module.yaml `preflight:` — a list of {service, run} (both templated): before an apply writes
    the stack, `run` is asked in a throwaway container made like `service`'s new one, and its no
    stops the apply there (kiwi-stack's KS_STACK_CHECKS). An entry whose service or command renders
    to nothing is left out."""
    asks = []
    for a in raw or []:
        if not isinstance(a, dict):
            raise KiwiError("%s: preflight: each entry is a mapping" % owner)
        unknown = sorted(str(k) for k in set(a) - set(PREFLIGHT_KEYS))
        if unknown:
            raise KiwiError("%s: preflight: unknown key(s): %s (known: %s)" % (owner, ", ".join(unknown), ", ".join(PREFLIGHT_KEYS)))
        for k in PREFLIGHT_KEYS:
            if not a.get(k):
                raise KiwiError("%s: preflight: %s is required" % (owner, k))
        asks.append({k: str(a[k]) for k in PREFLIGHT_KEYS})
    return asks


_ENV = None
# Compiled templates and expressions by their text: one machine's render compiles the same few
# hundred again and again (a module's server blocks for every name, its settings for every host),
# and compiling was most of the time a render took (21 Nov 2026: 5600 compiles, 70% of `list`).
_COMPILED, _EXPRESSIONS = {}, {}


def _host(value):
    """An IPv4 address or a host name: nothing a command could take for an option or a pattern."""
    label = r"[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?"
    if not isinstance(value, str) or not re.fullmatch(r"%s(\.%s)*" % (label, label), value):
        return False
    return not re.fullmatch(r"[0-9.]+", value) or _address(value, 4)


def _address(value, version):
    try:
        return ipaddress.ip_address(value).version == version
    except ValueError:
        return False


def _network(value):
    try:
        return ipaddress.ip_network(value, strict=False)
    except ValueError:
        return None


def _port_number(value):
    digits = str(value).lstrip("0")
    if re.fullmatch("[0-9]{1,5}", digits) and int(digits) <= 65535:
        return int(digits)
    return None


def _tang_destination(value):
    host, _, port = str(value).rpartition(":")
    return host, _port_number(port) if host else None


PUBLIC_PORTS = {"tang": ("public",), "vpn-server": ("unlock_public", "unlock_public_closed")}


def _plain_ports(value, keys=True):
    """The ports of a setting as the numbers that its checks read: iptables takes 07590 for an octal one, and refuses it. What is no port stays,
    for those checks. `keys`: its keys are ports too (those of tang.public are names: 01 and 1 are two Tang servers)."""
    def plain(text):
        host, colon, port = str(text).rpartition(":")
        n = _port_number(port)
        return text if n is None else host + colon + str(n)
    if isinstance(value, dict):
        out = {(plain(k) if keys and re.fullmatch("[0-9]+", str(k)) else k): plain(v) for k, v in value.items()}
        return out if len(out) == len(value) else value
    return [plain(x) for x in value] if isinstance(value, list) else value


def _dnat_rule(rule):
    """port[-port][/protocol]:IPv4 address[:port], as post-rules.txt gives it to iptables."""
    m = re.fullmatch(r"([0-9]{1,5})(?:-([0-9]{1,5}))?(?:/(?:tcp|udp))?:([0-9.]+)(?::([0-9]{1,5}))?", str(rule))
    return bool(m and _address(m[3], 4) and 0 < int(m[1]) <= int(m[2] or m[1]) < 65536 and 0 < int(m[4] or m[1]) < 65536)


def _standby_endpoint(value):
    """address:WireGuard port:SSH port. kiwi-server writes an IPv6 address in brackets (util.bracketed); the VPN client's
    list and the mesh app's alike."""
    m = re.fullmatch(r"(\[[0-9A-Fa-f:.]+\]|[^:]+):([0-9]{1,5}):([0-9]{1,5})", str(value))
    if not m or not (0 < int(m[2]) < 65536 and 0 < int(m[3]) < 65536):
        return False
    return _address(m[1][1:-1], 6) if m[1].startswith("[") else _host(m[1])


def _holding(net, address):
    try:
        return ipaddress.ip_address(str(address)) in ipaddress.ip_network(str(net).strip(), strict=False)
    except ValueError:
        return False


def _prefix(value):
    """Keep the supplied address. Only a contiguous netmask, never an inverse mask, becomes a prefix."""
    if not isinstance(value, str) or "/" not in value:
        return value

    def replace(match):
        address, mask = match.groups()
        net = _network(match[0])
        if net and str(net.netmask) == mask:
            return "%s/%d" % (address, net.prefixlen)
        return match[0]

    return re.sub(r"(?<!\S)([0-9.]+)/((?:[0-9]{1,3}\.){3}[0-9]{1,3})(?=[:\s]|$)", replace, value)


def _vpn_prefixes(value):
    if isinstance(value, list):
        return [_vpn_prefixes(v) for v in value]
    if isinstance(value, dict):
        return {k: _vpn_prefixes(v) for k, v in value.items()}
    return _prefix(value)


def _ipv4(value, bits=False):
    """Reject inverse masks and leading zeros (ip reads /08 as octal). Only allow host bits where requested."""
    value = _prefix(value)
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]{1,3}(\.[0-9]{1,3}){3}(/(0|[1-9][0-9]?))?", value):
        return False
    try:
        return ipaddress.ip_network(value, strict=not bits).version == 4
    except ValueError:
        return False


def _lan_rule(rule):
    w = str(rule).split()
    if not w or not _ipv4(w[0], bits=True):
        return False
    if len(w) == 2:
        return w[1] in ("all", "drop")
    if len(w) != 4 or w[1] != "to" or not _ipv4(w[2], bits=True):
        return False
    for part in w[3].split(","):
        if part != "any" and not (re.fullmatch(r"(tcp|udp):[1-9][0-9]{0,4}", part) and int(part.split(":")[1]) <= 65535):    # iptables reads 022 as octal
            return False
    return True


def _vpn_targets(entries, share=False):
    """What goes into groups.rules or a link's share. A name can be unknown (a machine that left);
    a bad address or port would keep the whole file from loading."""
    if entries is None or entries == "":         # written empty
        return True
    if not isinstance(entries, list):
        return False
    for value in entries:
        if not isinstance(value, str):
            return False
        host, colon, port = value.partition(":")
        if colon and (not re.fullmatch("[1-9][0-9]{0,4}", port) or int(port) > 65535):    # iptables reads 022 as octal
            return False
        if (share or not colon) and _ipv4(host):
            continue
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*", host) or (host.count(".") == 3 and re.fullmatch("[0-9.]+", host)):
            return False
    return True


def _vpn_names(records, domain):
    """One lookup for reach and share. A machine wins over a page, even by its short name or with a port."""
    machines, pages = {}, {}
    seen = {ip for ip, name, *kind in records if kind == ["machine"]}
    for ip, name, *kind in records:
        if not _ipv4(ip):
            continue
        # With just address and name the machine comes first at its address. A record that names its kind can come anywhere.
        machine = kind[0] == "machine" if kind else ip not in seen
        if machine:
            seen.add(ip)
        names = machines if machine else pages
        names[name] = names[name.split(".")[0]] = ip

    def lookup(host, port):
        full = host if not domain or host.endswith("." + domain) else host + "." + domain
        ip = machines.get(full) or machines.get(host)
        if ip:
            return ip, True
        ip = pages.get(full) or pages.get(host)
        # A page with a name of its own (control.home) can also be given as control.papaya. A port needs a real record.
        if not ip and not port and "." in (full[:-(len(domain) + 1)] if domain else full):
            ip = machines.get(full.partition(".")[2])
        return ip, False

    return lookup


def _bad_block(groups, records, domain, hostname, server_ip):
    """A block that the VPN server cannot keep. A name that is unknown here is none: the machine was removed, or is not set up yet."""
    lookup = _vpn_names(records, domain)
    for group in (groups or {}).values():
        for target in (group or {}).get("block") or []:
            host, _, port = str(target).partition(":")
            if port == "53" and (host in (hostname, hostname.split(".")[0], server_ip) or lookup(host, port)[0] == server_ip):
                return "Remove %s from block because the VPN server always provides DNS." % target
    return ""


def _vpn_sums(rules):
    """Checksum each source's rules in order, including grants before the group blocks."""
    sums = {}
    for line in rules.splitlines():
        if line.startswith("-A "):
            side, address = line.split()[2:4]
            sums.setdefault(address if side == "-s" else "answers", hashlib.sha256()).update((line + "\n").encode())
    return {net: value.hexdigest() for net, value in sums.items()}


def _lans_beside(lans, own):
    """The controllers' networks without this machine's own, `own` (empty: it has the VPN, and all of them count)."""
    return [x for lan in lans for x in (link_ranges(lan, {}, exclude=own) if own and _ipv4(lan) else [lan])]


def _vpn_group(group):
    # (reach: written empty is nothing, as in groups.rules; a switch written empty is off)
    return (isinstance(group, dict) and _ipv4(group.get("subnet")) and _vpn_targets(group.get("reach")) and _vpn_targets(group.get("block"))
            and all(group.get(k) is None or isinstance(group.get(k), bool) for k in ("admin", "internet", "peers")))


SWITCHES = (("peers", True), ("internet", True), ("admin", False))      # of a VPN group, and what each is when it is not written


def vpn_merged(groups, names):
    """The rules of one device in the groups `names`: what they give added up, what they block added up (a block always wins:
    _vpn_blocked, groups.rules). `exit`: of the first of them that names one. `apart`: what a group has only with everything
    ("all") AND switches, where none of these alone has them: this master's containers; what is outside the VPN and neither the
    Internet nor a linked network (the LAN behind this master)."""
    of = [groups[n] or {} for n in names]
    out = {"of": list(names), "reach": [], "block": []}
    for g in of:
        out["reach"] += [e for e in g.get("reach", ["all"]) or [] if e not in out["reach"]]
        out["block"] += [e for e in g.get("block") or [] if e not in out["block"]]
    for switch, given in SWITCHES:
        out[switch] = any(bool(g.get(switch, given)) for g in of)
    if out["peers"] and any(not g.get("peers", True) for g in of):
        # A node must be reachable AND pingable in the same group.
        out["ping"] = [r for g in of if g.get("peers", True) for r in g.get("reach", ["all"]) or []]
    out["exit"] = next((g["exit"] for g in of if g.get("exit")), "")
    whole = [g for g in of if "all" in (g.get("reach", ["all"]) or []) and g.get("internet", True)]
    out["apart"] = ([] if any(g.get("admin") for g in whole) else ["containers"]) + ([] if whole else ["outside"])
    return out


def _vpn_device_error(members, addresses, groups):
    """(One without an address is no error: kiwi-server leaves out who has the access of the address's range anyway, and stops by itself
    when it cannot read one.)"""
    seen = set()
    for name in members or {}:
        if "device." + name in (groups or {}):
            return "The group name device.%s is already used by member_of." % name
        address = (addresses or {}).get(name)
        if address and address in seen:
            return "Give %s its own IPv4 address in device_ips." % name
        seen.add(address)
    return ""


def vpn_devices(groups, member_of=None, addresses=None, links=None, closed="", isolated="", allow=None):
    """The VPN's groups with an entry for each device whose groups are named (`member_of`, at its address in `addresses`), before
    the ranges: the first entry that has an address decides everything about it. `closed`: the range of the devices in no
    group; they reach nothing. A linked network that is the exit of some groups only (`links`) is it for the devices in
    them too, and not for one whose exit another of its groups names first (`leaves`)."""
    groups = {n: g or {} for n, g in (groups or {}).items()}
    if isolated:
        groups["isolated"] = dict(subnet=isolated, reach=["nodes"] + (allow or []), peers=False)
    error = _vpn_device_error(member_of, addresses, groups)
    if error:
        raise KiwiError(error)
    out = {"device." + name: dict(vpn_merged(groups, member_of[name] or []), subnet=addresses[name] + "/32")
           for name in sorted(member_of or {}) if (addresses or {}).get(name)}
    ranges = dict(groups)
    if closed:
        ranges["-none-"] = {"subnet": closed, "reach": [], "peers": False, "internet": False}
    for link in (links or {}).values():
        by_it = link.get("exit") if isinstance(link, dict) else None
        if not isinstance(by_it, list):
            continue
        first = {n: next((g for g in d["of"] if g in by_it or groups[g].get("exit")), "") for n, d in out.items()}
        for n, d in out.items():
            if first[n] in by_it:       # (the link decides: a master that a later group names does not)
                d["exit"] = groups[first[n]].get("exit") or ""
        for name in by_it:
            own = [_network(groups[name]["subnet"])]
            for n, d in out.items():
                here = _network(d["subnet"])
                if first[n] not in by_it:
                    own = [x for p in own for x in (p.address_exclude(here) if here.subnet_of(p) else [p])]
                elif first[n] == name:
                    own.append(here)
            if own != [_network(groups[name]["subnet"])]:
                ranges[name] = dict(ranges[name], leaves=[str(x) for x in ipaddress.collapse_addresses(own)])
    return dict(out, **ranges)


def _vpn_blocked(groups):
    """The groups with what each blocks taken out of what it gives, for groups.rules and start.sh. Machines, addresses and
    ports keep their own refusals there; here go the switches, and everything at once (block: [all])."""
    out = {}
    for name, g in (groups or {}).items():
        block = [str(e) for e in g.get("block") or []]
        if block:
            g = dict(g, block=block)
            if "all" in block:
                g["reach"] = []
            for switch, _given in SWITCHES:
                if switch in block or ("all" in block and switch != "internet"):
                    g[switch] = False
        out[name] = g
    return out


def _vpn_known(groups, plain=""):
    """The groups start.sh itself knows. It is no live file: another text starts the VPN server anew. So a device with an entry of
    its own (`of`: the groups it is in) is there only where start.sh treats it otherwise than its range: as an admin while the
    VPN is closed and at the boot addresses, or as a device outside every group."""
    def unrestricted(g):
        return g.get("admin") and "all" in (g.get("reach", ["all"]) or []) and g.get("peers", True) and not g.get("block")
    ranges = {n: g for n, g in groups.items() if "of" not in g}
    out = {}
    for name, g in groups.items():
        if "of" in g:
            here = _network(g["subnet"])
            homes = [r for r in ranges.values() if here.subnet_of(_network(r["subnet"]))]
            if len(homes) == 1 and unrestricted(homes[0]) and unrestricted(g):
                continue
            if homes and not g.get("admin") and not any(r.get("admin") for r in homes) and not (plain and here.subnet_of(_network(plain))):
                continue
        out[name] = g
    return out


def _bad_brackets(links):
    # start.sh gives bracketed endpoints straight to WireGuard, without a name lookup in the background.
    for name, link in links.items():
        endpoint = str(link.get("endpoint", "")) if isinstance(link, dict) else ""
        if "[" in endpoint or "]" in endpoint:
            m = re.fullmatch(r"\[([^]]+)\](?::[A-Za-z0-9._-]+)?", endpoint)
            if not m or not _address(m[1], 6):
                return name
    return ""


def _vpn_links(links, own):
    meshes, aliases, keys = set(), {}, set()
    if not links:
        return True
    if not _ipv4(own, bits=True):
        return False
    local = ipaddress.ip_network(own, strict=False)
    for p in links.values():
        if not isinstance(p, dict) or not _ipv4(p.get("mesh"), bits=True) or not _vpn_targets(p.get("share"), share=True):
            return False
        leave = p.get("exit")          # (written empty: off, as a group's switches)
        if leave is not None and not isinstance(leave, bool) and not (isinstance(leave, list) and all(isinstance(g, str) for g in leave)):
            return False
        if p.get("internet") is not None and not isinstance(p["internet"], bool):
            return False
        mesh = ipaddress.ip_network(p["mesh"], strict=False)
        # wg-fed gives a range to one peer only: a second at the same real range takes it from the first (one inside
        # another's is the longer prefix's, and is fine)
        if mesh in meshes or p["public_key"] in keys:
            return False
        meshes.add(mesh)
        keys.add(p["public_key"])
        sources, seen = p.get("from"), p.get("seen_as") or {}
        if (sources not in (None, "") and not isinstance(sources, list)) or not isinstance(seen, dict):
            return False
        if any(not _ipv4(x) or not ipaddress.ip_network(x, strict=False).subnet_of(mesh) for x in sources or []):
            return False
        if seen.get("mesh") and (not _ipv4(seen["mesh"], bits=True) or not seen.get("link")):
            return False
        # NETMAP keeps the host bits. Its destination must have room for exactly the same addresses.
        alias = ipaddress.ip_network(seen["mesh"], strict=False) if seen.get("mesh") else None
        if alias and (alias.prefixlen != mesh.prefixlen or any(alias.overlaps(n) for n in aliases)):
            return False
        if not alias and mesh == local:
            return False
        if alias:
            aliases[alias] = mesh
        if any(x and (not _ipv4(x) or "/" in x) for x in (p.get("dns"), p.get("as"), seen.get("link"), seen.get("dns"))):
            return False
    # A packet addressed to a translated range would never reach the machine at that address here or on another link.
    return not any(alias.overlaps(net) for alias, mesh in aliases.items() for net in (meshes - {mesh}) | {local})


def link_ranges(mesh, links, within=None, exclude=None):
    """Which addresses WireGuard gives this partner, optionally within a source range or this VPN's own.
    An address in two ranges belongs to the longer prefix, whichever partner is named first."""
    mesh = ipaddress.ip_network(mesh, strict=False)
    limit = ipaddress.ip_network(within, strict=False) if within else mesh
    parts = [mesh if mesh.subnet_of(limit) else limit] if mesh.overlaps(limit) else []
    others = [_network(link["mesh"]) for link in links.values()]
    cuts = [other for other in others if other != mesh and other.subnet_of(mesh)]
    if exclude:
        cuts.append(_network(exclude))
    for other in cuts:
        parts = [x for p in parts if not p.subnet_of(other) for x in (p.address_exclude(other) if other.subnet_of(p) else [p])]
    return [str(p.network_address) if p.prefixlen == 32 else str(p) for p in sorted(parts)]


def _socks_port(value):
    """Tor takes options after the listener. Only its first word names the port."""
    listener = (str(value).split() or [""])[0]
    port = listener.rpartition(":")[2]
    if not listener:
        return 9050
    if port.lower() == "auto" or listener.startswith("unix:"):
        return 0
    try:
        return int(port) if port.isdecimal() else -1
    except ValueError:
        return -1


def _vpn_socks(config, server_ip, mesh_subnet="10.8.0.0/16", node_type="master", at_home=False, vpn_ip=""):
    """Tor's network, its port on the VPN and whether a page already answers there."""
    tor = config.get("tor") or {}
    client = "vpn-client" in config
    if (node_type != "master" or at_home) and not client and not tor.get("without_vpn"):
        return "none", 0, False
    via = tor.get("network_mode") or ("vpn-client" if node_type != "master" and client else "")
    if not via:
        return via, 0, False
    server = config.get("vpn-server") or {}
    bind = str(tor.get("socks_bind", ""))
    port = _socks_port(bind)
    address = bind.split()[0].rpartition(":")[0] if bind.strip() else (vpn_ip if via == "vpn-server" else "")
    addresses = parallel(server_ip, [mesh_subnet, server.get("phones_subnet")]) if via == "vpn-server" else []
    if via == "vpn-client" and node_type != "master":
        addresses = [vpn_ip]
    if address not in ("", "*", "0.0.0.0", "[::]") and address not in addresses:
        return via, 0, False
    proxy = (config.get("reverse-proxy") or {}).get("network_mode") == via
    dns = config.get("dns") or {}
    page = dns.get("web_port") or (8081 if proxy else 80)
    taken = proxy and port in (80, 443)
    return via, port, taken or (dns.get("network_mode") == via and str(port) == str(page))


def _jinja():
    """The one environment every render uses: its settings never change, so its compiled
    templates can be kept (_COMPILED)."""
    global _ENV
    if jinja2 is None:
        raise KiwiError("python3 jinja2 is required to render modules — "
                        "pip install --user jinja2  (or rpm-ostree install python3-jinja2)")
    if _ENV is not None:
        return _ENV
    env = jinja2.Environment(loader=jinja2.FileSystemLoader(modules_dir()), trim_blocks=True, lstrip_blocks=True, keep_trailing_newline=True)
    # what a VPN client's forwards and a list of masters take: settings that reach iptables and WireGuard (vpn-client, mesh)
    env.tests.update(host=_host, dnat_rule=_dnat_rule, standby_endpoint=_standby_endpoint)
    env.filters["wg_key"] = wg_key
    # kiwi-server can fill a list setting after the settings were read, with just one address.
    env.filters["as_list"] = lambda value: value if isinstance(value, list) else [value] if value else []
    env.filters["parallel"] = parallel
    env.filters["boot_address"] = boot_address
    env.filters["boot_range"] = boot_range
    env.filters["names_address"] = names_address
    # A small image without bash or Python: Linux lists listening sockets with the port in hex and state 0A.
    env.filters["listening"] = lambda port: "grep -qsE '^[[:space:]]*[0-9]+: [[:xdigit:]]+:%04X [^ ]+ 0A ' /proc/net/tcp /proc/net/tcp6" % int(port)
    env.filters["shquote"] = lambda value: shlex.quote(str(value))
    env.filters["shdouble"] = lambda value: re.sub(r'["$`\\]', lambda m: "\\" + m[0], str(value))
    env.filters["link_ranges"] = link_ranges
    env.filters["vpn_names"] = _vpn_names
    env.filters["vpn_sums"] = _vpn_sums
    env.filters["sha256"] = lambda text: hashlib.sha256(text.encode()).hexdigest()
    env.filters["lans_beside"] = _lans_beside
    env.filters["bad_block"] = _bad_block
    env.filters["vpn_device_error"] = _vpn_device_error
    env.filters["vpn_devices"] = vpn_devices
    env.filters["vpn_blocked"] = _vpn_blocked
    env.filters["vpn_known"] = _vpn_known
    env.filters["bad_brackets"] = _bad_brackets
    env.filters["socks_port"] = _socks_port
    env.filters["port_number"] = _port_number
    env.filters["tang_destination"] = _tang_destination
    env.filters["vpn_socks"] = _vpn_socks
    env.filters["network"] = lambda value: str(ipaddress.ip_network(str(value), strict=False))
    # `x is match(pattern)`: for a module's validate: rules on names
    env.tests["match"] = lambda value, pattern: re.match(pattern, str(value)) is not None
    # the whole value and nothing behind it (`match` with a pattern ending in $ lets a line break at the end through)
    env.tests["whole"] = lambda value, pattern: isinstance(value, str) and re.fullmatch(pattern, value) is not None
    # `net is holding(address)`: an address or a range (10.8.0.0/16) that holds this address; anything else is not
    env.tests["holding"] = _holding
    env.tests["inside"] = lambda address, net: _holding(net, address)
    env.tests["vpn_members"] = lambda names, groups: (isinstance(names, list) and all(isinstance(n, str) and n in (groups or {}) for n in names)
                                                      and len(set(names)) == len(names))
    env.tests["overlapping"] = lambda a, b: _ipv4(a) and _ipv4(b) and _network(a).overlaps(_network(b))
    env.tests["outside"] = lambda a, b: _ipv4(a) and _ipv4(b) and not _network(a).subnet_of(_network(b))
    # an address or a range, as nginx's allow and deny take it
    env.tests["network"] = lambda value: isinstance(value, str) and "%" not in value and _network(value) is not None
    env.tests["dns_address"] = lambda value: isinstance(value, str) and "%" not in value and (_address(value, 4) or _address(value, 6))
    env.tests["ipv4_address"] = lambda value: isinstance(value, str) and _address(value, 4)
    # what a VPN server's rules take: settings that reach iptables (vpn-server)
    env.tests.update(ipv4=_ipv4, lan_rule=_lan_rule, vpn_group=_vpn_group, vpn_targets=_vpn_targets, vpn_links=_vpn_links)
    _ENV = env
    return env


def _compiled(env, text):
    t = _COMPILED.get(text)
    if t is None:
        if len(_COMPILED) > 8192:          # a long-running process with ever new texts: start over
            _COMPILED.clear()
        t = _COMPILED[text] = env.from_string(text)
    return t


def _expression(env, text):
    e = _EXPRESSIONS.get(text)
    if e is None:
        if len(_EXPRESSIONS) > 2048:
            _EXPRESSIONS.clear()
        e = _EXPRESSIONS[text] = env.compile_expression(text)
    return e


def mesh_subnets(spec, ordered):
    """The network's VPN subnet and the second master's range for phones with the plain WireGuard app
    (mesh.mesh_b on a node, vpn-server.phones_subnet on that master). That master translates it to the VPN subnet,
    and a phone that came through it has its address at the same place there (docs/design/one-address.md). An allow
    line that names the first names each (kiwi2, 18 Dec 2026: the control page answered 403 to everyone who came
    through the second master)."""
    first = str(spec.mesh_subnet or "").strip()
    out = [first] if first else []
    mesh = spec.module_config.get("mesh") or {}
    if "mesh" in ordered and mesh.get("mesh_b"):
        a, b = str(mesh.get("mesh_a") or first).strip(), str(mesh["mesh_b"]).strip()
        out = [x for x in dict.fromkeys([a or first, b]) if x]
    phones = (spec.module_config.get("vpn-server") or {}).get("phones_subnet")
    if "vpn-server" in ordered and phones and phones not in out:
        out.append(phones)
    return out


def parallel(value, subnets):
    """An address or range of the first VPN subnet, and the same place in each other one (the groups are kept parallel
    on both masters: 10.10.5.0/24 and 10.11.5.0/24). Anything else stays as it is: [value]."""
    v = str(value)
    subs = [s for s in (subnets or []) if s]
    if len(subs) < 2:
        return [v]
    addr, slash, bits = v.partition("/")
    try:
        ip = ipaddress.ip_address(addr)
        first = ipaddress.ip_network(subs[0], strict=False)
    except ValueError:
        return [v]
    if ip not in first:
        return [v]
    out = [v]
    for s in subs[1:]:
        try:
            to = ipaddress.ip_network(s, strict=False)
        except ValueError:
            continue
        moved = str(to.network_address + (int(ip) - int(first.network_address)))
        out.append(moved + (slash + bits if slash else ""))
    return out


def master_ips(spec, ordered):
    """The VPN addresses of the masters this machine reaches, the network's first master first: master_ip, and with
    the mesh app the second master's (mesh.master_b, which kiwi-server fills in). Both lie in the network's one VPN
    subnet (docs/design/one-address.md)."""
    first = str(spec.master_ip or "").strip()
    out = [first] if first else []
    second = str((spec.module_config.get("mesh") or {}).get("master_b") or "").strip()
    if first and "mesh" in ordered and second and second != first:
        out.append(second)
    return out


BOOT_PORTS = 61000      # kiwi-server's bootrelay: a machine's tunnel port on a master is this and its place in the VPN subnet
BOOT_BITS = 20          # the boot range: the last /20 of the VPN subnet (10.8.240.0/20)


def boot_range(subnet):
    """The range of the boot names (kiwi-server's docs/design/one-address.md, NAME-boot): the last /20 of the VPN
    subnet. "" for a subnet that is not one, or smaller than a /19."""
    try:
        net = ipaddress.IPv4Network(str(subnet), strict=False)
    except ValueError:
        return ""
    if net.prefixlen > BOOT_BITS - 1:
        return ""
    return str(list(net.subnets(new_prefix=BOOT_BITS))[-1])


def boot_address(port, subnet):
    """Where a machine's boot system answers while it waits, from the port its tunnel has on a master: the same place
    in the boot range (port 61005 of 10.8.0.0/16: 10.8.240.5). "" for a port outside the range."""
    rng = boot_range(subnet)
    try:
        off = int(port) - BOOT_PORTS
    except (TypeError, ValueError):
        return ""
    if not rng or not 0 < off < 2 ** (32 - BOOT_BITS) - 1:
        return ""
    return str(ipaddress.IPv4Network(rng).network_address + off)


def names_address(subnet):
    """Where every master answers names, the same address on each (kiwi-server's docs/design/one-address.md): 254.53 in the
    VPN subnet's last /20 (10.8.0.0/16: 10.8.254.53), which no machine, device or group has a place in. No boot name
    gets that far, and the linked networks have the /24 after it. "" for a subnet without that range."""
    rng = boot_range(subnet)
    return str(ipaddress.IPv4Network(rng).network_address + 14 * 256 + 53) if rng else ""


def wg_key(secret):
    """A WireGuard private key from a generated secret: SHA-256 of it, base64 (wg clamps the
    bits). kiwi-server computes the public key from the same bytes for the partner."""
    import base64
    return base64.b64encode(hashlib.sha256(str(secret).encode()).digest()).decode()



# the generic setting of a module that publishes ports (Module.settings adds it)
LISTEN_SETTING = {
    "key": "listen", "group": "Advanced", "label": "Listen address",
    "help": "Bind published ports to this address. Empty means all addresses. Proxy and VPN forwarding rules still apply.",
    "default": "", "pattern": r"([0-9]{1,3}\.){3}[0-9]{1,3}",
}
THROUGH_VPN_SETTING = {
    "key": "through_vpn", "group": "Advanced", "type": "bool", "label": "Through the VPN",
    "help": "What this app opens on the Internet leaves through this machine's VPN client. While the VPN is down, it has no Internet.",
    "default": False,
}
# the network's own parts, those on the machine's own network, and those that are always in the VPN client's
NOT_THROUGH_VPN = ("vpn-client", "vpn-server", "reverse-proxy", "dns", "dhcp-relay", "vip", "netboot", "turn", "fail2ban", "tang",
                   "tor", "onion", "btcpay", "downloader", "gateway", "control")

def _each_names(entries):
    """The setting every `each:` names, in a part of module.yaml."""
    if isinstance(entries, dict):
        return [str(entries["each"])] if entries.get("each") else [n for v in entries.values() for n in _each_names(v)]
    return [n for v in entries for n in _each_names(v)] if isinstance(entries, list) else []


class Module:
    def __init__(self, path, source=None):
        self.dir = path
        self.name = os.path.basename(path)
        self.source = source            # the module source it came from (a fleet's module_sources), or None: built in
        meta = util.yaml_load(util.read_text(os.path.join(path, "module.yaml"))) or {}
        m = meta.get("module") or {}
        if m.get("name") and m["name"] != self.name:
            raise KiwiError("modules/%s/module.yaml: name %r does not match the directory" % (self.name, m["name"]))
        self.meta = meta
        self.title = str(m.get("title") or self.name)
        self.description = str(m.get("description") or "")
        self.summary = str(m.get("summary") or "")         # what it does for a person, in a line of a list to pick from
        self.category = str(m.get("category") or "")
        self.version = str(m.get("version") or "")
        types = m.get("node_types")
        if types is None:
            types = ["master"] if m.get("master_only") else ["master", "node"]
        self.node_types = [str(t) for t in types]
        deps = meta.get("dependencies") or {}
        self.requires = [str(d) for d in (deps.get("required") or [])]
        # what it sends out leaves through the VPN client: on a machine with no VPN (vpn: false) that
        # client is never left out silently; it must be a commercial VPN's, listed with the modules
        self.exit = bool(deps.get("exit"))
        # on a node it runs in the VPN client's network: its machine stays on that client, never on the mesh app
        self.in_vpn_client = self.exit or bool(deps.get("in_vpn_client"))
        self.optional = [str(d) for d in (deps.get("optional") or [])]
        self.templates = {str(k): str(v) for k, v in (meta.get("templates") or {}).items()}
        # its sites as people see them on the start and status pages: by the first part of the
        # name (grow for grow.<hostname>), what it is called and what it is for
        self.pages = {}
        for key, page in (meta.get("pages") or {}).items():
            if not isinstance(page, dict) or not re.match(r"^[a-z0-9][a-z0-9-]{0,40}$", str(key)):
                raise KiwiError("modules/%s/module.yaml pages: %r is no site name (the first part of it)" % (self.name, key))
            self.pages[str(key)] = {"label": str(page.get("label") or ""), "about": str(page.get("about") or ""),
                                    "public": str(page.get("public") or "")}
        self.outputs = meta.get("outputs") or {}
        env = meta.get("env") or {}
        self.env_optional = {str(k): v for k, v in (env.get("optional") or {}).items()}
        self.settings = load_settings("modules/%s" % self.name, meta.get("settings"))
        if self.templates.get("compose") and not any(s.key == "listen" for s in self.settings):
            # every module that publishes ports: only at one address of the machine, a VLAN's say
            self.settings += load_settings("modules/%s" % self.name, [LISTEN_SETTING])
        if self.templates.get("compose") and self.name not in NOT_THROUGH_VPN and not any(s.key == "through_vpn" for s in self.settings):
            self.settings += load_settings("modules/%s" % self.name, [THROUGH_VPN_SETTING])
        # its sign-in with the network's accounts (OpenID Connect), when it has one: where it is,
        # where the accounts send people back to, and the settings it takes the client in
        acc = meta.get("accounts")
        self.accounts = None
        if acc is not None:
            if not isinstance(acc, dict) or not acc.get("site") or not acc.get("callbacks"):
                raise KiwiError("modules/%s/module.yaml accounts: site (its address, a template) and callbacks (paths) are needed"
                                % self.name)
            keys = {st.key for st in self.settings}
            missing = [k for k in ("accounts_client", "accounts_issuer", "accounts_secret") if k not in keys]
            if missing:
                raise KiwiError("modules/%s/module.yaml accounts: the settings %s take the client: add them (as git's module has them)"
                                % (self.name, ", ".join(missing)))
            self.accounts = {"site": str(acc["site"]), "callbacks": [str(c) for c in acc["callbacks"]],
                             "pkce": bool(acc.get("pkce")), "group": str(acc.get("group") or ""),
                             "label": str(acc.get("label") or self.title)}
        net = meta.get("network") or {}
        self.needs_vpn_dnat = bool(net.get("needs_vpn_dnat", False))
        self.open_ports = [str(p) for p in (net.get("open_ports") or [])]
        # what the containers bind inside their network namespace (templated):
        # two modules sharing one namespace must not bind the same port
        self.listen_ports = [str(p) for p in (net.get("listen_ports") or [])]
        # derived context values: name -> Jinja expression, available to every
        # template of the module as {{ name }} (and to the renderer's checks)
        self.derived = {str(k): str(v) for k, v in (meta.get("derived") or {}).items()}
        # images its own scripts run (restic, certbot …), templated; empty ones are not used there: pulled with the
        # stack's images at the apply and kept by the prune (the research of 13 Dec 2026: pulled at first use, a
        # night's backup needed a registry, and a tight disk's prune took them again)
        self.helper_images = [str(i) for i in (meta.get("helper_images") or [])]
        fw = meta.get("firewall") or {}
        self.firewall_rules = [str(r) for r in (fw.get("rules") or [])]
        self.firewall_scope = str(fw.get("scope") or "vpn-client")
        # ports the master hands on to this machine when the service is open to the internet:
        # "5222:15222/proxy" = the master's 5222 (TCP) to this machine's 15222, with the PROXY protocol;
        # "25565/tcp", "10666/udp" = that port as it is
        self.expose_ports = [str(p) for p in ((meta.get("expose") or {}).get("ports") or [])]
        st = meta.get("storage") or {}
        self.bind_mounts = list(st.get("bind_mounts") or [])
        self.volumes = [str(v) for v in (st.get("volumes") or [])]
        self.backup = meta.get("backup") or None     # what restic keeps of this module
        # an entry with `each:` stands for every value of a setting: a name that is none made nothing, and said nothing
        kinds = {s.key: s.type for s in self.settings}
        for where, entries in [("outputs", self.outputs), ("storage.bind_mounts", self.bind_mounts), ("backup", self.backup)]:
            for name in _each_names(entries):
                if kinds.get(name) not in ("list", "map", "object"):
                    raise KiwiError("modules/%s/module.yaml %s: each: %s" % (self.name, where, "%s is no list or map setting" % name
                                                                             if name in kinds else "there is no setting %s" % name))
        # how the part is named on the network: {setting, word, url}. `setting` holds its name (a host
        # name, or a URL with `url: true`); `word` is its own word, as in <word>.<machine>.<domain>
        nb = meta.get("named_by") or None
        if nb is not None:
            if not isinstance(nb, dict) or set(nb) - {"setting", "word", "url"} or not nb.get("setting") or not nb.get("word"):
                raise KiwiError("modules/%s: named_by: wants {setting, word} and may have url: true" % self.name)
            if str(nb["setting"]) not in {x.key for x in self.settings}:
                raise KiwiError("modules/%s: named_by: there is no setting %s" % (self.name, nb["setting"]))
            nb = {"setting": str(nb["setting"]), "word": str(nb["word"]), "url": bool(nb.get("url"))}
        self.named_by = nb
        # what a wrong login looks like in this module's log: fail2ban bans who keeps doing it
        # (templated: name, container, file — else the container's output —, match, failregex, maxretry, when)
        self.fail2ban = load_jails("modules/%s" % self.name, meta.get("fail2ban"))
        self.nginx = meta.get("nginx") or None
        # what a person signs in to (schema.Login); a login points at one of the sites by
        # the name its nginx server gives itself with `site:`
        nx = self.nginx if isinstance(self.nginx, dict) else {}
        sites = [str(e["site"]) for e in [nx] + list(nx.get("servers") or []) if isinstance(e, dict) and e.get("site")]
        self.logins = load_logins("modules/%s" % self.name, meta.get("logins"), self.settings, sites, self.derived)
        self.host = meta.get("host_integration") or {}
        self.preflight = load_preflight("modules/%s" % self.name, meta.get("preflight"))
        self.dns = meta.get("dns") or {}
        self.checks = []   # [{"when": <jinja expression>, "error": text}]
        for c in meta.get("validate") or []:
            if not isinstance(c, dict) or not c.get("when") or not c.get("error"):
                raise KiwiError("modules/%s/module.yaml: every validate: entry needs when: and error:" % self.name)
            self.checks.append({"when": str(c["when"]), "error": str(c["error"])})

    def template(self, key):
        name = self.templates.get(key)
        if not name:
            return None
        p = os.path.join(self.dir, name)
        if not os.path.isfile(p):
            raise KiwiError("modules/%s: template %s is missing" % (self.name, name))
        return util.read_text(p)

    def sites(self):
        """Its web sites as a person can open them to more than the VPN: [{key, setting, tor}].
        key: the first part of the name it has by default (git for git.<hostname>); setting: the
        setting that takes another name for it, a public one (git_hostname), when it has one; tor:
        whether it works as a hidden service (its nginx block's `onion: true`). Read from the
        module's own nginx blocks and the derived values they use."""
        blocks = ([self.nginx] + list(self.nginx.get("servers") or [])) if isinstance(self.nginx, dict) else []
        keys_of = {st.key for st in self.settings}
        out = []
        for b in blocks:
            text = str(b.get("server_name") or "")
            for _ in range(3):              # derived values may name others
                for name, expr in self.derived.items():
                    if re.search(r"\b%s\b" % re.escape(name), text) and expr not in text:
                        text += " " + expr
            key = re.findall(r"'(?:https://)?([a-z0-9-]+)\.' ~ hostname", text)
            if not key:
                continue
            named = [w for w in re.findall(r"\b([a-z_][a-z0-9_]*)\b", text) if w in keys_of and re.search(r"(domain|hostname|host)$", w)]
            page = self.pages.get(key[0]) or {}
            if key[0] not in [x["key"] for x in out]:
                out.append({"key": key[0], "setting": page.get("public") or (named[0] if named else ""),
                            "tor": bool(b.get("onion")), "admin": bool(b.get("admin")),
                            # the setting takes https://<name> rather than the name (Vaultwarden's domain)
                            "url": "replace('https://'" in text})
        return out

    def as_dict(self):
        return {"name": self.name, "title": self.title, "summary": self.summary, "description": self.description,
                "category": self.category, "node_types": self.node_types, "requires": self.requires, "in_vpn_client": self.in_vpn_client,
                "optional": self.optional, "settings": [s.as_dict() for s in self.settings],
                "logins": [x.as_dict() for x in self.logins], "source": self.source, "pages": self.pages, "accounts": self.accounts, "sites": self.sites()}


class ModuleSet:
    def __init__(self, path=None, extra=()):
        """The built-in modules, then those of each extra folder: [(source name, folder)], a
        fleet's module sources. A source's module never takes a built-in one's name, nor
        another source's: which of two it would be is never a guess."""
        self.dir = path or modules_dir()
        if not os.path.isdir(self.dir):
            raise KiwiError("modules directory not found: %s" % self.dir)
        self.modules = {}
        for name in sorted(os.listdir(self.dir)):
            d = os.path.join(self.dir, name)
            if os.path.isfile(os.path.join(d, "module.yaml")):
                self.modules[name] = Module(d)
        if not self.modules:
            raise KiwiError("no modules found in %s" % self.dir)
        for label, folder in extra or ():
            if not os.path.isdir(folder):
                raise KiwiError("module source %s: %s is not a folder" % (label, folder))
            found = 0
            for name in sorted(os.listdir(folder)):
                d = os.path.join(folder, name)
                if not os.path.isfile(os.path.join(d, "module.yaml")):
                    continue
                if name in self.modules:
                    other = self.modules[name].source
                    raise KiwiError("module source %s: its module %s has the name of %s" % (
                        label, name, "a module of the source %s" % other if other else "a built-in module"))
                self.modules[name] = Module(d, source=label)
                found += 1
            if not found:
                raise KiwiError("module source %s: no modules in %s (a folder per module, each with its module.yaml)"
                                % (label, folder))
        nets = os.path.join(self.dir, "networks.yml.j2")
        self.networks_template = util.read_text(nets) if os.path.isfile(nets) else None

    def names(self):
        return list(self.modules)

    def get(self, name):
        if name not in self.modules:
            raise KiwiError("unknown module %r (have: %s)" % (name, ", ".join(self.modules)))
        return self.modules[name]

    def on_vpn_client(self, names, node_type, apart=()):
        """The apps for which a node whose list has the mesh app stays on the VPN client: those that run in its network
        (onion, xmpp, tor, downloader, btcpay). With both, one WireGuard key has two ends and the master's peer moves
        between them. Asked for by name beside the mesh app, the client stays too: it is another VPN's then. `apart`: apps
        that go out without it (without_vpn)."""
        names = [str(n) for n in names]
        if node_type == "master" or "mesh" not in names or "vpn-client" in names:
            return []
        return [n for n in self.resolve(names) if self.get(n).in_vpn_client and n not in apart]

    def resolve(self, names, node_type=None, without=()):
        """Dependencies first, requested order otherwise. A required module
        that was not asked for is added; a cycle or an unknown name is an error.
        `without`: requirements that are not added (vpn-client on a machine with no VPN)."""
        order, seen, visiting = [], set(), set()
        asked = [str(x) for x in names]
        # The mesh app is the machine's VPN on each master in use (docs/design/two-masters.md): an app that wants the
        # VPN (requires vpn-client) has it through mesh, and only an app that sends its traffic out through the VPN
        # client (exit: downloader, btcpay) still brings gluetun. With both, gluetun ran beside kiwi-mesh-a with the
        # same WireGuard key and the master's peer flapped between them (kiwi2's nashi, 18 Dec 2026).
        mesh = "mesh" in asked

        def visit(n, chain):
            if chain and n in without and n not in seen and n not in [str(x) for x in names]:
                parent = self.get(chain[-1])
                if parent.exit:
                    raise KiwiError("%s sends its traffic out through %s, and this machine has no VPN (vpn: false): add "
                                    "%s with a commercial VPN (vpn_provider) to its modules, or leave %s out"
                                    % (parent.name, n, n, parent.name))
                return
            if n in seen or (chain and n in without):
                return
            if n in visiting:
                raise KiwiError("module dependency cycle: %s -> %s" % (" -> ".join(chain), n))
            m = self.get(n)
            visiting.add(n)
            for d in m.requires:
                if mesh and d == "vpn-client" and not m.exit and d not in asked:
                    continue
                visit(d, chain + [n])
            visiting.discard(n)
            seen.add(n)
            order.append(n)
        for n in names:
            visit(str(n), [])
        if node_type:
            for n in order:
                if node_type not in self.get(n).node_types:
                    raise KiwiError("module %s is only for %s nodes, not %s" % (
                        n, "/".join(self.get(n).node_types), node_type))
        return order


def _port_range(text):
    """'80' -> (80, 80); '27000-27100' -> (27000, 27100)."""
    a, _, b = str(text).partition("-")
    try:
        lo = int(a)
        hi = int(b) if b else lo
    except ValueError:
        raise KiwiError("%r is not a port or a port range (a-b)" % text)
    if lo > hi:
        raise KiwiError("port range %r runs backwards" % text)
    return lo, hi


READY = util.READY      # the compose profile of the services of a part kept ready (StackSpec.ready)
LEASED = util.LEASED    # the compose profile of the services of a part with a standby (StackSpec.leased)


class StackSpec:
    """Everything the renderer needs for one host."""

    def __init__(self, node_type, hostname, modules, docker_dir="/home/user/docker",
                 docker_subnet=None, mtu=None, timezone="UTC", vpn_ip="", pub_iface="",
                 variables=None, module_config=None, files=None, dns_records=None, lan_addresses=None, mesh_only=None,
                 service_user="user", master_ip="", mesh_subnet="10.8.0.0/16", domain="", runtime="podman",
                 ca_cert=None, auto_update="registry", wg_mtu=None, bridge_mtu=None, without=(), at_home=False,
                 ready=(), moving=(), leased=(), name_servers=(), secrets=None, warnings=None, linked=()):
        if node_type not in ("master", "node"):
            raise KiwiError("node_type must be master or node")
        self.node_type = node_type
        self.hostname = hostname
        self.modules = list(modules)
        self.warnings = warnings if warnings is not None else []
        self.without = tuple(without or ())     # requirements left out: ("vpn-client",) on a machine with no VPN
        # parts kept ready for another machine (a standby): their containers made and their images
        # here, not started; no site, backup, port or unit of theirs. A switch starts them (READY)
        self.ready = tuple(m for m in (ready or ()) if m not in self.modules)
        # names of parts that may move to another machine (a part kept ready there): the dns part
        # serves them from a file of their own, which a switch rewrites in a moment (moving.hosts)
        self.moving = sorted(set(moving or ()))
        # this machine's own parts that have a standby: they run only while it holds a permission for
        # them (kiwi-server's kiwi-lease), so nothing starts them but that: not an apply, not a boot
        self.leased = tuple(m for m in (leased or ()) if m in self.modules)
        self.at_home = bool(at_home)            # a master at home: its own connection is the home line
        self.docker_dir = docker_dir.rstrip("/")
        self.docker_subnet = docker_subnet or DEFAULT_SUBNET[node_type]
        # two MTUs, not one: the tunnels' (gluetun, wg0 and the devices)
        # and the bridge's, which carries the tunnels' encrypted packets —
        # padded to a multiple of 16, then 60 bytes bigger over IPv4, 80 over IPv6.
        # One value for both split every full-size tunnel packet in two on the
        # bridge. `mtu` is the old single setting, taken as the tunnels' MTU.
        self.wg_mtu = int(wg_mtu or mtu or DEFAULT_WG_MTU)
        self.bridge_mtu = int(bridge_mtu or DEFAULT_BRIDGE_MTU)
        if wg_padded(self.wg_mtu) + WG_OVERHEAD > self.bridge_mtu:
            raise KiwiError("%s: wg_mtu %d does not fit the stack network: WireGuard pads its packets to %d "
                            "(a multiple of %d) when the peer's MTU is bigger, and the bridge (bridge_mtu %d) "
                            "carries them with up to %d bytes of headers on top — wg_mtu at most %d, or a "
                            "bigger bridge_mtu" % (hostname, self.wg_mtu, wg_padded(self.wg_mtu), WG_PADDING,
                                                   self.bridge_mtu, WG_OVERHEAD, wg_mtu_limit(self.bridge_mtu)))
        if self.wg_mtu < 1280:
            raise KiwiError("%s: wg_mtu %d is below 1280, the smallest MTU IPv6 works with" % (hostname, self.wg_mtu))
        self.timezone = timezone
        self.vpn_ip = vpn_ip or ""
        self.pub_iface = pub_iface or ""
        self.variables = dict(variables or {})
        self.module_config = {k: dict(v or {}) for k, v in (module_config or {}).items()}
        for name, keys in (("vpn-server", ("wg_subnet", "phones_subnet", "isolated_subnet", "isolated_allow", "no_group_subnet", "groups", "federation")),
                           ("mesh", ("mesh_a", "mesh_b")), ("gateway", ("lan_groups",))):
            settings = self.module_config.get(name, {})
            for key in keys:
                if key in settings:
                    settings[key] = _vpn_prefixes(settings[key])
        self.files = dict(files or {})        # "module/key" -> bytes (embedded file settings)
        self.vpn_records = name_records(dns_records)
        self.dns_records = [(r[0], r[1]) for r in self.vpn_records]       # DNS itself only needs the address and name
        self.lan_addresses = dict(lan_addresses or {})  # mesh address: LAN address, of the nodes on this one's LAN
        # names that keep their mesh address on a LAN too: the service answers there only (Jabber's
        # ports on a node are at its VPN address, not at its address at home)
        self.mesh_only = set(mesh_only or [])
        self.service_user = service_user
        self.master_ip = master_ip or ""        # the master's mesh address: the nodes' DNS upstream
        self.mesh_subnet = _prefix(mesh_subnet) or "10.8.0.0/16"
        self.domain = domain or ""              # the fleet's domain: forwarded to the master, never upstream
        if runtime not in ("podman", "docker"):
            raise KiwiError("runtime must be podman or docker, not %r" % runtime)
        self.runtime = runtime
        # the fleet CA (PEM) for containers that call back into the fleet over TLS
        self.ca_cert = ca_cert.decode() if isinstance(ca_cert, bytes) else (ca_cert or "")
        self.auto_update = auto_update or "registry"
        # the DNS servers this machine asks for the network's names besides its own Pi-hole: its site's gateway, the
        # masters it reaches (kiwi-server's docs/design/names.md, set once its agent holds the network's zone). Its
        # containers ask them too, instead of the names a copy of /etc/hosts gave them. Empty: as before
        self.name_servers = [str(x) for x in (name_servers or ()) if str(x).strip()]
        self.secrets = secrets      # the host's: what a generated secret was before the seeds since (held)
        # the linked networks, for what asks another network's service from here (Nextcloud's shares between two clouds):
        # {name, mesh: the VPN subnet it is reached at, cas: its CA certificates that sign its own names only}
        self.linked = [dict(x) for x in linked or ()]

    def held(self, module, key, value):
        """A secret that an app keeps in its own data, for backup.sh: ["SUM:VALUE"], the one in force first, then the ones it was
        before a rotation, the newest first (kiwi-server knows them; a render without it has none). VALUE in base64. The sum goes
        into the app's backups in the value's place: it says which of them the data has, and nobody signs in with it. Its key
        derives from the network's seed and stays the same through a rotation, so a typed password cannot be guessed from it. No
        seed, no sums: then nothing rotates either, and backup.sh leaves the app's secrets alone."""
        keep = self.secrets
        if keep is None or not keep.has_seed():
            return []
        salt = keep.derive_secret("box", "salt")
        older = keep.older_secrets(self.hostname, module, key) if hasattr(keep, "older_secrets") else []
        return ["%s:%s" % (hmac.new(salt.encode(), ("%s:%s:%s" % (module, key, v)).encode(), hashlib.sha256).hexdigest()[:32],
                           base64.b64encode(v.encode()).decode()) for v in dict.fromkeys([str(value), *older])]


class Bundle:
    def __init__(self):
        self.files = {}        # relpath under docker_dir -> (bytes|str, mode)
        self.dirs = []         # relpaths under docker_dir, or absolute paths
        self.ports = []        # "80/tcp"
        self.units = {}        # unit name -> text (host systemd units)
        self.sysctl = {}       # key -> value
        self.kernel_modules = []
        self.container_ips = {}
        self.services = []     # container names, for the summary
        self.service_modules = {}   # container name -> the module it is of ("km-pihole" -> "dns")
        self.urls = []         # what the operator can open afterwards
        self.preflight = []    # "container|command": asked on the machine before the stack is written
        self.live = set()      # relpaths a running part reads again by itself: their change restarts nothing
        self.compose = None
        self.vpn_dependents = []   # containers inside the VPN client's network namespace
        self.mesh_via = ""         # the container the host routes the mesh through
        self.mesh_subnet = ""
        self.hosts = []            # (ip, name): the fleet's names for /etc/hosts
        self.runtime = "podman"
        self.quadlets = {}         # podman: file name -> unit text (.container, .network, the target)
        self.images = []           # every image the stack pulls
        self.module_services = {}  # module -> its containers
        self.ready = []            # the parts kept ready for another machine (StackSpec.ready)
        self.leased_parts = {}     # {part: [its services]} of the parts that run only with a permission (StackSpec.leased)
        self.ready_services = []   # their containers: made, not started
        self.module_files = {}     # module -> the files it renders
        self.module_units = {}     # module -> its host units

    def add_file(self, rel, content, mode=0o644, module=""):
        rel = rel.strip("/")
        if rel in self.files:
            raise KiwiError("two modules want to write %s" % rel)
        self.files[rel] = (content, mode)
        if module:
            self.module_files.setdefault(module, []).append(rel)

    def add_dir(self, path):
        if path and path not in self.dirs:
            self.dirs.append(path)


def _subnet(cidr, what="docker_subnet"):
    try:
        net = ipaddress.IPv4Network(cidr, strict=False)
    except ValueError:
        raise KiwiError("%s: %r is not an IPv4 network like 172.128.0.0/24" % (what, cidr))
    if net.prefixlen > 29:
        raise KiwiError("%s: %s is too small for a stack (at most /29)" % (what, net))
    return net


def _subnet_parts(cidr):
    net = _subnet(cidr)
    base = str(net.network_address).rsplit(".", 1)[0]   # ${DOCKER_SUBNET2}, the v1 convention
    return str(net), str(net.network_address + 1), base


def _dynamic_range(net):
    """Where containers without a fixed address get theirs: the third quarter
    of the stack network (172.128.0.128/26 of a /24). The fixed addresses live
    below it (.2 to .10, then .100 upwards) and above it (.250, .251); without
    this range netavark hands the first free addresses — .2, .3, .4 … — to
    whichever container starts first, and the fixed ones then fail with
    "already allocated" (found on the first gateway+cloud node)."""
    return list(net.subnets(prefixlen_diff=2))[2]


def _compose_safe(v):
    """docker compose interpolates $VAR in the compose file; a password with a
    dollar sign must reach the container intact, so $ becomes $$ for the
    compose template only."""
    if isinstance(v, str):
        return v.replace("$", "$$")
    if isinstance(v, dict):
        return {k: _compose_safe(x) for k, x in v.items()}
    if isinstance(v, list):
        return [_compose_safe(x) for x in v]
    if isinstance(v, tuple):
        return tuple(_compose_safe(x) for x in v)
    return v


def _lower_keys(d):
    return {str(k).lower(): v for k, v in d.items()}


class Renderer:
    def __init__(self, modset=None):
        self.ms = modset or ModuleSet()
        self.env = _jinja()

    # ---- context ----------------------------------------------------------------
    def container_ips(self, spec, ordered):
        """One fixed address per module: the v1 plan's offset from the network
        address, or the host's container_ip override — checked to be inside
        the subnet, not the gateway, and unique."""
        net = _subnet(spec.docker_subnet)
        dyn = _dynamic_range(net)
        ips, taken = {}, {net.network_address, net.network_address + 1, net.broadcast_address}
        for i, name in enumerate(ordered):
            cfg = spec.module_config.get(name) or {}
            if cfg.get("container_ip"):
                try:
                    ip = ipaddress.IPv4Address(str(cfg["container_ip"]))
                except ValueError:
                    raise KiwiError("%s.container_ip: %r is not an IPv4 address" % (name, cfg["container_ip"]))
                if ip not in net:
                    raise KiwiError("%s.container_ip: %s is outside the stack network %s" % (name, ip, net))
                if ip in taken:
                    raise KiwiError("%s.container_ip: %s is the gateway or already used by another module" % (name, ip))
                if ip in dyn:
                    raise KiwiError("%s.container_ip: %s lies in %s, the range containers without a fixed "
                                    "address draw from — pick one outside it" % (name, ip, dyn))
            else:
                off = IP_PLAN.get(name, 100 + i)
                ip = net.network_address + off
                if ip not in net or ip in taken or ip in dyn:
                    raise KiwiError("docker_subnet %s has no room for %s's address (.%d) — "
                                    "use a /24 or set %s.container_ip" % (net, name, off, name))
            taken.add(ip)
            ips[name] = str(ip)
        return ips

    @staticmethod
    def proxy_on_host(spec, ordered, base):
        """Where the machine itself reaches its own reverse proxy (the research of 13 Dec 2026: a master's names led
        to 127.0.0.1, where nothing answers): the container whose network it shares (a proxy publishes no ports of its own
        there), else its own listen address or 127.0.0.1. On Docker always straight to the container. A connection through
        the published port can look like an IPv6 visitor."""
        if "reverse-proxy" not in ordered:
            return "127.0.0.1"
        cfg = spec.module_config.get("reverse-proxy") or {}
        if spec.runtime == "docker" or cfg.get("network_mode"):
            return base.get("proxy_netns_ip") or "127.0.0.1"
        listen = str(cfg.get("listen") or "").strip()
        if listen and listen != "0.0.0.0":
            return listen
        return "127.0.0.1"

    @staticmethod
    def _netns_ip(spec, ips, module):
        if module not in ips:
            return ""
        mode = str((spec.module_config.get(module) or {}).get("network_mode") or "")
        return ips.get(mode, "") if mode else ips[module]

    def base_context(self, spec, ordered):
        subnet, gateway, base = _subnet_parts(spec.docker_subnet)
        ip_range = str(_dynamic_range(_subnet(spec.docker_subnet)))
        ips = self.container_ips(spec, ordered)
        ctx = {
            "node_name": spec.hostname, "hostname": spec.hostname, "node_type": spec.node_type,
            "container_prefix": PREFIX[spec.node_type], "network_name": NETWORK_NAME[spec.node_type],
            "docker_subnet": subnet, "docker_gateway": gateway, "docker_subnet_base": base, "docker_ip_range": ip_range,
            "docker_dir": spec.docker_dir, "bridge_mtu": str(spec.bridge_mtu), "wg_mtu": str(spec.wg_mtu),
            "timezone": spec.timezone,
            "vpn_ip": spec.vpn_ip, "pub_iface": spec.pub_iface, "service_user": spec.service_user, "at_home": spec.at_home,
            "container_ips": ips, "modules": list(ordered),
            "has_nextcloud": "cloud" in ordered,
            "proxy_ip": ips.get("reverse-proxy", ""),
            # where the proxy answers: its own address, or that of the container whose
            # namespace it shares (the master's WireGuard server)
            "proxy_netns_ip": self._netns_ip(spec, ips, "reverse-proxy"),
            "vpn_client_ip": ips.get("vpn-client", ""),
            "dns_ip": ips.get("dns", ""),
            # where Pi-hole answers on the stack network: its own address, or the
            # address of the container whose namespace it shares (the master)
            "dns_container_ip": self._netns_ip(spec, ips, "dns"),
            "ca_cert_dir": (spec.docker_dir + "/kiwi/ca") if spec.ca_cert else "",
            "linked_subnets": [str(_network(_prefix(x["mesh"])) or x["mesh"]) for x in spec.linked if x.get("mesh")],
            # the linked networks that have this network's own domain, as they are called here, and what they call this one
            "linked_domains": sorted({str(x["domain"]).lower() for x in spec.linked if x.get("domain")}),
            "outside_domain": str((((spec.module_config.get("reverse-proxy") or {}).get("federation") or {}).get("alias") or {}).get("as") or "").lower(),
            "module_config": {m: dict(v) for m, v in spec.module_config.items()},
            "mesh_ips": sorted({ip for ip, _n in spec.dns_records}),
            "dns_records": list(spec.dns_records),
            "vpn_records": spec.vpn_records,
            "lan_addresses": dict(spec.lan_addresses), "mesh_only": sorted(spec.mesh_only),
            "moving_names": list(spec.moving),
            "master_ip": spec.master_ip, "mesh_subnet": spec.mesh_subnet, "domain": spec.domain,
            # every master's address this machine reaches, the first master's first: the DNS part asks them in order
            "master_ips": master_ips(spec, ordered),
            "mesh_subnets": mesh_subnets(spec, ordered),
            "runtime": spec.runtime,
            # the mesh is behind the WireGuard server on a master, behind the VPN client on a node;
            # a machine off the mesh (vpn: false) has none, even with a commercial VPN as its exit
            "mesh_via": "" if "vpn-client" in spec.without or "mesh" in ordered else
                        ips.get("vpn-server" if spec.node_type == "master" else "vpn-client", ""),
        }
        for n in ordered:
            ctx["has_" + n.replace("-", "_")] = True
        # A part kept ready has settings and a container, but no listener here.
        running = {n: spec.module_config.get(n, {}) for n in ordered if n not in spec.ready}
        ctx["running"] = running
        ctx["tor_via"], ctx["socks"], ctx["tor_taken"] = _vpn_socks(running, running.get("vpn-server", {}).get("server_ip", "10.8.0.1"),
                                                                   spec.mesh_subnet, spec.node_type, spec.at_home, spec.vpn_ip)
        ctx.update(_lower_keys(spec.variables))
        # which masters hand public connections on to this node (also for Jabber and fail2ban)
        ctx["via"] = (spec.module_config.get("reverse-proxy") or {}).get("via") or []
        return ctx

    def module_context(self, spec, ordered, base, name):
        mod = self.ms.get(name)
        ctx = dict(base)
        ctx["module"] = name
        ctx["container_ip"] = base["container_ips"].get(name, "")
        for k, v in mod.env_optional.items():
            ctx.setdefault(k.lower(), v)
        for s in mod.settings:
            ctx.setdefault(s.key, s.default)
        ctx.update(_lower_keys(spec.module_config.get(name) or {}))
        for key in PUBLIC_PORTS.get(name, ()):
            ctx[key] = _plain_ports(ctx.get(key), keys=name != "tang")
        if name == "tang":
            # Only a fleet supplies the empty machine list for a stopped ring.
            ctx["stopped_profile"] = READY if spec.secrets is None or isinstance(spec.secrets, Secrets) else ""
        if name == "vpn-client":
            # The client keeps the same mount when the tunnel moves. Any one of its masters may need a lookup.
            for entry in ctx.get("standby_endpoints") or []:
                address = str(entry).rsplit(":", 2)[0]
                if _host(address) and not _address(address, 4):
                    ctx["endpoint_named"] = True
            if spec.node_type == "master":
                # The master's proxy shares vpn-server's wg0 and answers at the mesh address itself. This tunnel is the exit.
                ctx["enable_vpn_dnat"] = False
        for key, data in spec.files.items():
            m, _, k = key.partition("/")
            if m == name:
                ctx[k + "_present"] = True
                ctx[k + "_nonempty"] = bool(data)    # wg-quick needs more than an empty file
        for k, expr in mod.derived.items():
            ctx[k] = self.render_text(expr, ctx, "modules/%s/module.yaml derived.%s" % (name, k)).strip()
        return ctx

    def render_text(self, text, ctx, what):
        try:
            return _compiled(self.env, text).render(**ctx)
        except jinja2.TemplateError as e:
            raise KiwiError("%s: template error: %s" % (what, e))

    def expand(self, s, ctx, what):
        """${VAR} placeholders from module.yaml (the v2 convention) resolve
        against the lowercased context; then the string is Jinja-rendered so
        {{ container_prefix }} works too. Unknown ${VAR} is an error."""
        def repl(m):
            k = m.group(1).lower()
            if k == "dockerdir":
                return ctx["docker_dir"]
            if k == "docker_subnet2":
                return ctx["docker_subnet_base"]
            if k == "lan_iface":
                k = "pub_iface"
            if k not in ctx or ctx[k] in (None, ""):
                if k == "vpn_ip":
                    raise KiwiError("%s: ${VPN_IP} is not set — the stack setting vpn_ip "
                                    "(this host's mesh address) is required here" % what)
                raise KiwiError("%s: ${%s} is not set" % (what, m.group(1)))
            return str(ctx[k])
        return self.render_text(_VAR.sub(repl, str(s)), ctx, what)

    # ---- compose ------------------------------------------------------------------
    def values_of(self, items, ctx, where):
        """A list of a `backup:` block, expanded."""
        out = []
        for item in items or []:
            if isinstance(item, dict):      # { each: a list or map setting }
                v = ctx.get(str(item.get("each"))) or []
                out += [str(x) for x in (v.values() if isinstance(v, dict) else v)]
            else:
                x = self.expand(str(item), ctx, where).strip()
                if x:                       # a template may come out empty: not set here
                    out.append(x)
        return out

    def backup_sources(self, spec, ordered, base, bundle):
        """The modules' `backup:` blocks, for the backup module's script: what restic mounts,
        as host-path:/source/host-path and volume:/volume/name."""
        values = self.values_of

        def mounts(block, ctx, where):
            # restic lists a folder without extra slashes. had() looks for that name followed by one slash.
            paths = [re.sub("/+", "/", p).rstrip("/") or "/" for p in values(block.get("paths"), ctx, where)]
            return (["%s:/source%s" % (p, p) for p in paths]
                    + ["%s:/volume/%s" % (v, v) for v in values(block.get("volumes"), ctx, where)])

        sources = []
        for name in ordered:
            b = self.ms.get(name).backup
            if not b:
                continue
            ctx, where = self.module_context(spec, ordered, base, name), "modules/%s/module.yaml backup" % name
            frozen = b.get("frozen") or {}
            # commands backup.sh runs before a run reads anything, one a line: a database's dump (its
            # function dump), which goes into kiwi/backup/dumps/<module> and is kept with the frozen part
            before = values(b.get("before"), ctx, where)
            if any("\n" in x for x in before):
                raise KiwiError("%s: before: one command a line" % where)
            # commands backup.sh runs after the module came back and its services run again, one a line: Nextcloud's
            # files scan takes in what was uploaded while the copy was made (kiwi-server backlog 210, 18 Dec 2026)
            after = values(b.get("after_restore"), ctx, where)
            # `aside: true`: the backup holds what `before:` exports from the running app and nothing of its own files, and
            # `after_restore:` puts that into it again while it runs (Pi-hole). Nothing of it stops, so it can name nothing else
            aside = b.get("aside", False)
            if aside is not False and (aside is not True or set(b) - {"aside", "before", "after_restore"} or not (before and after)):
                raise KiwiError("%s: aside: true goes with before: and after_restore:, and with nothing else" % where)
            dumps = ["%s/kiwi/backup/dumps/%s" % (ctx["docker_dir"], name)] if before else []
            # the secrets it keeps in its own data (`rotate: {in, run}`): the values it may have and how the one in force is set
            # there. Which one its data has goes into kiwi/backup/holds/<module>, as a sum, and is kept with the frozen part too:
            # a restore knows by it what to change (backup.sh, set_secrets)
            secrets = [{"key": s.key, "values": spec.held(name, s.key, ctx[s.key]),
                        "steps": [(x["name"] or "%s-%s" % (ctx["container_prefix"], x["in"]), x["run"]) for x in s.rotate_steps]}
                       for s in self.ms.get(name).settings if s.rotate == "exec" and ctx.get(s.key) and not b.get("no_restore")]
            secrets = [x for x in secrets if x["values"]]
            dumps += ["%s/kiwi/backup/holds/%s" % (ctx["docker_dir"], name)] if secrets else []
            sources.append({
                "name": name, "aside": aside, "services": [] if aside else bundle.module_services.get(name) or [],
                # a template may name several (one container per game server), a space between them
                "freeze": [c for x in values(frozen.get("containers"), ctx, where) for c in x.split()],
                "frozen": mounts(frozen, ctx, where) + ["%s:/source%s" % (d, d) for d in dumps],
                "bulk": mounts(b, ctx, where),
                # an absolute exclude is a path on the host; restic sees it under /source
                "exclude": [("/source" + e) if e.startswith("/") else e for e in values(b.get("exclude"), ctx, where)],
                "no_restore": str(b.get("no_restore") or ""),
                # a rebuilt machine does not bring it back by itself while one of these files is there: newer than any backup
                "not_over": values(b.get("not_over"), ctx, where),
                "before": before, "secrets": secrets, "after_restore": after,
            })
        return sources

    @staticmethod
    def output_files(mod, ctx):
        """The files a module's templates make: (key, template, its outputs: entry, what it is rendered with). `output` names the
        file being made: one template may make several (two instances of a server). An entry with `each:` makes one per key of
        a map setting or value of a list, {{ item }} in the template and in the file's path (or its unit's name)."""
        for key, fname in mod.templates.items():
            if key in ("compose", "env_example"):
                continue
            out = mod.outputs.get(key) or {}
            if isinstance(out, str):
                out = {"path": out}
            if out.get("when") and not ctx.get(str(out["when"])):
                continue
            if not out.get("each"):
                yield key, fname, out, dict(ctx, output=key)
                continue
            where, named = "modules/%s/module.yaml outputs.%s" % (mod.name, key), "name" if out.get("kind") == "host_unit" else "path"
            if "item" not in str(out.get(named) or ""):
                raise KiwiError("%s: each: its %s needs {{ item }}, or every file would be the same one" % (where, named))
            for item in ctx.get(str(out["each"])) or []:
                if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._@-]*", str(item)):
                    raise KiwiError("%s: %s: %r cannot be part of a file's name" % (where, out["each"], item))
                yield key, fname, out, dict(ctx, output=key, item=item)

    @staticmethod
    def bind_ports(name, listen, doc):
        """A module's published ports at one address of the machine (its `listen`): "8080:80" becomes
        "<listen>:8080:80"; one that names its address already stays. A service on the host's own
        network has no ports of its own to bind: that is said."""
        for svc, body in (doc.get("services") or {}).items():
            body = body or {}
            if body.get("network_mode") == "host":
                raise KiwiError("modules/%s: listen %s: %s runs on the host's own network, its ports cannot be bound "
                                "to one address" % (name, listen, svc))
            out = []
            for p in body.get("ports") or []:
                if isinstance(p, dict):
                    p = dict(p)
                    p.setdefault("host_ip", listen)
                elif str(p).rsplit("/", 1)[0].count(":") == 1:
                    p = "%s:%s" % (listen, p)
                out.append(p)
            if out:
                body["ports"] = out

    def render_compose(self, spec, ordered, base, bundle, ready=()):
        services, volumes, networks = {}, {}, {}
        module_services = {}
        owners = {}         # service -> its module
        for name in ordered:
            mod = self.ms.get(name)
            text = mod.template("compose")
            if text is None:
                continue
            ctx = _compose_safe(self.module_context(spec, ordered, base, name))
            rendered = self.render_text(text, ctx, "modules/%s/%s" % (name, mod.templates["compose"]))
            try:
                doc = util.yaml_load(rendered) or {}
            except yaml.YAMLError as e:
                raise KiwiError("modules/%s: rendered compose is not valid YAML: %s" % (name, e))
            # An app can have a listen setting of its own, like ai's list of networks.
            listen = ctx.get("listen")
            if isinstance(listen, str) and listen.strip():
                self.bind_ports(name, listen.strip(), doc)
            for svc, body in (doc.get("services") or {}).items():
                if svc in services:
                    raise KiwiError("%s: %s and %s are not for one machine: both run %s" % (spec.hostname, owners[svc], name, svc))
                services[svc], owners[svc] = body, name
                if name in ready or READY in ((body or {}).get("profiles") or []):
                    body = services[svc] = dict(body or {}, profiles=[READY])
                    bundle.ready_services.append(svc)
                    module_services.setdefault(name, []).append(svc)
                    continue
                if name in spec.leased:         # started by its permission, not by `up` (kiwi-stack lease)
                    body = services[svc] = dict(body or {}, profiles=[LEASED])
                    # and not by docker at boot: `on-failure` restarts one that fails, and no daemon start
                    # starts it (always and unless-stopped do, before its permission is asked)
                    if str(body.get("restart") or "no") in ("always", "unless-stopped"):
                        body["restart"] = "on-failure"
                    bundle.leased_parts.setdefault(name, []).append(svc)
                bundle.services.append(svc)
                module_services.setdefault(name, []).append(svc)
                bundle.service_modules[str((body or {}).get("container_name") or svc)] = name
            for vol, body in (doc.get("volumes") or {}).items():
                volumes.setdefault(vol, body or {"name": vol})
            for vol in mod.volumes:
                volumes.setdefault(vol, {"name": vol})
            for net, body in (doc.get("networks") or {}).items():
                networks.setdefault(net, body)
        if self.ms.networks_template:
            nets = util.yaml_load(self.render_text(self.ms.networks_template, base, "modules/networks.yml.j2")) or {}
            for net, body in (nets.get("networks") or {}).items():
                networks.setdefault(net, body)
        bundle.module_services = module_services
        on_stub = self.check_ports(services, self.host_ports(spec, ordered, base, services, owners), spec.warnings)
        bundle.no_resolved_stub = any(svc not in bundle.ready_services and self.ms.get(owners[svc]).host.get("disable_resolved_stub")
                                      for svc in on_stub)
        self.check_listen_ports(spec, ordered, base, services, module_services)
        self.add_host_names(spec, base, services)
        base["through_vpn_ips"], base["fixed_ips"] = self.through_vpn(spec, ordered, base, services, module_services)
        self.ask_for_disks(spec, ordered, base, services, module_services)
        # containers inside the VPN client's network namespace must be restarted
        # with it (kiwi-stack vpn-restart), or they keep a namespace that is gone
        vpn = "service:%s-vpn-client" % base["container_prefix"]
        bundle.vpn_dependents = [str((body or {}).get("container_name") or svc)
                                 for svc, body in services.items() if (body or {}).get("network_mode") == vpn
                                 and svc not in bundle.ready_services]      # (a restart would start one kept ready)
        compose = {"services": services}
        if volumes:
            compose["volumes"] = volumes
        if networks:
            compose["networks"] = networks
        header = ("# kiwi-server stack for %s (%s) — modules: %s\n"
                  "# Generated; edit the fleet file and render again instead of this file.\n"
                  % (spec.hostname, spec.node_type, ", ".join(ordered)))
        bundle.compose = compose
        return header + yaml.safe_dump(compose, sort_keys=False, default_flow_style=False, width=1000)

    def secret_values(self, spec, ordered):
        """Every secret-typed setting value of the stack: what must not land in
        a world-readable unit file."""
        out = set()
        for name in ordered:
            cfg = spec.module_config.get(name) or {}
            for s in self.ms.get(name).settings:
                if s.type == "secret" and cfg.get(s.key):
                    out.add(str(cfg[s.key]))
                if s.generate_each and not s.generate_hash_of:
                    out.update(str(v) for v in (cfg.get(s.key) or {}).values() if v)
            if name == "vpn-client":
                env = cfg.get("extra_env") or {}
                out.update(str(env[k]) for k in ("OPENVPN_USER", "OPENVPN_PASSWORD") if env.get(k))
            if name == "games":
                # A password can be given with the server, or directly in the game's environment.
                for server in (cfg.get("servers") or {}).values():
                    if server.get("password"):
                        out.add(str(server["password"]))
                    out.update(str(v) for k, v in (server.get("env") or {}).items() if str(k).lower().endswith(("pass", "password")) and v)
        # Compose doubles dollar signs before the quadlet writer sees them.
        return out | {_compose_safe(v) for v in out if "$" in v}

    def through_vpn(self, spec, ordered, base, services, module_services):
        """The apps with through_vpn: every container of theirs gets a fixed address, and the machine sends what comes from
        those addresses into the VPN client (the vpn-client module's through-vpn.sh). Names, ports and the way in stay as
        they are. Returns the addresses, and NAME=ADDRESS of the other
        containers with a fixed one."""
        prefix, network = base["container_prefix"], base["network_name"]
        net = _subnet(spec.docker_subnet)
        taken = {str(net.network_address + n) for n in (0, 1)} | {str(net.broadcast_address)} | set(base["container_ips"].values())
        on = lambda body: isinstance(body.get("networks"), dict) and network in body["networks"]
        taken |= {str((b["networks"][network] or {}).get("ipv4_address")) for b in services.values() if on(b or {})}
        free = [str(ip) for ip in list(net.subnets(prefixlen_diff=2))[3]] if net.prefixlen < 29 else []    # above the dynamic range

        def address(svc):
            # by its name, so that another app moves no address
            if not any(ip not in taken for ip in free):
                raise KiwiError("docker_subnet %s has no room for a fixed address of %s — use a /24" % (net, svc))
            at = zlib.crc32(svc.encode()) % len(free)
            ip = next(ip for ip in free[at:] + free[:at] if ip not in taken)
            taken.add(ip)
            return ip

        # Only the sign-up page may ask ejabberd to make an account. A second server has the module's own address.
        join = prefix + "-xmpp-join"
        if join in services:
            base["xmpp_join_ip"] = address(join) if prefix + "-xmpp-public" in services else base["container_ips"]["xmpp"]
            services[join]["networks"][network]["ipv4_address"] = base["xmpp_join_ip"]
        out = []
        for name in ordered:
            if not self.module_context(spec, ordered, base, name).get("through_vpn"):
                continue
            if "vpn-client" not in ordered:
                raise KiwiError("%s: %s: through_vpn needs the VPN client (vpn-client) on this machine" % (spec.hostname, name))
            for svc in module_services.get(name, []):
                body = services[svc] or {}
                mode = str(body.get("network_mode") or "")
                if mode in ("none", "service:%s-vpn-client" % prefix) or mode.split(":", 1)[-1] in module_services[name]:
                    continue            # no network, in the VPN client's already, or in that of another container of the app
                if mode or not on(body):
                    raise KiwiError("%s: %s: through_vpn: %s is not on the stack's network, so its traffic cannot be sent "
                                    "through the VPN client" % (spec.hostname, name, svc))
                cfg = body["networks"][network] = dict(body["networks"][network] or {})
                if not cfg.get("ipv4_address"):
                    cfg["ipv4_address"] = address(svc)
                out.append(cfg["ipv4_address"])
                body["x-kiwi-after"] = ["%s-through-vpn.service" % prefix]
                # and not without its rule: podman asks at each start of the container, docker's kiwi-stack before each `compose up`
                ask = "/usr/bin/bash %s/kiwi/through-vpn.sh has %s" % (base["docker_dir"], cfg["ipv4_address"])
                body["x-kiwi-check"] = " && ".join(x for x in (ask, body.get("x-kiwi-check")) if x)
        fixed = {b.get("container_name") or svc: (b["networks"][network] or {}).get("ipv4_address") for svc, b in services.items() if on(b or {})}
        return out, sorted("%s=%s" % x for x in fixed.items() if x[1] and x[1] not in out)

    def ask_for_disks(self, spec, ordered, base, services, module_services):
        """A container whose data lies outside the stack's directory (on a disk of its own, say) starts only while the disk is
        mounted, where /etc/fstab names one: `kiwi-stack mounted`. With nofail the machine starts without the disk, and the app
        would begin anew in the empty folder. The data: what the module's backup holds, and its bind_mounts with
        `required: true`. Docker makes a missing folder by itself; a quadlet's own RequiresMountsFor= does not follow a link
        (/mnt on CoreOS)."""
        inside = spec.docker_dir.rstrip("/") + "/"
        over = lambda a, b: (b.rstrip("/") + "/").startswith(a.rstrip("/") + "/")
        for name in ordered:
            mod, ctx = self.ms.get(name), self.module_context(spec, ordered, base, name)
            where = "modules/%s/module.yaml " % name
            kept = mod.backup or {}
            data = [p for block in (kept, kept.get("frozen") or {}) for p in self.values_of(block.get("paths"), ctx, where + "backup")]
            data += [self.expand(str(bm["host"]), ctx, where + "storage.bind_mounts") for bm in mod.bind_mounts
                     if bm.get("required") and bm.get("host") and not bm.get("each") and (not bm.get("when") or ctx.get(str(bm["when"])))]
            data = [p for p in data if p.startswith("/") and not over(inside, p)]
            for svc in module_services.get(name, []) if data else ():
                body = services[svc] or {}
                binds = {str(v).split(":")[0] for v in body.get("volumes") or [] if str(v).startswith("/")}
                binds = sorted(b for b in binds if any(over(p, b) or over(b, p) for p in data))
                if binds:
                    ask = "/usr/local/bin/kiwi-stack mounted " + " ".join(shlex.quote(b) for b in binds)
                    body["x-kiwi-check"] = " && ".join(x for x in (body.get("x-kiwi-check"), ask) if x)

    def host_ports(self, spec, ordered, base, services, owners):
        """Host network services bind directly. Their ports are absent from Compose ports."""
        for svc, body in services.items():
            name = owners[svc]
            if name not in ("turn", "netboot", "dhcp-relay") or body.get("network_mode") != "host":
                continue
            ctx = self.module_context(spec, ordered, base, name)
            for raw in self.ms.get(name).open_ports:
                entry = self.expand(raw, ctx, "modules/%s/module.yaml network.open_ports" % name)
                if name == "netboot" and entry in ("67/udp", "4011/udp") and body["environment"].get("NETBOOT_DHCP") == "pihole":
                    continue
                yield svc, entry

    def check_listen_ports(self, spec, ordered, base, services, module_services):
        """Containers that share one network namespace (network_mode:
        service:X) share its port space: two modules declaring the same
        listen port there fail on the machine, so they fail here."""
        owner = {}
        for svc, body in services.items():
            mode = str((body or {}).get("network_mode") or "")
            owner[svc] = mode.split(":", 1)[1] if mode.startswith("service:") else svc
        seen = {}
        for name in ordered:
            mod = self.ms.get(name)
            if not mod.listen_ports:
                continue
            ctx = self.module_context(spec, ordered, base, name)
            for svc in module_services.get(name, []):
                ns = owner.get(svc, svc)
                for raw in mod.listen_ports:
                    p = self.expand(raw, ctx, "modules/%s/module.yaml network.listen_ports" % name).strip()
                    if not p:
                        continue
                    port, _, proto = p.partition("/")
                    key = (ns, port, proto or "tcp")
                    names = seen.setdefault(key, [])
                    if name in names:
                        continue
                    for other in names:
                        # Tor can bind another address, and downloaders can change their ports.
                        if {other, name} & {"tor", "downloader"}:
                            msg = "%s and %s may both use %s/%s inside %s." % (other, name, port, proto or "tcp", ns)
                            if msg not in spec.warnings:
                                spec.warnings.append(msg)
                            continue
                        raise KiwiError("%s: %s and %s both listen on %s/%s inside %s's network namespace — "
                                        "give one another port" % (spec.hostname, other, name, port, proto or "tcp", ns))
                    names.append(name)
        # A master's Tang rings each listen in the VPN server's namespace.
        if "tang" in ordered and spec.node_type == "master":
            ctx = self.module_context(spec, ordered, base, "tang")
            ns = base["container_prefix"] + "-vpn-server"
            for ring, port in ctx["rings"].items():
                names = seen.setdefault((ns, str(port).lstrip("0"), "tcp"), [])
                name = "tang.rings." + ring
                for other in names:
                    spec.warnings.append("%s and %s both listen on %s/tcp inside %s." % (other, name, port, ns))
                names.append(name)

    def add_host_names(self, spec, base, services):
        """Inside the containers the host's own service names must reach the
        reverse proxy on the stack network, not the host's loopback (podman
        copies /etc/hosts) and not the mesh address (hairpin through the VPN
        client); and lookups go to this stack's Pi-hole, when there is one,
        with a public resolver behind it — never to the host's resolver, which podman
        replaces with a public one when it is a loopback address."""
        # the proxy's namespace: on a master it lives in the WireGuard server's, and its own
        # address there leads nowhere (sorbet's own names went to 172.64.0.5, found by check)
        own = [(n, base["proxy_netns_ip"]) for ip, n in spec.dns_records if spec.vpn_ip and ip == spec.vpn_ip]
        dns_ip = base.get("dns_container_ip") or ""
        # a machine that asks for the network's names (StackSpec.name_servers): its containers ask the same servers,
        # its own Pi-hole first, a public resolver last; podman's resolver asks them in this order
        asked = list(dict.fromkeys([x for x in [dns_ip] + list(getattr(spec, "name_servers", ()) or ()) if x]))
        servers = asked + ["1.1.1.1"] if getattr(spec, "name_servers", ()) else [dns_ip, "1.1.1.1"] if dns_ip else []
        for svc, body in services.items():
            body = body or {}
            if body.get("network_mode") or "networks" not in body:
                continue    # shares another container's namespace, or host networking
            # not into Pi-hole's: dnsmasq reads the container's /etc/hosts and would answer
            # the node's own names with the proxy's container address to every LAN and mesh
            # client (found on the first gateway node); Pi-hole serves the fleet's records
            if own and base["proxy_netns_ip"] and "extra_hosts" not in body and svc != "%s-pihole" % base["container_prefix"]:
                body["extra_hosts"] = ["%s:%s" % (n, ip) for n, ip in own]
            if servers and "dns" not in body and svc not in ("%s-pihole" % base["container_prefix"],
                                                              "%s-vpn-client" % base["container_prefix"]):
                body["dns"] = list(servers)      # one that answers every name last (Quad9 left some out)

    @staticmethod
    def check_ports(services, host_ports=(), warnings=None):
        """Two services publishing the same host port fail at the second
        `up`, not at render — so it is an error here, naming both. Return
        the services that publish on systemd-resolved's loopback addresses."""
        seen = []   # (proto, lo, hi, bind, service)
        on_stub = set()
        for svc, body in services.items():
            for port in (body or {}).get("ports") or []:
                p = quadlet.publish_port(port)
                if isinstance(port, dict) and not port.get("published"):
                    continue    # the runtime picks a free host port
                proto = p.rsplit("/", 1)[1] if "/" in p else "tcp"
                parts = p.rsplit("/", 1)[0].rsplit(":", 2)
                host_port = parts[-2] if len(parts) >= 2 else parts[0]
                bind = parts[0] if len(parts) == 3 else "0.0.0.0"
                lo, hi = _port_range(host_port)
                if len(parts) >= 2 and proto in ("tcp", "udp") and lo <= 53 <= hi and bind in ("", "0.0.0.0", "127.0.0.53", "127.0.0.54"):
                    on_stub.add(svc)
                for o_proto, o_lo, o_hi, other_bind, other in seen:
                    if o_proto != proto or hi < o_lo or lo > o_hi:
                        continue
                    if bind == other_bind or "0.0.0.0" in (bind, other_bind):
                        raise KiwiError("host port %s/%s is published by both %s and %s — change one "
                                        "(the modules' *_port / *_bind settings)" % (host_port, proto, other, svc))
                seen.append((proto, lo, hi, bind, svc))
        # A host daemon may bind a different address, so an overlap is only a warning.
        for svc, entry in host_ports:
            port, _, proto = entry.partition("/")
            try:
                lo, hi = _port_range(port)
            except KiwiError:
                continue    # a setting outside the port range has its own warning
            for other_proto, start, end, bind, other in seen:
                if warnings is not None and svc != other and proto == other_proto and start <= hi and lo <= end:
                    warnings.append("Host port %s/%s may be used by both %s and %s." % (max(start, lo), proto, other, svc))
            seen.append((proto, lo, hi, "", svc))
        return on_stub

    # ---- nginx aggregation ---------------------------------------------------------
    def nginx_blocks(self, spec, ordered, base):
        servers = []
        for name in ordered:
            mod = self.ms.get(name)
            if not mod.nginx or (isinstance(mod.nginx, dict) and mod.nginx.get("aggregator")):
                continue
            ctx = self.module_context(spec, ordered, base, name)
            what = "modules/%s/module.yaml nginx" % name
            nx = mod.nginx
            if not isinstance(nx, dict):
                raise KiwiError("%s: must be a mapping" % what)
            alias = {}
            if nx.get("upstream"):
                u = nx["upstream"]
                if not isinstance(u, dict) or not u.get("name") or not u.get("server"):
                    raise KiwiError("%s: upstream needs name: and server:" % what)
                uname, userver = self.expand(u["name"], ctx, what), self.expand(u["server"], ctx, what)
                alias[uname] = userver
            entries = list(nx.get("servers") or [])
            if nx.get("server_name"):
                entries.insert(0, {k: v for k, v in nx.items() if k not in ("upstream", "servers")})
            for e in entries:
                if not isinstance(e, dict) or not e.get("server_name") or not e.get("proxy_pass"):
                    raise KiwiError("%s: every server block needs server_name: and proxy_pass:" % what)
                if e.get("when") and not ctx.get(str(e["when"])):
                    continue
                proxy_pass = self.expand(e["proxy_pass"], ctx, what)
                # nginx resolves an upstream block once, at startup, and refuses to start
                # when the name does not exist yet (Nextcloud AIO's containers appear
                # later). The generated config resolves names per request instead, so
                # the upstream's server goes straight into proxy_pass.
                for uname, userver in alias.items():
                    proxy_pass = proxy_pass.replace("://" + uname, "://" + userver)
                hsts = e.get("hsts")
                try:
                    s = {"module": name, "site": str(e.get("site") or ""),     # (for logins)
                         "admin": bool(e.get("admin", False)),                # an admin page: see admin_names
                         "admin_page": bool(e.get("admin_page")),            # Internet access, independent of VPN groups
                         "public_admin": ctx.get("public_admin") is True,
                         # usable as a hidden service (tried through Tor): kiwi-server makes no other one
                         "onion": bool(e.get("onion", False)),
                         "private_errors": bool(e.get("private_errors")),
                         # never on the Internet and never over Tor, whatever the settings say
                         "internal": bool(e.get("internal", False)),
                         # answers at the machine's mesh address only: see mesh_only_names
                         "mesh_only": bool(self.expand(str(e.get("mesh_only") or ""), ctx, what).strip()),
                         "server_name": self.expand(e["server_name"], ctx, what),
                         # its name on the VPN, when it has a public one: that name sends the browser on (301)
                         "alias": self.expand(str(e.get("alias") or ""), ctx, what).strip(), "same_as": "",
                         "proxy_pass": proxy_pass,
                         "websocket": bool(e.get("websocket", False)),
                         "hsts": None if hsts is None else bool(hsts),   # None: the module setting decides
                         "comment": self.expand(e.get("comment") or ("%s (%s)" % (name, e["server_name"])), ctx, what),
                         # a size may come from a setting ("{{ upload_mb }}m")
                         "client_max_body_size": (self.expand(str(e["client_max_body_size"]), ctx, what)
                                                  if e.get("client_max_body_size") else None),
                         "referrer_policy": e.get("referrer_policy"),
                         "proxy_read_timeout": e.get("proxy_read_timeout"),
                         "proxy_ssl": bool(e.get("proxy_ssl", proxy_pass.startswith("https://"))),
                         "extra_directives": [self.expand(x, ctx, what) for x in (e.get("extra_directives") or [])],
                         "extra_locations": [{"path": self.expand(x["path"], ctx, what),
                                              "config": self.expand(x.get("config") or "", ctx, what),
                                              # true: to the site's own proxy_pass; an address: there, with the same headers
                                              "proxy": self.expand(x["proxy"], ctx, what) if isinstance(x.get("proxy"), str) else bool(x.get("proxy")),
                                              # an admin area inside a site: refused to the VPN groups without the admin pages
                                              "admin": bool(x.get("admin"))}
                                             for x in (e.get("extra_locations") or [])
                                             if not x.get("when") or ctx.get(str(x["when"]))],
                         "cors": self.cors_block(e.get("cors"), ctx, what, len(servers))}
                except (KeyError, TypeError, AttributeError) as err:
                    raise KiwiError("%s: malformed server block for %s (%s)" % (what, e.get("server_name"), err))
                servers.append(s)
                # the same page at more names (the control page at control.<domain>, whichever machine it runs on): a
                # block of its own for each, so that the records, the certificate and the access rules know it as a name
                for more in dict.fromkeys(self.expand(str(e.get("also") or ""), ctx, what).split()):
                    if more != s["server_name"]:
                        servers.append(dict(s, server_name=more, alias="",
                                            cors=self.cors_block(e.get("cors"), ctx, what, len(servers))))
                # a service with a public name answers at this one on the VPN as well: the public name leads through the master for
                # everyone, at home too. For apps that take several addresses; one with a single address keeps `alias`.
                # `same_as`: whoever may open the public name may open this one, and it is no service of its own (kiwi-server)
                near = str(e.get("vpn_name") or "")
                if near and not (s["server_name"] + ".").endswith(".%s." % spec.domain):
                    servers.append(dict(s, server_name="%s.%s" % (near, spec.hostname), site=near, alias="", onion=False, same_as=s["server_name"],
                                        comment=s["comment"] + ", on the VPN without the way through the master",
                                        cors=self.cors_block(e.get("cors"), ctx, what, len(servers))))
        # A public name still needs its certificate when its admin page is closed.
        public = bool((spec.module_config.get("reverse-proxy") or {}).get("public"))
        for s in servers:
            s["public"] = public and not (s["server_name"] + ".").endswith(".%s." % spec.domain)
        return servers

    @staticmethod
    def check_names(spec, s):
        """A name goes into the web server's configuration, into file names and scripts as it is: one with a slash, a space or two
        dots in a row kept every site of the machine from starting, or named another folder."""
        for name in (s["server_name"], s["alias"]):
            if name and (len(name) > 253 or not re.fullmatch(r"[A-Za-z0-9*_-]+(\.[A-Za-z0-9_-]+)*", name)):
                raise KiwiError("%s: %s: %r is not a host name (e.g. cloud.example.org, without https:// and /)" % (
                    spec.hostname, s["module"], name))

    @staticmethod
    def stays_inside(spec, s):
        """A site whose nginx block says `internal: true` (the network's own accounts) gets no name outside the network's domain and no onion service."""
        onions = (spec.module_config.get("reverse-proxy") or {}).get("onion") or {}
        outside = not (s["server_name"] + ".").endswith(".%s." % spec.domain)
        if s["internal"] and (outside or s["server_name"] in onions):
            raise KiwiError("%s: %s: %s is for the VPN only, never for %s%s" % (
                spec.hostname, s["module"], s["server_name"], "the Internet: give it a name under %s" % spec.domain if outside
                else "Tor: take it out of the reverse proxy's onion services",
                ". For people from outside there is the accounts-public app" if s["module"] == "accounts" else ""))

    def cors_block(self, cors, ctx, what, number):
        """What the reverse proxy needs to answer browsers on other origins for one
        path of a site, or None when the setting that lists the origins is empty."""
        origins = ctx.get(str(cors.get("origins"))) if cors else None
        if not origins:
            return None
        return {"path": self.expand(cors["path"], ctx, what), "map": "kiwi_cors_origin_%d" % number,
                "origins": [str(o) for o in origins], "methods": cors["methods"],
                "allow_headers": cors["allow_headers"], "expose_headers": cors["expose_headers"]}

    def service_names(self, spec):
        """The names the reverse proxy would answer for — what the fleet's DNS
        records must carry for this host. Cheap: no compose rendering."""
        ordered = self.ms.resolve(spec.modules, spec.node_type, spec.without)
        base = self.base_context(spec, ordered)
        servers = self.nginx_blocks(spec, ordered, base)
        return [s["server_name"] for s in servers] + [s["alias"] for s in servers if s["alias"] and s["alias"] != s["server_name"]]

    def admin_names(self, spec):
        """The names among service_names that are admin pages (`admin: true` in a module's
        nginx block): the control page, Portainer, Pi-hole, the backup server and
        the cache. Who on the VPN may open them is decided apart from the apps."""
        ordered = self.ms.resolve(spec.modules, spec.node_type, spec.without)
        base = self.base_context(spec, ordered)
        servers = self.nginx_blocks(spec, ordered, base)
        return [s["server_name"] for s in servers if s.get("admin")]

    def mesh_only_names(self, spec):
        """The names among service_names whose service answers at the machine's mesh address
        only (`mesh_only:` in a module's nginx block): on a LAN they are not answered with the
        machine's address at home."""
        ordered = self.ms.resolve(spec.modules, spec.node_type, spec.without)
        base = self.base_context(spec, ordered)
        servers = self.nginx_blocks(spec, ordered, base)
        return [s["server_name"] for s in servers if s.get("mesh_only")]

    # ---- logins ----------------------------------------------------------------------
    def logins(self, spec):
        """What a person signs in to on this machine: every login its modules declare
        (`logins:`), with the address, the user name and the password as this machine has
        them, and whose it is (`kind`). Cheap: no compose rendering. The passwords are in it: for the eyes of the
        person who asked, never for a log."""
        ordered = self.ms.resolve(spec.modules, spec.node_type, spec.without)
        base = self.base_context(spec, ordered)
        # a site is served by the reverse proxy: without one, nothing answers at its name
        servers = self.nginx_blocks(spec, ordered, base) if "reverse-proxy" in ordered else []
        out = []
        for name in ordered:
            mod = self.ms.get(name)
            if not mod.logins:
                continue
            ctx = self.module_context(spec, ordered, base, name)
            what = "modules/%s/module.yaml logins" % name
            for login in mod.logins:
                if login.when and not ctx.get(login.when):
                    continue
                if login.address:
                    address = self.expand(login.address, ctx, what).strip()
                else:
                    site = next((s["server_name"] for s in servers
                                 if s["module"] == name and login.site in ("", s["site"])), "")
                    address = "https://%s%s" % (site, login.path) if site else ""
                sso = bool(login.sso and ctx.get(login.sso))
                setting = next((k for k in login.password if ctx.get(k)), "")
                out.append({"module": name, "label": login.label, "address": address, "sso": sso, "setting": setting,
                            "kind": "emergency" if sso and login.kind == "shared" else login.kind,
                            "used_by": self.render_text(login.used_by, ctx, what).strip(),
                            "user": self.render_text(login.user, ctx, what).strip(),
                            "password": str(ctx[setting]) if setting else "",
                            "note": self.render_text(login.note, ctx, what).strip()})
        return out

    # ---- firewall rules for the VPN client ----------------------------------------
    def vpn_rules(self, spec, ordered, base):
        rules = []
        for name in ordered:
            mod = self.ms.get(name)
            if mod.firewall_scope != "vpn-client" or name == "vpn-client":
                continue
            ctx = self.module_context(spec, ordered, base, name)
            for r in mod.firewall_rules:
                # a rule may come out empty (the port it is for is switched off), or as several lines
                # (one per server of a list)
                for rule in self.expand(r.strip(), ctx, "modules/%s firewall" % name).splitlines():
                    rule = rule.strip()
                    if rule.startswith("-") and rule not in rules:
                        rules.append(rule)
        return rules

    def proxy_on_vpn(self, spec, ordered, base):
        """Does the proxy answer at the mesh address: for a module's site, and for the machine's own page (its name and its
        registry, which kiwi-server names) also when no module has one."""
        own_page = (spec.module_config.get("reverse-proxy") or {}).get("machine_page") if "reverse-proxy" in ordered else ""
        return bool(base["proxy_ip"]) and (any(self.ms.get(n).needs_vpn_dnat for n in ordered) or bool(own_page))

    def vpn_ways(self, spec, ordered, base):
        """What of a node may be opened from the VPN, the same with the mesh app as with the VPN client: [{app, proto, ports
        ("80", "27015-27020"), source ("": anybody), to (nftables' words where it goes elsewhere, else "")}]. The web server,
        SSH, the apps' own rules (vpn_rules), what a person added."""
        out = []

        def add(app, proto, ports, source="", to=""):
            way = {"app": app, "proto": proto, "ports": [str(p).replace(":", "-") for p in ports], "source": source, "to": to}
            if way not in out:
                out.append(way)
        mesh, client = (self.module_context(spec, ordered, base, n) if n in ordered else {} for n in ("mesh", "vpn-client"))
        own = mesh or client
        if base["enable_vpn_dnat"]:
            add("reverse-proxy", "tcp", [80, 443])
        if own.get("mesh_ssh", True):
            port = int(own.get("ssh_port") or 22)
            add("ssh", "tcp", [22], to="redirect to :%d" % port if port != 22 else "")
            if mesh and port != 22:
                add("ssh", "tcp", [port])
        for name in ordered:
            for rule in self.vpn_rules(spec, [name], base):
                w = rule.split()
                word = lambda *names: next((w[i + 1] for i, x in enumerate(w[:-1]) if x in names), "")      # noqa: E731
                if word("-A", "-I") not in ("PREROUTING", "INPUT") or word("-j") not in ("DNAT", "ACCEPT"):
                    continue            # (no way in: a rule for what goes out)
                proto, ports = word("-p"), word("--dport", "--dports")
                if proto not in ("tcp", "udp") or not re.fullmatch(r"\d+(:\d+)?(,\d+(:\d+)?)*", ports):
                    raise KiwiError("modules/%s firewall: a way in from the VPN names tcp or udp and its ports: %s" % (name, rule))
                to = word("--to-destination")
                # (to the machine itself: a published port, which answers at the VPN address by itself)
                if to.split(":")[0] == base["docker_gateway"]:
                    to = ""
                add(name, proto, ports.split(","), word("-s"), "dnat ip to %s" % to if to else "")
        for r in client.get("extra_dnat_rules") or [] if not mesh else []:
            port, _, proto = str(r).split(":")[0].partition("/")
            add("vpn-client", proto or "tcp", [port])
        for p in own.get("vpn_ports") or []:
            port, _, proto = str(p).partition("/")
            low, _, high = port.partition("-")
            if not 0 < int(low) <= int(high or low) < 65536:        # (one wrong port, and none of the rules would load)
                raise KiwiError("%s.vpn_ports: %s: ports are 1 to 65535, a range goes from the lower to the higher"
                                % ("mesh" if mesh else "vpn-client", p))
            add("mesh" if mesh else "vpn-client", proto, [port])
        # A provider's tunnel on a machine off the VPN has none of these ways in (vpn-client/post-rules.txt).
        return out if mesh or base["mesh_via"] or spec.node_type == "master" else []

    def exposure(self, spec):
        """What of this machine strangers reach through the master, when its proxy is public:
        (the names outside the fleet's domain, the ports modules ask to have handed on, as
        dicts port / to / proxy_protocol). kiwi-server gives both to the master."""
        ordered = self.ms.resolve(spec.modules, spec.node_type, spec.without)
        base = self.base_context(spec, ordered)
        names = []
        if (spec.module_config.get("reverse-proxy") or {}).get("public"):      # web sites: only with a public proxy
            servers = self.nginx_blocks(spec, ordered, base)
            names = [s["server_name"] for s in servers if s["public"]]
        ports = []
        for name in ordered:
            mod = self.ms.get(name)
            ctx = self.module_context(spec, ordered, base, name)
            if name == "games":
                self.check_module(spec, ordered, base, name, about="game_ports")
            for entry in mod.expose_ports:
                for word in self.expand(str(entry), ctx, "modules/%s expose.ports" % name).split():
                    where, _, flag = word.partition("/")
                    port, _, to = where.partition(":")
                    ports.append({"port": int(port), "to": int(to or port), "proxy_protocol": flag == "proxy",
                                  "proto": "udp" if flag == "udp" else "tcp"})
        return names, ports

    def vpn_open(self, spec):
        """What of this machine the VPN reaches (vpn_ways), for whoever shows it: kiwi-server's page of the machine."""
        ordered = self.ms.resolve(spec.modules, spec.node_type, spec.without)
        base = self.base_context(spec, ordered)
        # Only what these ways are made from: a node's tunnel may not be here yet (it is not enrolled).
        for name, about in (("vpn-server", ""), ("vpn-client", "dnat_rule"), ("games", "game_ports")):
            if name in ordered:
                self.check_module(spec, ordered, base, name, about=about)
        if base["via"]:
            base["public_names"] = self.exposure(spec)[0]
        base["enable_vpn_dnat"] = self.proxy_on_vpn(spec, ordered, base)
        return [{k: w[k] for k in ("app", "proto", "ports", "source")} for w in self.vpn_ways(spec, ordered, base)]

    def login_jails(self, spec, ordered, base):
        """The wrong logins of this machine's modules, for fail2ban: each module says where its
        log is and what a failure looks like in it (module.yaml `fail2ban:`)."""
        out = []
        for name in ordered:
            mod = self.ms.get(name)
            if not mod.fail2ban:
                continue
            ctx = self.module_context(spec, ordered, base, name)
            for j in mod.fail2ban:
                if j.get("when") and not ctx.get(j["when"]):
                    continue
                where = "modules/%s/module.yaml fail2ban.%s" % (name, j["name"])
                r = {k: self.render_text(str(j[k]), ctx, where).strip() for k in ("container", "file", "match", "failregex") if j.get(k)}
                r["name"] = j["name"]
                r["maxretry"] = int(j.get("maxretry") or 0)
                if "<HOST>" not in r.get("failregex", ""):
                    raise KiwiError("%s: failregex must name the address with <HOST>" % where)
                out.append(r)
        return out

    # ---- the bundle --------------------------------------------------------------------
    def check_module(self, spec, ordered, base, name, about=""):
        checks = [c for c in self.ms.get(name).checks if about in c["when"]]
        if not checks:
            return
        ctx = self.module_context(spec, ordered, base, name)
        if name == "vpn-server":     # kiwi-server checks a stack before it makes the master's wg0.conf.
            ctx["standalone_master"] = isinstance(spec.secrets, Secrets)
        for c in checks:
            try:
                hit = _expression(self.env, c["when"])(**ctx)
            except jinja2.TemplateError as e:
                raise KiwiError("modules/%s/module.yaml validate: %s: %s" % (name, c["when"], e))
            if hit:
                raise KiwiError("%s: %s: %s" % (spec.hostname, name, self.render_text(c["error"], ctx, name)))

    def render(self, spec):
        own = self.ms.resolve(spec.modules, spec.node_type, spec.without)
        ordered = list(own)
        if spec.ready:
            every = self.ms.resolve(list(spec.modules) + list(spec.ready), spec.node_type, spec.without)
            lacking = [n for n in every if n not in own and n not in spec.ready]
            if lacking:
                raise KiwiError("%s keeps %s ready, but has no %s, which %s needs" % (
                    spec.hostname, ", ".join(spec.ready), ", ".join(lacking), "it" if len(spec.ready) == 1 else "they"))
            # after the machine's own: their addresses come last and move no other container's
            ordered += [n for n in every if n not in own]
        ready = [n for n in ordered if n not in own]
        base = self.base_context(spec, ordered)
        if "dns" in ready:       # Pi-hole has its address already, but nobody answers there yet.
            base["dns_container_ip"] = ""
        bundle = Bundle()
        bundle.container_ips = dict(base["container_ips"])
        prefix = base["container_prefix"]

        # cross-module facts first: the compose fragments read them too
        servers = self.nginx_blocks(spec, own, base)
        base["servers"] = servers
        for s in servers:
            self.check_names(spec, s)
            self.stays_inside(spec, s)
        base["public_names"] = [s["server_name"] for s in servers if s["public"]]
        # the proxy as it is once the parts kept ready run here: a switch puts it in place
        # (kiwi-stack ready start) and their names answer here in seconds, before the apply
        ready_servers = None
        if ready:
            ready_servers = self.nginx_blocks(spec, ordered, base)
            for s in ready_servers:
                self.check_names(spec, s)
                self.stays_inside(spec, s)
        rp = spec.module_config.get("reverse-proxy") or {}
        base["exposed"] = rp.get("exposed") or {}
        base["f2b_jails"] = self.login_jails(spec, own, base)
        base["module_rules"] = self.vpn_rules(spec, own, base)
        base["enable_vpn_dnat"] = self.proxy_on_vpn(spec, [n for n in ordered if n not in ready], base)
        ways = self.vpn_ways(spec, own, base) if spec.node_type != "master" and {"mesh", "vpn-client"} & set(own) else []
        base["vpn_ways"] = ways if "mesh" in own else []        # (the VPN client writes its own rules, its ports are checked here too)
        if not spec.vpn_ip:
            at_mesh = [n for n in own if self.ms.get(n).needs_vpn_dnat] if base["enable_vpn_dnat"] else []
            if (spec.module_config.get("vpn-client") or {}).get("extra_dnat_rules"):
                at_mesh.append("vpn-client.extra_dnat_rules")
            if at_mesh:
                raise KiwiError("%s: the stack setting vpn_ip (this host's mesh address) is required — "
                                "%s are reachable at the mesh address" % (spec.hostname, ", ".join(at_mesh)))
        # The compose files already use other apps' settings: Pi-hole reads the VPN server's linked networks.
        for name in ordered:
            self.check_module(spec, ordered, base, name)
        bundle.add_file("docker-compose.yml", self.render_compose(spec, ordered, base, bundle, ready), 0o600)
        bundle.runtime = spec.runtime
        images = {str((b or {}).get("image")) for b in bundle.compose["services"].values() if (b or {}).get("image")}
        for name in ordered:
            mod = self.ms.get(name)
            if mod.helper_images:
                ctx = self.module_context(spec, ordered, base, name)
                for expr in mod.helper_images:
                    image = self.render_text(expr, ctx, "modules/%s/module.yaml helper_images" % name).strip()
                    if image:
                        images.add(image)
        bundle.images = sorted(images)
        if spec.ca_cert:
            bundle.add_file("kiwi/ca/kiwiCA.crt", spec.ca_cert if spec.ca_cert.endswith("\n") else spec.ca_cert + "\n", 0o644)
            for x in spec.linked:       # beside the network's own, for the containers that trust this folder
                for i, pem in enumerate(x.get("cas") or ()):
                    bundle.add_file("kiwi/ca/linked-%s%s.crt" % (x["name"], ".%d" % (i + 1) if i else ""), pem.rstrip("\n") + "\n", 0o644)
        if spec.runtime == "podman":
            secrets = self.secret_values(spec, ordered)
            bundle.quadlets, envs = quadlet.from_compose_with_env(
                bundle.compose, "Kiwi Server stack on %s (%s)" % (spec.hostname, ", ".join(ordered)),
                secrets, spec.docker_dir + "/kiwi/env", auto_update=(spec.auto_update == "registry"),
                mesh_via=base["mesh_via"] if spec.mesh_subnet else "")
            whose = {"kiwi/env/%s.env" % svc: m for m, svcs in bundle.module_services.items() for svc in svcs}
            for rel, text in envs.items():
                bundle.add_file(rel, text, 0o600, whose.get(rel, ""))

        for name in ordered:
            mod = self.ms.get(name)
            ctx = self.module_context(spec, ordered, base, name)
            if name == "backup":
                ctx["backup_sources"] = self.backup_sources(spec, own, base, bundle)
            # config templates (everything but compose)
            for key, fname, out, fctx in self.output_files(mod, ctx):
                text = self.render_text(mod.template(key), fctx, "modules/%s/%s" % (name, fname))
                where = "modules/%s/module.yaml outputs.%s" % (name, key)
                if out.get("kind") == "host_unit":
                    if name in ready:           # its timers and services come with the switch
                        continue
                    unit = self.expand(out.get("name") or fname.replace(".j2", ""), fctx, where)
                    if unit in bundle.units:
                        raise KiwiError("two modules want to install the host unit %s" % unit)
                    bundle.units[unit] = text
                    bundle.module_units.setdefault(name, []).append(unit)
                    continue
                rel = self.expand(out.get("path") or "%s/%s" % (name, fname.replace(".j2", "")), fctx, where)
                bundle.add_file(rel, text, int(out.get("mode", 0o644)), name)
                if out.get("live"):     # dnsmasq's hostsdir: read again by the running part (module.yaml `live`)
                    bundle.live.add(rel.strip("/"))
                if name == "reverse-proxy" and key == "nginx" and ready_servers is not None:
                    text = self.render_text(mod.template(key), dict(fctx, servers=ready_servers),
                                            "modules/%s/%s" % (name, fname))
                    bundle.add_file(re.sub(r"\.conf$", "", rel) + "-ready.conf", text, int(out.get("mode", 0o644)), name)
            # embedded files (file-type settings): where the module says they go
            for s in mod.settings:
                if s.type != "file":
                    continue
                data = spec.files.get("%s/%s" % (name, s.key))
                if data is None:
                    continue
                out = mod.outputs.get(s.key)
                if not out:
                    raise KiwiError("modules/%s: file setting %s has no outputs: entry" % (name, s.key))
                if isinstance(out, str):
                    out = {"path": out}
                if out.get("when") and not ctx.get(str(out["when"])):
                    continue
                bundle.add_file(self.expand(out["path"], ctx, "modules/%s/module.yaml outputs.%s" % (name, s.key)),
                                data, int(out.get("mode", 0o600)), name)
            # directories, ports, host integration
            for bm in mod.bind_mounts:
                if bm.get("each"):      # one directory per value of a list or map setting
                    values = ctx.get(str(bm["each"])) or []
                    if bm.get("host"):  # or per key of a map, as {{ item }} in a path around it
                        for k in values:      # the path may come out as several (with spaces between), or none
                            for path in self.expand(str(bm["host"]), dict(ctx, item=k),
                                                    "modules/%s/module.yaml storage.bind_mounts" % name).split():
                                bundle.add_dir(path)
                        continue
                    for v in values.values() if isinstance(values, dict) else values:
                        bundle.add_dir(str(v))
                    continue
                host = str(bm.get("host") or "")
                if not host or bm.get("type", "dir") != "dir":
                    continue
                if bm.get("when") and not ctx.get(str(bm["when"])):
                    continue
                try:
                    bundle.add_dir(self.expand(host, ctx, "modules/%s/module.yaml storage.bind_mounts" % name))
                except KiwiError as e:
                    # an optional mount may point at a setting nobody set; a broken
                    # template is an error either way
                    if bm.get("required", True) or "is not set" not in str(e):
                        raise
            if name in ready:
                continue
            for entry in mod.open_ports:         # a template may come out as several, or none
                for p in self.expand(entry, ctx, "modules/%s/module.yaml network.open_ports" % name).split():
                    if p not in bundle.ports:
                        bundle.ports.append(p)
            for k, v in (mod.host.get("sysctl") or {}).items():
                bundle.sysctl[str(k)] = str(v)
            for km in mod.host.get("kernel_modules") or []:
                if km not in bundle.kernel_modules:
                    bundle.kernel_modules.append(str(km))
            for ask in mod.preflight:
                where = "modules/%s/module.yaml preflight" % name
                svc, run = self.expand(ask["service"], ctx, where).strip(), self.expand(ask["run"], ctx, where).strip()
                if not svc or not run:
                    continue
                if not re.match(r"^[A-Za-z0-9_.-]+$", svc) or "\n" in run:
                    raise KiwiError("%s: %r: a container's name, and a command of one line" % (where, svc))
                bundle.preflight.append("%s|%s" % (svc, run))
            for url in mod.meta.get("urls") or []:
                url = self.expand(url, ctx, "modules/%s/module.yaml urls" % name)
                if url.strip():         # a page that is switched off has none
                    bundle.urls.append(url)
        if base["enable_vpn_dnat"] and "vpn-client" in ordered:
            bundle.ports += [p for p in ("80/tcp", "443/tcp") if p not in bundle.ports]
        # every file's parent exists before compose mounts it
        for rel in list(bundle.files):
            d = os.path.dirname(rel)
            if d and not os.path.isabs(d):
                bundle.add_dir(d)
        # paths inside the stack directory are kept relative to it
        dd = spec.docker_dir.rstrip("/") + "/"
        dirs = set()
        for d in bundle.dirs:
            if d.startswith(dd):
                d = d[len(dd):]
            elif d == spec.docker_dir.rstrip("/"):
                continue
            dirs.add(d.rstrip("/"))
        bundle.dirs = sorted(dirs, key=lambda p: (os.path.isabs(p), p))
        bundle.prefix = prefix
        bundle.modules = own
        bundle.ready = ready
        bundle.vpn_dependents = list(getattr(bundle, "vpn_dependents", []))
        bundle.mesh_via = base["mesh_via"]
        # the mesh part (the machine's own WireGuard) routes the mesh itself: its range is still said, so
        # kiwi-stack takes away a route into the VPN client the machine had before (lab, 8 Dec 2026: the
        # control node moved to the mesh part kept "via 172.128.0.2 dev podman1" and was out of reach on A)
        bundle.mesh_subnet = spec.mesh_subnet if base["mesh_via"] or "mesh" in own else ""
        # the host's own names point at itself: its own name at 127.0.0.1, its services' names where its proxy answers
        proxy_at = self.proxy_on_host(spec, ordered, base)
        bundle.hosts = [((("127.0.0.1" if n == spec.hostname else proxy_at) if spec.vpn_ip and ip == spec.vpn_ip
                          else ip if n in spec.mesh_only else spec.lan_addresses.get(ip, ip)), n)
                        for ip, n in spec.dns_records]
        # the host's own resolver: this stack's Pi-hole, when there is one
        bundle.dns_ip = base["dns_container_ip"]
        bundle.auto_update = spec.auto_update
        return bundle


def discover(path=None, extra=()):
    return ModuleSet(path, extra)
