"""Federation: two networks linked over their masters (docs/design/federation.md).

`federation.yaml` next to the fleet file names the partners and what each may reach here:

    kiwi2:
      endpoint: 188.68.38.110        # the partner master's wg_host
      public_key: ...                # its link key (kiwi-server federate fills both in)
      mesh: 10.10.0.0/16
      domain: internal
      dns: 10.10.0.1
      share: [cloud.papaya, lychee, papaya:22]
      from: [devices, 10.10.0.3]     # its groups (by name) or addresses; empty: the partner's whole mesh
      groups: {devices: 10.10.3.0/24}   # the partner's groups (kiwi-server federate fills them in)
      exit: true                     # this network leaves to the internet through that partner …
      internet: true                 # … which that partner allows with this, in its own file
      seen_as:                       # only when its mesh or domain is this network's own:
        mesh: 10.209.0.0/16          #   how it is seen here (federate picks a free /16) …
        domain: kiwi2.home           #   … and its names (<its name>.<its domain>)
      ca: |                          # its CA's certificate, from its card: offered to this
        -----BEGIN CERTIFICATE-----  #   network's devices when it can sign only its own names
        ...

The exit rides the link: the master is not a client of the partner's VPN server.

The master's vpn-server and the nodes' reverse-proxy get their settings from it at load time.
"""
import base64
import hashlib
import hmac
import ipaddress
import os
import re
import shutil
import subprocess
import tempfile
import time

import yaml

from . import util
from .util import KiwiError

FILE = "federation.yaml"
KEYS = ("endpoint", "public_key", "mesh", "domain", "dns", "share", "from", "as", "exit", "internet", "groups", "seen_as", "ca")

_P = 2 ** 255 - 19


def _x25519_base(k):
    """X25519(k, 9): the public key of a private key, RFC 7748, constant-free Python."""
    k = bytearray(k)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    n = int.from_bytes(k, "little")
    x1, x2, z2, x3, z3, swap = 9, 1, 0, 9, 1, 0
    for t in reversed(range(255)):
        bit = (n >> t) & 1
        swap ^= bit
        if swap:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = bit
        a, b = (x2 + z2) % _P, (x2 - z2) % _P
        aa, bb = a * a % _P, b * b % _P
        e = (aa - bb) % _P
        c, d = (x3 + z3) % _P, (x3 - z3) % _P
        da, cb = d * a % _P, c * b % _P
        x3, z3 = (da + cb) ** 2 % _P, x1 * (da - cb) ** 2 % _P
        x2, z2 = aa * bb % _P, e * (aa + 121665 * e) % _P
    if swap:
        x2, z2 = x3, z3
    return (x2 * pow(z2, _P - 2, _P) % _P).to_bytes(32, "little")


def public_key(secret):
    """The link's public key for a federation_secret (the private key is SHA-256 of it, as
    kiwi-modules' wg_key filter makes it)."""
    return base64.b64encode(_x25519_base(hashlib.sha256(str(secret).encode()).digest())).decode()


def partners(fleet_dir):
    p = os.path.join(fleet_dir, FILE)
    if not os.path.isfile(p):
        return {}
    try:
        data = yaml.safe_load(util.read_text(p)) or {}
    except yaml.YAMLError as e:
        raise KiwiError("%s: not valid YAML: %s" % (p, e))
    if not isinstance(data, dict):
        raise KiwiError("%s: a partner name per entry" % p)
    out = {}
    for name, spec in data.items():
        if spec is not None and not isinstance(spec, dict):
            raise KiwiError("%s: %s holds its settings on lines under it" % (p, name if isinstance(name, str) else "a partner"))
        spec = dict(spec or {})
        missing = [k for k in ("endpoint", "public_key", "mesh") if not spec.get(k)]
        if missing:
            raise KiwiError("%s: %s lacks %s" % (p, name, ", ".join(missing)))
        bad = field_problems(name, spec, card=False)
        if bad:         # what was taken before cards were looked at, or written by hand
            raise KiwiError("%s: %s: %s" % (p, name if isinstance(name, str) and _NAME.fullmatch(name) else "a partner", "; ".join(bad)))
        spec["share"] = [str(x) for x in spec.get("share") or []]
        spec["groups"] = {str(k): str(v) for k, v in (spec.get("groups") or {}).items()}
        spec["from"] = [_source(p, name, spec, x) for x in spec.get("from") or []]
        for k in ("exit", "internet"):
            v = spec.get(k)
            if k == "exit" and isinstance(v, list):     # the way out of these groups only (kiwi-modules 0.121.0)
                groups = [str(x) for x in v]
                bad = [g for g in groups if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]*", g)]
                if bad:
                    raise KiwiError("%s: %s: exit: %r is not a group's name" % (p, name, bad[0]))
                spec[k] = groups or False
                continue
            if v not in (None, True, False):
                raise KiwiError("%s: %s: %s is true or false%s" % (p, name, k, ", or a list of the VPN's groups" if k == "exit" else ""))
            spec[k] = bool(v)
        spec["seen_as"] = _seen_as(p, name, spec.get("seen_as"))
        if spec["exit"] and spec["internet"]:
            raise KiwiError("%s: %s is both this network's way to the internet (exit) and let out through it (internet): "
                            "two networks cannot leave through each other" % (p, name))
        out[str(name)] = {k: spec.get(k) for k in KEYS}
    exits = [n for n, x in out.items() if x["exit"]]
    if len(exits) > 1:
        raise KiwiError("%s: only one partner can be this network's way to the internet (exit: true for %s)"
                        % (p, ", ".join(exits)))
    return out


def _seen_as(p, name, got):
    """How a partner whose mesh or domain is this network's own is seen here: {mesh, domain}, either
    may be missing; None without one."""
    if not got:
        return None
    if not isinstance(got, dict) or set(got) - {"mesh", "domain"}:
        raise KiwiError("%s: %s: seen_as takes mesh and domain" % (p, name))
    out = {}
    if got.get("mesh"):
        try:
            net = ipaddress.ip_network(str(got["mesh"]), strict=True)
        except ValueError:
            raise KiwiError("%s: %s: seen_as.mesh %s is not a network like 10.209.0.0/16" % (p, name, got["mesh"]))
        if net.version != 4 or net.prefixlen != 16:
            raise KiwiError("%s: %s: seen_as.mesh is a /16 of IPv4, like 10.209.0.0/16" % (p, name))
        out["mesh"] = str(net)
    if got.get("domain"):
        d = str(got["domain"]).strip(".").lower()
        if not all(x and len(x) < 64 and all(c.isalnum() or c == "-" for c in x) for x in d.split(".")):
            raise KiwiError("%s: %s: seen_as.domain %s is not a domain" % (p, name, got["domain"]))
        out["domain"] = d
    return out or None


def seen(p):
    """(mesh, domain) a partner has here: its alias where it has one, else its own."""
    s = p.get("seen_as") or {}
    return str(s.get("mesh") or p.get("mesh") or ""), str(s.get("domain") or p.get("domain") or "")


def moved(addr, frm, to):
    """An address of the network `frm` at the same place in `to` (10.9.0.1 in 10.9/16 -> 10.209.0.1)."""
    a, f, t = ipaddress.ip_address(addr), ipaddress.ip_network(frm), ipaddress.ip_network(to)
    if a not in f:              # not of that network: it stays where it is
        return str(a)
    return str(ipaddress.ip_address(int(t.network_address) + int(a) - int(f.network_address)))


def our_alias(name, domain, found):
    """How partners with this network's own domain see it: <its name>.<domain>; None when none has."""
    if any(str(p.get("domain") or "").lower() == str(domain).lower() for p in found.values()):
        return "%s.%s" % (name, domain)
    return None


def _source(p, name, spec, x):
    """One `from` entry as the address range the master's firewall takes: a group of the
    partner by its name, or an address or range in its mesh."""
    x = str(x).strip()
    if x in spec["groups"]:
        x = spec["groups"][x]
    try:
        net = ipaddress.ip_network(x, strict=False)
    except ValueError:
        raise KiwiError("%s: %s: from: %s is neither an address nor a group of %s (its groups: %s; kiwi-server "
                        "federate fills them in)" % (p, name, x, name, ", ".join(sorted(spec["groups"])) or "none known"))
    try:
        inside = net.subnet_of(ipaddress.ip_network(str(spec["mesh"]), strict=False))
    except (TypeError, ValueError):
        inside = False
    if not inside:
        raise KiwiError("%s: %s: from: %s is not in its mesh %s: nothing else comes over the link"
                        % (p, name, x, spec["mesh"]))
    return str(net)


CARD = ("endpoint", "public_key", "mesh", "domain", "dns", "groups", "ca")


def card(name, entry):
    """What a network tells a partner about itself (`federate --invite`): its link key's public
    half, its master's address, mesh, domain, DNS, groups and its CA's certificate. Nothing secret."""
    return {"federation": 1, "name": name, **{k: entry[k] for k in CARD if entry.get(k) not in (None, "")}}


_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,62}")      # (always with fullmatch: `$` lets a line break at the end through)
_HOST = re.compile(r"(?=.{1,253}\Z)[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*")
_KEY = re.compile(r"[A-Za-z0-9+/]{43}=")
_B64 = re.compile(r"[A-Za-z0-9+/]+={0,2}")
_VPN_SPACE = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10")


def _address(text, network=False):
    """Is this text an address (or a network), written with nothing else in it?"""
    text = text if isinstance(text, str) else ""
    try:
        if network:
            ipaddress.ip_network(text, strict=False)
        else:
            ipaddress.ip_address(text[1:-1] if text.startswith("[") and text.endswith("]") else text)
    except ValueError:
        return False
    return bool(re.fullmatch(r"[0-9A-Fa-f.:/\[\]]+", text))


def field_problems(name, spec, card=True):
    """What is wrong with a partner as its card or federation.yaml names it: sentences, none when
    all is well. A card comes from someone else, and what it says goes into the master's VPN server
    and into the network's DNS as it is written: each field has to be what its name says and nothing
    more. (Until 2 Dec 2026 nothing looked at them: an endpoint was taken with anything behind it.)
    `card` False, for a partner that is in federation.yaml already (taken earlier, or written by
    hand): only that no field holds a character that is not its own, so that a file which was read
    before is read now."""
    bad = []

    def only(chars, value):
        return isinstance(value, str) and bool(re.fullmatch("[%s]+" % chars, value))

    def private(text, network):
        if not _address(text, network=network):
            return False
        net = ipaddress.ip_network(text.strip("[]"), strict=False)
        return net.version == 4 and net.prefixlen >= 16 and any(net.subnet_of(ipaddress.ip_network(x)) for x in _VPN_SPACE)

    def unset(value, empty=""):
        return value is None or (type(value) is type(empty) and value == empty)

    numbers = r"0-9A-Fa-f.:/\[\]"
    if not (_NAME.fullmatch(name if isinstance(name, str) else "") if card else only(r"A-Za-z0-9._-", name)):
        bad.append("its name is made of letters, digits, dots, dashes and underscores (a network's name is its "
                   "folder's: the other side renames it)")
    endpoint = spec.get("endpoint")
    if not ((_address(endpoint) or _HOST.fullmatch(endpoint if isinstance(endpoint, str) else "")) if card
            else only(r"A-Za-z0-9.:_\[\]-", endpoint)):
        bad.append("endpoint is its master's address or name, like 203.0.113.7 or vpn.example.org")
    key = spec.get("public_key")
    if not (_KEY.fullmatch(key if isinstance(key, str) else "") if card else only(r"A-Za-z0-9+/=_-", key)):
        bad.append("public_key is not a WireGuard key (44 letters and digits ending in =)")
    # its VPN's own addresses: private ones, a /16 or smaller. What is named here is sent to the
    # partner by this network's master, so a card may not name the Internet. (Its DNS and its groups
    # need not lie in its mesh: an older network's VPN server keeps 10.8 whatever its mesh says.)
    if not (private(spec.get("mesh"), True) if card else only(numbers, spec.get("mesh"))):
        bad.append("mesh is its VPN's network, private and a /16 or smaller, like 10.37.0.0/16")
    domain = spec.get("domain")
    if not unset(domain) and not (_HOST.fullmatch(domain if isinstance(domain, str) else "") if card else only(r"A-Za-z0-9._-", domain)):
        bad.append("domain is its name ending, like home or my.corp")
    if not unset(spec.get("dns")) and not (private(spec["dns"], False) if card else only(numbers, spec["dns"])):
        bad.append("dns is one private address, like 10.37.0.1")
    groups = spec.get("groups")
    if not unset(groups, {}) and (not isinstance(groups, dict) or any(
            not only(r"A-Za-z0-9_-", k) or not (private(v, True) if card else only(numbers, v)) for k, v in groups.items())):
        bad.append("groups are {name: a private network}, like {devices: 10.37.3.0/24}")
    seen = spec.get("seen_as")
    if not unset(seen, {}) and (not isinstance(seen, dict)
                            or (not unset(seen.get("mesh")) and not only(numbers, seen["mesh"]))
                            or (not unset(seen.get("domain")) and not only(r"A-Za-z0-9._-", seen["domain"]))):
        bad.append("seen_as is {mesh: a network, domain: a name ending}")
    ca = spec.get("ca")
    if not unset(ca) and (not only(r"A-Za-z0-9+/=\n -", ca) or (card and not ca.startswith("-----BEGIN CERTIFICATE-----"))):
        bad.append("ca is not a certificate")
    if not unset(spec.get("for")) and not _KEY.fullmatch(spec["for"] if isinstance(spec["for"], str) else ""):
        bad.append("for is not a link key")
    if spec.get("written") is not None and (type(spec["written"]) is not int or spec["written"] < 0):
        bad.append("written is a time in seconds")
    if not unset(spec.get("kem")) and _decoded(spec["kem"]) != 1206:
        bad.append("kem is not an ML-KEM-768 public key")
    psk = spec.get("psk")
    if not unset(psk, {}) and (not isinstance(psk, dict) or any(
            not _KEY.fullmatch(k if isinstance(k, str) else "") or not _psk_entry(v) for k, v in psk.items())):
        bad.append("psk is not {a link key: {holds: {check, made}, offer: {kem, ct, check, made}}}")
    return bad


def _psk_entry(e):
    """Is this a card's word on one link's pre-shared key: {holds: {check, made}} of the key its master
    renders, {offer: {kem, ct, check, made}} of a key made for the partner, or both?"""
    hex16 = re.compile(r"[0-9a-f]{16}")

    def part(x, keys):
        return (isinstance(x, dict) and set(x) == set(keys) and isinstance(x.get("check"), str) and bool(hex16.fullmatch(x["check"]))
                and type(x.get("made")) is int and x["made"] >= 0)
    if not isinstance(e, dict) or not e or set(e) - {"holds", "offer"}:
        return False
    if "holds" in e and not part(e["holds"], ("check", "made")):
        return False
    if "offer" in e:
        o = e["offer"]
        if not part(o, ("check", "made", "kem", "ct")) or not isinstance(o.get("kem"), str) or not hex16.fullmatch(o["kem"]):
            return False
        return _decoded(o.get("ct")) == 1088
    return True


def _decoded(text):
    """How many bytes a base64 text holds, or -1 when it is not base64."""
    if not isinstance(text, str) or not _B64.fullmatch(text):
        return -1
    try:
        return len(base64.b64decode(text, validate=True))
    except ValueError:
        return -1


def read_card(path):
    try:
        data = yaml.safe_load(util.read_text(path)) or {}
    except (OSError, yaml.YAMLError) as e:
        raise KiwiError("%s: not a network's card: %s" % (path, e))
    if not isinstance(data, dict) or data.get("federation") != 1 or not data.get("name"):
        raise KiwiError("%s: not a network's card (kiwi-server federate FLEET --invite writes one)" % path)
    missing = [k for k in ("endpoint", "public_key", "mesh") if not data.get(k)]
    if missing:
        raise KiwiError("%s: the card lacks %s" % (path, ", ".join(missing)))
    bad = field_problems(data["name"], data)
    if bad:
        raise KiwiError("%s: not taken: %s" % (path, "; ".join(bad)))
    out = {k: data[k] for k in CARD + ("kem", "psk", "for", "written") if data.get(k)}
    req = data.get("requests") or {}
    if not isinstance(req, dict) or any(not LABEL.fullmatch(str(k)) or "BEGIN CERTIFICATE REQUEST" not in str(v) for k, v in req.items()):
        raise KiwiError("%s: its requests are not {machine: certificate request}" % path)
    if req:
        out["requests"] = {str(k): str(v) for k, v in req.items()}
    return str(data["name"]), out


def ca_offer(entry, own_domain, permitted):
    """(may this network's devices import the partner's CA, why not). `permitted`: the domains its
    certificate may sign names under (certs.ca_permitted), None for any. Only when every one is
    the partner's own domain or below it, and none is this network's domain, above or below it
    (a translated partner has this network's domain: its CA could sign this network's names)."""
    if not entry.get("ca"):
        return False, "its card brought no CA: link it again (kiwi-server federate) to bring it"
    if not permitted:
        return False, "its CA is not limited to its own names: it could sign any name"
    theirs = str(entry.get("domain") or "").strip(".").lower()
    own = str(own_domain or "").strip(".").lower()

    def under(name, dom):
        return bool(dom) and (name == dom or name.endswith("." + dom))
    foreign = [d for d in permitted if not under(d, theirs)]
    if foreign:
        return False, "its CA may sign names under .%s, which are not its own (.%s)" % (foreign[0], theirs or "?")
    mine = [d for d in permitted if under(d, own) or under(own, d)]
    if mine:
        return False, "its CA may sign names under .%s, this network's own" % mine[0]
    return True, "it can sign names under .%s only" % ", .".join(permitted)


def exit_through(fleet_dir):
    """The partner this network leaves to the internet through, or None."""
    return next((n for n, x in partners(fleet_dir).items() if x["exit"]), None)


def with_addresses(found, mesh):
    """Each partner's `as`, where it is not given: the last /24 of this mesh, one address per
    partner in the order of their names (10.9.255.1, .2, … in 10.9.0.0/16)."""
    net = ipaddress.ip_network(mesh, strict=False)
    base = int(net.broadcast_address) - 255
    for i, name in enumerate(sorted(found)):
        if not found[name].get("as"):
            found[name]["as"] = str(ipaddress.ip_address(base + i + 1))
    return found


def node_rules(found, host, domain):
    """reverse-proxy's federation setting for one node: per shared name, which partners may
    open it (by the address of this mesh their connections come from, `as`); the partners not
    given this whole node are shut out of every other name. Who of a partner may come at all
    (`from`) the master decides."""
    names, deny = {}, []
    for p in found.values():
        whole = any(e == host or e.startswith(host + ":") for e in p["share"])
        if not whole:
            deny.append(p["as"])
    for p in found.values():
        for e in p["share"]:
            if "." in e and e.split(".")[-1] == host:
                n = names.setdefault("%s.%s" % (e, domain), {"allow": [], "deny": deny})
                if p["as"] not in n["allow"]:
                    n["allow"].append(p["as"])
    return {"names": names, "deny": deny} if (names or deny) else {}


def admin_rules(rules, found, host, admin, domain):
    """`node_rules` with the node's admin pages (`admin`: their full names) closed to every
    partner, also one that is given the whole node: an admin page opens for a partner only
    when it is named in its share."""
    if not found or not admin:
        return rules
    everyone = [p["as"] for p in found.values() if p.get("as")]
    # the rest (the name a partner of this network's own domain gives it: alias) as it was
    rules = dict(rules or {}, names=dict((rules or {}).get("names") or {}), deny=list((rules or {}).get("deny") or []))
    for site in admin:
        short = site[:-len(domain) - 1] if site.endswith("." + domain) else site        # control.papaya
        allow = [p["as"] for p in found.values() if p.get("as") and short in p["share"]]
        rules["names"][site] = {"allow": allow, "deny": everyone}
    return rules


def inject(fleet_dir, data):
    """Fill the settings in from federation.yaml before the fleet's hosts are made."""
    found = partners(fleet_dir)
    if not found or not isinstance(data, dict):
        return
    for p in found.values():                # the partner's CA is for this network's devices, not its machines
        p.pop("ca", None)
    defaults = data.get("defaults") or {}
    domain = defaults.get("domain") or "home"
    mesh = (defaults.get("master") or {}).get("mesh_subnet") or "10.8.0.0/16"
    with_addresses(found, mesh)
    for p in found.values():                # what the master's link needs of a translated partner
        if p.get("seen_as"):
            sa = dict(p["seen_as"])
            if sa.get("mesh") and p.get("dns"):
                sa["dns"] = moved(p["dns"], p["mesh"], sa["mesh"])
            # this master's own address on the link: one the partner does not have itself
            sa["link"] = str(ipaddress.ip_address(int(ipaddress.ip_network(mesh, strict=False).broadcast_address) - 1))
            p["seen_as"] = sa
    alias = our_alias(os.path.basename(os.path.abspath(fleet_dir).rstrip("/")), domain, found)
    for name, cfg in (data.get("hosts") or {}).items():
        if not isinstance(cfg, dict):
            continue
        role = cfg.get("role") or defaults.get("role") or "bare"
        if role == "bare":
            continue
        block = cfg.get(role) if isinstance(cfg.get(role), dict) else {}
        cfg[role] = block
        if role == "master":
            block.setdefault("vpn-server", {})
            block["vpn-server"] = dict(block["vpn-server"] or {}, federation=found)
        else:
            rules = node_rules(found, name, domain)
            if alias:                    # a partner sees this network as <its name>.<domain>: its nginx answers that too
                rules = dict(rules or {}, alias={"domain": domain, "as": alias})
            if rules:
                block["reverse-proxy"] = dict(block.get("reverse-proxy") or {}, federation=rules)



HEAD = ("# federation.yaml — the partner networks and what each may reach here "
        "(docs/design/federation.md).\n# kiwi-server federate writes the link; share and from are yours.\n")


class _Dumper(yaml.SafeDumper):
    pass


_Dumper.add_representer(str, lambda d, v: d.represent_scalar("tag:yaml.org,2002:str", v, style="|" if "\n" in v else None))


def card_text(name, entry, requests=None, keys=None):
    """A card as its file has it. `requests`: {machine: certificate request}, for a partner that
    has this network's domain to sign the names it gives those machines (translated at the link).
    `keys`: the pre-shared keys' part (card_keys)."""
    c = card(name, entry)
    if requests:
        c["requests"] = dict(sorted(requests.items()))
    c.update(keys or {})
    return ("# %s's card for a partner network (kiwi-server federate FLEET --accept THIS). Nothing secret.\n" % name
            + yaml.dump(c, Dumper=_Dumper, sort_keys=False, default_flow_style=None, allow_unicode=True))


LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")


def signed_text(by, them, certs):
    """What a network sends back to a partner whose machines' names it signed: {machine: fullchain}."""
    return ("# %s's certificates for %s's machines, as %s calls them (kiwi-server federate FLEET --accept THIS). "
            "Nothing secret.\n" % (by, them, by)
            + yaml.dump({"federation-signed": 1, "by": by, "for": them, "certs": dict(sorted(certs.items()))},
                        Dumper=_Dumper, sort_keys=False, default_flow_style=None, allow_unicode=True))


def dump(data):
    """federation.yaml's text: the head, then the partners; a CA's certificate as a block."""
    return HEAD + yaml.dump(data, Dumper=_Dumper, sort_keys=False, default_flow_style=None, allow_unicode=True)


def write(fleet_dir, partner, entry):
    """One partner's entry, its share and from kept when it is there already (by its name, or by
    its mesh when its folder was renamed). The name it is written under."""
    p = os.path.join(fleet_dir, FILE)
    data = (yaml.safe_load(util.read_text(p)) or {}) if os.path.isfile(p) else {}
    if partner not in data:     # the same network under the name it had (its folder renamed): that entry
        partner = next((n for n, x in data.items() if (x or {}).get("mesh") == entry.get("mesh")), partner)
    old = data.get(partner) or {}
    entry = dict(entry, share=old.get("share") or [], **{"from": old.get("from") or []})
    if not entry.get("ca"):                 # a card without one keeps the CA there
        entry.pop("ca", None)
        if old.get("ca"):
            entry["ca"] = old["ca"]
    if not entry.get("seen_as"):            # only when its mesh or domain is this network's own
        entry.pop("seen_as", None)
    for k in ("exit", "internet"):          # the owner's, like share and from
        if old.get(k):
            entry[k] = True
    data[partner] = entry
    util.write_text(p, dump(data), 0o644)
    return partner


def set_share(fleet_dir, partner, share):
    """What one partner may reach here, the rest of the file as it is."""
    p = os.path.join(fleet_dir, FILE)
    data = (yaml.safe_load(util.read_text(p)) or {}) if os.path.isfile(p) else {}
    if partner not in data:
        raise KiwiError("%s: no partner called %s" % (p, partner))
    data[partner] = dict(data[partner] or {}, share=list(share))
    util.write_text(p, dump(data), 0o644)


def set_flag(fleet_dir, partner, key, on):
    """`exit` or `internet` of one partner, the rest of the file as it is. `on` for exit can be a
    list of groups: the way out of those only."""
    p = os.path.join(fleet_dir, FILE)
    data = (yaml.safe_load(util.read_text(p)) or {}) if os.path.isfile(p) else {}
    if partner not in data:
        raise KiwiError("%s: no partner called %s" % (p, partner))
    if on:
        data[partner][key] = list(on) if isinstance(on, (list, tuple)) else True
    else:
        data[partner].pop(key, None)
    util.write_text(p, dump(data), 0o644)



# ---- the link's pre-shared key ------------------------------------------------------------
# WireGuard mixes a pre-shared key into every handshake besides Curve25519: a recorded link stays
# safe against a future quantum computer as long as that key never travelled a classic-only way.
# One per partner, in the secret store. Only a key both sides hold goes to the master
# (secrets/federation/psk, the vpn-server's federation_psk); a key made here waits in
# secrets/federation/offer until the partner's card shows it holds it too.
# One operator (`federate A B`) writes one key into both stores. Between two operators it never
# travels: each card carries the network's ML-KEM-768 public key (`kem`, derived from the fleet's
# seed), the side that takes a card encapsulates a secret to it, and the ciphertext rides its card
# back (`offer`), only on the card for that partner. Both sides derive the key and a check value from
# the secret with HKDF; a card says the check of the key its network holds (`holds`). A newer key
# replaces an older one, never the reverse.
PSK_FILE = "secrets/federation/psk"         # "<partner> <key> <made> <check> <confirmed>": what the master reads
OFFER_FILE = "secrets/federation/offer"     # "<partner> <key> <made> <check> <its kem's fingerprint> <ciphertext>"
_HEADS = {PSK_FILE: "the pre-shared key both sides of each link hold: <partner> <key> <made> <check> <confirmed> "
                    "(kiwi-server federate)",
          OFFER_FILE: "pre-shared keys made here that a partner has not taken yet: <partner> <key> <made> <check> "
                      "<its kem's fingerprint> <ciphertext>"}
_KEM_LABEL = b"kiwi-server federation ML-KEM-768 1"
# PKCS#8 of an ML-KEM-768 private key in its seed form (64 bytes follow): what OpenSSL 3.5 reads
_KEM_DER = bytes.fromhex("3054020100300b0609608648016503040402" "0442" "8040")
NO_MLKEM = "this computer's OpenSSL has no ML-KEM (3.5 or newer has it)"


def _lines(resolve, rel):
    p = resolve(rel)
    out = {}
    if os.path.isfile(p):
        for line in util.read_text(p).splitlines():
            f = line.split()
            if len(f) >= 4 and not f[0].startswith("#"):
                out[f[0]] = f[1:]
    return out


def _write_lines(resolve, rel, rows):
    text = "# %s\n" % _HEADS[rel] + "".join("%s %s\n" % (k, " ".join(v)) for k, v in sorted(rows.items()))
    util.write_text(resolve(rel), text, 0o600)


def _put(resolve, rel, partner, row):
    rows = _lines(resolve, rel)
    if row is None:
        if partner not in rows:
            return
        del rows[partner]
    else:
        rows[partner] = [str(x) for x in row]
    _write_lines(resolve, rel, rows)


def _key(row):
    """(key, made, check) of a row, or None."""
    if not row:
        return None
    try:
        return row[0], int(row[1]), row[2]
    except (IndexError, ValueError):
        return None


def psks(resolve):
    """{partner: pre-shared key} the master renders: the keys both sides of a link hold."""
    return {k: v[0] for k, v in _lines(resolve, PSK_FILE).items()}


def offers(resolve):
    """{partner: pre-shared key} made here that the partner has not taken yet (never rendered)."""
    return {k: v[0] for k, v in _lines(resolve, OFFER_FILE).items()}


def _hkdf(secret, info, length=32):
    """HKDF-SHA256 (RFC 5869), no salt."""
    prk = hmac.new(b"\0" * 32, secret, hashlib.sha256).digest()
    out, block, i = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([i]), hashlib.sha256).digest()
        out += block
        i += 1
    return out[:length]


def derive(secret, link_a, link_b, ciphertext=b""):
    """(pre-shared key, check) from a shared secret: HKDF over both link keys and the ciphertext, one
    output for the key ("kiwi federation psk") and one for the check value ("kiwi federation check").
    The check says which key a network holds and gives nothing of it away."""
    a, b = sorted((str(link_a), str(link_b)))
    context = b"\0" + a.encode() + b"\0" + b.encode() + b"\0" + ciphertext
    key = base64.b64encode(_hkdf(secret, b"kiwi federation psk" + context)).decode()
    return key, _hkdf(secret, b"kiwi federation check" + context, 8).hex()


def _newest(resolve_list, partner_list):
    return max([0] + [(_key(_lines(r, rel).get(p)) or (0, 0))[1]
                      for r, p in zip(resolve_list, partner_list) for rel in (PSK_FILE, OFFER_FILE)])


def pair(resolve_a, name_a, link_a, resolve_b, name_b, link_b):
    """`federate A B`: one pre-shared key in both stores, the one they hold when they hold the same.
    True when it is new."""
    a, b = psks(resolve_a).get(name_b), psks(resolve_b).get(name_a)
    if a and a == b:
        return False
    made = max(int(time.time()), _newest((resolve_a, resolve_b), (name_b, name_a)) + 1)
    key, chk = derive(os.urandom(32), link_a, link_b)
    for resolve, partner in ((resolve_a, name_b), (resolve_b, name_a)):
        _put(resolve, PSK_FILE, partner, (key, made, chk, 1))
        _put(resolve, OFFER_FILE, partner, None)
    return True


def _openssl(args, cwd):
    try:
        r = subprocess.run(["openssl"] + args, cwd=cwd, capture_output=True, stdin=subprocess.DEVNULL)
    except OSError:
        raise KiwiError("openssl is not installed")
    if r.returncode:
        raise KiwiError("openssl %s: %s" % (args[0], (r.stderr.decode(errors="replace").strip().splitlines() or ["failed"])[-1][:160]))
    return r.stdout


def _scratch(resolve):
    """A folder in RAM for what openssl reads and writes: the user's runtime folder or /dev/shm, else
    beside the secret store (which is in RAM while it is open)."""
    for d in (os.environ.get("XDG_RUNTIME_DIR") or "", "/dev/shm"):
        if d and os.path.isdir(d) and os.access(d, os.W_OK):
            return tempfile.mkdtemp(prefix="kiwi-fed-", dir=d)
    d = resolve(os.path.dirname(PSK_FILE))
    util.guard_store_dir(d)
    os.makedirs(d, mode=0o700, exist_ok=True)
    return tempfile.mkdtemp(dir=d)


def _kem_key(seed, folder):
    """This network's ML-KEM-768 private key, from the fleet's seed (every computer that holds the fleet
    has the same one, and nothing is kept), as a file in `folder` for openssl."""
    path = os.path.join(folder, "kem.der")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(_KEM_DER + hmac.new(seed, _KEM_LABEL, hashlib.sha512).digest())
    return path


_PUBLIC = {}


def kem_public(seed, resolve):
    """This network's ML-KEM-768 public key (base64 DER); "" when this computer's OpenSSL has no
    ML-KEM. Never fails."""
    mark = hashlib.sha256(seed).hexdigest()
    if mark not in _PUBLIC:
        tmp = None
        try:
            tmp = _scratch(resolve)
            key = _kem_key(seed, tmp)
            _PUBLIC[mark] = base64.b64encode(_openssl(["pkey", "-in", key, "-inform", "DER", "-pubout", "-outform", "DER"],
                                                      tmp)).decode()
        except (KiwiError, OSError):
            return ""
        finally:
            if tmp:
                shutil.rmtree(tmp, ignore_errors=True)
    return _PUBLIC[mark]


def fingerprint(kem):
    return hashlib.sha256(base64.b64decode(kem)).hexdigest()[:16]


def encapsulate(resolve, kem):
    """(shared secret, ciphertext) for the holder of the ML-KEM public key `kem`: bytes, base64."""
    tmp = _scratch(resolve)
    try:
        with open(os.path.join(tmp, "pub.der"), "wb") as fh:
            fh.write(base64.b64decode(kem))
        _openssl(["pkeyutl", "-encap", "-pubin", "-inkey", "pub.der", "-keyform", "DER", "-out", "ct", "-secret", "ss"], tmp)
        with open(os.path.join(tmp, "ss"), "rb") as fh, open(os.path.join(tmp, "ct"), "rb") as ct:
            return fh.read(), base64.b64encode(ct.read()).decode()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def decapsulate(seed, resolve, ciphertext):
    """The secret a partner encapsulated to this network's ML-KEM key. ML-KEM never says no: with a key
    it was not made for it gives other bytes, so what it gives counts only when its check agrees."""
    tmp = _scratch(resolve)
    try:
        with open(os.path.join(tmp, "ct"), "wb") as fh:
            fh.write(base64.b64decode(ciphertext))
        _openssl(["pkeyutl", "-decap", "-inkey", _kem_key(seed, tmp), "-keyform", "DER", "-in", "ct", "-secret", "ss"], tmp)
        with open(os.path.join(tmp, "ss"), "rb") as fh:
            ss = fh.read()
        if len(ss) != 32:
            raise KiwiError("not a secret of 32 bytes")
        return ss
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def card_keys(resolve, seed, partner=None, their_key=None):
    """What this network's card carries for the pre-shared keys: its ML-KEM key, and on a card for one
    partner (`for`: its link key) {their link key: {holds: {check, made} of the key the master renders,
    offer: {kem, ct, check, made} of a key made here that they have not taken}}. A plain card carries
    no partner's: it does not show who a network is linked with. Never fails."""
    out = {}
    kem = kem_public(seed, resolve)
    if kem:
        out["kem"] = kem
    if partner and their_key:
        out["for"] = their_key
        out["written"] = int(time.time())        # a card older than a key never takes it away
        e = {}
        held, offer = _key(_lines(resolve, PSK_FILE).get(partner)), _lines(resolve, OFFER_FILE).get(partner)
        if held:
            e["holds"] = {"check": held[2], "made": held[1]}
        if offer and len(offer) == 5 and _key(offer):
            e["offer"] = {"kem": offer[3], "ct": offer[4], "check": offer[2], "made": int(offer[1])}
        if e:
            out["psk"] = {their_key: e}
    return out


def _drop(resolve, partner):
    had = bool(_lines(resolve, PSK_FILE).get(partner) or _lines(resolve, OFFER_FILE).get(partner))
    _put(resolve, PSK_FILE, partner, None)
    _put(resolve, OFFER_FILE, partner, None)
    return had


def _confirm(resolve, partner, held):
    if held and len(held) < 4 or held and held[3] != "1":
        _put(resolve, PSK_FILE, partner, (held[0], held[1], held[2], 1))


def _parity(made, own_key, their_key):
    """A made time this side alone can have: even for the side whose link key sorts first, odd for the
    other, so that two keys made in the same second are never of the same age."""
    return made + 1 if made % 2 != (0 if own_key < their_key else 1) else made


def _older(written, made):
    """Was a card written before a key was made? With two seconds to spare: a key's made time can lie
    one second ahead (_parity), and no card is taken and given back that fast."""
    return written + 2 < made


def take(resolve, seed, own_key, partner, their_key, kem, entry, for_us=True, written=0):
    """The link's pre-shared key after a partner's card. `entry`: what the card says for this network
    (card_keys' psk[own link key]), `kem`: the partner's ML-KEM key, `for_us`: the card was written for
    this network (a plain one says nothing of the partner's keys), `written`: when (its `written`; 0
    for none). Returns (what, why):
      "confirmed"   the card shows the partner holds the key made here: the master renders it from now on
      "taken"       the card brought a newer key that checks out: both hold it, the master renders it
      "unconfirmed" this network took the partner's key before; the partner has not seen its card yet
      "made"        a new key waits for the partner (this network's card carries it); the master keeps
                    what it has
      "same"        both masters render the same key, as the card's check says
      "unchanged"   the card is older than the key both masters hold: nothing changes
      "waiting"     a key made here waits for the partner
      "kept"        the card shows no key or an older one: the master keeps its key
      "dropped"     the partner holds none or another key, and no new one can be made: neither here now
      "plain"       a plain card: nothing about the partner's keys is concluded (`why`: no key could be
                    made, when this network has none)
      "plain-made"  a plain card from a partner this network has no key with: a new one waits for it
      "none"        no key on this link, and `why` says why
    `why`, besides: why a key on the card was not taken, or no new one made. A card older than the key
    this network holds never takes it away. Never fails."""
    entry = entry if isinstance(entry, dict) and for_us else {}
    hrow = _lines(resolve, PSK_FILE).get(partner)
    held = _key(hrow)                                         # what the master renders
    confirmed = bool(hrow and len(hrow) > 3 and hrow[3] == "1")
    offer = _key(_lines(resolve, OFFER_FILE).get(partner))   # made here, not taken yet
    if not for_us and (held or offer):
        return "plain", ""
    holds = entry.get("holds") if isinstance(entry.get("holds"), dict) else {}
    theirs = entry.get("offer") if isinstance(entry.get("offer"), dict) else {}
    their_made = int(holds.get("made") or 0)
    written = int(written or 0) if for_us else 0
    no_kem = "its card carries no ML-KEM key (an older kiwi-server, or an OpenSSL older than 3.5)"
    why = ""
    if offer and holds.get("check") == offer[2]:              # they took the key made here
        _put(resolve, PSK_FILE, partner, (offer[0], offer[1], offer[2], 1))
        _put(resolve, OFFER_FILE, partner, None)
        return "confirmed", ""
    newest = max([k[1] for k in (held, offer) if k] or [0])
    if theirs:
        ours = kem_public(seed, resolve)
        got = None
        if not ours:
            why = "%s to open the key on its card" % NO_MLKEM
        elif theirs.get("kem") != fingerprint(ours):
            why = "the key on its card was made for another key of this network (its seed changed since)"
        else:
            try:
                ct = theirs["ct"]
                got = derive(decapsulate(seed, resolve, ct), own_key, their_key, base64.b64decode(ct))
            except (KiwiError, OSError, ValueError) as e:
                why = "the key on its card could not be opened: %s" % e
            if got and got[1] != theirs.get("check"):
                got, why = None, "the key on its card does not check out (made for another key of this network)"
        made = int(theirs.get("made") or 0)
        if got and held and held[0] == got[0] and holds.get("check") != held[2]:
            # taken before: it has not seen this network's card yet, or the card is from before it did
            return ("unchanged" if confirmed else "unconfirmed"), ""
        if got and not (held and held[0] == got[0]) and (made, their_key) > (newest, own_key):
            _put(resolve, PSK_FILE, partner, (got[0], made, got[1], 0))
            _put(resolve, OFFER_FILE, partner, None)
            return "taken", ""
    if held and holds.get("check") == held[2]:
        _confirm(resolve, partner, hrow)
        return "same", why
    if held and _older(written, held[1]):                     # a card from before this network's key
        return ("unchanged" if confirmed else "kept"), why
    cannot = (why or no_kem) if not kem else ("" if kem_public(seed, resolve) else NO_MLKEM)
    if offer and not kem:
        if _older(written, offer[1]):
            return "waiting", why                             # a card from before the key made here
        _put(resolve, OFFER_FILE, partner, None)              # it can never take the key made here
        offer = None
    if offer and their_made <= offer[1]:
        return "waiting", why                                 # it holds none, or an older one: it takes this one
    if held and not offer and their_made <= held[1] and not cannot:
        return "kept", why                                    # it lost the key (a store from before it): it takes this card
    if cannot:
        # no new key can be made, and the partner's card (no older than this network's key) shows none or
        # another one: none here either, so that both go without one and the link comes up
        return ("dropped" if _drop(resolve, partner) else ("plain" if not for_us else "none")), cannot
    try:
        secret, ciphertext = encapsulate(resolve, kem)
    except (KiwiError, OSError) as e:
        return ("dropped" if _drop(resolve, partner) else ("plain" if not for_us else "none")), "no key could be made: %s" % e
    key, chk = derive(secret, own_key, their_key, base64.b64decode(ciphertext))
    made = _parity(max(int(time.time()), their_made + 1, int(theirs.get("made") or 0) + 1, newest + 1), own_key, their_key)
    _put(resolve, OFFER_FILE, partner, (key, made, chk, fingerprint(kem), ciphertext))
    return ("made" if for_us else "plain-made"), why
