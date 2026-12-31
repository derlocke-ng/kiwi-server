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
        domain: kiwi2.internal       #   … and its names here
      our_alias: kiwi.internal       # how that network sees this one
      ca: |                          # its CA's certificate, from its card: offered to this
        -----BEGIN CERTIFICATE-----  #   network's devices when it can sign only its own names
        ...
      ca_was: |                      # the CA before it, while its rotation is under way (linkinfo.py)
      ca_since: 2026-12-22           # when this network learned its CA over the link
      our_name: kiwi                 # the name this network gave itself in this link (network_name)
      ended: 2026-12-29              # that network ended the link and said so over it (linkinfo.py)

The exit rides the link: the master is not a client of the partner's VPN server.

The master's vpn-server and the nodes' reverse-proxy get their settings from it at load time.
"""
import base64
import contextlib
import hashlib
import ipaddress
import os
import re
import secrets

import yaml

from . import config, fleetstate, util
from .util import KiwiError

FILE = "federation.yaml"
KEYS = ("endpoint", "public_key", "mesh", "domain", "dns", "share", "from", "as", "exit", "internet", "groups", "seen_as", "ca",
        "ca_was", "ca_since", "ended", "our_alias", "alias_ca")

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


def partners(fleet_dir, expand=True):
    p = os.path.join(fleet_dir, FILE)
    if not os.path.isfile(p):
        return {}
    try:
        data = yaml.safe_load(util.read_text(p)) or {}
    except yaml.YAMLError as e:
        raise KiwiError("%s: not valid YAML: %s" % (p, e))
    return checked(p, data, expand)


def checked(p, data, expand=True):
    """Check a whole file before writing it. The master's rules need ranges, the page keeps the groups by name."""
    if not isinstance(data, dict):
        raise KiwiError("%s: a linked network's name per entry" % p)
    out = {}
    for name, spec in data.items():
        if spec is not None and not isinstance(spec, dict):
            raise KiwiError("%s: %s holds its settings on lines under it" % (p, name if isinstance(name, str) else "a linked network"))
        spec = dict(spec or {})
        missing = [k for k in ("endpoint", "public_key", "mesh") if not spec.get(k)]
        if missing:
            raise KiwiError("%s: %s lacks %s" % (p, name, ", ".join(missing)))
        bad = field_problems(name, spec, card=False)
        if bad:         # what was taken before cards were looked at, or written by hand
            raise KiwiError("%s: %s: %s" % (p, name if isinstance(name, str) and _NAME.fullmatch(name) else "a linked network", "; ".join(bad)))
        for field in ("share", "from"):
            if spec.get(field) is not None and not isinstance(spec[field], list):
                raise KiwiError("%s: %s: %s takes a list" % (p, name, field))
        spec["share"] = [str(x) for x in spec.get("share") or []]
        bad = [x for x in spec["share"] if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*(:[0-9]{1,5})?", x)]
        if bad:         # (it goes into the master's firewall rules)
            raise KiwiError("%s: %s: share: %r is not a machine, a service like cloud.papaya or a port like papaya:22" % (p, name, bad[0]))
        spec["groups"] = {str(k): str(v) for k, v in (spec.get("groups") or {}).items()}
        sources = [str(x).strip() for x in spec.get("from") or []]
        ranges = [_source(p, name, spec, x) for x in sources]
        spec["from"] = ranges if expand else sources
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
            raise KiwiError("%s: %s is both this network's exit to the internet (exit) and let out through it (internet): "
                            "two networks cannot leave through each other" % (p, name))
        out[str(name)] = {k: spec.get(k) for k in KEYS}
    exits = [n for n, x in out.items() if x["exit"]]
    if len(exits) > 1:
        raise KiwiError("%s: only one linked network can be this network's exit to the internet, and these are: %s. Take it from all but one"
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


def whole_ending(p):
    """What to know of a partner whose domain is a whole ending of the Internet (com, kiwi), as config.domain_advice says it
    of this network's own; "" for any other. Said when the link is made, never refused: networks are called .kiwi."""
    domain = seen(p)[1].strip(".").lower()
    if not domain or "." in domain or not config.public_domain(domain):
        return ""
    return ("Its domain .%s is an ending of the Internet: its DNS server now answers your devices for every name that ends in it."
            % domain)


def moved(addr, frm, to):
    """An address of the network `frm` at the same place in `to` (10.9.0.1 in 10.9/16 -> 10.209.0.1)."""
    a, f, t = ipaddress.ip_address(addr), ipaddress.ip_network(frm), ipaddress.ip_network(to)
    if a not in f:              # not of that network: it stays where it is
        return str(a)
    return str(ipaddress.ip_address(int(t.network_address) + int(a) - int(f.network_address)))


def alias_label(name):
    """The same DNS label on both sides, also for a folder like My_Net."""
    return re.sub(r"[^a-z0-9-]", "-", name.lower()).strip("-") or "partner"


def alias_domain(name, number=1):
    """The first choice is the outside name. Leave room for a number even on older long names."""
    suffix = "" if number == 1 else "-%d" % number
    return alias_label(name)[:63 - len(suffix)].rstrip("-") + suffix + ".internal"


def numbered_alias(name, alias):
    number = re.search(r"-([1-9][0-9]{0,8})\.internal$", str(alias))
    return bool(number and int(number[1]) >= 2 and alias == alias_domain(name, int(number[1])))


def initial_alias(name, domain):
    """Both networks already know that the shared domain is taken."""
    first = alias_domain(name)
    return alias_domain(name, 2) if first == domain.lower().strip(".") else first


def our_alias(name, domain, found):
    """A new link records both directions. An older link used the shared domain."""
    for partner, p in found.items():
        if str(p.get("domain") or "").lower() == str(domain).lower():
            if p.get("our_alias"):
                return p["our_alias"]
            other = (p.get("seen_as") or {}).get("domain")
            if other == alias_domain(partner):
                return initial_alias(name, domain)
            return "%s.%s" % (alias_label(name), domain)
    return None


def take_alias(fleet, partner, entry, alias):
    """A partner may number our outside name if its first choice was taken. It cannot pick another domain."""
    domain = str(fleet.defaults.get("domain") or "home")
    name = network_name(fleet.dir, domain)
    current = our_alias(name, domain, {partner: entry})
    if not alias or alias == current:
        return current
    if (current != initial_alias(name, domain) or not numbered_alias(name, alias)
            or alias in own_domains(fleet) or alias in [h.hostname.lower() for h in fleet.hosts.values()]):
        raise KiwiError("The other network sent an unexpected name for this network.")
    return alias


def save_alias(fleet, partner, alias):
    data = _links(fleet.dir)
    if data[partner].get("our_alias") != alias:
        data[partner]["our_alias"] = alias
        util.write_text(fleet.resolve_path(FILE), dump(data), 0o644)


def _links(fleet_dir):
    """federation.yaml as written ({partner: entry}), {} without one; partners() reads it for the master."""
    try:
        data = yaml.safe_load(util.read_text(os.path.join(fleet_dir, FILE))) or {}
    except (OSError, yaml.YAMLError):
        return {}
    return data if isinstance(data, dict) else {}


def ensure_name(fleet):
    """Only link writers call this. Read again under the lock in case another writer got there first."""
    from . import fleettext
    with util.dir_lock(fleet.dir, None):
        text = util.read_text(fleet.path)
        data = yaml.safe_load(text)
        defaults = dict(data.get("defaults") or {})
        if defaults.get("outside_name"):
            if not _NAME.fullmatch(str(defaults["outside_name"])):
                raise KiwiError("The outside name in the fleet file is invalid.")
            return str(defaults["outside_name"])
        domain = str(defaults.get("domain") or "home").strip(".").split(".")[0]
        label = config.dns_label(config.network_label(defaults.get("network_label"))) or config.dns_label(domain) or "home"
        name = label + "-" + "".join(secrets.choice("abcdefghjkmnpqrstuvwx23456789") for _ in range(4))
        updated = fleettext.put(text, ["defaults", "outside_name"], name)
        if updated is None:
            data["defaults"] = dict(defaults, outside_name=name)
            updated = yaml.safe_dump(data, sort_keys=False, allow_unicode=True, width=1000)
        util.write_text(fleet.path, updated, 0o600)
        return name


def network_name(fleet_dir, domain="", outside=None):
    """Read the name without making one. Links made before our_name used the folder."""
    folder = os.path.basename(os.path.abspath(fleet_dir).rstrip("/"))
    links = _links(fleet_dir)
    kept = [str(x["our_name"]) for x in links.values() if isinstance(x, dict) and x.get("our_name")
            and _NAME.fullmatch(str(x["our_name"]))]
    if kept:
        return max(kept, key=kept.count)        # one name in every link; else the most common, the first of those
    if links:
        return folder
    if outside is None:
        path = os.path.join(fleet_dir, "fleet.yaml")
        if os.path.isfile(path):
            defaults = (yaml.safe_load(util.read_text(path)) or {}).get("defaults") or {}
            outside = defaults.get("outside_name")
    if outside and _NAME.fullmatch(str(outside)):
        return str(outside)
    if os.environ.get("KIWI_CONTROL_HOST") or fleetstate.kept_elsewhere(fleet_dir):
        label = str(domain or "").strip(".").split(".")[0].lower()
        if LABEL.fullmatch(label):
            return label
    return folder


def _source(p, name, spec, x):
    """One `from` entry as the address range the master's firewall takes: a group of the
    partner by its name, or an address or range in its mesh."""
    x = str(x).strip()
    if x in spec["groups"]:
        x = spec["groups"][x]
    try:
        net = ipaddress.ip_network(x, strict=False)
    except ValueError:
        raise util.Worded("%s: %s: from: %s is neither an address nor a group of %s (its groups: %s; kiwi-server "
                          "link fills them in)" % (p, name, x, name, ", ".join(sorted(spec["groups"])) or "none known"),
                          "%s: %s: from: %s is neither an address nor a group of %s (its groups: %s; taking its link file "
                          "again fills them in)" % (p, name, x, name, ", ".join(sorted(spec["groups"])) or "none known"))
    try:
        inside = net.subnet_of(ipaddress.ip_network(str(spec["mesh"]), strict=False))
    except (TypeError, ValueError):
        inside = False
    if not inside:
        raise KiwiError("%s: %s: from: %s is not in its VPN subnet %s: nothing else comes over the link"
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
        bad.append("Its name can contain letters, digits, dots, dashes and underscores.")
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
    # (written by hand too: a range with its prefix, never the Internet or one address)
    if not (private(spec.get("mesh"), True) if card else only("0-9./", spec.get("mesh")) and "/" in spec["mesh"]
            and private(spec["mesh"], True)):
        bad.append("mesh is its VPN subnet, private and a /16 or smaller, like 10.37.0.0/16")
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
        bad.append("seen_as is {mesh: a VPN subnet, domain: a name ending}")
    if not card and spec.get("our_alias") and not (isinstance(spec["our_alias"], str) and _HOST.fullmatch(spec["our_alias"])):
        bad.append("The alias must be a domain.")
    for k in ("ca", "ca_was", "alias_ca"):
        ca = spec.get(k)
        if not unset(ca) and (not only(r"A-Za-z0-9+/=\n -", ca) or (card and not ca.startswith("-----BEGIN CERTIFICATE-----"))):
            bad.append("%s is not a certificate" % k)
    return bad


def same_network(entry, card):
    """Is a linked network's entry here the network of this link file under another name (its folder renamed
    since): the same VPN subnet, and its master's address or its link key?"""
    return entry.get("mesh") == card.get("mesh") and (entry.get("endpoint") == card.get("endpoint")
                                                       or entry.get("public_key") == card.get("public_key"))


def linked_as(found, name, card):
    """The name the network of a link file (`card`, read as it is) is a linked network under here (`found`:
    partners()), or None: its own name, or the one it had."""
    if name in found:
        return name
    return next((n for n, x in found.items() if same_network(x, card)), None)


def read_card(path):
    try:
        data = yaml.safe_load(util.read_text(path)) or {}
    except (OSError, yaml.YAMLError) as e:
        raise KiwiError("%s: not a link file: %s" % (path, e))
    if not isinstance(data, dict) or data.get("federation") != 1 or not data.get("name"):
        raise util.Worded("%s: not a link file (kiwi-server link NETWORK --invite writes one)" % path,
                          "%s: not a link file (the other network's Linked networks saves one)" % path)
    missing = [k for k in ("endpoint", "public_key", "mesh") if not data.get(k)]
    if missing:
        raise KiwiError("%s: the link file lacks %s" % (path, ", ".join(missing)))
    bad = field_problems(data["name"], data)
    if bad:
        raise KiwiError("%s: not taken: %s" % (path, "; ".join(bad)))
    out = {k: data[k] for k in CARD if k in data}
    req = data.get("requests") or {}
    if not isinstance(req, dict) or any(not LABEL.fullmatch(str(k)) or "BEGIN CERTIFICATE REQUEST" not in str(v) for k, v in req.items()):
        raise KiwiError("%s: its requests are not {machine: certificate request}" % path)
    if req:
        out["requests"] = {str(k): str(v) for k, v in req.items()}
    return str(data["name"]), out


# a linked network whose link file brought no CA: what brings it, as each side says it (the owner: people get words,
# codes or buttons; the command line keeps its command, the page and Kiwi point to Linked networks' own Link network)
NO_CA = "its link file brought no CA"
NO_CA_AGAIN = {"cli": "link it again (kiwi-server link) to bring it", "page": "take their link file again to bring it"}


def own_domains(fleet):
    """Every domain of this network: its own, and those its machines have besides (a machine's `domain` or `hostname`)."""
    return sorted({str(d).strip(".").lower() for d in [fleet.defaults.get("domain") or "home"] + [h.domain for h in fleet.hosts.values()] if d})


def ca_offer(entry, own_domain, permitted, side="cli"):
    """(may this network's devices import the partner's CA, why not). `own_domain`: this network's, or a list
    of them (own_domains). `permitted`: the domains its
    certificate may sign names under (certs.ca_permitted), None for any. Only when every one is
    the partner's own domain or below it, and none is this network's domain, above or below it
    (a translated partner has this network's domain: its CA could sign this network's names).
    `side`: "cli" or "page", whose words say what brings a CA that is missing (NO_CA_AGAIN)."""
    if not entry.get("ca"):
        return False, "%s: %s" % (NO_CA, NO_CA_AGAIN.get(side) or NO_CA_AGAIN["cli"])
    if not permitted:
        return False, "its CA is not limited to its own names: it could sign any name"
    theirs = str(entry.get("domain") or "").strip(".").lower()
    own = [str(d or "").strip(".").lower() for d in ([own_domain] if own_domain is None or isinstance(own_domain, str) else own_domain)]

    def under(name, dom):
        return bool(dom) and (name == dom or name.endswith("." + dom))
    foreign = [d for d in permitted if not under(d, theirs)]
    if foreign:
        return False, "its CA may sign names under .%s, which are not its own (.%s)" % (foreign[0], theirs or "?")
    public = [d for d in permitted if config.public_domain(d)]
    if public:
        return False, ("its CA may sign names under .%s, a domain of the Internet: nobody here can tell whose it is. Its sites need "
                       "a public certificate" % public[0])
    mine = [d for d in permitted if any(under(d, o) or under(o, d) for o in own)]
    if mine:
        return False, "its CA may sign names under .%s, this network's own" % mine[0]
    return True, "it can sign names under .%s only" % ", .".join(permitted)


def device_ca(entry):
    """A local alias CA replaces the partner CA only for devices. The usual offer checks still apply."""
    alias = (entry.get("seen_as") or {}).get("domain")
    if entry.get("alias_ca") and alias and alias.endswith(".internal"):
        return dict(entry, domain=alias, ca=entry["alias_ca"], ca_was=None)
    return entry


def for_nodes(found, own_domain, ranges=()):
    """What a node needs to ask a linked network's services itself (StackSpec.linked in kiwi-modules), as Nextcloud does for a
    share between two clouds: the VPN subnet it sees the network at, and its CA where `ca_offer` offers it; while that CA
    rotates also the one before. `ranges`: [(what, network)] of this node; a linked network whose addresses are among them is
    left out: the node's own LAN or containers would go to it. (what they have for it, by `clash`)"""
    from . import certs
    out = []
    for name, p in sorted((found or {}).items()):
        p = device_ca(p)
        cas = []
        for pem in (p.get("ca"), p.get("ca_was")):
            try:
                if pem and ca_offer(dict(p, ca=pem), own_domain, certs.ca_permitted(pem))[0]:
                    cas.append(str(pem))
            except KiwiError:           # not a certificate: nothing here trusts it
                continue
        if not clash(p, ranges):
            out.append({"name": name, "mesh": seen(p)[0], "cas": cas})
    return out


def node_ranges(fleet, host):
    """[(what, network)]: the addresses a node reaches by a way of its own: the VPN's, its LAN and VLANs, its containers'."""
    from kiwimodules.modules import DEFAULT_SUBNET
    net = host.cfg.get("network") or {}
    found = [("the VPN", fleet.mesh_of(m)) for m in fleet.masters()] + [("its LAN", net.get("address"))]
    found += [("its VLAN %s" % v.get("id"), v.get("address")) for v in net.get("vlans") or [] if isinstance(v, dict)]
    found.append(("its containers", (host.role_settings_raw or {}).get("docker_subnet") or DEFAULT_SUBNET["node"]))
    out = []
    for what, sub in found:
        with contextlib.suppress(ValueError):       # (none, or DHCP)
            out.append((what, ipaddress.ip_network(str(sub), strict=False)))
    return out


def clash(p, ranges):
    """Which of `ranges`, [(what, network)], has addresses that the linked network `p` is seen at here; "" for none."""
    try:
        mesh = ipaddress.ip_network(seen(p)[0], strict=False)
    except ValueError:
        return ""
    return next((what for what, net in ranges if net.version == mesh.version and net.overlaps(mesh)), "")


def exit_through(fleet_dir):
    """The partner this network leaves to the internet through, or None."""
    return next((n for n, x in partners(fleet_dir).items() if x["exit"]), None)


def with_addresses(found, mesh):
    """Each partner's `as`, where it is not given: the last /24 of this mesh, one address per
    partner in the order of their names (10.9.255.1, .2, … in 10.9.0.0/16); one that is given to another partner (keep_addresses)
    is left out."""
    net = ipaddress.ip_network(mesh, strict=False)
    base, given = int(net.broadcast_address) - 255, {str(p["as"]) for p in found.values() if p.get("as")}
    free = (a for a in (str(ipaddress.ip_address(base + i)) for i in range(1, 256)) if a not in given)
    for name in sorted(found):
        if not found[name].get("as"):
            found[name]["as"] = next(free)
    return found


def keep_addresses(data, now):
    """federation.yaml's entries (`data`) with the `as` each has `now` ({partner: address}) written in. The machines' web servers tell
    the partners apart by it: with the order of the names alone, one partner less or more gave the next one another address, and until
    a machine was applied too its web server took one linked network for the other."""
    for name, entry in data.items():
        if isinstance(entry, dict) and not entry.get("as") and now.get(name):
            entry["as"] = now[name]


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
    # `allow`: who has this whole node. Its proxy takes a partner's visitors only from these and from a name's own `allow`
    return {"names": names, "deny": deny, "allow": [p["as"] for p in found.values() if p["as"] not in deny]} if found else {}


def admin_rules(rules, found, host, admin, domain, words=None):
    """`node_rules` with the node's admin pages (`admin`: their full names) closed to every
    partner, also one that is given the whole node: an admin page opens for a partner only
    when it is named in its share. `words` as in access.node_rules."""
    if not found or not (admin or words):
        return rules
    everyone = [p["as"] for p in found.values() if p.get("as")]
    # the rest (the name a partner of this network's own domain gives it: alias) as it was
    rules = dict(rules or {}, names=dict((rules or {}).get("names") or {}), deny=list((rules or {}).get("deny") or []))
    for site, word in (words or {}).items():     # paste.papaya in Access rules, paste.home in nginx
        given = rules["names"].get("%s.%s.%s" % (word, host, domain))
        if given:
            rules["names"][site] = given
    for site in admin or ():
        short = site[:-len(domain) - 1] if site.endswith("." + domain) else site        # control.papaya
        ways = {short} | ({"%s.%s" % (words[site], host)} if site in (words or {}) else set())
        allow = [p["as"] for p in found.values() if p.get("as") and ways & set(p["share"])]
        rules["names"][site] = {"allow": allow, "deny": everyone}
    return rules


def inject(fleet_dir, data):
    """Fill the settings in from federation.yaml before the fleet's hosts are made. It alone says them: what a release before 2.451.0
    left of them in the fleet file, with an app that moved, is of a link that may have ended since."""
    found = partners(fleet_dir)
    if not isinstance(data, dict):
        return
    for cfg in (data.get("hosts") or {}).values() if isinstance(data.get("hosts"), dict) else ():
        for role, app in (("master", "vpn-server"), ("node", "reverse-proxy")):
            block = cfg.get(role) if isinstance(cfg, dict) else None
            there = block.get(app) if isinstance(block, dict) else None
            if isinstance(there, dict) and "federation" in there:
                block[app] = {k: v for k, v in there.items() if k != "federation"}
    if not found:
        return
    defaults = data.get("defaults") or {}
    domain = defaults.get("domain") or "home"
    alias = our_alias(network_name(fleet_dir, domain), domain, found)
    for p in found.values():                # the partner's CA is for this network's devices, not its machines
        for k in ("ca", "ca_was", "ca_since", "ended", "our_alias", "alias_ca"):
            p.pop(k, None)
    mesh = (defaults.get("master") or {}).get("mesh_subnet") or "10.8.0.0/16"
    masters = [cfg.get("master") or {} for cfg in (data.get("hosts") or {}).values() if isinstance(cfg, dict)
               and (cfg.get("role") or defaults.get("role")) == "master"]
    if len(masters) == 1 and isinstance(masters[0], dict):    # a second master's range for phones is not the VPN subnet
        mesh = masters[0].get("mesh_subnet") or mesh
    with_addresses(found, mesh)
    for p in found.values():                # what the master's link needs of a translated partner
        if p.get("seen_as"):
            sa = dict(p["seen_as"])
            if sa.get("mesh") and p.get("dns"):
                sa["dns"] = moved(p["dns"], p["mesh"], sa["mesh"])
            # this master's own address on the link: one the partner does not have itself
            sa["link"] = str(ipaddress.ip_address(int(ipaddress.ip_network(mesh, strict=False).broadcast_address) - 1))
            p["seen_as"] = sa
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
            if alias:
                rules = dict(rules or {}, alias={"domain": domain, "as": alias})
            if rules:
                block["reverse-proxy"] = dict(block.get("reverse-proxy") or {}, federation=rules)



HEAD = ("# federation.yaml — the linked networks and what each may reach here "
        "(docs/design/federation.md).\n# kiwi-server link writes the link; share and from are yours.\n")


class _Dumper(yaml.SafeDumper):
    pass


_Dumper.add_representer(str, lambda d, v: d.represent_scalar("tag:yaml.org,2002:str", v, style="|" if "\n" in v else None))


def card_text(name, entry, requests=None):
    """A card as its file has it. `requests`: {machine: certificate request}, for a partner that
    has this network's domain to sign the names it gives those machines (translated at the link)."""
    c = card(name, entry)
    if requests:
        c["requests"] = dict(sorted(requests.items()))
    return ("# %s's link file for a linked network (kiwi-server link NETWORK --accept THIS). Nothing secret.\n" % name
            + yaml.dump(c, Dumper=_Dumper, sort_keys=False, default_flow_style=None, allow_unicode=True))


LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")


def signed_text(by, them, certs, alias=None):
    """What a network sends back to a partner whose machines' names it signed: {machine: fullchain}."""
    data = {"federation-signed": 1, "by": by, "for": them, "certs": dict(sorted(certs.items()))}
    if alias:
        data["alias"] = alias
    return ("# %s's certificates for %s's machines, as %s calls them (kiwi-server link NETWORK --accept THIS). "
            "Nothing secret.\n" % (by, them, by)
            + yaml.dump(data,
                        Dumper=_Dumper, sort_keys=False, default_flow_style=None, allow_unicode=True))


def dump(data):
    """federation.yaml's text: the head, then the partners; a CA's certificate as a block."""
    return HEAD + yaml.dump(data, Dumper=_Dumper, sort_keys=False, default_flow_style=None, allow_unicode=True)


def proposed(fleet_dir, partner, entry, our_name=None, flags=None, now=None):
    """One partner's entry, its share and from kept when it is there already (by its name, or by
    its mesh and endpoint or key when its folder was renamed). `our_name`: the name this network's link file gave it
    (network_name), kept in this link and in each one that kept none yet; the one a link has stays. `now`: the address each link has
    (addresses): it keeps that beside the new one.
    The name it is written under and the checked text, so both sides can be checked before either changes."""
    p = os.path.join(fleet_dir, FILE)
    data = (yaml.safe_load(util.read_text(p)) or {}) if os.path.isfile(p) else {}
    partner = linked_as(data, partner, entry) or partner
    old = data.get(partner) or {}
    if old and all(old.get(k) != entry.get(k) for k in ("mesh", "endpoint", "public_key")):
        raise KiwiError("%s is already the name of the linked network at %s. Give the other one a different name, or, when "
                        "it is the same network set up anew, end the old link first." % (partner, old.get("endpoint")))
    entry = dict(entry, share=old.get("share") or [], **{"from": old.get("from") or []})
    if not entry.get("ca"):                 # a card without one keeps the CA there
        entry.pop("ca", None)
        if old.get("ca"):
            entry["ca"] = old["ca"]
    if not entry.get("seen_as"):            # only when its mesh or domain is this network's own
        entry.pop("seen_as", None)
    if old.get("ca") and old.get("ca_was") and entry.get("ca") == old["ca"] + old["ca_was"]:
        entry["ca"] = old["ca"]            # the link file gives the same two together, the report kept them apart
    if entry.get("ca") == old.get("ca"):    # a new address or link key in the middle of a CA rotation
        for k in ("ca_was", "ca_since"):
            if k in old:
                entry[k] = old[k]
    for k in ("as", "exit", "internet"):    # the owner's, like share and from
        if k in old:
            entry[k] = old[k]
    for k, v in (flags or {}).items():
        if v:
            entry[k] = v
        else:
            entry.pop(k, None)
    if old.get("our_name") or our_name:
        entry["our_name"] = str(old.get("our_name") or our_name)
    data[partner] = entry
    if our_name:
        for x in data.values():             # links from before names were kept: made with the name it has now
            if isinstance(x, dict) and not x.get("our_name"):
                x["our_name"] = str(our_name)
    keep_addresses(data, now or {})
    checked(p, data)
    return partner, dump(data)


def write(fleet_dir, partner, entry, our_name=None, now=None):
    partner, text = proposed(fleet_dir, partner, entry, our_name, now=now)
    util.write_text(os.path.join(fleet_dir, FILE), text, 0o644)
    return partner


def set_share(fleet_dir, partner, share):
    """What one partner may reach here, the rest of the file as it is."""
    p = os.path.join(fleet_dir, FILE)
    data = (yaml.safe_load(util.read_text(p)) or {}) if os.path.isfile(p) else {}
    if partner not in data:
        raise KiwiError("%s: no linked network called %s" % (p, partner))
    data[partner] = dict(data[partner] or {}, share=list(share))
    util.write_text(p, dump(data), 0o644)


def set_ca(fleet_dir, partner, ca, was, since=None):
    """The CA of one partner as it said it over the link (linkinfo.take), the one before it (`was`) while its rotation is
    under way, and since when (a date) the CA is this one; the rest of the file as it is."""
    p = os.path.join(fleet_dir, FILE)
    data = yaml.safe_load(util.read_text(p)) or {}
    entry = data[partner] = dict(data[partner], ca=ca)
    for k, v in (("ca_was", was), ("ca_since", since)):
        if v:
            entry[k] = v
        elif k == "ca_was":
            entry.pop(k, None)
    util.write_text(p, dump(data), 0o644)


def set_ended(fleet_dir, partner, since):
    """Since when (a date) a partner says over the link that it ended it (linkinfo.take); "": it does not say so any more. The rest of
    the file as it is: whoever runs this network ends the link here."""
    p = os.path.join(fleet_dir, FILE)
    data = yaml.safe_load(util.read_text(p)) or {}
    data[partner] = {k: v for k, v in data[partner].items() if k != "ended"}
    if since:
        data[partner]["ended"] = since
    util.write_text(p, dump(data), 0o644)


def addresses(fleet):
    """{partner: the address of this VPN subnet its connections come from (`as`)}, as the machines have it (inject)."""
    for m in fleet.masters():
        found = ((m.role_settings_raw or {}).get("vpn-server") or {}).get("federation")
        if found:
            return {n: str(p["as"]) for n, p in found.items() if p.get("as")}
    return {}


def without(fleet, partner):
    """federation.yaml's text without one partner, the others at the addresses they have; None: it is in there no more."""
    p = os.path.join(fleet.dir, FILE)
    data = (yaml.safe_load(util.read_text(p)) or {}) if os.path.isfile(p) else {}
    if partner not in data:
        return None
    keep_addresses(data, addresses(fleet))
    del data[partner]
    return dump(data)


def named_in(text, partner):
    """[(where in the fleet file, the list without it)]: the VPN groups' rules (reach, block) that name a linked network. A block that is
    also a word of the rules (internet, admin …) or a machine's name stays: it goes on blocking that one."""
    from .access import RESERVED
    data, out = yaml.safe_load(text) or {}, []
    defaults = data.get("defaults") if isinstance(data.get("defaults"), dict) else {}
    blocks = [(["defaults"], defaults)] + [(["hosts", n], h) for n, h in (data.get("hosts") or {}).items()]
    for at, block in blocks:
        for role, cfg in (block or {}).items() if isinstance(block, dict) else ():
            vs = cfg.get("vpn-server") if isinstance(cfg, dict) else None
            groups = vs.get("groups") if isinstance(vs, dict) else None
            for g, rules in groups.items() if isinstance(groups, dict) else ():
                for k in ("reach", "block"):
                    had = rules.get(k) if isinstance(rules, dict) else None
                    if k == "block" and (partner in RESERVED or partner in (data.get("hosts") or {})):
                        continue
                    left = [x for x in had if str(x).strip().lower() != partner] if isinstance(had, list) else had
                    if left != had:
                        out.append((at + [role, "vpn-server", "groups", g, k], left))
    return out


def set_flag(fleet_dir, partner, key, on):
    """`exit` or `internet` of one partner, the rest of the file as it is. `on` for exit can be a
    list of groups: the way out of those only."""
    p = os.path.join(fleet_dir, FILE)
    data = (yaml.safe_load(util.read_text(p)) or {}) if os.path.isfile(p) else {}
    if partner not in data:
        raise KiwiError("%s: no linked network called %s" % (p, partner))
    if on:
        data[partner][key] = list(on) if isinstance(on, (list, tuple)) else True
    else:
        data[partner].pop(key, None)
    util.write_text(p, dump(data), 0o644)

