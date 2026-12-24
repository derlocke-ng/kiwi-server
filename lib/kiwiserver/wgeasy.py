"""The master's wg-easy, driven from here: enrolling a node, a phone, a
router means one API call instead of a trip to the web page.

This speaks the API of the weejewel/wg-easy line, the image the vpn-server
module runs: a session cookie from the admin password, clients as JSON, the
client config as text. The newer wg-easy line has a different API; a second
class with the same four methods is the place for it.
"""
import http.cookiejar
import ipaddress
import json
import re
import urllib.error
import urllib.parse
import urllib.request

from .util import KiwiError


class WgEasy:
    def __init__(self, url, password):
        self.url = url.rstrip("/")
        self.password = password
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))

    def _call(self, method, path, body=None, raw=False):
        data = None
        headers = {"Accept": "application/json, text/plain"}
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(self.url + path, data=data, method=method, headers=headers)
        try:
            with self.opener.open(req, timeout=30) as resp:
                payload = resp.read()
        except urllib.error.HTTPError as e:
            detail = (e.read() or b"").decode(errors="replace").strip()
            try:
                detail = json.loads(detail).get("error") or detail
            except ValueError:
                pass
            raise KiwiError("wg-easy %s %s: %s %s" % (method, path, e.code, detail[:200]))
        except urllib.error.URLError as e:
            raise KiwiError("wg-easy at %s is not reachable: %s" % (self.url, e.reason))
        if raw:
            return payload.decode(errors="replace")
        return json.loads(payload.decode() or "null") if payload else None

    def login(self):
        self._call("POST", "/api/session", {"password": self.password})
        return self

    def clients(self):
        return self._call("GET", "/api/wireguard/client") or []

    def client(self, name):
        for c in self.clients():
            if c.get("name") == name:
                return c
        return None

    def create(self, name):
        self._call("POST", "/api/wireguard/client", {"name": name})
        c = self.client(name)
        if c is None:
            raise KiwiError("wg-easy made %r but does not list it" % name)
        return c

    def delete(self, client_id):
        self._call("DELETE", "/api/wireguard/client/%s" % client_id)

    def set_address(self, client_id, address):
        self._call("PUT", "/api/wireguard/client/%s/address" % client_id, {"address": address})

    def configuration(self, client_id):
        return self._call("GET", "/api/wireguard/client/%s/configuration" % client_id, raw=True)


def next_address(subnet, taken, exclude=()):
    """The lowest free host address in a group's subnet: wg-easy hands out
    10.8.0.x itself; a group member is moved into the group's range."""
    net = ipaddress.IPv4Network(subnet)
    used = {str(a).split("/")[0] for a in taken} | set(exclude)
    for ip in net.hosts():
        if str(ip) not in used and ip != net.network_address + 1 and ip != net.network_address:
            return str(ip)
    raise KiwiError("no free address left in %s" % subnet)


DEVICE_MTU = 1280   # a phone or laptop roams: mobile networks and tunnels inside tunnels carry less than a home line


def with_mtu(config_text, mtu):
    """The client config with `MTU = mtu` in its [Interface]. A device's tunnel has to fit
    every network it will ever sit in; packets that are too big vanish there without a word
    (pages load, uploads hang)."""
    lines = config_text.splitlines()
    if any(re.match(r"^\s*MTU\s*=", x) for x in lines):
        return "\n".join("MTU = %d" % mtu if re.match(r"^\s*MTU\s*=", x) else x for x in lines) + "\n"
    try:
        at = next(i for i, x in enumerate(lines) if x.strip() == "[Peer]")
    except StopIteration:
        raise KiwiError("the config has no [Peer] section")
    while at > 0 and not lines[at - 1].strip():     # the end of [Interface], before the empty line
        at -= 1
    lines.insert(at, "MTU = %d" % mtu)
    return "\n".join(lines) + "\n"


def split_tunnel(config_text, allowed):
    """The client config with AllowedIPs narrowed to the mesh: a device that
    should reach the network but keep its own internet."""
    out, done = [], False
    for line in config_text.splitlines():
        if re.match(r"^\s*AllowedIPs\s*=", line):
            out.append("AllowedIPs = %s" % allowed)
            done = True
        else:
            out.append(line)
    if not done:
        raise KiwiError("the config has no AllowedIPs line")
    return "\n".join(out) + "\n"


def _sections(config_text):
    """[(section, [(key, value)])] of a WireGuard config, comments and empty lines left out."""
    out = []
    for line in config_text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            out.append((line[1:-1], []))
        elif "=" in line and out:
            k, v = line.split("=", 1)
            out[-1][1].append((k.strip(), v.strip()))
    return out


def private_key(config_text):
    """The PrivateKey of a client config, or ''."""
    for name, pairs in _sections(config_text):
        if name == "Interface":
            return next((v for k, v in pairs if k == "PrivateKey"), "")
    return ""


def public_key(private):
    """The WireGuard public key of a private key (base64)."""
    import base64
    from .federation import _x25519_base
    try:
        raw = base64.b64decode(private, validate=True)
    except ValueError:
        raw = b""
    if len(raw) != 32:
        raise KiwiError("not a WireGuard private key")
    return base64.b64encode(_x25519_base(raw)).decode()


def with_key(config_text, private):
    """The config with another PrivateKey line."""
    # (within its line: an empty PrivateKey line took the one below it along, the Address)
    return re.sub(r"(?m)^([ \t]*PrivateKey[ \t]*=)[ \t]*.*$", lambda m: m.group(1) + " " + private, config_text, count=1)


def is_public_key(text):
    """A WireGuard public key as a phone sends the one it made: 44 letters and digits ending in =, the way
    a linked network's key is checked (federation._KEY)."""
    from .federation import _KEY
    return isinstance(text, str) and bool(_KEY.fullmatch(text))


def keyless(config_text):
    """The config with an empty PrivateKey line (docs/design/phone-vpn.md): for a device whose key was
    made on it, which puts its own key there. The line is added when the config has none."""
    if re.search(r"(?m)^[ \t]*PrivateKey[ \t]*=", config_text):
        return re.sub(r"(?m)^([ \t]*PrivateKey[ \t]*=).*$", lambda m: m.group(1) + " ", config_text, count=1)
    if not re.search(r"(?m)^[ \t]*\[Interface\][ \t]*$", config_text):
        raise KiwiError("the config has no [Interface] section")
    return re.sub(r"(?m)^([ \t]*\[Interface\][ \t]*)$", lambda m: m.group(1) + "\nPrivateKey = ", config_text, count=1)


def own_key(config_text):
    """Was this device's key made on the device itself (docs/design/phone-vpn.md)? Its config's [Interface] has
    an empty PrivateKey line (keyless): there is nothing here to scan or import, its config is on the phone."""
    iface = next((p for n, p in _sections(config_text or "") if n == "Interface"), None)
    return iface is not None and [v for k, v in iface if k == "PrivateKey"] == [""]


_NAMED = re.compile(r"(?m)^# PublicKey = ([A-Za-z0-9+/]{43}=)[ \t]*$")


def config_public(config_text):
    """The public key a client config runs with: the one it names ("# PublicKey = ...": a key made on the machine, whose
    PrivateKey line is empty here), else the one of its private key. "" for a config with neither."""
    m = _NAMED.search(config_text or "")
    if m:
        return m.group(1)
    private = private_key(config_text or "")
    return public_key(private) if private else ""


def with_own_key(config_text, public, preshared, private=""):
    """A machine's config with another key of its own: named by its public half, its PrivateKey line empty unless the key
    was made here, and the preshared key that goes with it."""
    text = _NAMED.sub("", config_text).replace("[Interface]\n\n", "[Interface]\n", 1)
    text = keyless(text) if not private else with_key(text, private)
    text = re.sub(r"(?m)^([ \t]*PrivateKey[ \t]*=)", lambda m: "# PublicKey = %s\n%s" % (public, m.group(1)), text, count=1)
    if not re.search(r"(?m)^[ \t]*PresharedKey[ \t]*=", text):
        return re.sub(r"(?m)^([ \t]*\[Peer\][ \t]*)$", lambda m: "%s\nPresharedKey = %s" % (m.group(1), preshared), text, count=1)
    return re.sub(r"(?m)^([ \t]*PresharedKey[ \t]*=).*$", lambda m: "%s %s" % (m.group(1), preshared), text, count=1)


OWN_KEY = "%s made its own WireGuard key; its WireGuard config is on the phone."


def join_configs(parts):
    """One config for a device on several masters (docs/design/one-address.md): [(config, range)] with the exit's
    master first, each config issued by its master with the same key and the same address. One [Interface] with the
    device's one address (at the size of the VPN subnet), every DNS server, the smallest MTU; one [Peer] per master.
    The first keeps what its config sends through it (the Internet too, for a device that sends everything); each other
    one carries its range only. WireGuard gives a range to one peer: an app that follows the masters moves the first
    peer's ranges to the master in use, which takes the device at the same address."""
    key, addresses, dns, mtus, peers, own = None, [], [], [], [], None
    nets = [ipaddress.ip_network(m, strict=False) for _t, m in parts]
    for i, (text, mesh) in enumerate(parts):
        secs = _sections(text)
        iface = next((p for n, p in secs if n == "Interface"), None)
        peer = next((p for n, p in secs if n == "Peer"), None)
        if iface is None or peer is None:
            raise KiwiError("a config without [Interface] or [Peer]")
        k = next((v for n, v in iface if n == "PrivateKey"), "")
        if key is None:
            key = k
        elif k != key:
            raise KiwiError("the masters gave the device different WireGuard keys")
        net = ipaddress.ip_network(mesh, strict=False)
        for n, v in iface:
            if n == "Address":
                for a in (x.strip() for x in v.split(",") if x.strip()):
                    ip = ipaddress.ip_interface(a).ip
                    if own is None:
                        own = ip
                        inside = next((n for n in nets if ip in n), None)       # the VPN subnet: the first master's range
                        addresses.append("%s/%d" % (ip, inside.prefixlen) if inside is not None else a)
                    elif ip != own:
                        raise KiwiError("the masters gave the device different VPN addresses (%s, %s): it has one, on every master"
                                        % (own, ip))
            elif n == "DNS":
                dns += [x.strip() for x in v.split(",") if x.strip() and x.strip() not in dns]
            elif n == "MTU":
                mtus.append(int(v))
        if i:
            peer = [(n, str(net) if n == "AllowedIPs" else v) for n, v in peer]
        peers.append(peer)
    lines = ["[Interface]", "PrivateKey = %s" % key, "Address = %s" % ", ".join(dict.fromkeys(addresses))]
    if dns:
        lines.append("DNS = %s" % ", ".join(dns))
    if mtus:
        lines.append("MTU = %d" % min(mtus))
    for peer in peers:
        lines += [""] + ["[Peer]"] + ["%s = %s" % kv for kv in peer]
    return "\n".join(lines) + "\n"


def exit_first(config_text, meshes, first):
    """A device's one config (join_configs) with another master's peer first: the one that carries the Internet
    now (its group's exit changed). `meshes`: the range of each master in use; `first`: the range of the master
    that is to come first. No master is asked: the peers stay, only their order and what each carries change.
    The DNS server in that range comes first too. The device's one address stays. A config with one peer is returned
    as it is."""
    secs = _sections(config_text)
    iface = next((p for n, p in secs if n == "Interface"), None)
    peers = [p for n, p in secs if n == "Peer"]
    if iface is None or len(peers) < 2:
        return config_text
    nets = [ipaddress.ip_network(m, strict=False) for m in meshes]
    want = ipaddress.ip_network(first, strict=False)

    def allowed(peer):
        return [x.strip() for x in next((v for k, v in peer if k == "AllowedIPs"), "").split(",") if x.strip()]

    # every peer after the first carries its range only; the first one's range is the one left over
    of = {}
    for p in peers[1:]:
        got = allowed(p)
        if len(got) != 1:
            raise KiwiError("a peer after the first that carries more than its master's VPN subnet: not a config join_configs made")
        of[id(p)] = ipaddress.ip_network(got[0], strict=False)
    left = [n for n in nets if n not in of.values()]
    if len(left) != 1 or want not in nets:
        raise KiwiError("the config's peers are not the masters' ranges %s" % ", ".join(str(n) for n in nets))
    of[id(peers[0])] = left[0]
    was = left[0]
    if was == want:
        return config_text
    carried = [str(want) if _same(x, was) else x for x in allowed(peers[0])]
    order = [p for p in peers if of[id(p)] == want] + [p for p in peers if of[id(p)] != want]
    out = []
    for p in order:
        fresh = carried if of[id(p)] == want else [str(of[id(p)])]
        out.append([(k, ", ".join(fresh) if k == "AllowedIPs" else v) for k, v in p])

    def first_in(values):
        values = [x.strip() for x in values.split(",") if x.strip()]
        return sorted(values, key=lambda x: not _inside(x, want))

    lines = ["[Interface]"]
    for k, v in iface:
        lines.append("%s = %s" % (k, ", ".join(first_in(v)) if k in ("Address", "DNS") else v))
    for p in out:
        lines += [""] + ["[Peer]"] + ["%s = %s" % kv for kv in p]
    return "\n".join(lines) + "\n"


def first_alone(config_text):
    """A device's one config (join_configs) with its first peer alone: the master the others leave it to. The DNS servers in the
    other peers' ranges go with them. The device's key and its one address stay. A config with one peer is returned as it is."""
    secs = _sections(config_text)
    iface = next((p for n, p in secs if n == "Interface"), None)
    peers = [p for n, p in secs if n == "Peer"]
    if iface is None or len(peers) < 2:
        return config_text
    gone = []
    for p in peers[1:]:
        for x in next((v for k, v in p if k == "AllowedIPs"), "").split(","):
            try:
                gone.append(ipaddress.ip_network(x.strip(), strict=False))
            except ValueError:
                raise KiwiError("a peer after the first with the AllowedIPs %r: not a config join_configs made" % x.strip())
    lines = ["[Interface]"]
    for k, v in iface:
        if k == "DNS":
            left = [x.strip() for x in v.split(",") if x.strip() and not any(_inside(x.strip(), n) for n in gone)]
            if not left:
                continue
            v = ", ".join(left)
        lines.append("%s = %s" % (k, v))
    return "\n".join(lines + ["", "[Peer]"] + ["%s = %s" % kv for kv in peers[0]]) + "\n"


def described(config_text, masters, vpn_subnet):
    """What a device's config is, in plain fields, for an app that carries it (GET /api/devices/NAME; docs/api.md):
    {address, vpn_subnet, masters: [{name, public_key, endpoint, address, dns, range, translated}]}. `address`: the
    device's one VPN address, the same on every master. `masters`: the config's peers in its order (the first carries
    the Internet when the device sends everything). `range`: what the config sends to that master of the network: the
    VPN subnet for the first master in use; for another one its own range, which it translates to the VPN subnet, each
    address at the same place (`translated`). Every master takes the device at its one address, so an app may give the
    VPN subnet, and the Internet, to whichever peer answers. `masters`: [{name, mesh, address, wg_host}]
    (cli.masters_seen), the network's first master first."""
    secs = _sections(config_text)
    iface = next((p for n, p in secs if n == "Interface"), [])
    address = next((v.split(",")[0].strip().split("/")[0] for n, v in iface if n == "Address"), "")
    try:
        subnet = ipaddress.ip_network(str(vpn_subnet), strict=False)
    except ValueError:
        subnet = None
    out = []
    from . import machtable
    # (which master a peer is: by its Endpoint, else by the range it carries, as after a master's new public address)
    whose = iter(machtable.peer_masters(config_text, masters))
    for n, peer in secs:
        if n != "Peer":
            continue
        p = dict(peer)
        end = str(p.get("Endpoint") or "")
        name = next(whose, "")
        m = next((x for x in masters or [] if x.get("name") == name), None) or {}
        first = bool(masters) and m.get("name") == masters[0].get("name")
        rng, own, dns = str(m.get("mesh") or ""), str(m.get("address") or ""), str(m.get("address") or "")
        translated = False
        if m and not first and subnet is not None:
            try:
                net = ipaddress.ip_network(rng, strict=False)
                translated = net != subnet
                if translated and m.get("dns"):
                    dns = str(m["dns"])
                elif translated and own:    # where it answers itself in its own range (kiwi-modules: vpn-server's phones_ip)
                    dns = str(net.network_address + (int(ipaddress.ip_address(own)) - int(subnet.network_address)))
            except ValueError:
                pass
        out.append({"name": str(m.get("name") or ""), "public_key": str(p.get("PublicKey") or ""), "endpoint": end,
                    "address": own, "dns": dns, "range": rng if m else "", "translated": translated})
    return {"address": address, "vpn_subnet": str(subnet) if subnet is not None else "", "masters": out}


def _same(value, net):
    """Is an AllowedIPs entry this range (10.59.0.1/16 is 10.59.0.0/16)?"""
    try:
        return ipaddress.ip_network(value, strict=False) == net
    except ValueError:
        return False


def _inside(value, net):
    try:
        return ipaddress.ip_interface(value).ip in net
    except ValueError:
        return False
