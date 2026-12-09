"""The master's wg-easy, driven from here: enrolling a node, a phone, a
router means one API call instead of a trip to the web page.

WgEasy speaks the API of the weejewel/wg-easy line (7), the image the vpn-server
module runs by default: a session cookie from the admin password, clients as JSON,
the client config as text. WgEasy15 speaks wg-easy 15's (vpn-server.wg_easy: 15,
docs/design/wg-easy-15.md) with the same methods; connect() picks one.
"""
import base64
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


def line(settings):
    """The wg-easy a master's VPN server runs, from its vpn-server settings: "15" or "7" (wg_easy)."""
    return "15" if str((settings or {}).get("wg_easy") or "7").strip() == "15" else "7"


def connect(url, password, which="7"):
    """The API of the master's wg-easy, logged in: `which` from line()."""
    return (WgEasy15 if which == "15" else WgEasy)(url, password).login()


class WgEasy15(WgEasy):
    """wg-easy 15's API (ghcr.io/wg-easy/wg-easy:15): Basic authentication with the admin user (no session),
    numbered clients, `ipv4Address`, a client changed by sending all of its fields back. Its clients are handed
    out as WgEasy's are: `id` as text, `address` beside `ipv4Address`."""

    USER = "admin"
    # what POST /api/client/ID takes (its ClientUpdateSchema in 15.5.0): every one of them, each time
    FIELDS = ("name", "enabled", "expiresAt", "ipv4Address", "ipv6Address", "preUp", "postUp", "preDown", "postDown",
              "allowedIps", "serverAllowedIps", "firewallIps", "mtu", "jC", "jMin", "jMax", "i1", "i2", "i3", "i4", "i5",
              "contentPaddingAddition", "rekeyAfterTime", "rekeyTimeout", "rejectAfterTime", "keepaliveTimeout",
              "maxHandshakeAttempts", "disableCookies", "persistentKeepalive", "serverEndpoint", "dns")

    def __init__(self, url, password, user=USER):
        super().__init__(url, password)
        self.auth = "Basic " + base64.b64encode(("%s:%s" % (user, password)).encode()).decode()

    def _call(self, method, path, body=None, raw=False):
        data = None
        headers = {"Accept": "application/json, text/plain", "Authorization": self.auth}
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(self.url + path, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                payload = resp.read()
        except urllib.error.HTTPError as e:
            detail = (e.read() or b"").decode(errors="replace").strip()
            try:
                got = json.loads(detail)
                detail = got.get("message") or got.get("statusMessage") or detail
            except (ValueError, AttributeError):
                pass
            e.close()
            raise KiwiError("wg-easy %s %s: %s %s" % (method, path, e.code, str(detail)[:200]))
        except urllib.error.URLError as e:
            raise KiwiError("wg-easy at %s is not reachable: %s" % (self.url, e.reason))
        if raw:
            return payload.decode(errors="replace")
        return json.loads(payload.decode() or "null") if payload else None

    @staticmethod
    def _plain(c):
        c = dict(c)
        c["id"] = str(c.get("id"))
        c["address"] = c.get("ipv4Address")
        return c

    def login(self):
        try:                                        # Basic authentication: a refused password says so here
            self._call("GET", "/api/client")
        except KiwiError as e:
            if " 401 " in str(e):
                raise KiwiError("wg-easy refused its admin password (%s). Is two-factor login on for its admin user? Then its "
                                "API takes no password, and kiwi-server cannot put devices on the VPN: turn it off on wg-easy's "
                                "admin page (docs/design/wg-easy-15.md)" % e)
            raise
        return self

    def clients(self):
        return [self._plain(c) for c in self._call("GET", "/api/client") or []]

    def create(self, name, expires=None):
        got = self._call("POST", "/api/client", {"name": name, "expiresAt": expires})
        c = self._plain(self._call("GET", "/api/client/%s" % got["clientId"]))
        if c.get("name") != name:
            raise KiwiError("wg-easy made %r but does not list it" % name)
        return c

    def delete(self, client_id):
        self._call("DELETE", "/api/client/%s" % client_id)

    def _change(self, client_id, **values):
        c = self._call("GET", "/api/client/%s" % client_id)
        body = {k: c.get(k) for k in self.FIELDS}
        body.update(values)
        self._call("POST", "/api/client/%s" % client_id, body)

    def set_address(self, client_id, address):
        self._change(client_id, ipv4Address=address)

    def set_expiry(self, client_id, when):
        """`when` (ISO 8601 text, or None): wg-easy switches the client off itself then, within a minute."""
        self._change(client_id, expiresAt=when)

    def configuration(self, client_id):
        return self._call("GET", "/api/client/%s/configuration" % client_id, raw=True)


def within(address, subnet):
    """Is `address` (an IPv4 address, maybe with /32) a host address of `subnet` (not its network or broadcast
    address: wg-easy 15, numbering through a /16, hands out x.x.0.255 too)? False for nothing or nonsense."""
    try:
        ip, net = ipaddress.IPv4Address(str(address or "").split("/")[0]), ipaddress.IPv4Network(str(subnet), strict=False)
    except ValueError:
        return False
    return ip in net and (net.prefixlen >= 31 or ip not in (net.network_address, net.broadcast_address))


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
    return re.sub(r"(?m)^(\s*PrivateKey\s*=\s*).*$", lambda m: m.group(1) + private, config_text, count=1)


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


OWN_KEY = "%s made its own WireGuard key; its WireGuard config is on the phone."


def join_configs(parts):
    """One config for a device on several masters (docs/design/two-masters.md): [(config, mesh)]
    with the exit's master first, each config issued by its master with the same key. One
    [Interface] with an address in each master's range (the range's size, so that what goes to a
    range leaves from the address there: a master drops what comes from the other one's range),
    every DNS server, the smallest MTU; one [Peer] per master. The first keeps what its config
    sends through it (the Internet too, for a device that sends everything); the others their
    range only."""
    key, addresses, dns, mtus, peers = None, [], [], [], []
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
                    addresses.append("%s/%d" % (ip, net.prefixlen) if ip in net else a)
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
    Its address and DNS server in that range come first too: what leaves for the Internet leaves from the address
    in the exit's range (a master drops what comes from another one's). A config with one peer is returned as it is."""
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
