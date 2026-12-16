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
import types

from . import machineagent, remote, util, wgeasy, wgplain
from .util import KiwiError

TABLE = 4242
CONF = "/etc/wireguard/kiwi-join.conf"
UNIT = "wg-quick@kiwi-join.service"
# detached: the session that runs this goes over the tunnel it takes down
OFF = ("systemd-run --collect --on-active=10 --unit=kiwi-join-off sh -c "
       "'systemctl disable --now %s; rm -f %s' >/dev/null 2>&1 || true" % (UNIT, CONF))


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
    """wg-easy's config for the join peer as the bare machine uses it: the mesh only, its address
    alone, no DNS (a bare Debian has no resolvconf for wg-quick), 1280 bytes (an unknown line at
    another site), and a routing table of its own for what comes from its address."""
    text = wgeasy.split_tunnel(text, mesh)
    text = wgeasy.with_mtu(text, wgeasy.DEVICE_MTU)
    lines = [ln for ln in text.splitlines() if not re.match(r"\s*DNS\s*=", ln)]
    addr = address(text)
    # its address alone (/32): wg-easy's /24 would put the mesh's first /24 on the join tunnel in the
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
    """The subnet of a group that reaches nothing (a new network's `pentest`), or "". A join peer needs nothing: the control
    node comes to it, and it answers (the VPN server's rules let every group answer the control node, kiwi-modules 0.189.0).
    In no group it would reach everything, with a stick lost in the post too."""
    for _name, g in sorted((groups or {}).items()):
        if isinstance(g, dict) and g.get("subnet") and not g.get("reach", ["all"]) and not g.get("peers", True) and not g.get("admin"):
            return str(g["subnet"])
    return ""


def _groups(master):
    return ((getattr(master, "module_settings", None) or {}).get("vpn-server") or {}).get("groups") or {}


def _peer(fleet, master, wg_password, host, subnet, ssh, api):
    """The join peer made on the master, with an address in `subnet` ("": the master's own choice): its WireGuard config."""
    def create(url):
        c_api = wgplain.Peers(fleet, master) if wgplain.plain(master) else wgeasy.WgEasy(url, wg_password).login()
        c = c_api.client(peer_name(host))
        if c is None:
            c = c_api.create(peer_name(host))
            if subnet:
                c_api.set_address(c["id"], wgeasy.next_address(subnet, [x.get("address") for x in c_api.clients()]))
        return c_api.configuration(c["id"])
    if api or wgplain.plain(master):
        raw = create(api)
        if wgplain.plain(master):
            wgplain.push_all(fleet, master, ssh)
        return raw
    with remote.Tunnel(remote.reach(master, ssh), 51821) as url:
        return create(url)


def make(fleet, master, wg_password, mesh, host, ssh=None, api=None):
    """The join peer on the master (made once, in a group that reaches nothing where the network has one) and its config in
    the fleet's secrets. Its text."""
    dest = path(fleet, host)
    if os.path.isfile(dest):
        return util.read_text(dest)
    # (without a control node a controller on the VPN applies it, whose answers a closed group drops)
    raw = _peer(fleet, master, wg_password, host, closed_group(_groups(master)) if machineagent.control_host(fleet) is not None else "", ssh, api)
    text = tunnel_config(raw, mesh)
    if not address(text):
        raise KiwiError("%s: its one-time WireGuard config has no address" % host.name)
    util.write_text(dest, text, 0o600)
    util.say("%s: a one-time VPN key for its first apply (%s at %s); its install media carry it "
             "until then" % (host.name, peer_name(host), address(text)))
    return text


# ---- a desktop at a place where nothing of the network stands (`install.over_vpn` in its block; 17 Dec 2026)
# Its first start has to reach the control node, and then its agent brings its own VPN connection. Until then a one-time peer does,
# in the desktop's own VPN group, as a NetworkManager connection that leads to the control node and nowhere else.
DESK = "kiwi-join"


def desk(name):
    """A desktop as the functions here take a machine: its peer is join-NAME, its config secrets/join/NAME.desktop.conf."""
    return types.SimpleNamespace(name=name, hostname=name + ".desktop")


def group_subnet(groups, address_):
    """The subnet of the group an address is in, or ""."""
    try:
        ip = ipaddress.ip_address(str(address_).split("/")[0])
    except ValueError:
        return ""
    return next((str(g["subnet"]) for g in (groups or {}).values() if isinstance(g, dict) and g.get("subnet")
                 and ip in ipaddress.ip_network(str(g["subnet"]), strict=False)), "")


def make_desk(fleet, master, wg_password, name, control_ip, ssh=None, api=None):
    """A desktop's join peer (made once) as NetworkManager's keyfile, for its install media."""
    own = fleet.resolve_path("secrets/devices/%s.conf" % name)
    if not os.path.isfile(own):
        raise KiwiError("%s has no place on the VPN: add it with the VPN on, or switch Install over VPN off" % name)
    if not control_ip:
        raise KiwiError("the control node has no VPN address: a desktop can only be installed over the VPN when it has one")
    host = desk(name)
    dest = path(fleet, host)
    if not os.path.isfile(dest):
        util.write_text(dest, _peer(fleet, master, wg_password, host, group_subnet(_groups(master), address(util.read_text(own))), ssh, api), 0o600)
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


def drop(fleet, master, wg_password, host, ssh=None, api=None):
    """The join peer off the master and its config out of the fleet."""
    def delete(url):
        c_api = wgplain.Peers(fleet, master) if wgplain.plain(master) else wgeasy.WgEasy(url, wg_password).login()
        c = c_api.client(peer_name(host))
        if c is not None:
            c_api.delete(c["id"])
            if wgplain.plain(master):
                wgplain.push_all(fleet, master, ssh)
    if api or wgplain.plain(master):
        delete(api)
    else:
        with remote.Tunnel(remote.reach(master, ssh), 51821) as url:
            delete(url)
    if os.path.isfile(path(fleet, host)):
        os.remove(path(fleet, host))
    util.say("%s: its one-time VPN key is off the VPN; it is on the VPN with its own VPN address" % host.name)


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
