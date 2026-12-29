"""Unlock from outside (backlog 209, 18 Dec 2026; docs/design/unlock-kit.md): a machine that waits at boot dials the
network's masters from its boot system and offers its own SSH there, on a port of its own. A phone or a computer on the
VPN reaches that SSH through a master; the master passes TCP bytes and nothing else. The SSH inside is the boot system's
own: its host key, its key exchange, the LUKS password on its stdin. The owner, 18 Dec 2026, after damson waited and Kiwi
on 5G said it "does not wait here": "build that, it's what I'm waiting for, and the same to masters".

- **The boot system** (Debian and Armbian: dropbear's client, dbclient; CoreOS and uCore: OpenSSH's) logs in to each
  master as `kiwi-relay` with a key made for this only, on the machine, and asks for one remote port:
  `-R GATEWAY:PORT:127.0.0.1:BOOT-PORT`. GATEWAY is the master's address on its stack network (its VPN server's
  container reaches it there); it retries every 20 s until the disk is open, then the boot system ends it.
- **The master's sshd** lets that key do one thing: listen on GATEWAY at the machine's port (`restrict,port-forwarding,
  permitlisten=`; a `Match User kiwi-relay` block: remote forwarding only, no session, no certificate). Its gate gives
  each key its own `from=`: where that machine itself last connected from (its WireGuard peer, recent handshakes only),
  its site's gateway, and the home's `vpn-server.relay_names`. Never the network's other peers: from elsewhere a machine's
  key opens nothing.
- **A new address, allowed once** (backlog 395): after a power cut a home may have another public address, and nothing
  there is on the VPN to say so. The gate notes which machine proved its key from which address; an admin allows that one.
- **The VPN server** (vpn-server.unlock_tunnels: the ports given out) passes port 22 of the machine's boot address to
  that port at GATEWAY, for the control node and the admin groups; the master's own firewall lets only that container
  reach it.
- **Ports:** a machine's is fixed by its VPN address (10.8.0.9: 61009); the masters' come after.
- **A name while it waits** (docs/design/one-address.md): `NAME-boot`, at an address of its own on every master: the
  place in the last /20 of the VPN subnet that its port has after 61000 (61009: 10.8.240.9). It is in the zone, and SSH
  knows the boot system's host key under it. Kiwi, the page and the command line say the name, never a port.
- **Only a person unlocks through a tunnel.** The boot system's host key and its tunnel key both lie on its unencrypted
  boot partition, so a tunnel proves where it comes from (the gate), not which disk answers. The watchdog's automatic
  unlock never takes one (`kiwi-server unlock --no-tunnel`).

What a master holds: the machines' public keys, their ports, their WireGuard public keys. It never sees a LUKS password or
a key that opens anything. What a boot system holds that it did not before: the tunnel key (also on the machine's
unencrypted boot partition, as its SSH host key is). Whoever takes it can listen on that machine's port on a master, from
that machine's own place, and nothing else.
"""
import calendar
import contextlib
import ipaddress
import json
import os
import re
import shlex
import socket
import subprocess
import threading
import time

from . import remote, unitsh, util
from .util import KiwiError

BASE, SPAN, MASTERS = 61000, 2048, 15       # 61000-65535 is SELinux's unreserved_port_t, above Linux's ephemeral ports
BOOT_BITS = 20                              # the boot names' range: the last /20 of the VPN subnet (kiwi-modules' vpn-server too)
BOOT_PORT = 22                              # where a boot name answers, whatever port the boot system has on its LAN
ALLOW_PORT = BASE + SPAN + MASTERS          # no machine's: the masters' login for Allow once (bootallow.py)
PORTS = "%d-%d" % (BASE + 1, ALLOW_PORT)
# {masters: {name: {host_key, keys, vpn, allow, peer}}, machines: {name: {key, port, dials}}, allowed: {name: {address, until, masters}}}
RECORD = "secrets/boot_relay.json"
LOCKS = "secrets/boot_relay.d"              # one writer of the record, and of each master's side, at a time
# a machine's own WireGuard endpoint counts this long after its last handshake: it waits at boot for a night, and its
# site's gateway, which stays up, keeps the site's address current beyond that
CUTOFF = 86400
# a machine that waits at boot and dials from an address its master does not know (backlog 395): how long it is named after
# its last try, how long an address an admin allowed counts (30 minutes at most with the gate's own half a minute), and how
# old a handshake of a tunnel that lives can be (WireGuard makes a new one every two minutes)
KNOCK = 600
REDIAL = 90             # and a boot system dials again every 20 s: one heard of longer ago has stopped
ALLOW = 1740
LIVE = 180
DROP_IN = "/etc/ssh/sshd_config.d/45-kiwi-relay.conf"
GATE_PATH = "/usr/local/sbin/kiwi-relay-gate"
GATE_UNIT = "kiwi-relay-gate"
ON_MACHINE = "/etc/kiwi-server/boot-relay"      # the key, the masters and their host keys, on the encrypted root
RETRY = 20
_UNREACHED = set()      # (network, master) not reached in this run: the next machine does not wait for it again


# ---- who dials whom, on which port ---------------------------------------------------------------------------------------
def _masters(fleet):
    """Every master that can carry tunnels: the masters in use, the first first, each followed by its standby masters."""
    out = []
    for m in fleet.masters():
        out.append(m)
        out += sorted(fleet.standbys(m.name), key=lambda h: h.name)
    return out


def relay_masters(host):
    """The masters this machine's boot system dials: every one but itself."""
    return [m for m in _masters(host.fleet) if m.name != host.name]


def _basic(host):
    """Its boot system takes the LUKS password over SSH, and its disk is encrypted."""
    from . import unlock
    try:
        return unlock.takes_password(host) and unlock._way(host) != "not encrypted"
    except (KiwiError, KeyError, TypeError, AttributeError):
        return False


def _mesh_ip(host):
    """Its address on the network's first master, or ""."""
    try:
        return str((getattr(host, "role_settings", None) or {}).get("vpn_ip") or remote._mesh_address(host) or "")
    except (KiwiError, OSError, TypeError, AttributeError):
        return ""


def ports(fleet):
    """{machine: port} of each machine that may have a tunnel, stable and never twice: a machine by its address on the
    network's first master (unique there: 10.8.0.9 is 61009), a master (in use or standby, no address there) in the block
    above, by the masters' order. Two machines with one address (a fleet file gone wrong): the first by name keeps it."""
    out = {}
    for i, m in enumerate(_masters(fleet)[:MASTERS]):
        out[m.name] = BASE + SPAN + i
    try:
        first = ipaddress.ip_network(fleet.mesh_default(), strict=False)
    except ValueError:
        return out
    taken = {}
    for h in sorted(fleet.hosts.values(), key=lambda x: x.name):
        if h.name in out or h.role == "master" or not _basic(h):
            continue
        try:
            off = int(ipaddress.ip_address(_mesh_ip(h))) - int(first.network_address)
        except ValueError:
            continue
        if 0 < off < SPAN and BASE + off not in taken:
            taken[BASE + off] = out[h.name] = BASE + off
    return out


def participants(fleet):
    """{machine: port}: the machines whose boot system dials at least one master."""
    return {n: p for n, p in ports(fleet).items() if _basic(fleet.hosts[n]) and relay_masters(fleet.hosts[n])}


def serves(master):
    """Does any machine's boot system dial this master? Then its VPN server passes the tunnels' ports."""
    return master.role == "master" and any(n != master.name for n in participants(master.fleet))


# ---- a master: where it is reached ---------------------------------------------------------------------------------------
def _vpn_settings(master):
    resolved = (getattr(master, "module_settings", None) or {}).get("vpn-server")
    return resolved if isinstance(resolved, dict) else ((getattr(master, "role_settings_raw", None) or {}).get("vpn-server") or {})


def listen_address(master):
    """The master's own address on its stack network (the bridge's gateway), where its VPN server's container hands the
    tunnels' ports on: never a public one."""
    from kiwimodules.modules import DEFAULT_SUBNET
    sub = ((getattr(master, "role_settings", None) or {}).get("docker_subnet")
           or (getattr(master, "role_settings_raw", None) or {}).get("docker_subnet") or DEFAULT_SUBNET["master"])
    try:
        return str(ipaddress.IPv4Network(str(sub), strict=False).network_address + 1)
    except ValueError:
        return ""


def _public(master):
    """Where a boot system dials this master: where the network's machines reach it."""
    if master.standby_of:
        return str(master.standby_endpoint or "")
    vs = _vpn_settings(master)
    return str(vs.get("public_ip") or vs.get("wg_host") or "")


def _ipv4(name):
    """An IPv4 address for a name, asked here: a boot system with a fixed address has no DNS. Not found: the name."""
    name = str(name or "").strip()
    try:
        ipaddress.IPv4Address(name)
        return name
    except ValueError:
        pass
    try:
        got = socket.getaddrinfo(name, None, socket.AF_INET, socket.SOCK_STREAM)
        return got[0][4][0] if got else name
    except (OSError, UnicodeError, IndexError):
        return name


def _ssh_port(master):
    return int((master.admin or {}).get("ssh_port") or 22)


def ports_on(master):
    """The ports this master's VPN server passes on: those of every machine whose boot system dials it, its login for Allow
    once (nobody listens there while no phone may use it), and no other."""
    return sorted(p for n, p in participants(master.fleet).items() if n != master.name) + [ALLOW_PORT]


# ---- what is on record --------------------------------------------------------------------------------------------------
def _record(fleet):
    try:
        got = json.loads(util.read_text(fleet.resolve_path(RECORD)))
    except (OSError, ValueError):
        got = {}
    got = got if isinstance(got, dict) else {}
    for k in ("masters", "machines", "allowed"):
        if not isinstance(got.get(k), dict):
            got[k] = {}
    return got


def _lock(fleet, master=None):
    """The record (no name), or one master's side (its name), for one writer at a time: the control node applies machines
    side by side, and two of them may give the same master their keys at once (the review of 18 Dec 2026)."""
    return util.dir_lock(fleet.resolve_path(LOCKS + ("/" + master if master else "")))


def _update(fleet, change):
    """The record read, changed by `change(rec)` and written, under its lock."""
    with _lock(fleet):
        rec = _record(fleet)
        change(rec)
        util.write_text(fleet.resolve_path(RECORD), json.dumps(rec, indent=1, sort_keys=True) + "\n", 0o600)
        return rec


def _print(key):
    from . import unlock
    return unlock.key_print(key)


def _fingerprint(key):
    """A tunnel key's fingerprint as sshd logs it, "-" for one that is none (it proves nothing then)."""
    from . import unlock
    try:
        return unlock.ssh_fingerprint(key)
    except (ValueError, IndexError):
        return "-"


def boot_range(fleet):
    """The range of the boot names: the last /20 of the network's VPN subnet (10.8.0.0/16: 10.8.240.0/20), or None for a
    VPN subnet too small for one."""
    try:
        net = ipaddress.ip_network(fleet.mesh_default(), strict=False)
    except ValueError:
        return None
    if net.version != 4 or net.prefixlen > BOOT_BITS - 1:
        return None
    return list(net.subnets(new_prefix=BOOT_BITS))[-1]


def names_address(fleet):
    """Where every master in use answers names, the same address on each (docs/design/one-address.md): 254.53 in the boot
    range (10.8.0.0/16: 10.8.254.53), after the last boot name and before the linked networks' /24 (kiwi-modules' vpn-server
    has it on its wg0). "" where the VPN subnet has no such range, or a master has no DNS server on its VPN. Once the
    masters' settings are resolved."""
    rng = boot_range(fleet)
    for m in fleet.masters():
        dns = (getattr(m, "module_settings", None) or {}).get("dns") or {}
        if "dns" not in (m.modules or []) or dns.get("network_mode") != "vpn-server":
            return ""
    return str(rng.network_address + 14 * 256 + 53) if rng is not None and fleet.masters() else ""


def boot_address(host):
    """Where this machine's boot system answers through a master while it waits: the place in the boot range that its
    tunnel's port has after BASE (kiwi-modules' vpn-server passes port 22 there to that port). "" without a port."""
    rng, port = boot_range(host.fleet), ports(host.fleet).get(host.name)
    if rng is None or not isinstance(port, int) or not 0 < port - BASE < rng.num_addresses - 1:
        return ""
    return str(rng.network_address + (port - BASE))


def boot_name(host):
    """The name of this machine's boot system: NAME-boot under its domain (lime.home: lime-boot.home). A standby master has
    its master's hostname, and a boot system and host key of its own: named after the machine."""
    first, dot, rest = str(host.hostname or "").partition(".")
    first = host.name if host.standby_of and first else first
    return "%s-boot%s%s" % (first, dot, rest) if first else ""


def boot_records(fleet):
    """[(address, name)] of the boot names, for the zone: every machine whose boot system dials a master. A name a
    machine of the network has already is left out."""
    real = {h.hostname for h in fleet.hosts.values()}
    out = []
    for name in sorted(participants(fleet)):
        h = fleet.hosts[name]
        address, boot = boot_address(h), boot_name(h)
        if address and boot and boot not in real:
            out.append((address, boot))
    return out


def tunnels(host):
    """The masters that carry this machine's tunnel, by name: what its boot system dials (its last apply) and what each
    master takes (its key at that port, and the port in what its VPN server passes on)."""
    fleet = host.fleet
    rec = _record(fleet)
    mine = rec["machines"].get(host.name) or {}
    key, port = mine.get("key"), mine.get("port")
    if not key or not isinstance(port, int):
        return []
    want, out = {"key": _print(key), "port": port}, []
    for name in mine.get("dials") or []:
        m, got = fleet.hosts.get(name), rec["masters"].get(name) or {}
        passes = got.get("vpn") if isinstance(got.get("vpn"), list) else []
        if m is None or m.role != "master" or port not in passes or (got.get("keys") or {}).get(host.name) != want:
            continue
        out.append(name)
    return out


def boot(host):
    """{name, address, port}: where a VPN client reaches this machine's boot system while it waits, through whichever
    master its VPN goes (every master passes the same address); None while no master carries its tunnel. The boot
    system's host key is the one of its LAN address (the unlock kit's host_key)."""
    address = boot_address(host)
    if not address or not tunnels(host):
        return None
    return {"name": boot_name(host), "address": address, "port": BOOT_PORT}


def named(host, lines, key):
    """known_hosts lines with this machine's boot key under its boot name and address too (lime-boot.home,10.8.240.9):
    ssh knows the boot system by a name of its own, so it and the running machine are two hosts with two keys."""
    name, address = boot_name(host), boot_address(host)
    if not name or not address or not key:
        return lines
    return [ln for ln in lines if not ln.startswith(name + ",") and not ln.startswith(name + " ")] + ["%s,%s %s" % (name, address, key)]


# ---- where a machine's tunnel may come from -----------------------------------------------------------------------------
def _wg_keys(host, master):
    """The WireGuard public keys this machine's tunnel to `master` may have: its config's, and while it gets a new one
    (machinekey.py) both. [] without one."""
    from . import cli, config, wgconf, wgplain
    fleet = host.fleet
    out = []
    try:
        conf = "secrets/%s.conf" % cli.conf_stem(fleet, master, host.hostname)
        if not os.path.isfile(fleet.resolve_path(conf)):
            conf = config.vpn_conf(host)
        out.append(wgconf.config_public(util.read_text(fleet.resolve_path(str(conf)))))
    except (OSError, KiwiError, ValueError, TypeError, AttributeError):
        pass
    try:
        clients = json.loads(util.read_text(wgplain.state_path(fleet, wgplain.owner(master)))).get("clients") or {}
        for c in clients.values():
            if c.get("name") == host.hostname:
                out += [c.get("publicKey"), (c.get("next") or {}).get("publicKey")]
    except (OSError, ValueError, AttributeError):
        pass
    return [k for k in dict.fromkeys(out) if k]


def _is_gateway(host):
    """Does the machine have the `gateway` part (resolved, else as its settings or its preset name it)?"""
    mods = list(getattr(host, "modules", None) or [])
    if not mods:
        raw = getattr(host, "role_settings_raw", None) or {}
        mods = list(raw.get("modules") or [])
        if not mods and raw.get("preset"):
            from .setup import preset_modules
            try:
                mods = preset_modules(raw["preset"])
            except (OSError, KeyError, TypeError, ValueError):
                mods = []
    return "gateway" in mods


def site_tag(host):
    """A machine's site as one word, for the gate's files and what it says."""
    from .cli import site_of
    return re.sub(r"[^A-Za-z0-9._-]", "_", site_of(host)) or "home"


def _home(fleet):
    """The home's site: the control node's (relay_names are the home's dynamic names), else the default site."""
    from . import machineagent
    from .cli import site_of
    c = machineagent.control_host(fleet)
    return site_of(c) if c is not None else "home"


def sources(host, master):
    """(peers, addresses, names): where this machine's tunnel to `master` may come from, and nothing else. A machine: its
    own WireGuard peer and its site's gateway (by their public keys: the gate takes their endpoints, recent handshakes
    only), and at the home the names in `vpn-server.relay_names`. A master at a hoster: its own public address. Never the
    network's devices, guests or other sites (the review of 18 Dec 2026: one list for all let a thief anywhere in it in)."""
    from .cli import site_of
    from .masters import LANS
    if host.role == "master":
        at = _ipv4(_public(host))
        try:
            if not any(ipaddress.IPv4Address(at) in n for n in LANS if n.version == 4):     # at a hoster, not at home
                return [], [at], []
        except ValueError:
            if at:
                return [], [], [at]
    fleet = host.fleet
    here = site_of(host)
    gateways = [h for h in sorted(fleet.hosts.values(), key=lambda x: x.name)
                if h.name != host.name and h.role != "master" and not h.standby_of and _is_gateway(h) and site_of(h) == here]
    peers = _wg_keys(host, master) + [k for g in gateways for k in _wg_keys(g, master)]
    names = [str(n) for n in (_vpn_settings(master).get("relay_names") or []) if str(n).strip()] if here == _home(fleet) else []
    return list(dict.fromkeys(peers)), [], list(dict.fromkeys(names))


# ---- the master's side --------------------------------------------------------------------------------------------------
MATCH = """# kiwi-server: machines that wait at boot open their unlock tunnel here, and nothing else (backlog 209, 18 Dec 2026).
# The account forwards one port on the stack network back to the boot system that dialed in: no session, no other
# forward, and no certificate of the network's SSH CA (its key's from= and permitlisten= are the whole of its rights).
Match User kiwi-relay
\tAuthorizedKeysFile /etc/ssh/kiwi-relay/authorized_keys
\tAuthorizedKeysCommand none
\tTrustedUserCAKeys none
\tAuthorizedPrincipalsFile none
\tAuthenticationMethods publickey
\tPasswordAuthentication no
\tAllowTcpForwarding remote
\tGatewayPorts clientspecified
\tPermitListen @LISTEN@:*
\tPermitOpen none
\tAllowAgentForwarding no
\tAllowStreamLocalForwarding no
\tX11Forwarding no
\tPermitTTY no
\tPermitTunnel no
\tPermitUserRC no
\tMaxSessions 0
\tClientAliveInterval 15
\tClientAliveCountMax 4
# The login for Allow once (bootallow.py), each key with its one forced command. The phones' keys count only where the VPN server
# hands a connection on, at @LISTEN@. From anywhere else it is another master, which asks for this gate's list, or that a
# machine is let in from nowhere any more.
Match User kiwi-allow LocalAddress @LISTEN@
\tAuthorizedKeysFile /etc/ssh/kiwi-allow/keys
Match User kiwi-allow
\tAuthorizedKeysFile /etc/ssh/kiwi-allow/peers
\tAuthorizedKeysCommand none
\tTrustedUserCAKeys none
\tAuthorizedPrincipalsFile none
\tAuthenticationMethods publickey
\tPasswordAuthentication no
\tKbdInteractiveAuthentication no
\tDisableForwarding yes
\tPermitTTY no
\tPermitUserRC no
\tMaxSessions 1
\tUnusedConnectionTimeout 20
\tClientAliveInterval 10
\tClientAliveCountMax 2
"""

# keys: one line a machine, "NAME<tab>PEERS<tab>ADDRESSES<tab>NAMES<tab>FINGERPRINT<tab>SITE<tab>KEY LINE", "-" for none (sources())
# sites: one line a site, "SITE<tab>PEERS": every machine that stands there (site_peers())
# Where an address stands, for the gate's awk and the judgement's: one text, so that they never disagree.
PLACES = r'''function range(a,    g) {       # the /16 of an IPv4 address, the /32 of an IPv6 one
    split(a, g, a ~ /:/ ? ":" : "."); return a ~ /:/ ? "6:" (g[1] == "" ? 0 : g[1]) ":" (g[2] == "" || g[1] == "" ? 0 : g[2]) : "4:" g[1] "." g[2]
}
function inside(a) { return a ~ /^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|169\.254\.|[fF][cdCD][0-9a-fA-F][0-9a-fA-F]:|[fF][eE][89abAB][0-9a-fA-F]:)/ }     # of a LAN
function same(a, b) { return a == b || inside(a) && inside(b) && range(a) == range(b) }      # one place: each machine of a LAN has its own address there
'''

GATE = r'''#!/bin/sh
# kiwi-server: who may open an unlock tunnel on this master (backlog 209, 18 Dec 2026). Each machine's key from its own
# place only: its WireGuard peer's endpoint while its last handshake is recent, its site's gateway's, the home's names,
# a master's own address. A stolen machine that boots elsewhere opens nothing. And the tunnels' ports on the stack network
# for the VPN server's container alone, which hands them on from the VPN.
#   kiwi-relay-gate                       the gate as it is now (every 30 s)
#   kiwi-relay-gate list                  what this master knows: who dials from where, who is let in, which machine is on the
#                                         VPN from where
#   kiwi-relay-gate allow NAME ADDRESS [KEYS]   that address for that machine, once: @ALLOW@ s, or until it is on the VPN again.
#                                         KEYS: the WireGuard keys, with commas, of the machines that stand where it stands
#   kiwi-relay-gate check NAME ADDRESS [KEYS]   would it be? Nothing changes
#   kiwi-relay-gate end NAME              no address is allowed for that machine any more. It fails until that is so: its line off
#                                         sshd's file, its tunnel closed. `list` says "ending" until then, not "allowed"
#   kiwi-relay-gate cut                   every login ends now (a machine's key is another one)
#   kiwi-relay-gate watch                 ends each login that has no right here as it comes (kiwi-relay-watch.service)
# After a power cut a home may come back with a new address (backlog 395): there a machine's key opens nothing, but sshd
# takes it (a line with no right at all), so the machine has proven that it holds the key. Only that is noted.
d=/etc/ssh/kiwi-relay
run=/run/kiwi-relay
ask=${1:-} who=${2:-} address=${3:-} beside=${4:--}
umask 077
case $ask in
    ''|list|cut|watch) ;;
    allow|check|end)
        case $who in ''|*[!A-Za-z0-9._-]*) echo "which machine?" >&2; exit 2 ;; esac
        case $ask:$address in end:*) address=none ;; *:|*:*[!0-9a-fA-F.:]*) echo "which address?" >&2; exit 2 ;; esac
        case $beside in *[!A-Za-z0-9+/=,-]*) echo "which keys?" >&2; exit 2 ;; esac ;;
    *) echo "list, allow NAME ADDRESS [KEYS], check NAME ADDRESS [KEYS], end NAME, cut or watch" >&2; exit 2 ;;
esac
tab=$(printf '\t')
# (right, stop: the shell alone, nothing started: watch does both for every login)
# (the lines as the last look made them are in /run too: they count, also when /etc took no file)
right() {       # NAME ADDRESS: does a line of that machine give this address its port? Or of the machine with the port :PORT
    lines=$run.lines
    [ -e "$lines" ] || lines=$d/authorized_keys
    while read -r line; do
        case $line in
            'from="'*" kiwi-relay-$1"|'from="'*'permitlisten="@LISTEN@'"$1"'"'*)
                from=${line#*\"}
                case ",${from%%\"*}," in *",$2,"*) return 0 ;; esac ;;
        esac
    done < "$lines"
    return 1
}
stop() {        # SIGNAL PID: that login, unless the number is another process's by now
    title=
    { read -r title < "/proc/$2/cmdline"; } 2>/dev/null
    case $title in sshd*kiwi-relay*) kill -s "$1" "$2" 2>/dev/null ;; esac
}
journal() {     # SECONDS OPTIONS: "PID ADDRESS FINGERPRINT" for every login with a key, out of sshd's own lines; that long at most
    for_s=$1; shift
    timeout -k 2 "$for_s" journalctl -q --no-pager -o short-unix "$@" _UID=0 -t sshd -t sshd-session 2>/dev/null |
        sed -un 's/^[0-9.]* [^ ]* sshd[a-z-]*\[\([0-9]*\)\]: Accepted publickey for kiwi-relay from \([0-9a-fA-F.:]*\) port [0-9]* ssh2: ED25519 \(SHA256:[A-Za-z0-9+/]*\)$/\1 \2 \3/p'
}
name_of() {     # FINGERPRINT: name= the machine whose key it is
    name=
    while IFS=$tab read -r one _peers _ips _names key _line; do
        if [ "$key" = "$1" ]; then name=$one; return 0; fi
    done < $d/keys
    return 1
}
if [ "$ask" = watch ]; then
    journal 0 -f -n 0 | while read -r pid at print; do
        { name_of "$print" && right "$name" "$at"; } 2>/dev/null || stop TERM "$pid"
    done
    exit 1
fi
holders() {     # "PORT PID ADDRESS N" for each process that holds a boot port here: where its login came from (-: not known), and
                # how many connections it hands on to that boot system now
    timeout -k 2 10 ss -Htanp 2>/dev/null | awk -v at="@LISTEN@:" -v range=@RANGE@ '
        BEGIN { split(range, r, "-") }
        {
            port = $4; sub(/^.*:/, "", port); port += 0
            ours = index($4, at) == 1 && port >= r[1] && port <= r[2]
            from = $5; sub(/:[0-9*]+$/, "", from); gsub(/[][]/, "", from); sub(/^::ffff:/, "", from)
            for (s = $0; match(s, /pid=[0-9]+/); s = substr(s, RSTART + RLENGTH)) {
                pid = substr(s, RSTART + 4, RLENGTH - 4)
                if (ours && $1 == "LISTEN") { held[++n] = port; by[n] = pid }
                else if (ours && $1 == "ESTAB") on[pid]++
                else if ($1 == "ESTAB") { if (!(pid in peer)) peer[pid] = from; else if (peer[pid] != from) peer[pid] = "-" }
            }
        }
        END { for (i = 1; i <= n; i++) print held[i], by[i], (by[i] in peer) ? peer[by[i]] : "-", on[by[i]] + 0 }'
}
strays() {      # SECONDS: the logins that have no right here: each that holds a port no line gives its address, or holds none after so long
    held=$(holders)
    fine=$(printf '%s\n' "$held" | while read -r port pid at _on; do ! right ":$port" "$at" 2>/dev/null || echo " $pid "; done)
    ps -u kiwi-relay -o pid=,etimes=,args= 2>/dev/null | while read -r pid age title; do
        case $title in sshd*) ;; *) continue ;; esac
        case $fine in *" $pid "*) continue ;; esac
        case $held in *" $pid "*) ;; *) [ "$age" -gt "$1" ] || continue ;; esac
        echo "$pid"
    done
}
gone() {        # PID...: waits until they are, two seconds at most
    for _i in 1 2 3 4 5 6 7 8 9 10; do
        left=
        for p in "$@"; do [ ! -e "/proc/$p" ] || left=1; done
        [ -n "$left" ] || break
        sleep 0.2
    done
}
sweep() {       # until no login without a right is left
    for _round in 1 2 3 4 5; do
        pids=$(strays 10)
        [ -n "$pids" ] || return 0
        for p in $pids; do stop KILL "$p"; done
        # shellcheck disable=SC2086
        gone $pids
    done
    return 1
}
keeps() {       # the logins that hold their port by a line of now, each with the process of sshd's that it belongs to
    holders | while read -r port pid at _on; do
        right ":$port" "$at" 2>/dev/null || continue
        echo "$pid"
        sed -n 's/^PPid:[[:space:]]*//p' "/proc/$pid/status" 2>/dev/null
    done
}
cut_logins() {  # [all]: every login ends but those that hold their port by a line of now: another machine's unlock may go
                # through one of them just then. all: these too. The boot systems dial again within 20 s
    # Twice at least: one that was half way in read the lines as they were, and its process on the first list may have started
    # the one that takes the port since. With all on that list gone, nobody can any more, and the second list has what they
    # started. Whoever came in later read the lines as they are now. Then again until nobody holds a port without a right
    for round in 1 2 3 4 5 6 7 8 9 10; do
        pids=$(pgrep -f '^sshd[a-z-]*: kiwi-relay' | tr '\n' ' ')
        # (who stays is looked up after that list: one that takes its port meanwhile by a right is not ended)
        if [ "${1:-}" != all ]; then
            keep=" $(keeps | tr '\n' ' ')"
            pids=$(for p in $pids; do case $keep in *" $p "*) ;; *) echo "$p" ;; esac; done | tr '\n' ' ')
        fi
        for p in $pids; do kill -s KILL "$p" 2>/dev/null; done
        # shellcheck disable=SC2086
        gone $pids
        [ "$round" -gt 1 ] || continue
        [ -n "$(strays 10)" ] || return 0
    done
    return 1
}
text() { [ -z "$1" ] || printf '%s\n' "$1"; }
put() {         # FILE TEXT: a file in /run. One that cannot be written is none: what it held no longer counts
    if text "$2" > "$1.new" 2>/dev/null && mv -f "$1.new" "$1"; then return 0; fi
    rm -f "$1" "$1.new"
    return 1
}
if [ -z "${KIWI_RELAY_LOCKED:-}" ]; then
    exec 9> $run.lock
    if ! flock -w 30 9; then
        [ -n "$ask" ] || exit 0
        echo "the gate is busy: try again" >&2
        exit 1
    fi
fi
if [ "$ask" = cut ]; then cut_logins all; exit; fi
rt=
for x in podman docker; do if command -v $x >/dev/null 2>&1; then rt=$x; break; fi; done
# nobody but the VPN server's container reaches the ports (another container, the host itself); not known: nobody at all
cip=
[ -z "$rt" ] || cip=$(timeout -k 2 10 $rt inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' km-vpn-server 2>/dev/null) || cip=
case $cip in
    *[!0-9.]*|'') only='' pass='' ;;
    # (the login for Allow once, bootallow.py, is sshd's own port behind one of them)
    *) only="ip saddr != $cip " pass="ip saddr $cip ip daddr @LISTEN@ tcp dport @LOGIN@ dnat ip to @LISTEN@:@SSH@" ;;
esac
rules="table inet kiwi_relay
delete table inet kiwi_relay
table inet kiwi_relay {
    chain input {
        type filter hook input priority -1; policy accept;
        ip daddr @LISTEN@ tcp dport @RANGE@ ${only}drop
    }
    chain allow {
        type nat hook prerouting priority -100; policy accept;
        $pass
    }
}"
if command -v nft >/dev/null 2>&1; then
    if [ "$rules" != "$(cat $run.nft 2>/dev/null)" ] || ! timeout -k 2 10 nft list table inet kiwi_relay >/dev/null 2>&1; then
        printf '%s\n' "$rules" | timeout -k 2 10 nft -f - && printf '%s' "$rules" > $run.nft
    fi
fi
now=$(date +%s)
read -r up _rest < /proc/uptime
up=${up%.*}
for x in $run.knocks $run.allowed $run.ending $run.places $run.names $d/machines; do [ -e "$x" ] || : > "$x"; done
# who dialed since the last look, with a key of the network and from an address its lines do not name
since=$(cat $run.since 2>/dev/null)
case $since in ''|*[!0-9]*) since=0 ;; esac
[ "$since" -gt 0 ] && [ "$since" -le "$now" ] || since=$(expr "$now" - 60)
echo "$now" > $run.since
journal 20 --since "@$since" | while read -r pid at print; do
    name_of "$print" || continue
    ! right "$name" "$at" 2>/dev/null || continue
    stop TERM "$pid"
    # (out of the VPN itself: its site's gateway carries its LAN through this master, so the site is no question)
    [ "$at" = "$cip" ] || echo "new $name $at"
done > $run.new
# each for @KNOCK@ s after its last try, three addresses a machine at most. Whoever has a copy of its key can dial from many
# more: one place is for an address other waiting machines of its site dial from, one for the range it had before, and the
# rest are for the oldest, so a later one puts none out
{
    awk -F"$tab" 'NF { print "key", $1, $6 }' $d/keys
    sed 's/^/was /' $run.places
    sed 's/^/old /' $run.knocks
    cat $run.new
} | awk -v now="$now" -v keep=@KNOCK@ '
    function range(a) {     # the first half of an IPv4 address, the first /32 of an IPv6 one
        return match(a, /^[0-9]+[.][0-9]+[.]/) || match(a, /^[0-9a-fA-F]+:[0-9a-fA-F]+:/) ? substr(a, 1, RLENGTH) : a
    }
    $1 == "key" { site[$2] = $3; next }
    $1 == "was" { was[$2] = $3; next }
    !($2 in site) { next }
    $1 == "old" { if ($5 > now - keep && $5 <= now + 60) { first[$2 " " $3] = $4; last[$2 " " $3] = $5 } next }
    $1 == "new" { if (!(($2 " " $3) in last)) first[$2 " " $3] = now; last[$2 " " $3] = now }
    END {
        for (k in last) {
            split(k, x, " "); at[site[x[1]] " " x[2]]++
            if (!((x[1] " " range(x[2])) in had)) { had[x[1] " " range(x[2])] = 1; ranges[x[1]]++ }
        }
        for (k in last) {
            split(k, x, " ")
            kind[k] = at[site[x[1]] " " x[2]] > 1 ? 1 : index("," was[x[1]], "," range(x[2])) ? 2 : 3
            b = x[1] " " kind[k]
            if (!(b in best) || first[k] < first[best[b]] || (first[k] == first[best[b]] && k < best[b])) best[b] = k
        }
        for (k in last) { split(k, x, " "); print k, first[k], last[k], (kind[k] < 3 && best[x[1] " " kind[k]] == k ? 0 : 1), ranges[x[1]] }
    }' | sort -k1,1 -k5,5n -k3,3n -k2,2 > $run.all
awk '++n[$1] <= 3 { print $1, $2, $3, $4 }' $run.all > $run.knocks.new
# how many more there are, and out of how many ranges all of them: known as long as an address is
[ -e $run.more ] || : > $run.more
{ awk -v now="$now" '{ n[$1]++; r[$1] = $6 } END { for (m in n) if (n[m] > 3) print m, now, n[m] - 3, r[m] }' $run.all; cat $run.more; } |
    awk -v now="$now" -v keep=@KNOCK@ '$2 > now - keep && $2 <= now + 60 && !had[$1]++' > $run.more.new
mv -f $run.more.new $run.more
mv -f $run.knocks.new $run.knocks
rm -f $run.new $run.all
# where the network's machines are on the VPN from, and since when ("" while its VPN server is away)
dump=
[ -z "$rt" ] || dump=$(timeout -k 2 10 $rt exec km-vpn-server wg show wg0 dump 2>/dev/null) || dump=
# "KEY ADDRESS HANDSHAKE" of each peer with an endpoint: wg prints 192.0.2.7:51820 or [2001:db8::1]:51820, and the address
# goes on without its port and its brackets. Nothing else gets through: these addresses go into sshd's from=
handshakes=
[ -z "$dump" ] || handshakes=$(printf '%s\n' "$dump" | awk 'NR > 1 && $5 ~ /^[0-9]+$/ {
        a = $3
        if (a ~ /^\[[0-9A-Fa-f:.]+\]:[0-9]+$/) { sub(/\]:[0-9]+$/, "", a); a = substr(a, 2) }
        else if (a ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+:[0-9]+$/) sub(/:[0-9]+$/, "", a)
        else next
        print $1, a, $5 }')
seen() {        # PEERS TIME [ADDRESS]: "ADDRESS HANDSHAKE PEER" of each of these peers with a handshake after that time; with an
    # address, only those of its family (IPv4 or IPv6)
    [ -z "$dump" ] || printf '%s\n' "$handshakes" | awk -v want=",$1," -v since="$2" -v a="$3" '
        index(want, "," $1 ",") && $3 > since && (a == "" || index($2, ":") == 0 && index(a, ":") == 0 || index($2, ":") && index(a, ":")) {
            print $2, $3, $1 }'
}
own_of() { awk -F"$tab" -v n="$1" '$1 == n { print $2; exit }' $d/machines; }       # its own keys alone, without its gateway's
peers_of() { awk -F"$tab" -v n="$1" '$1 == n { print $2; exit }' $d/keys; }
elsewhere() {   # KEYS ADDRESS TIME OWN: is one of these machines on the VPN since then, and all of them from other addresses?
    # (an address of the other family says nothing about this one. In one LAN with this master each has an address of its own:
    # the others there are at the same place, but the machine itself, OWN, runs where it is on the VPN from)
    seen "$1" "$3" "$2" | awk -v a="$2" -v own=",$4," '@PLACES@
        { n++ } index(own, "," $3 ",") ? $1 == a : same($1, a) { here = 1 } END { exit !(n && !here) }'
}
fail=
asks=$ask
[ "$ask" != check ] || asks=allow
if [ "$asks" = allow ] && awk -v n="$who" -v a="$address" '$1 == n && $2 == a { found = 1 } END { exit !found }' $run.allowed; then
    ask=list                # it is already: its end stays
elif [ "$asks" = allow ]; then
    # never an address that machine's key did not come from just now, nor while its site is on the VPN from another one: a
    # handshake of the last three minutes may be a tunnel that lives
    first=$(awk -v n="$who" -v a="$address" '$1 == n && $2 == a { print $3 }' $run.knocks)
    # not among the three that are kept, typed by a person: has its key come from there within @REDIAL@ s?
    [ -n "$first" ] || first=$(journal 20 --since "@$(expr "$now" - @REDIAL@)" | while read -r _pid at print; do
        if [ "$at" = "$address" ] && name_of "$print" && [ "$name" = "$who" ]; then echo "$now"; fi; done | head -n 1)
    if [ -z "$dump" ]; then fail="the VPN server does not answer: try again"
    elif [ -z "$first" ]; then fail="$who does not dial from this address now"
    elif elsewhere "$beside" "$address" "$first" "$(own_of "$who")"; then fail="its site is on the VPN from another address"
    elif elsewhere "$beside" "$address" "$(expr "$now" - @LIVE@)" "$(own_of "$who")"; then
        fail="its site was on the VPN from another address in the last three minutes: try again then"
    fi
fi
had=$(cat $run.allowed)
if [ "$ask" = end ] || { [ "$ask" = allow ] && [ -z "$fail" ]; }; then
    put $run.allowed "$(
        awk -v n="$who" '$1 != n' $run.allowed
        [ "$ask" = end ] || echo "$who $address $now $(expr "$now" + @ALLOW@) $(expr "$up" + @ALLOW@) $beside")"
    timeout -k 2 5 logger -t kiwi-relay "unlock tunnel of $who: allowed address $address" 2>/dev/null
fi
# an allowed address ends with its time, by the clock or by how long the master runs (a clock set back ends it no later), and
# once that machine or its site's gateway is on the VPN again from the same family: its place is known then (a handshake over
# IPv6 says nothing of where it dials from over IPv4). /run: after a restart the first look ends it
let_in=$(while read -r name at from_then until up_until with; do
    [ "$until" -gt "$now" ] && [ "$up_until" -gt "$up" ] || continue
    peers=$(peers_of "$name") own=$(own_of "$name")
    # (its gateway in this master's own LAN has another address there, and says nothing of this one's)
    [ -n "$peers" ] && ! seen "$peers" "$from_then" "$at" | awk -v a="$at" -v own=",$own," '@PLACES@
        index(own, "," $3 ",") || $1 == a || !same($1, a) { found = 1 } END { exit !found }' || continue
    ! elsewhere "$with" "$at" "$from_then" "$own" || continue
    echo "$name $at $from_then $until $up_until $with"
done < $run.allowed)
put $run.allowed "$let_in"
# what is allowed no more is ending, until its line is off sshd's file and its logins are closed
put $run.ending "$( { text "$let_in" | sed 's/^/on /'; sed 's/^/was /' $run.ending; text "$had" | sed 's/^/was /'; } |
    awk -v now="$now" '$1 == "on" { on[$2 " " $3] = 1; next } $5 > now && !on[$2 " " $3]++ { print $2, $3, $4, $5 }')"
# the home's names. One that nobody answers for now keeps the addresses it had
dns=$(cut -f4 $d/keys | tr , '\n' | sort -u | while read -r n; do
    case $n in ''|-) continue ;; esac
    at=$(timeout -k 2 5 getent ahostsv4 "$n" 2>/dev/null | awk '{ print $1 }' | sort -u)
    [ -n "$at" ] || at=$(awk -v n="$n" '$1 == n { print $2 }' $run.names)
    for x in $at; do echo "$n $x"; done
done)
put $run.names "$dns"
since=$(expr "$now" - @CUTOFF@ - 1)
last=$run.lines
[ -e "$last" ] || last=$d/authorized_keys
: > $run.open
made=$(while IFS=$tab read -r name peers ips names _key _site line; do
    [ -n "$line" ] || continue
    if [ -n "$dump" ]; then
        from=$( {
            seen "$peers" "$since" | cut -d' ' -f1         # (IPv4 or IPv6, as handshakes checked it)
            {
                [ "$ips" = - ] || printf '%s\n' "$ips" | tr , '\n'
                [ "$names" = - ] || printf '%s\n' "$dns" | awk -v want=",$names," 'index(want, "," $1 ",") { print $2 }'
            } | grep -E '^[0-9]+(\.[0-9]+){3}$'
        } | sort -u | paste -sd, -)
    else        # nothing known just now (its VPN server starts): its own place stays as it was
        from=$(awk -v n="kiwi-relay-$name" '$NF == n && /^from="[^"]*",restrict/ { split($0, x, "\""); print x[2]; exit }' "$last" 2>/dev/null)
    fi
    # no place of its own known just now: it opens nothing, never let in from anywhere
    if [ -n "$from" ]; then
        printf 'from="%s",%s\n' "$from" "$line"
        echo "$name $from" >> $run.open
    fi
    # the address an admin allowed, on a line that sshd itself takes no login on after its time (sshd's time zone is date's)
    once=$(printf '%s\n' "$let_in" | awk -v n="$name" '$1 == n { print $2, $4; exit }')
    [ -z "$once" ] || printf 'from="%s",expiry-time="%s",%s\n' "${once% *}" "$(date -d "@${once#* }" +%Y%m%d%H%M%S)" "$line"
    # from anywhere else its key proves itself, and may do nothing
    printf 'restrict %s\n' "${line#* }"
done < $d/keys)
# an allowed address that is none any more (another one, its time, a restart): what it let in ends now, not when the boot
# system hangs up. The mark first: a look that is broken off here is made up for by the next one
once() { sed -n 's/^from="\([^"]*\)",expiry-time=.* \(kiwi-relay-[^ ]*\)$/\1 \2/p'; }
cut=
[ ! -e $run.cut ] || cut=1
has=$(printf '%s\n' "$made" | once)
for x in $(once 2>/dev/null < "$last" | tr ' ' '|'); do
    case "|$(printf '%s\n' "$has" | tr ' \n' '||')|" in *"|$x|"*) ;; *) cut=1 ;; esac
done
[ -z "$cut" ] || : > $run.cut
whom=
put $run.lines "$made" || whom=all          # (no lines of now to judge by: nobody stays)
# sshd's own file whole or not at all; on a disk that has no room for a second one it is written over: a line cut off names
# no key. When it takes nothing, the watch and every look still end whoever has no right by the lines in /run
unwritten=
tmp=$(mktemp $d/authorized_keys.XXXXXX 2>/dev/null) || tmp=
if [ -n "$tmp" ] && text "$made" > "$tmp" 2>/dev/null && chgrp kiwi-relay "$tmp" && chmod 0640 "$tmp" && mv -f "$tmp" $d/authorized_keys; then :
else
    [ -z "$tmp" ] || rm -f "$tmp"
    { text "$made" > $d/authorized_keys; } 2>/dev/null || unwritten="cannot write $d/authorized_keys"
fi
case $ask in allow|check) [ -z "$unwritten" ] || fail=$unwritten ;; esac
if [ -n "$cut" ] && cut_logins $whom; then rm -f $run.cut; fi
# and in every look: whoever has no right by these lines, holding a port or none (its line in the journal lost, the watch
# not running, its place another one by now)
open=
sweep || open=1
held=$(holders)
while IFS=$tab read -r name _peers _ips _names _key _site line; do
    port=${line#*permitlisten=\"@LISTEN@:}
    printf '%s\n' "$held" | while read -r at_port _pid at on; do
        [ "$at_port" = "${port%%\"*}" ] || continue
        if right "$name" "$at" 2>/dev/null; then echo "up $name $at $on"; else echo "wrong $name"; fi
    done
done < $d/keys > $run.up
if [ -z "$unwritten" ] && [ -z "$open" ] && ! grep -q '^wrong ' $run.up; then : > $run.ending
elif [ "$ask" = end ]; then fail=${unwritten:-"an unlock tunnel did not end: try again"}; fi
# the last place known of each, beside a new address
{ cat $run.open; awk 'NR == FNR { open[$1] = 1; next } !($1 in open)' $run.open $run.places; } | awk '!had[$1]++' > $run.places.new
[ -s $run.open ] || cp $run.places $run.places.new
mv -f $run.places.new $run.places
{
    echo "now $now"
    [ -n "$dump" ] || echo away
    sed 's/^/knock /' $run.knocks
    awk '{ print "more", $1, $3, $4 }' $run.more
    cut -d' ' -f1-4 $run.allowed | sed 's/^/allowed /'
    sed 's/^/ending /' $run.ending
    cat $run.up
    sed 's/^/open /' $run.open
    sed 's/^/was /' $run.places
    # where its machines are on the VPN from: only when somebody asks, or there is an address to judge
    if [ -n "$dump" ] && { [ -n "$ask" ] || [ -s $run.knocks ] || [ -s $run.allowed ]; }; then
        printf '%s\n' "$handshakes" | awk -v since="$since" '
            NR == FNR { n = split($2, k, ","); for (i = 1; i <= n; i++) of[k[i]] = $1; next }
            ($1 in of) && $3 > since && $3 > t[of[$1]] { t[of[$1]] = $3; at[of[$1]] = $2 }
            END { for (m in t) print "seen", m, at[m], t[m] }' $d/machines - | sort
    fi
} > $run.list.new
mv -f $run.list.new $run.list
rm -f $run.open $run.up
if [ -n "$fail" ]; then echo "$fail" >&2; exit 1; fi
[ -z "$unwritten" ] || echo "$unwritten" >&2
if [ -n "$ask" ]; then cat $run.list; else [ -z "$unwritten" ]; fi
'''
GATE_SERVICE = ("[Unit]\nDescription=kiwi-server: who may open an unlock tunnel on this master\nAfter=network.target\n\n"
                "[Service]\nType=oneshot\nTimeoutStartSec=300\nExecStart=%s\n\n[Install]\nWantedBy=multi-user.target\n" % GATE_PATH)
WATCH_UNIT = "kiwi-relay-watch"
WATCH_SERVICE = ("[Unit]\nDescription=kiwi-server: ends the logins that may open no unlock tunnel here\nAfter=systemd-journald.service\n"
                 "StartLimitIntervalSec=0\n\n"
                 "[Service]\nExecStart=%s watch\nRestart=always\nRestartSec=2\n\n[Install]\nWantedBy=multi-user.target\n" % GATE_PATH)
GATE_TIMER = ("[Unit]\nDescription=kiwi-server: the unlock tunnels' gate, every 30 seconds\n\n"
              "[Timer]\nOnBootSec=30s\nOnUnitActiveSec=30s\nAccuracySec=5s\n\n[Install]\nWantedBy=timers.target\n")

# stdin: the machines' lines (GATE: their sources and key lines). stdout: "host <its SSH host key>".
MASTER_SCRIPT = "set -eu\n" + unitsh.PRELUDE + r'''
u=kiwi-relay d=/etc/ssh/kiwi-relay conf=@DROP_IN@
keys=$(cat)
# one at a time: two machines' applies may give this master their keys at once
exec 9> /run/kiwi-relay.lock
flock -w 120 9
if ! id -u $u >/dev/null 2>&1; then
    useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin --comment "kiwi-server unlock tunnels" $u
fi
# no password, and not locked: sshd takes no key for an account it sees as locked
[ "$(getent shadow $u | cut -d: -f2)" = '*' ] || usermod -p '*' $u
install -d -m 0750 -g $u $d
had=$(cat $d/keys 2>/dev/null || true)
printf '%s\n' "$keys" | sed -n 's/^@//p' | kiwi_put $d/machines
printf '%s\n' "$keys" | sed '/^@/d; /^$/d' | kiwi_put $d/keys
gate=$(cat @GATE_PATH@ 2>/dev/null || true)
mkdir -p "$(dirname @GATE_PATH@)"
kiwi_put @GATE_PATH@.tmp <<'KIWI_EOF'
@GATE@KIWI_EOF
chmod 0755 @GATE_PATH@.tmp && mv -f @GATE_PATH@.tmp @GATE_PATH@
kiwi_unit @GATE_UNIT@.service <<'KIWI_EOF'
@GATE_SERVICE@KIWI_EOF
kiwi_unit @GATE_UNIT@.timer <<'KIWI_EOF'
@GATE_TIMER@KIWI_EOF
kiwi_unit @WATCH_UNIT@.service <<'KIWI_EOF'
@WATCH_SERVICE@KIWI_EOF
kiwi_reload
kiwi_enable @GATE_UNIT@.service
kiwi_enable --now @GATE_UNIT@.timer
cat > $conf.new <<'KIWI_EOF'
@MATCH@KIWI_EOF
if cmp -s $conf.new $conf; then
    rm -f $conf.new
else
    if [ -f $conf ]; then cp -p $conf $conf.was; else rm -f $conf.was; fi
    mv -f $conf.new $conf
    if sshd -t && sshd -T -C user=$u,host=kiwi,addr=127.0.0.1,laddr=127.0.0.1 >/dev/null; then
        rm -f $conf.was
        svc=$(systemctl is-active -q sshd.service 2>/dev/null && echo sshd || echo ssh)
        systemctl reload "$svc" 2>/dev/null || true
    else
        if [ -f $conf.was ]; then mv -f $conf.was $conf; else rm -f $conf; fi
        echo "sshd refused the unlock tunnels' settings: left out" >&2
        exit 1
    fi
fi
KIWI_RELAY_LOCKED=1 @GATE_PATH@ || true
if [ "$gate" = "$(cat @GATE_PATH@)" ]; then kiwi_enable --now @WATCH_UNIT@.service
else kiwi_enable @WATCH_UNIT@.service; systemctl restart @WATCH_UNIT@.service || echo "@WATCH_UNIT@.service did not start" >&2; fi
# a key that went (or changed) ends its tunnel now, not when the boot system hangs up: every tunnel is cut, and the
# boot systems that may dial again do so within 20 s
if [ "$had" != "$(cat $d/keys)" ]; then KIWI_RELAY_LOCKED=1 @GATE_PATH@ cut || true; fi
echo "host $(cut -d' ' -f1,2 /etc/ssh/ssh_host_ed25519_key.pub)"
'''

# nothing of it there: nothing to do
REMOVE = r'''[ -e @DROP_IN@ ] || [ -e /etc/ssh/kiwi-relay ] || [ -e /etc/systemd/system/@GATE_UNIT@.timer ] || exit 0
exec 9> /run/kiwi-relay.lock
flock -w 120 9 || true
systemctl disable --now -q @GATE_UNIT@.timer @GATE_UNIT@.service @WATCH_UNIT@.service 2>/dev/null || true
rm -f /etc/ssh/kiwi-relay/authorized_keys /etc/ssh/kiwi-relay/keys /etc/ssh/kiwi-relay/machines /run/kiwi-relay.lines
# the login for Allow once (bootallow.py)
if [ -e /etc/ssh/kiwi-allow ]; then
    rm -rf /etc/ssh/kiwi-allow /usr/local/sbin/kiwi-allow /etc/sudoers.d/kiwi-allow
    pkill -KILL -u kiwi-allow 2>/dev/null || true
fi
# its tunnels end now: no line gives anybody a port any more
if [ -x @GATE_PATH@ ]; then KIWI_RELAY_LOCKED=1 @GATE_PATH@ cut || true; fi
rm -f @GATE_PATH@ /etc/systemd/system/@GATE_UNIT@.service /etc/systemd/system/@GATE_UNIT@.timer /etc/systemd/system/@WATCH_UNIT@.service
rmdir /etc/ssh/kiwi-relay 2>/dev/null || true
systemctl daemon-reload
if [ -e @DROP_IN@ ]; then
    rm -f @DROP_IN@
    svc=$(systemctl is-active -q sshd.service 2>/dev/null && echo sshd || echo ssh)
    systemctl reload "$svc" 2>/dev/null || true
fi
# nobody of it left (a gate that was not there), then the account
pkill -KILL -f '^sshd[a-z-]*: kiwi-relay' 2>/dev/null || true
if command -v nft >/dev/null 2>&1; then nft delete table inet kiwi_relay 2>/dev/null || true; fi
for x in nft since knocks more allowed ending places names lines list cut; do rm -f /run/kiwi-relay.$x; done
if id -u kiwi-relay >/dev/null 2>&1; then userdel kiwi-relay 2>/dev/null || true; fi
echo removed
'''.replace("@DROP_IN@", DROP_IN).replace("@GATE_UNIT@", GATE_UNIT).replace("@WATCH_UNIT@", WATCH_UNIT).replace("@GATE_PATH@", GATE_PATH)


def key_line(master, name, key, port):
    """A machine's line on a master: listen at the master's stack address, on its own port, and nothing else."""
    return 'restrict,port-forwarding,permitlisten="%s:%d" %s kiwi-relay-%s' % (
        listen_address(master), int(port), " ".join(str(key).split()[:2]), name)


def master_keys(master):
    """(lines, {machine: {key, port}}): the machines whose boot system may open a tunnel on this master, each line with
    where it may come from (sources) in front, for the gate."""
    fleet = master.fleet
    rec = _record(fleet)
    lines, took = [], {}
    for name in sorted(participants(fleet)):
        if name == master.name:
            continue
        got = rec["machines"].get(name) or {}
        if got.get("key") and isinstance(got.get("port"), int):
            peers, ips, names = sources(fleet.hosts[name], master)
            lines.append("\t".join([name, ",".join(peers) or "-", ",".join(ips) or "-", ",".join(names) or "-", _fingerprint(got["key"]),
                                    "-" if fleet.hosts[name].role == "master" else site_tag(fleet.hosts[name]),
                                    key_line(master, name, got["key"], got["port"])]))
            took[name] = {"key": _print(got["key"]), "port": got["port"]}
    return lines, took


def machine_lines(master):
    """The gate's machines: "@NAME<tab>PEERS", the WireGuard public keys that each one has at this master, so the gate says
    where it is on the VPN from. Whom that speaks for is asked with each address (evidence)."""
    out = []
    for h in sorted(master.fleet.hosts.values(), key=lambda x: x.name):
        peers = _wg_keys(h, master) if h.role != "master" and not h.standby_of else []
        if peers:
            out.append("@%s\t%s" % (h.name, ",".join(dict.fromkeys(peers))))
    return out


def master_script(master):
    lo, _, hi = PORTS.partition("-")
    gate = GATE.replace("@LISTEN@", listen_address(master)).replace("@RANGE@", "%s-%s" % (lo, hi)).replace("@CUTOFF@", str(CUTOFF)).replace("@LOGIN@", str(ALLOW_PORT)).replace("@SSH@", str(_ssh_port(master)))
    gate = gate.replace("@PLACES@", PLACES).replace("@KNOCK@", str(KNOCK)).replace("@ALLOW@", str(ALLOW)).replace("@LIVE@", str(LIVE)).replace("@REDIAL@", str(REDIAL))
    return (MASTER_SCRIPT.replace("@DROP_IN@", DROP_IN).replace("@GATE_SERVICE@", GATE_SERVICE).replace("@GATE_TIMER@", GATE_TIMER)
            .replace("@WATCH_SERVICE@", WATCH_SERVICE).replace("@WATCH_UNIT@", WATCH_UNIT).replace("@GATE_UNIT@", GATE_UNIT).replace("@GATE_PATH@", GATE_PATH).replace("@GATE@", gate)
            .replace("@MATCH@", MATCH.replace("@LISTEN@", listen_address(master))))


def setup_master(master, tgt=None, vpn=None, run=None):
    """The master's side as the network has it now: the account, sshd's rules, the machines' keys, the gate. Its SSH host
    key on record (the boot systems check it). `vpn`: the ports its VPN server passes on now (its own apply says so)."""
    fleet = master.fleet
    if not listen_address(master):
        raise KiwiError("%s: no stack network address to hand the unlock tunnels on at" % master.name)
    with _lock(fleet, master.name):
        lines, took = master_keys(master)
        out = (run or remote.run)(tgt or remote.reach(master), master_script(master), ("\n".join(machine_lines(master) + lines) + "\n").encode())
        out = (out or b"").decode(errors="replace").splitlines()
        host_key = next((ln.split(None, 1)[1].strip() for ln in out if ln.startswith("host ssh-ed25519 ")), "")
        if not host_key:
            raise KiwiError("%s: its SSH host key did not come back" % master.name)

        def change(rec):
            was = rec["masters"].get(master.name) or {}
            passes = sorted(int(p) for p in vpn) if vpn is not None else (was.get("vpn") if isinstance(was.get("vpn"), list) else [])
            rec["masters"][master.name] = dict({"host_key": host_key, "keys": took, "vpn": passes}, **{k: was[k] for k in ("allow", "peer", "unsure") if k in was})
        _update(fleet, change)
    return took


def after_apply(master, tgt, run=None):
    """A master's apply: its side of the tunnels set up (or taken away when no boot system dials it any more)."""
    if master.role != "master":
        return
    run = run or remote.run
    try:
        if not serves(master):
            # (only a master that carried tunnels is asked: no call more for every other master's apply)
            if master.name in _record(master.fleet)["masters"]:
                with _lock(master.fleet, master.name):
                    out = run(tgt, REMOVE) or b""
                    _update(master.fleet, lambda rec: rec["masters"].pop(master.name, None))
                if b"removed" in out:
                    util.say("%s: carries no unlock tunnels any more" % master.name)
            return
        passes = [int(p) for p in (_vpn_settings(master).get("unlock_tunnels") or []) if str(p).isdigit()]
        took = setup_master(master, tgt, vpn=passes, run=run)
        if took:
            util.say("%s: carries the unlock tunnels of %s" % (master.name, ", ".join(sorted(took))))
        from . import bootallow
        if master in bootallow.behind(master.fleet):
            bootallow.setup(master, tgt, run)
    except KiwiError as e:
        util.warn("%s: its side of the unlock tunnels was not set up: %s" % (master.name, str(e).splitlines()[-1][:160]))


# ---- a machine that dials from an address its masters do not know (backlog 395) -------------------------------------------
# After a power cut a home may come back with a new public address, and no machine there is on the VPN to say so: the gate
# opens nothing for them. The gate notes who proves its key from there; a person allows that address once. A stolen machine
# proves its key too: what every master knows is taken together before a person is asked, and said beside the address.
def _an_address(text):
    """An IP address as text, or ""."""
    try:
        return str(ipaddress.ip_address(str(text)))
    except ValueError:
        return ""


# What a person is asked, from what all masters know together: one program, in awk, because a master has nothing else (CoreOS
# has no Python). In gawk and in mawk it says the same (the tests run both). A row of its input is words with one space between:
#   now T; ours ADDRESS: a master's own public one; speaks NAME WHO: where WHO is on the VPN from says where NAME stands
#   (evidence); part NAME: it dials masters at boot; typed NAME ADDRESS: named by a person; carries NAME: a master that carries
#   tunnels; near ADDRESS [WAS...]: say only how near it is; tell KEY WORD...: say only the sentences about these values of an
#   ask. Then of each master, by name: master NAME TIME (when it was heard), and out of its list (GATE), with the times
#   by this clock: knock NAME ADDRESS FIRST LAST, more NAME N RANGES, allowed|ending NAME ADDRESS FROM UNTIL, up NAME
#   ADDRESS, open|was NAME ADDRESS, seen WHO ADDRESS TIME
# It prints JSON, as dials() says. clock: seconds east of UTC for a time in a sentence, "": in minutes from now. asks=addresses:
# for a phone, that key's name and the sentences too, as `words`. only=typed: nothing but why the typed address is not allowed.
BOTH_THERE = "If both stand there, behind a carrier NAT, unlock it over its LAN or at its console"
COPIED = "It dials from several addresses at once: its disk may have been copied."
CHANGES = "It changes its address within its provider's range, as behind a carrier NAT."
JUDGE = (r'''
function when(t,    s) {        # a moment that comes, in a sentence
    if (clock == "") { s = int((t - now + 59) / 60); return "in " s " minute" (s == 1 ? "" : "s") }
    s = (t + clock) % 86400; return sprintf("from %02d:%02d on", int(s / 3600), int(s % 3600 / 60))
}
function commas(words,    got) { got = words; gsub(/ /, ", ", got); return got }
function both(words,    got) { got = words; gsub(/ /, " and ", got); return got }
# what to know of an address before it is allowed, a sentence each, the most important first (site, whose: MACHINE!ADDRESS)
function sentences(copied, changes, more, site, whose, till, here, beside, near, was, let, by,    n, i, y, w, got) {
    got = copied ? "@COPIED@\n" : changes ? "@CHANGES@\n" : ""
    if (let != "") got = got both(let) " let" (split(let, y, " ") == 1 ? "s" : "") " it in from there already: allowed here, it answers through " (by == "" ? "the others" : both(by)) " too.\n"
    if (more) got = got more " more address" (more == 1 ? " is" : "es are") " not named here.\n"
    n = split(site, y, " ")
    for (i = 1; i <= n; i++) { split(y[i], w, "!"); got = got w[1] " stands at the same place and is on the VPN from " w[2] ": nothing is allowed. If it stands elsewhere, set its site. @BOTH@.\n" }
    if (whose != "") { split(whose, w, "!"); got = got (w[1] == "" ? "Its connection from " w[2] " may have just ended" : w[1] " was on the VPN from " w[2] " a moment ago") ": it can be allowed " when(till) ".\n" }
    if (here) got = got "Another machine of its site is on the VPN from the same place.\n"
    if (beside != "") got = got commas(beside) " of its site wait" (split(beside, y, " ") == 1 ? "s" : "") " at this address too.\n"
    return got (near == "same" ? "It had this address before." : near == "range" ? "Same range as before: " commas(was) "." : \
        was != "" ? "Another range than before: " commas(was) "." : "Its address before is not known.")
}
# why an address is not allowed, "" when it may be
function refusal(site, whose, till,    n, i, y, w, by) {
    if (site != "") {
        n = split(site, y, " "); by = ""
        for (i = 1; i <= n; i++) { split(y[i], w, "!"); by = add(by, w[1]) }
        by = commas(by)
        return by " stands at the same place and is on the VPN from another address: nothing is allowed. If " by " stands elsewhere, set its site. @BOTH@"
    }
    if (whose != "") { split(whose, w, "!"); return (w[1] == "" ? "its connection from another address may have just ended" : w[1] " was on the VPN from another address a moment ago") ": allow it " when(till) }
    return ""
}
@PLACES@function family(a) { return a ~ /:/ ? 6 : 4 }
# One machine at two masters, one in its LAN and one on the Internet: they see it at two addresses, a LAN's and its router's. That
# says nothing. One master that sees both says that there are two (by1, by2: the masters that saw it at a and at b)
function apart(a, b, by1, by2,    n, i, w) {
    if (inside(a) == inside(b) || by1 == "" || by2 == "") return 0
    n = split(by1, w, " "); for (i = 1; i <= n; i++) if (has(by2, w[i])) return 0
    return 1
}
function near(a, before,    n, i, w, got) {
    n = split(before, w, " "); got = ""
    for (i = 1; i <= n; i++) { if (w[i] == a) return "same"; if (range(w[i]) == range(a)) got = "range" }
    return got
}
function text(x) { return "\"" x "\"" }          # (names and addresses alone come here: nothing in them has to be written otherwise)
function list(words,    n, i, w, got) { n = split(words, w, " "); got = ""; for (i = 1; i <= n; i++) got = got (i > 1 ? ", " : "") text(w[i]); return "[" got "]" }
function truth(x) { return x ? "true" : "false" }
function has(words, x) { return index(" " words " ", " " x " ") > 0 }
function add(words, x) { return index(" " words " ", " " x " ") ? words : words (words == "" ? "" : " ") x }
function sorted(words,    n, i, j, w, x, got) {
    n = split(words, w, " ")
    for (i = 2; i <= n; i++) { x = w[i] ""; for (j = i - 1; j > 0 && w[j] "" > x; j--) w[j + 1] = w[j]; w[j + 1] = x }
    got = ""; for (i = 1; i <= n; i++) got = add(got, w[i])
    return got
}
$1 == "now" { now = $2 }
$1 == "near" { before = ""; for (i = 3; i <= NF; i++) before = add(before, $i); print near($2, before); only = "near"; exit }
$1 == "tell" { v = ""; for (i = 3; i <= NF; i++) v = add(v, $i); told[$2] = v; only = "tell"; next }
$1 == "carries" { carries = add(carries, $2) }
$1 == "ours" { ours[$2] = 1 }
$1 == "part" { part[$2] = 1 }
$1 == "speaks" { speaks[$2] = add(speaks[$2], $3) }
$1 == "typed" { typed_name = $2; typed_at = $3 }
$1 == "master" { m = $2; at = $3; heard = add(heard, m) }
$1 == "more" { if (!($2 in more) || $3 > more[$2]) more[$2] = $3 + 0; if (!($2 in ranges) || $4 > ranges[$2]) ranges[$2] = $4 + 0 }
$1 == "up" { k = $2 " " $3; up_by[k] = add(up_by[k], m); if (!(k in up)) { ups[$2] = add(ups[$2], $3); up[k] = at + 0 } else if (at > up[k]) up[k] = at + 0 }
$1 == "seen" { gsub(/[][]/, "", $3); n_seen++; s_who[n_seen] = $2; s_at[n_seen] = $3; s_time[n_seen] = $4 + 0; s_by[n_seen] = m }
!($2 in part) { next }
# (as the gate says them: several addresses with a comma between)
$1 == "open" { n = split($3, x, ","); for (i = 1; i <= n; i++) { k = $2 " " x[i]; lets[k] = add(lets[k], m); was[$2] = add(was[$2], x[i]) } }
$1 == "was" { n = split($3, x, ","); for (i = 1; i <= n; i++) was[$2] = add(was[$2], x[i]) }
$1 == "allowed" && $5 > now { k = $2 " " $3; if (!(k in until) || $5 > until[k]) until[k] = $5 + 0; let_by[k] = add(let_by[k], m); lets[k] = add(lets[k], m) }
# (one that is ending is let in no more, so it may be a question again. Until it is done with it has to go before another one)
$1 == "ending" && $5 > now { k = $2 " " $3; if (!(k in until) || $5 > until[k]) until[k] = $5 + 0; let_by[k] = add(let_by[k], m) }
$1 == "knock" { n_knock++; k_of[n_knock] = $2 " " $3; k_seen[k_of[n_knock]] = add(k_seen[k_of[n_knock]], m); k_first[n_knock] = $4 + 0; k_last[n_knock] = $5 + 0; k_by[n_knock] = m; k_still[n_knock] = $5 > at - REDIAL }
END {
    if (only == "near") exit
    if (only == "tell") {
        print sentences("copied" in told, "changes" in told, told["more"] + 0, told["site"], told["wait"], told["until"] + 0, "here" in told, told["beside"], told["near"], told["was"], told["let"], told["masters"])
        exit
    }
    if (asks == "") asks = "asks"
    # what a master heard of an address that it lets that machine in from by now is no question. For the other ones it is: who
    # comes over one of them does not reach the machine through this one
    for (i = 1; i <= n_knock; i++) {
        k = k_of[i]; if (has(lets[k], k_by[i])) continue
        if (!(k in first) || k_first[i] < first[k]) first[k] = k_first[i]
        if (!(k in last) || k_last[i] > last[k]) last[k] = k_last[i]
        by[k] = add(by[k], k_by[i])
        if (k_still[i]) still[k] = 1
    }
    why = (typed_name in part) ? "its masters know this address already" : "it dials no master at boot"
    k = typed_name " " typed_at
    if (self == "" ? k in until : has(let_by[k], self)) why = ""
    else if (self != "" && has(lets[k], self)) why = self " lets it in from there already"
    # (a typed one: while a master does not know it. `self`: a phone asks that one, and it alone allows)
    n = split(self == "" ? heard : self, y, " ")
    if (self != "" && has(lets[k], self)) delete first[k]
    else if (typed_name in part && !(k in first))
        for (i = 1; i <= n; i++) if (y[i] != typed_name && !has(lets[k], y[i])) { first[k] = last[k] = now; by[k] = ""; k_seen[k] = self }
    n = 0
    for (k in first) { split(k, x, " "); if (!(x[2] in ours)) { n++; ask[n] = k; is_ask[k] = 1 } }
    # the last heard first, then by name and address
    for (i = 2; i <= n; i++) {
        k = ask[i]
        for (j = i - 1; j > 0 && (last[ask[j]] < last[k] || (last[ask[j]] == last[k] && ask[j] "" > k "")); j--) ask[j + 1] = ask[j]
        ask[j + 1] = k
    }
    if (only == "") printf "{%s: [", text(asks)
    for (i = 1; i <= n; i++) {
        k = ask[i]; split(k, x, " "); name = x[1]; a = x[2]
        here = live = recent = 0; site = ""
        for (s = 1; s <= n_seen; s++) {
            own = s_who[s] == name      # it runs there itself: the same place is the same address, and whoever dials beside it is another
            if (!index(" " speaks[name] " ", " " s_who[s] " ") || family(s_at[s]) != family(a) || !own && apart(a, s_at[s], k_seen[k], s_by[s])) continue
            at = own ? s_at[s] == a : same(s_at[s], a)
            if (s_time[s] > first[k]) { live = 1; site = add(site, s_who[s] "!" s_at[s]); if (at) here = 1 }
            if (s_time[s] > now - LIVE) {
                if (at) here = 1
                w = s_who[s] "!" s_at[s]
                if (!recent || s_time[s] > recent || (s_time[s] == recent && w "" > whose "")) { recent = s_time[s]; whose = w }
            }
        }
        others = beside = ""
        for (j = 1; j <= n; j++) {
            o = ask[j]; split(o, y, " ")
            if (y[1] == name && y[2] != a && (((o in still) && (k in still)) || (last[o] >= first[k] && last[k] >= first[o])) && !apart(a, y[2], k_seen[k], k_seen[o])) others = add(others, y[2])
            if (y[1] != name && y[2] == a && index(" " speaks[name] " ", " " y[1] " ")) beside = add(beside, y[1])
        }
        n_ups = split(ups[name], y, " ")
        ended = ""
        for (j = 1; j <= n_ups; j++) {
            o = name " " y[j]
            if (y[j] == a || last[k] <= up[o] - REDIAL || apart(a, y[j], k_seen[k], up_by[o])) continue
            # (a router that got another address: the master holds the tunnel from the one before for up to 75 s after it is dead)
            if (up[o] > first[k] + REDIAL) others = add(others, y[j])
            else ended = y[j]
        }
        n_more = (name in more) ? more[name] : 0
        copied = (name in ranges) && ranges[name] > 1
        n_others = split(others, y, " ")
        for (j = 1; j <= n_others; j++) if (range(y[j]) != range(a)) copied = 1
        site = here ? "" : sorted(site)
        till = recent + LIVE + 1
        if (here || live || !recent) whose = ""
        t = first[k] + REDIAL + 1
        if (t <= now) t = now + 1       # (that master was heard a while ago: its next word says it)
        if (ended != "" && site == "" && (whose == "" || t > till)) { whose = "!" ended; till = t }
        if (name == typed_name && a == typed_at) why = refusal(site, whose, till)
        if (only != "") continue
        changes = (others != "" || n_more) && !copied && !inside(a)        # (a provider's range: no address of a LAN is)
        printf "%s{\"machine\": %s, \"address\": %s, \"first\": %d, \"last\": %d, \"masters\": %s, \"let\": %s, \"was\": %s, \"here\": %s, \"site\": [", \
            (i > 1 ? ", " : ""), text(name), text(a), first[k], last[k], list(by[k]), list(sorted(lets[k])), list(was[name]), truth(here)
        n_site = split(site, y, " ")
        for (j = 1; j <= n_site; j++) { split(y[j], w2, "!"); printf "%s{\"machine\": %s, \"address\": %s}", (j > 1 ? ", " : ""), text(w2[1]), text(w2[2]) }
        printf "], \"wait\": "
        if (whose == "") printf "null"
        else { split(whose, w2, "!"); printf "{\"machine\": %s, \"address\": %s, \"until\": %d}", text(w2[1] == "" ? name : w2[1]), text(w2[2]), till }
        printf ", \"beside\": %s, \"others\": %s, \"more\": %d, \"copied\": %s, \"changes\": %s, \"near\": %s", \
            list(sorted(beside)), list(sorted(others)), n_more, truth(copied), truth(changes), text(near(a, was[name]))
        if (asks == "addresses") {
            w = sentences(copied, changes, n_more, site, whose, till, here, sorted(beside), near(a, was[name]), was[name], sorted(lets[k]), by[k])
            gsub(/\n/, "\", \"", w); printf ", \"words\": [\"%s\"]", w
        }
        printf "}"
    }
    if (only != "") { print why; exit }
    printf "], \"allowed\": ["
    w = ""
    for (k in until) { split(k, x, " "); w = add(w, x[1] "!" x[2]) }
    n = split(sorted(w), y, " ")
    for (j = 1; j <= n; j++) {
        split(y[j], w2, "!"); k = w2[1] " " w2[2]
        printf "%s{\"machine\": %s, \"address\": %s, \"until\": %d, \"masters\": %s}", (j > 1 ? ", " : ""), text(w2[1]), text(w2[2]), until[k], list(let_by[k])
    }
    printf "], \"silent\": ["
    n = split(sorted(carries), y, " "); m = 0
    for (j = 1; j <= n; j++) if (!index(" " heard " ", " " y[j] " ")) printf "%s%s", (m++ ? ", " : ""), text(y[j])
    printf "]"
    if (typed_name != "" && asks == "asks") printf ", \"refused\": %s", text(why)
    print "}"
}
''').replace("@PLACES@", PLACES).replace("@COPIED@", COPIED).replace("@CHANGES@", CHANGES).replace("@BOTH@", BOTH_THERE)


def _judge(rows, now=None):
    """What JUDGE says to these rows (lists of words); a time in a sentence as people here read it."""
    now = int(now or time.time())
    clock = calendar.timegm(util.local(now).timetuple()) - now
    r = subprocess.run(["awk", "-v", "REDIAL=%d" % REDIAL, "-v", "LIVE=%d" % LIVE, "-v", "clock=%d" % clock, JUDGE], input="".join(" ".join(map(str, x)) + "\n" for x in rows),
                       capture_output=True, text=True, timeout=30, env=dict(os.environ, LC_ALL="C"))
    if r.returncode != 0:
        raise KiwiError("awk could not judge what the masters say: %s" % (r.stderr.strip().splitlines() or ["no answer"])[-1][:160])
    return r.stdout


def nearness(address, was):
    """How near an address is to those the machine had before: "same", "range" (the same /16, of IPv6 the same /32) or "". A
    provider often gives the next address out of the same range: something to know, never a proof."""
    return _judge([["near", address] + list(was)]).strip()


def gate_said(text, came=None):
    """What a master's gate knows (`kiwi-relay-gate list`, and boot_gate= in its agent's report): {asks: [{machine, address,
    first, last}], more: {machine: (how many more addresses it dials from, out of how many ranges all of them are)}, up: {machine whose tunnel is open: (the address it comes from, how many connections it hands
    on now)}, wrong: {machine whose port somebody without a right holds}, allowed: [{machine, address, until}], ending: the same of those it
    lets in no more, and is not done with yet, open, was: {machine: [address]}, seen: [(machine, address, time): where each is on the VPN from], away: its VPN server does not answer, at: when}; {} when it said nothing.
    `came`: when it said so; the times are by this clock then, not by the master's."""
    out = {"asks": [], "more": {}, "up": {}, "wrong": set(), "allowed": [], "ending": [], "open": {}, "was": {}, "seen": [], "away": False, "at": came or time.time()}
    now = off = None
    for ln in str(text or "").splitlines():
        gate = ln.startswith("boot_gate=")
        f = (ln[len("boot_gate="):] if gate else ln).split()
        kind = f[0] if f else ""
        if kind == "now" and now is None and len(f) == 2 and f[1].isdigit():
            now, off = int(f[1]), int((came or time.time()) - int(f[1]))
        elif now is None:
            if gate:                    # the gate always gives its time first
                return {}
            continue
        elif kind == "away" and len(f) == 1:
            out["away"] = True
        elif kind == "wrong" and len(f) == 2:
            out["wrong"].add(f[1])
        elif kind == "more" and len(f) == 4 and f[2].isdigit() and f[3].isdigit():
            out["more"][f[1]] = (int(f[2]), int(f[3]))
        elif kind == "up" and len(f) == 4 and _an_address(f[2]) and f[3].isdigit():
            out["up"][f[1]] = (_an_address(f[2]), int(f[3]))
        elif kind in ("knock", "allowed", "ending") and len(f) == 5 and _an_address(f[2]) and f[3].isdigit() and f[4].isdigit():
            row, a, b = {"machine": f[1], "address": _an_address(f[2])}, int(f[3]) + off, int(f[4]) + off
            if kind == "knock":
                out["asks"].append(dict(row, first=a, last=b))
            else:
                out[kind].append(dict(row, since=a, until=b))
        elif kind in ("open", "was") and len(f) == 3:
            addresses = list(map(_an_address, f[2].split(",")))
            if not all(addresses):
                return {}
            out[kind].setdefault(f[1], []).extend(addresses)
        elif kind == "seen" and len(f) == 4 and _an_address(f[2].strip("[]")) and f[3].isdigit():
            out["seen"].append((f[1], _an_address(f[2].strip("[]")), int(f[3]) + off))
        elif gate or kind in ("now", "away", "wrong", "more", "up", "knock", "allowed", "ending", "open", "was", "seen"):
            return {}       # a cut-off record can hide the very address somebody is asking about
    return out if now is not None else {}


SETTLED = 86400         # a machine that has another router for less than this may still stand where it stood: a new router


def evidence(host, now=None):
    """The machines that say where this one stands, by name: while one of them is on the VPN from another address, this one
    is not to be let in there. Itself, and whatever stands at its place: behind the same router, as each reported it last
    (cli.stands). Of a machine whose place is not known, or that has another router since yesterday only, its site says it
    (cli.site_of: where it reports from, else its settings). Never a master or a rented machine: that one is at its hoster,
    whatever its site says."""
    from .cli import site_of, stands
    from .near import places
    fleet, now, out = host.fleet, now or time.time(), []
    if host.role == "master":
        return []
    known = stands(fleet)
    place = places(known)
    for h in sorted(fleet.hosts.values(), key=lambda x: x.name):
        if h.name == host.name:
            out.append(h.name)
        elif h.role == "master" or h.standby_of or h.provider() or host.provider():
            continue
        elif host.name in place and h.name in place and (place[h.name] == place[host.name] or now - known[h.name]["since"] > SETTLED):
            if place[h.name] == place[host.name]:
                out.append(h.name)
        elif site_of(h) == site_of(host):
            out.append(h.name)
    return out


def dials(fleet, said, now=None, typed=None):
    """The question for a person, from what all masters know together. `said`: {master: (what its gate says, when)}.
    {asks: [...], allowed: [{machine, address, until, masters}] (also at a master that is not done with ending it), silent: [masters that carry tunnels and said nothing]}. An
    ask, the last heard first: {machine, address, first, last, masters: where it dials, was: its addresses before, near:
    nearness(), site: [{machine, address}]: the machines that stand where it does and are on the VPN from elsewhere since it
    dials (evidence; then nothing is allowed), wait: {machine, address, until}: one was a moment ago, which may be from before
    the power cut: allowed from `until` on (the machine itself: its connection from before may have just ended), here: one of
    them is on the VPN from this address, or this one is of the same LAN, beside: those that wait and
    dial from this address too, let: the masters that let it in from there already (masters: those that do not; who comes over
    one of these does not reach it), others: its other addresses at the same time, also one its tunnel is open from, more: how many
    more there are than are named, copied: they are of several ranges: its disk may have been copied, changes: of one range
    all, as a provider with a carrier NAT gives them}.
    With `typed`, refused: why that one is not allowed, "" when it may be.
    Left out: an address that every master it dials lets it in from, one of the masters' own (its site's gateway carries its LAN
    out there), a machine this network does not have. `typed`: (machine, address) that a person named: judged too."""
    now, parts = now or time.time(), participants(fleet)
    heard = {m: got for m, got in ((m, gate_said(*x)) for m, x in said.items()) if got}
    asking = {x["machine"] for got in heard.values() for x in got["asks"]} | ({typed[0]} if typed else set())
    rows = [["now", now]] + [["part", n] for n in sorted(parts)]
    rows += [["ours", a] for a in sorted({_public(m) for m in _masters(fleet)}) if a]
    rows += [["speaks", n, who] for n in sorted(asking & set(parts)) for who in evidence(fleet.hosts[n], now)]
    rows += [["typed"] + list(typed)] if typed else []
    rows += [["carries", m.name] for m in carriers(fleet)]
    for m, got in sorted(heard.items()):
        rows.append(["master", m, got["at"]])
        rows += [["knock", x["machine"], x["address"], x["first"], x["last"]] for x in got["asks"]]
        rows += [[kind, x["machine"], x["address"], x["since"], x["until"]] for kind in ("allowed", "ending") for x in got[kind]]
        rows += [["more", n] + list(x) for n, x in got["more"].items()] + [["up", n, a] for n, (a, _on) in got["up"].items()]
        rows += [[kind, n, a] for kind in ("open", "was") for n, at in got[kind].items() for a in at]
        rows += [["seen"] + list(x) for x in got["seen"]]
    return json.loads(_judge(rows, now))


# what a person compares an address with before it is allowed: on every surface
COMPARE = ("At its site, a page that shows your IP address shows this one too; a router behind a carrier NAT does not. "
           "Away: ask somebody there.")


def dial_words(x):
    """What to know of an address before it is allowed, a sentence each."""
    rows = [["tell", k] for k in ("copied", "changes", "here") if x[k]] + [["tell", "near", x["near"]], ["tell", "more", x["more"] or 0]]
    rows += [["tell", k] + list(x[k]) for k in ("beside", "was", "let", "masters")] + [["tell", "site"] + ["%s!%s" % (y["machine"], y["address"]) for y in x["site"]]]
    if x["wait"]:
        who = "" if x["wait"]["machine"] == x["machine"] else x["wait"]["machine"]      # (its own connection, from before)
        rows += [["tell", "wait", "%s!%s" % (who, x["wait"]["address"])], ["tell", "until", int(x["wait"]["until"])]]
    return _judge(rows, x["wait"]["until"] if x["wait"] else None).splitlines()


def carriers(fleet):
    """The masters that carry unlock tunnels now."""
    rec = _record(fleet)["masters"]
    return [m for m in _masters(fleet) if m.name in rec]


def _ask_gate(master, args, run=None):
    """The gate on a master, asked (as root, over its own SSH: it works without the control node)."""
    tgt = remote.answering(master)
    if not tgt:
        raise KiwiError("%s does not answer" % master.name)
    return ((run or remote.run)(tgt, " ".join(shlex.quote(a) for a in [GATE_PATH] + list(args)), timeout=60) or b"").decode(errors="replace")


ASKED = 70          # seconds all masters together get to answer: the control page gives the whole question 90


def _ask_all(masters, run=None, within=ASKED):
    """{master: (what its gate says, when)} of those that answered in time. They are asked side by side: one that is slow costs
    the others' answers nothing."""
    said = {}

    def ask(m):
        with contextlib.suppress(KiwiError):
            said[m.name] = (_ask_gate(m, ["list"], run), time.time())
    threads = [threading.Thread(target=ask, args=(m,), daemon=True) for m in masters]
    for t in threads:
        t.start()
    end = time.monotonic() + within
    for t in threads:
        t.join(max(0, end - time.monotonic()))
    return dict(said)


def heard_since(host, since, run=None, within=ASKED):
    """What the masters say of a machine whose boot system answered until `since`: (state, why its disk may be closed still).
    "runs": it is on the VPN. "up": a master holds its unlock tunnel. "dials": one refused its key. "silent": one of them
    said nothing. "": every one was asked, and none knows of its boot system."""
    name, masters = host.name, [m for m in carriers(host.fleet) if m.name != host.name]
    said = {m: gate_said(*x) for m, x in _ask_all(masters, run, within).items()}
    if any(who == name and at > since for got in said.values() if got for who, _a, at in got["seen"]):
        return "runs", ""
    up = sorted(m for m, got in said.items() if got and name in got["up"])
    if up:
        return "up", "%s hold%s its unlock tunnel" % (" and ".join(up), "s" if len(up) == 1 else "")
    if any(got and (name in got["wrong"] or any(x["machine"] == name and x["last"] > since for x in got["asks"])) for got in said.values()):
        return "dials", "its key dials a master from an address that is not let in"
    silent = sorted(m.name for m in masters if not said.get(m.name))
    return ("silent", "%s say%s nothing" % (" and ".join(silent), "s" if len(silent) == 1 else "")) if silent else ("", "")


@contextlib.contextmanager
def _through(address, port):
    """A connection to a boot system held open meanwhile, which the master that hands it on counts; whether there is one."""
    conn = None
    if not remote.jump_opts():
        with contextlib.suppress(OSError):
            conn = socket.create_connection((address, port), timeout=8)
            conn.settimeout(8)
            conn.recv(64)                   # (its SSH server's greeting: it has come all the way)
    try:
        yield conn is not None
    finally:
        if conn is not None:
            conn.close()


def tunnel_doubt(host, address=None, port=None, run=None, master=None):
    """Why nothing may be sent through a master to this machine's boot system at `address` now, or "". Asked right before a
    LUKS password or a Tang server goes there: every master that passes its port on says which connection holds it, and that
    has to come from an address with a right there now: its own place, or the one allowed once. The gate ends every other
    one in the same look. A master that says nothing is no doubt only when another one is seen to hand this very connection
    on; so without `address` (somebody else's connection: a phone's) every master has to answer, or `master` alone when it
    is known which one that connection goes through. What it says names no address: a job's log has more readers."""
    fleet, name = host.fleet, host.name
    rec, want = _record(fleet)["masters"], ports(fleet).get(name)
    said, silent = {}, []
    with _through(address, port) if address else contextlib.nullcontext(False) as open_now:
        asked = [m for m in carriers(fleet) if m.name != name and (not master or m.name == master)
                 and not (isinstance((rec.get(m.name) or {}).get("vpn"), list) and want not in rec[m.name]["vpn"])]
        got = _ask_all(asked, run)
        for m in asked:
            said[m.name] = gate_said(*got[m.name]) if m.name in got else {}
            if not said[m.name]:
                silent.append(m.name)
    wrong = [m for m, got in said.items() if got and name in got["wrong"]]
    held = {m: got["up"][name][1] for m, got in said.items() if got and name in got["up"]}
    if wrong:
        return "its unlock tunnel at %s comes from an address that is not allowed" % ", ".join(wrong)
    if silent and not (open_now and any(held.values())):
        return "%s say%s nothing, so it is not known where its unlock tunnel comes from" % (", ".join(silent), "s" if len(silent) == 1 else "")
    return "" if held else "no master says where its unlock tunnel comes from"


def ask_dials(fleet, run=None, heard=None, typed=None):
    """dials() as the masters say it now. `heard`: {master: (its agent's report, when it came)}, enough for that one."""
    said = {m: got for m, got in (heard or {}).items() if got and gate_said(*got)}
    said.update(_ask_all([m for m in carriers(fleet) if m.name not in said], run))         # (dials names the silent ones)
    return dials(fleet, said, typed=typed)


def allow(host, address, run=None):
    """An address allowed for this machine's unlock tunnel, once: on every master it dials from there, for ALLOW seconds at
    most and no longer than until the machine or its site's gateway is on the VPN again (the gate). One that is on no list
    (there is room for three a machine) is allowed too when its key came from there just now: the gate looks. One address at
    a time on all masters together: another one is withdrawn first, and while a master that let that one in (on record) does
    not answer, none is allowed: Unlock disk would send the LUKS password wherever that tunnel leads. ({address, until,
    masters}, the masters that said nothing). What it says names no address: a job's log has more readers."""
    at, fleet, name = _an_address(address), host.fleet, host.name
    if not at:
        raise KiwiError("not an IP address")
    if name not in participants(fleet):
        raise KiwiError("%s dials no master at boot" % name)
    with _lock(fleet, "allow-" + name):         # (two people at once: the later one's address counts, on every master)
        return _allow(host, at, run)


def _allow(host, at, run):
    from . import store
    fleet, name = host.fleet, host.name
    got = ask_dials(fleet, run, typed=(name, at))
    has = [a for a in got["allowed"] if a["machine"] == name]
    if len(got["silent"]) == len(carriers(fleet)):
        raise KiwiError("%s: no master answers (%s)" % (name, ", ".join(got["silent"])))
    if got["refused"]:
        raise KiwiError("%s: %s" % (name, got["refused"]))
    x = next((x for x in got["asks"] if (x["machine"], x["address"]) == (name, at)), None)
    before = _record(fleet)["allowed"].get(name) or {}
    away = [m for m in before.get("masters") or [] if m in got["silent"]] if before.get("until", 0) > time.time() else []
    if away and before.get("address") != at:
        raise KiwiError("%s does not answer and may let %s in from the address allowed before, until %s: allow another one then"
                        % (", ".join(away), name, util.at(before["until"])))
    done, until, why, ends = [], 0, [], []
    # (one that knows the address by itself needs none allowed)
    let = [m for m in (x or {}).get("let") or [] if not any(a["address"] == at and m in a["masters"] for a in has)]
    here = [m.name for m in carriers(fleet) if m.name != name and m.name not in got["silent"] and m.name not in let]
    speak = evidence(host)
    keys = {m: ",".join(dict.fromkeys(k for n in speak for k in _wg_keys(fleet.hosts[n], fleet.hosts[m]))) or "-" for m in here}

    def no(m, e):
        why.append("%s: %s" % (m, str(e).splitlines()[-1][:160]))
    others = [(a, m) for a in has if a["address"] != at for m in a["masters"]]
    if others:          # one that no master would allow takes nothing away
        for m in here:
            try:
                _ask_gate(fleet.hosts[m], ["check", name, at, keys[m]], run)
            except KiwiError as e:
                no(m, e)
        if len(why) == len(here):
            raise KiwiError("%s: not allowed, the address allowed before stays: %s" % (name, "; ".join(why)))
        why.clear()
    for _a, m in others:
        _ask_gate(fleet.hosts[m], ["end", name], run)

    # on record before any master lets it in, with each that may: one whose answer is lost has it too, and one that is silent
    # now may have the same address from before
    def on_record(masters):
        until = int(max([time.time() + ALLOW + 60, *ends] + [before["until"] for _ in away]))
        _update(fleet, lambda rec: rec["allowed"].__setitem__(name, {"address": at, "masters": sorted(set(masters + away)), "until": until})
                if masters or away else rec["allowed"].pop(name, None))
        # (on the disk too: in a store that is open it is in RAM until then, and a power cut would forget who lets it in)
        store.Store.for_fleet(fleet.path).sync()
    on_record(here)
    for m in here:
        try:
            now = gate_said(_ask_gate(fleet.hosts[m], ["allow", name, at, keys[m]], run)).get("allowed") or []
        except KiwiError as e:
            no(m, e)
            continue
        for a in now:
            if (a["machine"], a["address"]) == (name, at):
                done.append(m)
                until = max(until, a["until"])
                ends.append(a["until"] + 60)
    # (each took its time, so the last one's end is later than what was written down before. Those that say now that they let
    # it in from nowhere are no hindrance for the next address)
    after = ask_dials(fleet, run) if len(done) < len(here) else {"silent": [], "allowed": []}
    on_record([m for m in here if m in done or m in after["silent"]
               or any(a["machine"] == name and m in a["masters"] for a in after["allowed"])])
    if not done:
        raise KiwiError("%s: not allowed: %s%s" % (name, "; ".join(why) or "no master carries its unlock tunnel",
                                                   ". The address allowed before is withdrawn" if others else ""))
    return {"address": at, "until": int(until), "masters": done}, got["silent"]


def take_back(fleet, roles, ms, name, run=None):
    """A machine left the network: the key of its boot system's tunnel, which lies on its unencrypted boot partition, goes from every
    master that has it, and from the record. [the masters that did not answer]: they take it until their next apply."""
    from . import config, recovery
    rec = _record(fleet)
    had = [m for m, r in rec["masters"].items() if m != name and name in (r.get("keys") or {})]
    if not had and name not in rec["machines"] and name not in rec["masters"]:
        return []

    def forget(r):
        r["machines"].pop(name, None)
        r["masters"].pop(name, None)
        r["allowed"].pop(name, None)
    _update(fleet, forget)
    now, silent = config.Fleet.load(fleet.path), []         # (as it is without it)
    hosts = recovery._resolved(now, roles, ms)
    for m in had:
        if m not in hosts:
            continue
        try:
            setup_master(hosts[m], run=run)
            util.say("%s: no unlock tunnel for %s any more" % (m, name))
        except KiwiError:
            silent.append(m)
    return silent


def no_boot_ssh(host, run=None):
    """Its Boot SSH is off (unlock.ssh: false, backlog 535): its boot system dials no master any more, and its tunnel key goes
    from the record and from every master that has it (they set it up as participants() says, without it). [the masters that
    did not answer]: they lose it with their next apply."""
    fleet = host.fleet
    rec = _record(fleet)
    had = [m for m, r in rec["masters"].items() if m != host.name and host.name in (r.get("keys") or {})]
    if host.name in rec["machines"] or host.name in rec["allowed"]:
        _update(fleet, lambda r: (r["machines"].pop(host.name, None), r["allowed"].pop(host.name, None)))
    silent = []
    for m in had:
        if m not in fleet.hosts:
            continue
        try:
            setup_master(fleet.hosts[m], run=run)
            util.say("%s: no unlock tunnel for %s any more" % (m, host.name))
        except KiwiError:
            silent.append(m)
    return silent


# ---- the machine's side: its boot system --------------------------------------------------------------------------------
def boot_targets(host, run=None):
    """[(master, address, SSH port, listen address, port, boot port)]: the masters this machine's boot system dials, each
    with its SSH host key on record. A master that has none on record yet is set up first (its side; its host key back)."""
    from . import unlock
    fleet = host.fleet
    parts = participants(fleet)
    if host.name not in parts:
        return []
    rec, out = _record(fleet), []
    for m in relay_masters(host):
        if not (rec["masters"].get(m.name) or {}).get("host_key"):
            if (fleet.path, m.name) in _UNREACHED:
                continue
            try:
                setup_master(m, run=run)
            except KiwiError as e:
                _UNREACHED.add((fleet.path, m.name))
                util.warn("%s: %s takes no unlock tunnel yet: %s" % (host.name, m.name, str(e).splitlines()[-1][:160]))
                continue
            rec = _record(fleet)
        address = _ipv4(_public(m))
        if address and listen_address(m):
            out.append((m.name, address, _ssh_port(m), listen_address(m), parts[host.name], unlock.ssh_port(host)))
    return out


def known_hosts(host, target):
    """One master's SSH host key for the boot system's client, in a file of its own: at the address it dials, with the
    port and without (dropbear's dbclient asks for the address alone, OpenSSH for [address]:port). Two masters at one
    address (another port) in one file would meet under one name, and dbclient takes the first it finds."""
    name, address, port = target[0], target[1], target[2]
    key = (_record(host.fleet)["masters"].get(name) or {}).get("host_key")
    return "%s %s\n[%s]:%d %s\n" % (address, key, address, port, key) if key else ""


def _targets_text(targets):
    return "".join("%s %s %d %s %d %d\n" % t for t in targets)


def _hosts_part(host, targets):
    """Shell lines that write each master's known_hosts as hosts/NAME (with the part's relay_put) and take away the files
    of masters it no longer dials."""
    out = "    mkdir -p \"${r:?}/hosts\"\n"
    for t in targets:
        out += "    relay_put \"${r:?}/hosts/%s\" 0600 <<'KIWI_EOF'\n%sKIWI_EOF\n" % (t[0], known_hosts(host, t))
    out += ("    keep=' %s '\n"
            "    for f in \"${r:?}\"/hosts/*; do\n"
            "        case $keep in *\" ${f##*/} \"*) ;; *) if [ -e \"$f\" ]; then rm -f \"$f\"; changed=1; fi ;; esac\n"
            "    done\n" % " ".join(t[0] for t in targets))
    return out


# Debian, Armbian: initramfs-tools. The client is dropbear's own (dropbear-bin, which dropbear-initramfs needs). Busybox sh.
DEBIAN_HOOK = r'''#!/bin/sh
# kiwi-server: the unlock tunnel's client, key and masters into the boot system (backlog 209, 18 Dec 2026)
[ "$1" = prereqs ] && exit 0
. /usr/share/initramfs-tools/hook-functions
s=/etc/kiwi-server/boot-relay
[ -s $s/targets ] && [ -s $s/key ] || exit 0
copy_exec /usr/bin/dbclient /bin
mkdir -p "$DESTDIR/etc/kiwi-relay"
cp -p "$s/key" "$s/targets" "$DESTDIR/etc/kiwi-relay/"
cp -pR "$s/hosts" "$DESTDIR/etc/kiwi-relay/"
'''
DEBIAN_PREMOUNT = r'''#!/bin/sh
# kiwi-server: the unlock tunnel (backlog 209, 18 Dec 2026). While the disk waits, this boot system dials the network's
# masters and offers its own SSH there on a port of its own; a phone or computer on the VPN reaches it through a master,
# which passes the bytes on and nothing else. init-bottom/kiwi-relay ends it before the system starts.
[ "$1" = prereqs ] && exit 0
d=/etc/kiwi-relay
run=/run/kiwi-relay
[ -s $d/targets ] && [ -s $d/key ] || exit 0
mkdir -p $run
way_out() {     # a default route: shell only, the boot system may have no awk
    while read -r _i dest _rest; do [ "$dest" = 00000000 ] && return 0; done < /proc/net/route
    return 1
}
dial() {        # MASTER ADDRESS SSH-PORT LISTEN PORT BOOT-PORT
    # each master its own known_hosts: dbclient looks a key up by the address alone
    mkdir -p "$run/$1/.ssh"
    cp "$d/hosts/$1" "$run/$1/.ssh/known_hosts"
    while [ ! -e $run/stop ]; do
        if way_out 2>/dev/null; then
            # what the last try said, per master ($run is the system's /run later: the place to look why)
            HOME="$run/$1" dbclient -i $d/key -N -K 15 -o ExitOnForwardFailure=yes -p "$3" -R "$4:$5:127.0.0.1:$6" \
                "kiwi-relay@$2" < /dev/null > "$run/$1.log" 2>&1 &
            echo $! > "$run/$1.pid"
            wait $!
        fi
        sleep @RETRY@
    done
}
while read -r m a p l lp bp; do
    [ -n "$bp" ] || continue
    dial "$m" "$a" "$p" "$l" "$lp" "$bp" &
    echo $! >> $run/loops
done < $d/targets
exit 0
'''.replace("@RETRY@", str(RETRY))
DEBIAN_BOTTOM = r'''#!/bin/sh
# kiwi-server: the unlock tunnel ends before the system starts (backlog 209, 18 Dec 2026)
[ "$1" = prereqs ] && exit 0
run=/run/kiwi-relay
[ -d $run ] || exit 0
: > $run/stop
for f in $run/loops $run/*.pid; do
    [ -f "$f" ] || continue
    for p in $(cat "$f"); do kill "$p" 2>/dev/null; done
done
exit 0
'''
# the boot system holds a private key now: its image unreadable for the machine's users (initramfs.conf(5))
DEBIAN_CONF = "UMASK=0077\n"
# UMASK covers initramfs-tools' own image; Armbian's post-update hook (99-uboot) and flash-kernel make a u-boot copy
# (uInitrd) with the default mode: after every rebuild, by whatever made it, all of them for root only. run-parts takes
# them by name: zz-kiwi-relay after 99-uboot and zz-flash-kernel. A boot partition on FAT (/boot/firmware) has no modes.
DEBIAN_POST_UPDATE = r'''#!/bin/sh
# kiwi-server: Boot SSH's host key is in the boot system: its images for root only (backlog 209, 18 Dec 2026)
for f in /boot/initrd.img-* /boot/uInitrd-* /boot/uInitrd /boot/initrd.img; do
    if [ -e "$f" ]; then chmod 0600 "$f"; fi
done
exit 0
'''
POST_UPDATE_PATH = "/etc/initramfs/post-update.d/zz-kiwi-relay"

# Even without a tunnel, Dropbear has its own private host key. Before the first boot and before apt can rebuild an image.
DEBIAN_PRIVATE = r'''
it=/etc/initramfs-tools
pu=@POST_UPDATE_PATH@
relay_put() {       # PATH MODE: stdin becomes PATH, unless it is that already
    cat > "$1.new"
    if cmp -s "$1.new" "$1" && [ "$(stat -c %a "$1")" = "${2#0}" ]; then rm -f "$1.new"; else chmod "$2" "$1.new"; mv -f "$1.new" "$1"; changed=1; fi
}
mkdir -p $it/conf.d "$(dirname $pu)"
relay_put $it/conf.d/kiwi-relay 0644 <<'KIWI_EOF'
@CONF@KIWI_EOF
relay_put $pu 0755 <<'KIWI_EOF'
@POST_UPDATE@KIWI_EOF
sh $pu          # (the images there now: a rebuild below runs it again)
'''.replace("@CONF@", DEBIAN_CONF).replace("@POST_UPDATE_PATH@", POST_UPDATE_PATH).replace("@POST_UPDATE@", DEBIAN_POST_UPDATE)

# A part of unlock.PREPARE_DROPBEAR (`changed` when a file changed), which makes every kernel's boot system after it where one
# lacks what is set (unlock.BOOT_IMAGES). stdout: "relay KEY".
DEBIAN_PART = r'''
# the unlock tunnel (backlog 209, 18 Dec 2026): this boot system dials the masters and offers its SSH there
r=@ON_MACHINE@
relay_key='@KEY@' relay_on='@ON@'
if [ -n "$relay_key" ]; then
    mkdir -p $r; chmod 0700 $r
    if [ ! -s $r/key ]; then dropbearkey -t ed25519 -f $r/key >/dev/null 2>&1; changed=1; fi
    echo "relay $(dropbearkey -y -f $r/key | grep '^ssh-ed25519' | cut -d' ' -f1,2)"
fi
if [ -n "$relay_on" ]; then
    relay_put "${r:?}/targets" 0600 <<'KIWI_EOF'
@TARGETS@KIWI_EOF
@HOSTS@    rm -f "${r:?}/known_hosts"
    relay_put $it/hooks/kiwi-relay 0755 <<'KIWI_EOF'
@HOOK@KIWI_EOF
    relay_put $it/scripts/init-premount/kiwi-relay 0755 <<'KIWI_EOF'
@PREMOUNT@KIWI_EOF
    relay_put $it/scripts/init-bottom/kiwi-relay 0755 <<'KIWI_EOF'
@BOTTOM@KIWI_EOF
else
    for f in $it/hooks/kiwi-relay $it/scripts/init-premount/kiwi-relay $it/scripts/init-bottom/kiwi-relay; do
        if [ -e $f ]; then rm -f $f; changed=1; fi
    done
    rm -f "${r:?}/targets" "${r:?}/known_hosts" "${r:?}"/hosts/*
fi
'''


def debian_part(host, targets):
    """The tunnel's part of Debian's boot system set-up: its key (made there, once), the masters it dials (each with its
    own known_hosts) and the initramfs-tools scripts; without a master to dial they go. Nothing secret in it: the key
    never leaves the machine."""
    on = bool(targets)
    return (DEBIAN_PART.replace("@ON_MACHINE@", ON_MACHINE).replace("@KEY@", "1" if host.name in participants(host.fleet) else "")
            .replace("@ON@", "1" if on else "").replace("@TARGETS@", _targets_text(targets))
            .replace("@HOSTS@", _hosts_part(host, targets) if on else "")
            .replace("@HOOK@", DEBIAN_HOOK).replace("@PREMOUNT@", DEBIAN_PREMOUNT).replace("@BOTTOM@", DEBIAN_BOTTOM))


# CoreOS, uCore: dracut, with systemd. The client is OpenSSH's; kiwi-relay.service runs it until the system starts.
COREOS_RUN = r'''#!/bin/sh
# kiwi-server: the unlock tunnel (backlog 209, 18 Dec 2026). While the disk waits, this boot system dials the network's
# masters and offers its own SSH there on a port of its own; a phone or computer on the VPN reaches it through a master,
# which passes the bytes on and nothing else. kiwi-relay.service ends with the boot system.
d=/etc/kiwi-relay
dial() {        # MASTER ADDRESS SSH-PORT LISTEN PORT BOOT-PORT
    while :; do
        ssh -i $d/key -o IdentitiesOnly=yes -o UserKnownHostsFile="$d/hosts/$1" -o GlobalKnownHostsFile=/dev/null \
            -o StrictHostKeyChecking=yes -o BatchMode=yes -o ConnectTimeout=10 -o ExitOnForwardFailure=yes \
            -o ServerAliveInterval=15 -o ServerAliveCountMax=3 -N -p "$3" -R "$4:$5:127.0.0.1:$6" "kiwi-relay@$2" < /dev/null
        echo "kiwi-relay: $1 again in @RETRY@ s"
        sleep @RETRY@
    done
}
while read -r m a p l lp bp; do
    [ -n "$bp" ] || continue
    dial "$m" "$a" "$p" "$l" "$lp" "$bp" &
done < $d/targets
wait
'''.replace("@RETRY@", str(RETRY))
COREOS_UNIT = """[Unit]
Description=kiwi-server: the unlock tunnel to the masters
DefaultDependencies=no
Wants=network-online.target
After=network-online.target
Conflicts=initrd-switch-root.target
Before=initrd-switch-root.target

[Service]
ExecStart=/bin/sh /etc/kiwi-relay/run
"""
# A part of unlock.PREPARE_DRACUT_SSHD, after `changed=` and with `d` its folder: sets `relay` when the boot system gets
# the tunnel (the script adds the files and OpenSSH's client to it then). stdout: "relay KEY". The mode of the image
# rpm-ostree builds is still to be looked at on a VM (the review of 18 Dec 2026).
COREOS_PART = r'''
# the unlock tunnel (backlog 209, 18 Dec 2026): this boot system dials the masters and offers its SSH there
r=@ON_MACHINE@
relay='' relay_key='@KEY@' relay_on='@ON@'
relay_put() {       # PATH MODE: stdin becomes PATH, unless it is that already
    cat > "$1.new"
    if cmp -s "$1.new" "$1"; then rm -f "$1.new"; else chmod "$2" "$1.new"; mv -f "$1.new" "$1"; changed=1; fi
}
if [ -n "$relay_key" ]; then
    mkdir -p $r; chmod 0700 $r
    if [ ! -s $r/key ]; then ssh-keygen -q -t ed25519 -N '' -C kiwi-relay -f $r/key; changed=1; fi
fi
if [ -n "$relay_on" ]; then
    relay=1
    relay_put "${r:?}/targets" 0600 <<'KIWI_EOF'
@TARGETS@KIWI_EOF
@HOSTS@    rm -f "${r:?}/known_hosts"
    relay_put "${r:?}/run" 0755 <<'KIWI_EOF'
@RUN@KIWI_EOF
    relay_put $d/kiwi-relay.service 0644 <<'KIWI_EOF'
@UNIT@KIWI_EOF
else
    rm -f "${r:?}/targets" "${r:?}/known_hosts" "${r:?}"/hosts/* "${r:?}/run" $d/kiwi-relay.service
fi
'''
# printed also when the script stops early (nothing changed): the key's line goes on record at every apply
COREOS_SAY = '[ ! -s @ON_MACHINE@/key.pub ] || echo "relay $(cut -d\' \' -f1,2 @ON_MACHINE@/key.pub)"'


def coreos_part(host, targets):
    """The tunnel's part of CoreOS's boot system set-up (unlock.PREPARE_DRACUT_SSHD): (files, say)."""
    on = bool(targets)
    key = "1" if host.name in participants(host.fleet) else ""
    part = (COREOS_PART.replace("@ON_MACHINE@", ON_MACHINE).replace("@KEY@", key).replace("@ON@", "1" if on else "")
            .replace("@TARGETS@", _targets_text(targets)).replace("@HOSTS@", _hosts_part(host, targets) if on else "")
            .replace("@RUN@", COREOS_RUN).replace("@UNIT@", COREOS_UNIT))
    return part, COREOS_SAY.replace("@ON_MACHINE@", ON_MACHINE) if key else ""


def took(host, out, targets, run=None):
    """After its boot system was set up (`out`: the script's lines): its tunnel key and port on record, with the masters it
    dials, and each of those masters given the key when it does not have it at that port yet."""
    fleet = host.fleet
    key = next((ln.split(None, 1)[1].strip() for ln in out if ln.startswith("relay ssh-ed25519 ")), "")
    port = participants(fleet).get(host.name)
    if not key or port is None:
        if host.name in _record(fleet)["machines"]:
            _update(fleet, lambda rec: (rec["machines"].pop(host.name, None), rec["allowed"].pop(host.name, None)))
        return
    dials = [t[0] for t in targets]
    mine = {"key": key, "port": port, "dials": dials}
    rec = _record(fleet)
    if rec["machines"].get(host.name) != mine:
        rec = _update(fleet, lambda r: r["machines"].__setitem__(host.name, mine))
    want = {"key": _print(key), "port": port}
    for name in dials:
        if ((rec["masters"].get(name) or {}).get("keys") or {}).get(host.name) == want or (fleet.path, name) in _UNREACHED:
            continue
        try:
            setup_master(fleet.hosts[name], run=run)
            util.say("%s: %s takes its unlock tunnel (port %d)" % (host.name, name, port))
        except (KiwiError, KeyError) as e:
            _UNREACHED.add((fleet.path, name))
            util.warn("%s: %s does not take its unlock tunnel yet: %s" % (host.name, name, str(e).splitlines()[-1][:160]))
