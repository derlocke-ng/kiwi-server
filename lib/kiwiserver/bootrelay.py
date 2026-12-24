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
import ipaddress
import json
import os
import re
import shlex
import socket

from . import remote, unitsh, util
from .util import KiwiError

BASE, SPAN, MASTERS = 61000, 2048, 16       # 61000-65535 is SELinux's unreserved_port_t, above Linux's ephemeral ports
BOOT_BITS = 20                              # the boot names' range: the last /20 of the VPN subnet (kiwi-modules' vpn-server too)
BOOT_PORT = 22                              # where a boot name answers, whatever port the boot system has on its LAN
PORTS = "%d-%d" % (BASE + 1, BASE + SPAN + MASTERS - 1)
RECORD = "secrets/boot_relay.json"          # {masters: {name: {host_key, keys, vpn}}, machines: {name: {key, port, dials}}}
LOCKS = "secrets/boot_relay.d"              # one writer of the record, and of each master's side, at a time
# a machine's own WireGuard endpoint counts this long after its last handshake: it waits at boot for a night, and its
# site's gateway, which stays up, keeps the site's address current beyond that
CUTOFF = 86400
# a machine that waits at boot and dials from an address its master does not know (backlog 395): how long it is named after
# its last try, and how long an address an admin allowed counts at most
KNOCK = 600
ALLOW = 1800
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
    """The ports this master's VPN server passes on: those of every machine whose boot system dials it, and no other."""
    return sorted(p for n, p in participants(master.fleet).items() if n != master.name)


# ---- what is on record --------------------------------------------------------------------------------------------------
def _record(fleet):
    try:
        got = json.loads(util.read_text(fleet.resolve_path(RECORD)))
    except (OSError, ValueError):
        got = {}
    got = got if isinstance(got, dict) else {}
    for k in ("masters", "machines"):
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
    from . import cli, config, wgeasy, wgplain
    fleet = host.fleet
    out = []
    try:
        conf = "secrets/%s.conf" % cli.conf_stem(fleet, master, host.hostname)
        if not os.path.isfile(fleet.resolve_path(conf)):
            conf = config.vpn_conf(host)
        out.append(wgeasy.config_public(util.read_text(fleet.resolve_path(str(conf)))))
    except (OSError, KiwiError, ValueError, TypeError, AttributeError):
        pass
    if wgplain.plain(master):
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
"""

# keys: one line a machine, "NAME<tab>PEERS<tab>ADDRESSES<tab>NAMES<tab>FINGERPRINT<tab>KEY LINE", "-" for none (sources())
GATE = r'''#!/bin/sh
# kiwi-server: who may open an unlock tunnel on this master (backlog 209, 18 Dec 2026). Each machine's key from its own
# place only: its WireGuard peer's endpoint while its last handshake is recent, its site's gateway's, the home's names,
# a master's own address. A stolen machine that boots elsewhere opens nothing. And the tunnels' ports on the stack network
# for the VPN server's container alone, which hands them on from the VPN.
#   kiwi-relay-gate                       the gate as it is now (every 30 s)
#   kiwi-relay-gate list                  the machines that dial from an address not known here, and the addresses allowed
#   kiwi-relay-gate allow NAME ADDRESS    that address for that machine, once: @ALLOW@ s, or until it is on the VPN again
# After a power cut a home may come back with a new address (backlog 395): there a machine's key opens nothing, but sshd
# takes it (a line with no right at all), so the machine has proven that it holds the key. Only that makes a line in "list".
d=/etc/ssh/kiwi-relay
run=/run/kiwi-relay
ask=${1:-} who=${2:-} address=${3:-}
umask 077
case $ask in
    ''|list) ;;
    allow)
        case $who in ''|*[!A-Za-z0-9._-]*) echo "which machine?" >&2; exit 2 ;; esac
        case $address in ''|*[!0-9a-fA-F.:]*) echo "which address?" >&2; exit 2 ;; esac ;;
    *) echo "list, or allow NAME ADDRESS" >&2; exit 2 ;;
esac
if [ -z "${KIWI_RELAY_LOCKED:-}" ]; then
    exec 9> $run.lock
    if ! flock -w 30 9; then
        [ -n "$ask" ] || exit 0
        echo "the gate is busy: try again" >&2
        exit 1
    fi
fi
later() {       # NAME TIME: where that machine, or its site's gateway, has been on the VPN from since then ("-": nowhere)
    printf '%s\n' "$dump" | awk -v want=",$(awk -F"$tab" -v n="$1" '$1 == n { print $2 }' $d/keys)," -v since="$2" '
        NR > 1 && !at && index(want, "," $1 ",") && $5 > since { at = $3; sub(/:[0-9]+$/, "", at) }
        END { print (at == "" ? "-" : at) }'
}
say() {
    [ -n "$ask" ] || return 0
    sed 's/^/knock /' $run.knocks
    sed 's/^/allowed /' $run.allowed
}
rt=
for x in podman docker; do if command -v $x >/dev/null 2>&1; then rt=$x; break; fi; done
# nobody but the VPN server's container reaches the ports (another container, the host itself); not known: nobody at all
cip=
[ -z "$rt" ] || cip=$($rt inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' km-vpn-server 2>/dev/null) || cip=
case $cip in *[!0-9.]*|'') only='' ;; *) only="ip saddr != $cip " ;; esac
rules="table inet kiwi_relay
delete table inet kiwi_relay
table inet kiwi_relay {
    chain input {
        type filter hook input priority -1; policy accept;
        ip daddr @LISTEN@ tcp dport @RANGE@ ${only}drop
    }
}"
if command -v nft >/dev/null 2>&1; then
    if [ "$rules" != "$(cat $run.nft 2>/dev/null)" ] || ! nft list table inet kiwi_relay >/dev/null 2>&1; then
        printf '%s\n' "$rules" | nft -f - && printf '%s' "$rules" > $run.nft
    fi
fi
now=$(date +%s)
tab=$(printf '\t')
for x in knocks allowed places; do [ -e $run.$x ] || : > $run.$x; done
# who dialed since the last look, with a key of the network and from an address its line did not name then
# (expr: an older shellcheck read an arithmetic expansion here as a command)
since=$(cat $run.since 2>/dev/null)
case $since in ''|*[!0-9]*) since=$(expr "$now" - 60) ;; esac
echo "$now" > $run.since
journalctl -q --no-pager -o short-unix --since "@$since" _UID=0 -t sshd -t sshd-session 2>/dev/null |
    sed -n 's/^[0-9.]* [^ ]* sshd[a-z-]*\[\([0-9]*\)\]: Accepted publickey for kiwi-relay from \([0-9a-fA-F.:]*\) port [0-9]* ssh2: ED25519 \(SHA256:[A-Za-z0-9+/]*\)$/\1 \2 \3/p' |
    while read -r pid at key; do
        name=$(awk -F"$tab" -v k="$key" '$5 == k { print $1; exit }' $d/keys)
        [ -n "$name" ] || continue
        from=$(awk -v n="kiwi-relay-$name" '$NF == n && /^from="/ { split($0, x, "\""); print x[2] }' $d/authorized_keys 2>/dev/null | paste -sd, -)
        # (out of the VPN itself: its site's gateway carries its LAN through this master, so the site is no question)
        case ",$from,$cip," in *",$at,"*) continue ;; esac
        # it has no right here: its connection does not stay either
        if { tr '\0' ' ' < "/proc/$pid/cmdline" | grep -q '^sshd.*kiwi-relay'; } 2>/dev/null; then kill "$pid" 2>/dev/null; fi
        echo "$name $at"
    done > $run.new
# each for @KNOCK@ s after its last try, three addresses a machine at most
cat $run.knocks $run.new | awk -v now="$now" -v keep=@KNOCK@ '
    NF >= 4 { if ($4 > now - keep) { first[$1 " " $2] = $3; last[$1 " " $2] = $4 } next }
    { if (!(($1 " " $2) in last)) first[$1 " " $2] = now; last[$1 " " $2] = now }
    END { for (k in last) print k, first[k], last[k] }' | sort -k1,1 -k4,4nr -k3,3n | awk '++n[$1] <= 3' > $run.knocks.new
mv -f $run.knocks.new $run.knocks
rm -f $run.new
dump=
[ -z "$rt" ] || dump=$($rt exec km-vpn-server wg show wg0 dump 2>/dev/null) || dump=
# nothing known just now (its VPN server starts): the gate stays as it was
if [ -z "$dump" ]; then
    say
    [ "$ask" != allow ] || { echo "the VPN server does not answer: try again" >&2; exit 1; }
    exit 0
fi
if [ "$ask" = allow ]; then
    # never an address that machine's key did not come from just now, nor while its own site is on the VPN from another one
    first=$(awk -v n="$who" -v a="$address" '$1 == n && $2 == a { print $3 }' $run.knocks)
    if [ -z "$first" ]; then
        echo "$who does not dial from $address now" >&2
        exit 1
    fi
    at=$(later "$who" "$first")
    if [ "$at" != - ]; then
        echo "its site is on the VPN from $at: no other address is allowed for $who" >&2
        exit 1
    fi
    { awk -v n="$who" '$1 != n' $run.allowed; echo "$who $address $now $(expr "$now" + @ALLOW@)"; } > $run.allowed.new
    mv -f $run.allowed.new $run.allowed
    logger -t kiwi-relay "$who may open its unlock tunnel from $address for @ALLOW@ s" 2>/dev/null
fi
# an allowed address ends with its time, or once that machine or its site's gateway is on the VPN again: its place is known
ended=
while read -r name at from_then until; do
    if [ "$until" -gt "$now" ] && [ "$(later "$name" "$from_then")" = - ] && cut -f1 $d/keys | grep -qxF "$name"; then
        echo "$name $at $from_then $until"
    else
        ended=1
    fi
done < $run.allowed > $run.allowed.new
mv -f $run.allowed.new $run.allowed
since=$(expr "$now" - @CUTOFF@)
tmp=$(mktemp $d/authorized_keys.XXXXXX)
: > $run.open
: > $run.places.new
while IFS=$tab read -r name peers ips names _key line; do
    [ -n "$line" ] || continue
    from=$( {
        [ "$peers" = - ] || printf '%s\n' "$dump" | awk -v want=",$peers," -v since="$since" \
            'NR > 1 && index(want, "," $1 ",") && $5 >= since { sub(/:[0-9]+$/, "", $3); print $3 }'
        [ "$ips" = - ] || printf '%s\n' "$ips" | tr , '\n'
        if [ "$names" != - ]; then
            for n in $(printf '%s' "$names" | tr , ' '); do getent ahostsv4 "$n" 2>/dev/null | awk '{print $1}'; done
        fi
    } | grep -E '^[0-9]+(\.[0-9]+){3}$' | sort -u | paste -sd, -)
    # no place of its own known just now: it opens nothing, never let in from anywhere
    if [ -n "$from" ]; then
        printf 'from="%s",%s\n' "$from" "$line"
        echo "$name $from" >> $run.places.new
        echo "$name $from" >> $run.open
    else
        awk -v n="$name" '$1 == n' $run.places >> $run.places.new
    fi
    # the address an admin allowed, on a line that sshd itself ends (its own clock and time zone, as date's)
    once=$(awk -v n="$name" '$1 == n { print $2, $4; exit }' $run.allowed)
    if [ -n "$once" ]; then
        printf 'from="%s",expiry-time="%s",%s\n' "${once% *}" "$(date -d "@${once#* }" +%Y%m%d%H%M%S)" "$line"
        echo "$name ${once% *}" >> $run.open
    fi
    # from anywhere else its key proves itself, and may do nothing
    printf 'restrict %s\n' "${line#* }"
done < $d/keys > "$tmp"
if chgrp kiwi-relay "$tmp" && chmod 0640 "$tmp"; then mv -f "$tmp" $d/authorized_keys; else rm -f "$tmp"; exit 1; fi
mv -f $run.places.new $run.places
# beside each address the one before it, and where its site is on the VPN from meanwhile; one that is let in is no question
while read -r name at first last _rest; do
    case ",$(awk -v n="$name" '$1 == n { print $2 }' $run.open | paste -sd, -)," in *",$at,"*) continue ;; esac
    was=$(awk -v n="$name" '$1 == n { print $2; exit }' $run.places)
    echo "$name $at $first $last ${was:--} $(later "$name" "$first")"
done < $run.knocks > $run.knocks.new
mv -f $run.knocks.new $run.knocks
rm -f $run.open
# what an ended address let in is cut: every tunnel is, and the boot systems that may dial again do so within 20 s
[ -z "$ended" ] || pkill -u kiwi-relay 2>/dev/null
say
exit 0
'''
GATE_SERVICE = ("[Unit]\nDescription=kiwi-server: who may open an unlock tunnel on this master\nAfter=network.target\n\n"
                "[Service]\nType=oneshot\nExecStart=%s\n\n[Install]\nWantedBy=multi-user.target\n" % GATE_PATH)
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
printf '%s\n' "$keys" | sed '/^$/d' | kiwi_put $d/keys
mkdir -p "$(dirname @GATE_PATH@)"
kiwi_put @GATE_PATH@.tmp <<'KIWI_EOF'
@GATE@KIWI_EOF
chmod 0755 @GATE_PATH@.tmp && mv -f @GATE_PATH@.tmp @GATE_PATH@
kiwi_unit @GATE_UNIT@.service <<'KIWI_EOF'
@GATE_SERVICE@KIWI_EOF
kiwi_unit @GATE_UNIT@.timer <<'KIWI_EOF'
@GATE_TIMER@KIWI_EOF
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
    if sshd -t && sshd -T -C user=$u,host=kiwi,addr=127.0.0.1 >/dev/null; then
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
# a key that went (or changed) ends its tunnel now, not when the boot system hangs up: every tunnel is cut, and the
# boot systems that may dial again do so within 20 s
if [ "$had" != "$(cat $d/keys)" ]; then pkill -u $u 2>/dev/null || true; fi
echo "host $(cut -d' ' -f1,2 /etc/ssh/ssh_host_ed25519_key.pub)"
'''

# nothing of it there: nothing to do
REMOVE = r'''[ -e @DROP_IN@ ] || [ -e /etc/ssh/kiwi-relay ] || [ -e /etc/systemd/system/@GATE_UNIT@.timer ] || exit 0
exec 9> /run/kiwi-relay.lock
flock -w 120 9 || true
systemctl disable --now -q @GATE_UNIT@.timer @GATE_UNIT@.service 2>/dev/null || true
rm -f /etc/ssh/kiwi-relay/authorized_keys /etc/ssh/kiwi-relay/keys
rm -f @GATE_PATH@ /etc/systemd/system/@GATE_UNIT@.service /etc/systemd/system/@GATE_UNIT@.timer
rmdir /etc/ssh/kiwi-relay 2>/dev/null || true
systemctl daemon-reload
if [ -e @DROP_IN@ ]; then
    rm -f @DROP_IN@
    svc=$(systemctl is-active -q sshd.service 2>/dev/null && echo sshd || echo ssh)
    systemctl reload "$svc" 2>/dev/null || true
fi
# its tunnels end now (their keys are gone already), then the account
pkill -u kiwi-relay 2>/dev/null || true
if command -v nft >/dev/null 2>&1; then nft delete table inet kiwi_relay 2>/dev/null || true; fi
rm -f /run/kiwi-relay.nft /run/kiwi-relay.since /run/kiwi-relay.knocks /run/kiwi-relay.allowed /run/kiwi-relay.places
if id -u kiwi-relay >/dev/null 2>&1; then userdel kiwi-relay 2>/dev/null || true; fi
echo removed
'''.replace("@DROP_IN@", DROP_IN).replace("@GATE_UNIT@", GATE_UNIT).replace("@GATE_PATH@", GATE_PATH)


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
                                    key_line(master, name, got["key"], got["port"])]))
            took[name] = {"key": _print(got["key"]), "port": got["port"]}
    return lines, took


def master_script(master):
    lo, _, hi = PORTS.partition("-")
    gate = GATE.replace("@LISTEN@", listen_address(master)).replace("@RANGE@", "%s-%s" % (lo, hi)).replace("@CUTOFF@", str(CUTOFF))
    gate = gate.replace("@KNOCK@", str(KNOCK)).replace("@ALLOW@", str(ALLOW))
    return (MASTER_SCRIPT.replace("@DROP_IN@", DROP_IN).replace("@GATE_SERVICE@", GATE_SERVICE).replace("@GATE_TIMER@", GATE_TIMER)
            .replace("@GATE_UNIT@", GATE_UNIT).replace("@GATE_PATH@", GATE_PATH).replace("@GATE@", gate)
            .replace("@MATCH@", MATCH.replace("@LISTEN@", listen_address(master))))


def setup_master(master, tgt=None, vpn=None, run=None):
    """The master's side as the network has it now: the account, sshd's rules, the machines' keys, the gate. Its SSH host
    key on record (the boot systems check it). `vpn`: the ports its VPN server passes on now (its own apply says so)."""
    fleet = master.fleet
    if not listen_address(master):
        raise KiwiError("%s: no stack network address to hand the unlock tunnels on at" % master.name)
    with _lock(fleet, master.name):
        lines, took = master_keys(master)
        out = (run or remote.run)(tgt or remote.reach(master), master_script(master), ("\n".join(lines) + "\n").encode())
        out = (out or b"").decode(errors="replace").splitlines()
        host_key = next((ln.split(None, 1)[1].strip() for ln in out if ln.startswith("host ssh-ed25519 ")), "")
        if not host_key:
            raise KiwiError("%s: its SSH host key did not come back" % master.name)

        def change(rec):
            was = rec["masters"].get(master.name) or {}
            passes = sorted(int(p) for p in vpn) if vpn is not None else (was.get("vpn") if isinstance(was.get("vpn"), list) else [])
            rec["masters"][master.name] = {"host_key": host_key, "keys": took, "vpn": passes}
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
    except KiwiError as e:
        util.warn("%s: its side of the unlock tunnels was not set up: %s" % (master.name, str(e).splitlines()[-1][:160]))


# ---- a machine that dials from an address its masters do not know (backlog 395) -------------------------------------------
# After a power cut a home may come back with a new public address, and no machine there is on the VPN to say so: the gate
# opens nothing for them. The gate notes who proves its key from there; a person allows that address once.
def _an_address(text):
    """An IP address as text, or ""."""
    try:
        return str(ipaddress.ip_address(str(text)))
    except ValueError:
        return ""


def similar(address, was):
    """Is an address in the range of one the machine had before (the same /16, of IPv6 the same /32)? A provider often
    gives the next address out of the same range: a hint for the person who decides, never a proof."""
    try:
        new, old = ipaddress.ip_address(address), ipaddress.ip_address(was)
    except ValueError:
        return False
    bits = 16 if new.version == 4 else 32
    return new.version == old.version and old in ipaddress.ip_network("%s/%d" % (new, bits), strict=False)


def dials_said(text):
    """What a master's gate says (`kiwi-relay-gate list`, and its agent's report: boot_dial=, boot_allowed=):
    ([{machine, address, first, last, was, site}], [{machine, address, until}]). `was`: the addresses it came from before;
    `site`: where its site is on the VPN from since it dials (then it does not dial from its site's address), or ""."""
    asks, allowed = [], []
    for ln in str(text or "").splitlines():
        m = re.match(r"(knock |boot_dial=|allowed |boot_allowed=)(.*)", ln)
        kind, f = (m.group(1).strip(" =").replace("boot_", ""), m.group(2).split()) if m else ("", [])
        if len(f) < 4 or not (f[2].isdigit() and f[3].isdigit()) or not _an_address(f[1]):
            continue
        if kind == "allowed":
            allowed.append({"machine": f[0], "address": _an_address(f[1]), "until": int(f[3])})
        else:
            asks.append({"machine": f[0], "address": _an_address(f[1]), "first": int(f[2]), "last": int(f[3]),
                         "was": [a for a in map(_an_address, f[4].split(",")) if a] if len(f) > 4 else [],
                         "site": _an_address(f[5]) if len(f) > 5 else ""})
    return asks, allowed


def dials(fleet, said):
    """`said`: {master: what its gate says}. {asks: [{machine, address, was, similar, site, first, last, masters}],
    allowed: [{machine, address, until, masters}]}: each machine and address once, the last heard first. A machine this
    network does not have is left out, and an address of a master: its site's gateway carries its LAN out there."""
    asks, allowed, parts = {}, {}, participants(fleet)
    ours = {_public(m) for m in _masters(fleet)}
    for master in sorted(said):
        new, let = dials_said(said[master])
        for x in new:
            if x["machine"] not in parts or x["address"] in ours:
                continue
            got = asks.setdefault((x["machine"], x["address"]), dict(x, was=[], masters=[]))
            got.update(first=min(got["first"], x["first"]), last=max(got["last"], x["last"]), site=got["site"] or x["site"],
                       was=list(dict.fromkeys(got["was"] + x["was"])), masters=got["masters"] + [master])
        for x in let:
            if x["machine"] in parts:
                got = allowed.setdefault((x["machine"], x["address"]), dict(x, masters=[]))
                got.update(until=max(got["until"], x["until"]), masters=got["masters"] + [master])
    for x in asks.values():
        x["similar"] = not x["site"] and any(similar(x["address"], w) for w in x["was"])
    return {"asks": sorted(asks.values(), key=lambda x: (-x["last"], x["machine"], x["address"])),
            "allowed": sorted(allowed.values(), key=lambda x: (x["machine"], x["address"]))}


def dial_words(x):
    """What speaks for an address, or against it, behind it in a sentence."""
    if x["site"]:
        return ", while its site is on the VPN from %s" % x["site"]
    if not x["was"]:
        return " (its address before is not known)"
    return " (before: %s%s)" % (", ".join(x["was"]), ", the same range" if x["similar"] else ", another range")


def carriers(fleet):
    """The masters that carry unlock tunnels now, by name."""
    rec = _record(fleet)["masters"]
    return [m for m in _masters(fleet) if m.name in rec]


def _ask_gate(master, args, run=None):
    """The gate on a master, asked (as root, over its own SSH: it works without the control node)."""
    tgt = remote.answering(master)
    if not tgt:
        raise KiwiError("%s does not answer" % master.name)
    return ((run or remote.run)(tgt, " ".join(shlex.quote(a) for a in [GATE_PATH] + list(args)), timeout=60) or b"").decode(errors="replace")


def ask_dials(fleet, run=None, heard=None):
    """dials() as the masters say it now, and `silent`: {master: why} for those that did not. `heard`: {master: its agent's
    report of the last minutes}, enough for that one."""
    said, silent = {}, {}
    for m in carriers(fleet):
        try:
            if (heard or {}).get(m.name):
                said[m.name] = heard[m.name]
                continue
            said[m.name] = _ask_gate(m, ["list"], run)
        except KiwiError as e:
            silent[m.name] = str(e).splitlines()[-1][:160]
    return dict(dials(fleet, said), silent=silent)


def allow(host, address, run=None):
    """An address allowed for this machine's unlock tunnel, once: on every master it dials from there. For ALLOW seconds at
    most, and no longer than until the machine or its site's gateway is on the VPN again (the gate). Only an address it
    dials from now. (the masters that allow it, until when)."""
    at = _an_address(address)
    if not at:
        raise KiwiError("%s is not an IP address" % (address or "that"))
    if host.name not in participants(host.fleet):
        raise KiwiError("%s dials no master at boot" % host.name)
    done, until, why = [], 0, []
    for m in carriers(host.fleet):
        if m.name == host.name:
            continue
        try:
            _asks, let = dials_said(_ask_gate(m, ["allow", host.name, at], run))
        except KiwiError as e:
            why.append("%s: %s" % (m.name, str(e).splitlines()[-1][:160]))
            continue
        for x in let:
            if (x["machine"], x["address"]) == (host.name, at):
                done.append(m.name)
                until = max(until, x["until"])
    if not done:
        raise KiwiError("%s: %s not allowed: %s" % (host.name, at, "; ".join(why) or "no master carries its unlock tunnel"))
    return done, until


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
# kiwi-server: the boot system holds the unlock tunnel's key: its images for root only (backlog 209, 18 Dec 2026)
for f in /boot/initrd.img-* /boot/uInitrd-* /boot/uInitrd /boot/initrd.img; do
    if [ -e "$f" ]; then chmod 0600 "$f"; fi
done
exit 0
'''
POST_UPDATE_PATH = "/etc/initramfs/post-update.d/zz-kiwi-relay"

# A part of unlock.PREPARE_DROPBEAR, which sets `changed` and builds the boot system when something did. stdout: "relay KEY".
DEBIAN_PART = r'''
# the unlock tunnel (backlog 209, 18 Dec 2026): this boot system dials the masters and offers its SSH there
r=@ON_MACHINE@
it=/etc/initramfs-tools
pu=@POST_UPDATE_PATH@
relay_key='@KEY@' relay_on='@ON@'
relay_put() {       # PATH MODE: stdin becomes PATH, unless it is that already
    cat > "$1.new"
    if cmp -s "$1.new" "$1"; then rm -f "$1.new"; else chmod "$2" "$1.new"; mv -f "$1.new" "$1"; changed=1; fi
}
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
    relay_put $it/conf.d/kiwi-relay 0644 <<'KIWI_EOF'
@CONF@KIWI_EOF
    mkdir -p "$(dirname $pu)"
    relay_put $pu 0755 <<'KIWI_EOF'
@POST_UPDATE@KIWI_EOF
    sh $pu          # (the images there now: a rebuild below runs it again)
else
    for f in $it/hooks/kiwi-relay $it/scripts/init-premount/kiwi-relay $it/scripts/init-bottom/kiwi-relay $it/conf.d/kiwi-relay $pu; do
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
            .replace("@HOOK@", DEBIAN_HOOK).replace("@PREMOUNT@", DEBIAN_PREMOUNT).replace("@BOTTOM@", DEBIAN_BOTTOM)
            .replace("@CONF@", DEBIAN_CONF).replace("@POST_UPDATE_PATH@", POST_UPDATE_PATH).replace("@POST_UPDATE@", DEBIAN_POST_UPDATE))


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
            _update(fleet, lambda rec: rec["machines"].pop(host.name, None))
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
