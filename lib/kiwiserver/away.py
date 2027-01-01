"""A laptop (or PC) away from home: its disk unlocks by a Tang server of this network at home, through a public port of a master
(docs/design/unlock.md, "Away from home").

    hosts.papaya.node.tang.public: {home: "7590"}     this Tang server is publicly available: a second container, `home-public`, with a folder of
                                                      its own. It has the keys of the laptops chosen for it, never a machine's
    clients.quince.unlock.away: on-demand             On demand or Automatic there; without it, off: no key there
    .kiwi-state.json: unlock_away {quince: …}         Automatic for some hours, then as it is set

`home-public` is a Tang server like the others for the script that keeps the keys (tangkeys.py), under a name that no `unlock.rings` can
have. The master holds no key. It passes the port on, and closes it when a key there should be gone and its Tang server cannot be told."""
import ipaddress
import json
import os
import re
import shlex

from . import remote, tangkeys, util
from .util import KiwiError

PART = "-public"
VALUES = (("off", "Off"), ("on-demand", "On demand"), ("automatic", "Automatic"))
APPLY = "tang_public_apply"             # Each ring waits here until both its server and the masters have been applied.
TIMES = "unlock_away"                   # {NAME: {"until": seconds since 1970, "hours": N, "by": who}}
PORTS = "secrets/tang_ports.json"       # {MASTER: [the public ports it was told to have open]}
FIRST = 7590                            # the port of a public part on its own machine; tangkeys.PEER_PORT is the next one
SAID = "Away from home"
IMAGE = "Not with its OS image: LUKS password there"
NO_PART = "Not with its boot system: LUKS password there"


def part(ring):
    return ring + PART


def of(server):
    """{Tang server: its public part's port} on this machine (tang.public), from its settings."""
    got = ((getattr(server, "module_settings", None) or {}).get("tang") or {}).get("public")
    return {str(r): str(p) for r, p in got.items()} if isinstance(got, dict) else {}


def parts(servers):
    """{public part: (its machine, its port there)} of every publicly available Tang server. `servers`: unlock.ring_servers."""
    out = {}
    for ring, s in tangkeys.servers_of(servers):
        port = of(s).get(str(ring))
        if port:
            out[part(str(ring))] = (s, int(port))
    return out


def resting(fleet, servers):
    """{public part: its machine} of those that are switched off and still have their folder with keys: what is to go from there is noted, and
    goes before the part answers anybody again (tangkeys._gone_on)."""
    known = tangkeys.unlock_json(fleet, tangkeys.ADVS)
    return {part(str(r)): s for r, s in tangkeys.servers_of(servers) if str(r) not in of(s) and "%s/%s" % (s.name, part(str(r))) in known}


def port_of(name):
    """The masters' public port for this part: fixed by its name, as the laptops' disks keep the address."""
    from . import unlock
    return unlock.relay_port(name)


def on_image(facts):
    """Does this computer run an OS image whose boot system came without Kiwi Agent's part (awayboot.py), or one that Kiwi Agent makes no part
    for (`none`)? Clevis asks for both slots in turn there and has no network at its first question: at home the public port opened the disk, or
    a master that is silent holds it up. So its disk gets no slot for away from home, and Away from home cannot be chosen."""
    return (facts or {}).get("away_boot") in ("image", "none")


def no_part(facts):
    """That as a person reads it."""
    return NO_PART if (facts or {}).get("away_boot") == "none" else IMAGE


# ---- a laptop's setting ------------------------------------------------------------------------
def setting(block):
    u = (block or {}).get("unlock")
    got = u.get("away") if isinstance(u, dict) else None
    return got if isinstance(got, str) and got in dict(VALUES) else "off"


def problems(clients):
    """What is wrong with `unlock.away` in the fleet file, one line each."""
    out = []
    for n, b in (clients.items() if isinstance(clients, dict) else ()):
        u = b.get("unlock") if isinstance(b, dict) else None
        got = u.get("away") if isinstance(u, dict) else None
        if got is not None and got is not False and (not isinstance(got, str) or got not in dict(VALUES)):        # (YAML reads a bare `off` as false)
            out.append("Use on-demand, automatic or off for clients.%s.unlock.away." % n)
    return out


def _unlock(block):
    """A laptop's `unlock`, each Tang server in it once (config.disk_unlock, as its binding for home is made)."""
    from . import config
    u = (block or {}).get("unlock")
    return config.disk_unlock(u) if isinstance(u, dict) else {}


def all_known(servers, block):
    """Are all Tang servers of this laptop among these?"""
    return all(str(r) in servers for r in _unlock(block).get("rings") or [])


def part_for(servers, block):
    """The public part that unlocks this laptop away from home: of its own Tang servers the first that has one, else the network's first."""
    there = parts(servers)
    for r in _unlock(block).get("rings") or []:
        if part(str(r)) in there:
            return part(str(r))
    return next(iter(sorted(there)), None)


def cannot(servers, block):
    """Why this laptop cannot unlock away from home, or ""."""
    u = _unlock(block)
    rings = [str(r) for r in (u.get("rings") or [])]
    if not parts(servers):
        return "No Tang server is publicly available"
    if not rings:
        return "Its disk is bound to no Tang server"
    if len(rings) > 1 and int(u.get("threshold") or len(rings)) > 1:
        return "LUKS header full: it requires several Tang servers"     # (11,674 of 12,288 bytes are taken: measured)
    return ""


def chosen(fleet, servers, name=None):
    """{laptop: its block} of those that may unlock away from home; `name`: of this public part."""
    return {n: b for n, b in tangkeys.clients(fleet).items()
            if setting(b) != "off" and not cannot(servers, b) and (name is None or part_for(servers, b) == name)}


def times(fleet, now=None):
    return tangkeys.times_of(fleet, TIMES, now)


def allowed(fleet, servers, name, now=None):
    """Whom this public part may answer for without a person: its list, as tangkeys.allowed makes the others. Nobody while its Tang server is
    switched off. The hours a person gave hold also while automatic unlock is paused, as a VPN group's do. A VPN group's own hours count at
    home only."""
    from . import rings
    server = parts(servers).get(name, (None,))[0]
    if server is None or name[:-len(PART)] in rings.stopped(server):
        return []
    running, out = times(fleet, now), []
    for n, b in sorted(chosen(fleet, servers, name).items()):
        if setting(b) == "automatic" and not tangkeys.paused(fleet):
            out.append(n)
        elif n in running:
            out.append("%s@%d" % (n, running[n]["until"]))
    return out


def shown(fleet, servers):
    """{PC or laptop: {set, why, part, server}} for Disk unlock: its setting, or why it cannot have one. `now` is added by shown_now."""
    out, there = {}, parts(servers)
    for n, b in tangkeys.clients(fleet).items():
        name = part_for(servers, b)
        out[n] = {"set": setting(b), "why": cannot(servers, b), "part": name or "", "server": there[name][0].name if name else ""}
    return out


def shown_now(got, running, paused=False):
    """That with what is true now: until (None: no hours run), by, acts (off, on-demand, automatic)."""
    out = {}
    for n, a in got.items():
        t = running.get(n) if a["set"] != "off" and not a["why"] else None
        acts = "off" if a["set"] == "off" or a["why"] else "automatic" if t or a["set"] == "automatic" and not paused else "on-demand"
        out[n] = dict(a, acts=acts, until=(t or {}).get("until"), by=(t or {}).get("by") or "")
    return out


# ---- the masters' ports ------------------------------------------------------------------------
def everywhere(address):
    """Can a laptop anywhere reach this address of a master? Not one of a LAN."""
    from . import masters
    try:
        ip = ipaddress.ip_address(str(address).strip("[]"))
    except ValueError:
        return bool(address)            # (a name)
    return not any(ip in net for net in masters.LANS)


def _second(fleet, server, master):
    """Has this machine its tunnel to the second master: the mesh app, and the WireGuard config that master issued for it? An apply gives it
    that one (cli.mesh_settings). Asked of the fleet, so that a switch, a laptop's policy and the ports are the same outside an apply."""
    from . import cli
    raw = server.role_settings_raw or {}
    if raw.get("vpn") is False or "mesh" not in (server.modules or []):
        return False
    own = raw["mesh"].get("config_b") if isinstance(raw.get("mesh"), dict) else None
    return os.path.isfile(fleet.resolve_path(str(own or "secrets/%s.conf" % cli.conf_stem(fleet, master, server.hostname))))


def ways(fleet, server):
    """[(master, its public address)] of the masters that can pass a port on to this machine, by a tunnel of their own: the first master where it
    is on the VPN, another one in use where it has its second tunnel (mesh). Not a standby master: its address answers nothing yet."""
    from . import masters
    out = []
    for i, m in enumerate(fleet.masters()):
        vs = (m.role_settings_raw or {}).get("vpn-server") or {}
        address = vs.get("wg_host") if isinstance(vs, dict) else None
        if m is server or m.standby_of or "vpn-server" not in (m.modules or ["vpn-server"]) or not address or not everywhere(address):
            continue
        if i == 0 and masters.on_vpn(server) or i == 1 and _second(fleet, server, m):
            out.append((m, str(address)))
    return out


def policy(fleet, servers, name, block, adv):
    """The Clevis policy of a laptop's second LUKS slot (Kiwi Agent, `unlock_away`), or None: its key at the public part, through each master, any
    one of which is enough. The masters by name, as a machine at another site has them: a new address changes nothing on the disk. `adv` as
    clientagent.unlock_tree has it."""
    p = part_for(servers, block) if setting(block) != "off" and not cannot(servers, block) else None
    there = ways(fleet, parts(servers)[p][0]) if p else []
    if not there:
        return None
    key = json.loads(adv(parts(servers)[p][0], p, name))
    return {"t": 1, "pins": {"tang": [{"url": "http://%s:%d" % (util.bracketed(address), port_of(p)), "adv": key} for _m, address in there]}}


def switch_cannot(fleet, servers, ring):
    """Why this Tang server cannot be publicly available, or ""."""
    from . import unlock
    server = servers[ring][0]
    if server.role == "master":
        return "On a master: use a Tang server at home"
    if not unlock._encrypted(server):
        return "Not encrypted: its Tang keys are readable"
    if not ways(fleet, server):
        return "No master with a public address reaches it"
    return ""


def held(fleet, servers):
    """The public parts that still have a key which should be gone: a laptop was removed or set to Off while they could not be told. Their
    ports are closed meanwhile."""
    known = tangkeys.unlock_json(fleet, tangkeys.GONE)
    return sorted(n for n, (s, _p) in parts(servers).items() if known.get("%s/%s" % (s.name, n)))


def forwards(fleet, servers, master, vpn_ip):
    """({public port: "VPN address:port"}, [those that stay closed for now]) for this master's VPN server. `vpn_ip(host)`."""
    out, shut, closed, whose = {}, [], held(fleet, servers), {}
    for n, (s, port) in sorted(parts(servers).items()):
        if any(m is master for m, _a in ways(fleet, s)) and vpn_ip(s) and ":" not in vpn_ip(s):     # (it forwards IPv4: unlock.relays)
            at = str(port_of(n))
            if at in out:
                raise KiwiError(SHARED % (whose[at], n[:-len(PART)], at))
            out[at], whose[at] = "%s:%d" % (vpn_ip(s), port), n[:-len(PART)]
            shut += [at] if n in closed else []
    return out, shut


SHARED = "The Tang servers %s and %s would have the same public port %s. Rename one of them."


def check_ports(fleet, servers):
    """Before a switch is saved: every master's forwards as an apply would make them. Two names can lead to one port (unlock.relay_port); the render
    found that out after the save, and passed no public port on at all."""
    from . import unlock
    at_home = lambda s: "10.0.0.1"      # noqa: E731 -- (each has one: only the ports count here)
    relays = {str(e["port"]): r for r, e in unlock.relays(fleet, servers, at_home).items()}
    for m in fleet.masters():
        by_hand = ((m.role_settings_raw or {}).get("vpn-server") or {}).get("unlock_relay")
        for port in forwards(fleet, servers, m, at_home)[0]:
            if port in relays or isinstance(by_hand, dict) and port in map(str, by_hand):
                mine = next(n for n in parts(servers) if str(port_of(n)) == port)[:-len(PART)]
                if port in relays:
                    raise KiwiError(SHARED % (mine, relays[port], port))
                raise KiwiError("The public port %s of the Tang server %s is taken by vpn-server.unlock_relay on %s. Choose another port there." % (port, mine, m.name))


def ports(fleet, servers):
    """{master: [the public ports it has open now]}, every master with a VPN server."""
    closed, out = held(fleet, servers), {}
    for m in fleet.masters():
        vs = (m.role_settings_raw or {}).get("vpn-server") or {}
        if isinstance(vs, dict) and vs.get("wg_host") and not m.standby_of:
            out[m.name] = []
    for n, (s, _p) in sorted(parts(servers).items()):
        for m, _a in ways(fleet, s):
            if n not in closed:
                out[m.name].append(str(port_of(n)))
    return out


# $1…: the ports that stay open. Its VPN server closes the others within 5 s, and needs no restart (vpn-server's start.sh). Without the file it
# passes none on: only an apply makes one
PORTS_SH = """set -eu
[ -f /etc/kiwi-server/stack.env ] && . /etc/kiwi-server/stack.env
f=${STACK_DIR:-/home/user/docker}/${STACK_PREFIX:-km}-vpn-server/public.ports
[ -f "$f" ] || exit 0
umask 022; for p in "$@"; do echo "$p"; done > "$f.new"; sync "$f.new"; mv -f "$f.new" "$f"       # (the VPN server reads it every two seconds)
"""


def told(fleet):
    got = tangkeys.unlock_json(fleet, PORTS)
    return {str(m): [str(p) for p in v] for m, v in got.items() if isinstance(v, list)}


def _note(fleet, master, open_):
    with tangkeys._LOCK:
        known = tangkeys.unlock_json(fleet, PORTS)
        if known.get(master) != open_:
            known[master] = open_
            util.write_text(fleet.resolve_path(PORTS), json.dumps(known, indent=1, sort_keys=True) + "\n", 0o600)


def tell_ports(fleet, servers, only=None, reach=None):
    """Every master whose open ports changed hears it now, over SSH. {master: why it was not reached}: it keeps its ports until the next look
    (Control.away_tick). `only`: this master, whatever it was told last (an apply wrote the file); `reach`: how it is reached."""
    known, failed = told(fleet), {}
    for name, open_ in ports(fleet, servers).items():
        if only is not None and name != only or only is None and open_ == known.get(name, []):
            continue
        try:
            remote.run(reach or remote.reach(fleet.hosts[name]), "set -- %s\n%s" % (" ".join(shlex.quote(p) for p in open_), PORTS_SH))
        except (KiwiError, OSError) as e:
            failed[name] = str(e).splitlines()[-1][:200]
            continue
        _note(fleet, name, open_)
    return failed


# ---- the switch, and a laptop's setting ----------------------------------------------------------
def _free_port(server):
    taken = {str(p) for p in ((server.module_settings.get("tang") or {}).get("rings") or {}).values()} | set(of(server).values()) | {str(tangkeys.PEER_PORT)}
    return next(str(p) for p in range(FIRST, FIRST + 400) if str(p) not in taken)


def check_modules(ms):
    for module, keys in (("tang", {"public"}), ("vpn-server", {"unlock_public", "unlock_public_closed"})):
        if module not in ms.names() or not keys.issubset(s.key for s in ms.get(module).settings):
            raise KiwiError("Update the Tang and VPN server modules before making Tang public.")


def switch(fleet, servers, ring, on, roles=None, ms=None, note=lambda: None):
    """Publicly available on or off, into the fleet file. Off: the masters close the port and the public part answers nobody, at once; the applies
    after it take the container and the forward away. (the machines that need an apply, {machine: why it could not be told}). `note`: called
    before the file is written; it records what is to be applied (APPLY), so the same again after a cut goes on."""
    from . import config, rings
    server = servers[ring][0]
    if on:
        why = switch_cannot(fleet, servers, ring)
        if why:
            raise KiwiError("%s: %s" % (server.name, why))
    now = of(server)
    need = [server.name] + [m.name for m, _a in ways(fleet, server)]
    if on == (ring in now):
        from . import fleetstate
        pending = (fleetstate.read(fleet.dir).get(APPLY) or {}).get(ring) is on
        return (need if pending else []), _closed(fleet, servers, ring) if pending and not on else {}
    if on:
        now[ring] = _free_port(server)
    else:
        now.pop(ring)
    import yaml
    text = rings.tang_text(fleet.path, server, "public", {r: now[r] for r in sorted(now)})
    fresh = config.Fleet.of(fleet.path, yaml.safe_load(text))
    errors = fresh.errors
    if on:
        from . import cli, names, roles as rolesmod, unlock
        ms = ms or cli.modset(fresh)
        check_modules(ms)
        fresh.preview_secrets()
        names.assign(fresh, ms)
        roles = roles or rolesmod.discover()

        def resolve(h):
            if h.role not in roles:
                raise KiwiError("%s: unknown role %s" % (h.name, h.role))
            rolesmod.resolve_settings(roles[h.role], h, ms)
        errors = cli.check(fresh, roles, ms, fresh.hosts.values(), strict=False)
    if errors:
        raise KiwiError(errors[0])
    if on:
        check_ports(fresh, unlock.ring_servers(fresh, resolve))
    note()
    util.write_text(fleet.path, text, 0o600)
    server.module_settings.setdefault("tang", {})["public"] = now
    return need, {} if on else _closed(fresh, servers, ring)


def _closed(fleet, servers, ring):
    """Off counts at once: {machine: why it was not told}."""
    server = servers[ring][0]
    failed = tell_ports(fleet, servers)
    try:
        silence(fleet, server, part(ring))
    except (KiwiError, OSError) as e:
        failed[server.name] = str(e).splitlines()[-1][:200]
    return failed


def silence(fleet, server, name):
    """A public part that is switched off answers nobody any more, until its container is gone. The minutes of Unlock disk end too: no list does that."""
    tangkeys.ask(server, name, "may", [], number=tangkeys.numbered(fleet, server, name, []))
    if tangkeys.clients(fleet):
        tangkeys.ask(server, name, "close", sorted(tangkeys.clients(fleet)))


def set_away(fleet, servers, names, value, by=""):
    """Away from home for these laptops: off, on-demand, automatic, or a number of hours (Automatic for so long, then On demand, or as it is
    set). Into the fleet file and at once to the Tang server. Off: its key there is gone, and a new one is made when it comes back.
    {(Tang server or "ports", machine): why it was not told}."""
    from . import config, fleettext
    import yaml
    hours = int(value) if re.fullmatch("[0-9]{1,2}", str(value)) else 0
    if not hours and value not in dict(VALUES) or hours > 24:
        raise KiwiError("Away from home: off, on-demand, automatic, or for how many hours: 1 to 24")
    have = tangkeys.clients(fleet)
    for n in names:
        if n not in have:
            raise KiwiError("%s is no PC or laptop of this network" % n)
        why = cannot(servers, have[n]) if value != "off" else ""
        if why:
            raise KiwiError("%s: %s" % (n, why))
    text = util.read_text(fleet.path)
    raw = (yaml.safe_load(text) or {}).get("clients") or {}
    for n in names:
        key = next(k for k in raw if str(k) == n)       # (YAML reads 123 as a number)
        block = dict((raw[key] or {}).get("unlock") or {})
        if value == "off":
            block.pop("away", None)
        elif not hours:
            block["away"] = value
        elif setting(have[n]) == "off":
            block["away"] = "on-demand"
        text = fleettext.put(text, ("clients", key, "unlock"), block) if block else fleettext.drop(text, ("clients", key, "unlock"))
        if not text:
            raise KiwiError("clients.%s.unlock could not be written into the fleet file" % n)
    before = util.read_text(fleet.path)
    util.write_text(fleet.path, text, 0o600)
    fresh = config.Fleet.load(fleet.path)
    if fresh.errors:
        util.write_text(fleet.path, before, 0o600)
        raise KiwiError("nothing was changed: %s" % fresh.errors[0])
    for n in names:
        if hours:
            tangkeys.set_time(fleet, TIMES, n, hours, by)
        else:
            tangkeys.stop_time(fleet, TIMES, n)
    if value == "off":
        forget(fresh, servers, names)
    failed = tangkeys.settle(fresh, servers)
    failed.update({("ports", m): why for m, why in tell_ports(fresh, servers).items()})
    return failed


def tidy(fleet, servers):
    """A public part keeps the keys of the laptops chosen for it and no other: one that went to another Tang server, or whose disk is bound to
    none now, is on its list of keys to take out."""
    known = tangkeys.unlock_json(fleet, tangkeys.ADVS)
    for name, (s, _p) in parts(servers).items():
        here = {n.split(".")[0] for n in known.get("%s/%s" % (s.name, name)) or {}}
        left = sorted(here - set(chosen(fleet, servers, name)))
        if left:
            forget(fleet, {r: x for r, x in servers.items() if part(str(r)) == name}, left)


def forget(fleet, servers, names):
    """These laptops' keys are to go from every public part: noted, so that a Tang server that is away loses them before it is reachable again
    (tangkeys.settle takes them out)."""
    with tangkeys._LOCK:
        known = tangkeys.unlock_json(fleet, tangkeys.GONE)
        for part_, s in [(n, s) for n, (s, _p) in parts(servers).items()] + sorted(resting(fleet, servers).items(), key=lambda x: x[0]):
            where = "%s/%s" % (s.name, part_)
            known[where] = sorted(set(known.get(where) or []) | set(names))
        util.write_text(fleet.resolve_path(tangkeys.GONE), json.dumps(known, indent=1, sort_keys=True) + "\n", 0o600)
    tangkeys.forget_advs(fleet, names, PART)
