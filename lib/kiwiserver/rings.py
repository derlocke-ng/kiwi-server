"""A Tang server's own switch (docs/design/unlock.md): `tang.stopped` names the Tang servers a person switched off. Such a one
runs on and answers nobody: the list of whom it may always answer for is empty (tangkeys.py), so every machine it unlocks waits
at boot, and Unlock disk still works there.

    kiwi-server ring FLEET RING off|on       into the fleet file, and the Tang server told at once

Which Tang servers a machine of the network needs (plan), and what is left when one leaves (without), are here too.
"""
from . import fleettext, util
from .util import KiwiError


def holders(fleet):
    """{Tang server: the machine that runs it}, by the network's settings."""
    from . import config
    out = {}
    for h in fleet.hosts.values():
        for r in config.serves_rings(h):
            out.setdefault(r, h.name)
    return out


def moving(fleet):
    """What a change of the Tang servers still has to do, by the record of each disk's last binding (tangkeys.APPLIED): (the machines that
    get a Tang server for it, the machines whose disk is to be bound anew, {a machine that gives one up: the machines whose disk cannot open
    without it yet}, {the same: those of them that are bound anew to another Tang server on that same machine}). All empty: none. A
    disk that has no binding on record has none to lose."""
    from . import tangkeys
    now, get, anew, gives, same = holders(fleet), set(), set(), {}, {}
    for n, was in sorted(tangkeys.bound_to(fleet).items()):
        h, on = fleet.hosts.get(n), was["on"]
        if h is None:
            continue
        want = tangkeys.named_on(fleet, h.cfg.get("unlock"))
        new = {m for r, m in (want.get("on") or {}).items() if on.get(r) != m}
        if tangkeys.binding(want) == tangkeys.binding(was) and all(on.get(r, m) == m for r, m in (want.get("on") or {}).items()):
            continue
        anew.add(n)
        get |= new
        lost = {m for r, m in on.items() if m in fleet.hosts and now.get(r) != m}
        if len([r for r in was["rings"] if r in now and on.get(r, now[r]) == now[r]]) < was["threshold"]:
            for m in lost:
                gives.setdefault(m, []).append(n)
                if m in new:
                    same.setdefault(m, []).append(n)
    return get, anew, gives, same


def opened_only_by(fleet, name):
    """The machines whose disk cannot open once this machine's Tang servers are gone: by the record of its last binding, else by its
    settings."""
    from . import tangkeys
    now, known, out = holders(fleet), tangkeys.bound_to(fleet), []
    for h in sorted(fleet.hosts.values(), key=lambda x: x.name):
        was = known.get(h.name) or dict({"on": {}}, **tangkeys.named_on(fleet, h.cfg.get("unlock")))
        its = [r for r in was["rings"] if was["on"].get(r, now.get(r)) == name]
        if h.name != name and its and len(was["rings"]) - len(its) < was["threshold"]:
            out.append(h.name)
    return out


def unlocks_yet(fleet, name, follows=lambda n: False):
    """The machines whose disk opens only with a Tang server that this machine gives up: taken away now, nothing opened them at their next
    start. One that is bound anew to another Tang server of this same machine can only follow it: not named where it does (`follows`)."""
    _get, _anew, gives, same = moving(fleet)
    return [n for n in gives.get(name) or [] if n not in (same.get(name) or []) or not follows(n)]


def in_turn(fleet, hosts):
    """These machines in up to three groups that go one after the other: every machine that no change of the Tang servers holds back, those
    whose disk is bound anew then, and last those that give up a Tang server that a disk still opens with."""
    get, anew, gives, _same = moving(fleet) if fleet is not None else (set(), set(), {}, {})
    last = [h for h in hosts if h.name in gives and h.name not in get]
    then = [h for h in hosts if h.name in anew - get and h not in last]
    return [g for g in ([h for h in hosts if h not in last and h not in then], then, last) if g]


def container(server, ring):
    """The ring's container on its machine (the tang module's name for it)."""
    from kiwimodules.modules import PREFIX
    return "%s-tang-%s" % (PREFIX["master" if server.role == "master" else "node"], ring)


def stopped(server):
    return [str(r) for r in ((server.module_settings.get("tang") or {}).get("stopped") or [])]


def after_apply(server, tgt, fleet=None, servers=None):
    """Its Tang servers' keys for each machine (tangkeys.py): the script and its timer there, then the lists as they hold now."""
    from . import tangkeys
    tangkeys.install(server, tgt, servers=servers)
    if fleet is not None and servers:
        mine = [r for r, (s, _p) in servers.items() if s is server]
        for (ring, _name), why in sorted(tangkeys.settle(fleet, servers, only=mine).items()):
            util.warn("%s: its Tang server %s was not told whom it unlocks (%s): it hears it with its next report" % (server.name, ring, why))


def fit(fleet):
    """The machines a Tang server for others can run on: at home, at a fixed address, always on, and with an encrypted disk (its
    Tang keys lie on it); the control node first."""
    from . import machineagent, unlock
    control = machineagent.control_host(fleet)
    return sorted((h for h in fleet.hosts.values() if h.role == "node" and unlock._lan(h) and unlock._encrypted(h) and not h.cfg.get("asleep")),
                  key=lambda h: (h is not control, h.name))


def plan(fleet, servers):
    """What Tang servers at home could do for the machines that wait for their LUKS password at boot, as a new network has it
    from its start (setup.py): {"new": {Tang server: machine that would run it}, "unlock": {machine: its new `unlock`},
    "by": {machine: [the machines that unlock it then]}}. Machines that have Tang servers
    stay as they are. Reads the fleet only; `servers`: unlock.ring_servers()."""
    from . import machineagent, unlock
    from .setup import AT_HOME
    out = {"new": {}, "unlock": {}, "by": {}}
    control = machineagent.control_host(fleet)
    # (the control node last: the others ask first, so it runs `home`, as in a new network)
    asks = [h for h in sorted(fleet.hosts.values(), key=lambda x: (x is control, x.name))
            if unlock._encrypted(h) and not (h.cfg.get("unlock") or {}).get("rings")]
    if not asks:
        return out
    can = fit(fleet)
    there = {r: s for r, (s, _p) in servers.items() if s in can and r not in stopped(s)}

    def way(h, s):      # how this machine's boot system finds a Tang server on that one: "lan", "tunnel", or not at all
        mine, theirs = unlock._lan(h), unlock._lan(s)
        if h is s:
            return ""
        if mine and theirs and theirs.ip in mine.network and unlock._site(h) == unlock._site(s):
            return "lan"
        return "tunnel" if h.role == "master" and unlock.takes_password(h) else ""
    for h in asks:
        if any(way(h, s) for s in there.values()):
            continue
        name = next((r for r in AT_HOME if r not in servers and r not in out["new"]), None)
        s = next((x for x in can if way(h, x) and x not in out["new"].values()), None)
        if s is not None and name:
            out["new"][name] = there[name] = s
    for h in asks:
        rings = []
        for r, s in there.items():
            if way(h, s) and s not in [there[x] for x in rings] and len(rings) < 2:
                rings.append(r)
        if not rings:
            continue
        ports, via = [], {}
        for r in rings:
            if way(h, there[r]) == "tunnel":
                port = int(AT_HOME.get(r) or servers[r][1])
                while port in ports:
                    port += 1
                ports.append(port)
                via[r] = "http://127.0.0.1:%d" % port
        out["unlock"][h.name] = dict({"rings": rings}, **({"via": via} if via else {}))
        out["by"][h.name] = [there[r].name for r in rings]
    out["new"] = {r: s.name for r, s in out["new"].items() if any(r in u["rings"] for u in out["unlock"].values())}
    return out


def write_plan(fleet, got):
    """The plan into the fleet file. The machines that run a new Tang server: they need an apply; the disks are bound by the
    control node once the Tang servers answer (Control.bind_tick)."""
    from .setup import AT_HOME
    import yaml
    text = util.read_text(fleet.path)
    raw = yaml.safe_load(text).get("hosts") or {}

    def put(path, value):
        nonlocal text
        new = fleettext.put(text, path, value)
        if not new:
            raise KiwiError("%s: %s could not be written into the fleet file" % (path[1], ".".join(path[2:])))
        text = new
    for ring, name in got["new"].items():
        h = fleet.hosts[name]
        if "tang" not in h.modules:
            put(("hosts", name, h.role, "modules"), list(h.modules) + ["tang"])
        block = dict((raw[name].get(h.role) or {}).get("tang") or {})
        put(("hosts", name, h.role, "tang"), dict(block, rings=dict(block.get("rings") or {}, **{ring: AT_HOME[ring]})))
    for name, change in got["unlock"].items():
        block = dict(raw[name].get("unlock") or {})
        if change.get("via"):
            change = dict(change, via=dict(block.get("via") or {}, **change["via"]))
        put(("hosts", name, "unlock"), dict(block, **change))
    from . import config
    before = util.read_text(fleet.path)
    util.write_text(fleet.path, text, 0o600)
    errs = config.Fleet.load(fleet.path).errors
    if errs:
        util.write_text(fleet.path, before, 0o600)
        raise KiwiError("nothing was changed: %s" % errs[0])
    return sorted(set(got["new"].values()))


def without(fleet, server, servers):
    """`server` leaves the network, and its Tang servers with it: ({machine: its new `unlock`, or None where nothing of it is left},
    [what a person has to know]). A Tang server that nobody runs unlocks nothing, and no disk could be bound any more while it
    is named. Where fewer are left than must answer (unlock.threshold), that is the owner's to decide: said, not changed."""
    import yaml
    from . import config
    raw = yaml.safe_load(util.read_text(fleet.path)).get("hosts") or {}
    gone = [r for r, (s, _p) in servers.items() if s is server]
    out, words = {}, []
    for h in sorted(fleet.hosts.values(), key=lambda x: x.name):
        block = config.disk_unlock(dict((raw.get(h.name) or {}).get("unlock") or {}))
        if h is server or not gone:
            continue
        names, need = [str(r) for r in block.get("rings") or []], int(block.get("threshold") or 1)
        left = [r for r in names if r not in gone]
        if left != names and left and len(left) < need:
            words.append("%s needs %d Tang servers at boot, and %s ran one of them: give it another one before its next reboot (Disk unlock in its "
                         "settings)" % (h.name, need, server.name))
        elif left != names:
            via = {r: v for r, v in (block.get("via") or {}).items() if r not in gone}
            for key, value in (("via", via), ("rings", left)):
                if value:
                    block[key] = value
                else:
                    block.pop(key, None)
            if not left:
                block.pop("threshold", None)
                words.append("%s was unlocked by %s: it waits for its LUKS password at boot from now on. Apply takes the old binding off "
                             "its disk" % (h.name, server.name))
            out[h.name] = block or None
        for key, what in (("control", "its secret store opens with a Tang server on %s"),):
            value = block.get(key)
            if any(str(r) in gone for r in (value if isinstance(value, list) else [value] if value else [])):
                words.append("%s: %s: choose another one (Disk unlock in its settings)" % (h.name, what % server.name))
    return out, words


def bound(fleet, ring):
    """The machines whose disks are bound to this Tang server, whatever their At boot says."""
    return sorted(h.name for h in fleet.hosts.values() if ring in [str(r) for r in (h.cfg.get("unlock") or {}).get("rings") or []])


def is_stopped(servers, ring):
    server = servers.get(ring, (None, 0))[0]
    return server is not None and hasattr(server, "module_settings") and ring in stopped(server)


def switched_off(fleet, host, servers):
    """Is it kept waiting by Tang servers a person switched off: so many of its own that the rest cannot unlock it?
    `servers`: unlock.ring_servers()."""
    u = host.cfg.get("unlock") or {}
    rings = [str(r) for r in u.get("rings") or []]
    off = [r for r in rings if is_stopped(servers, r)]
    return bool(off) and len(rings) - len(off) < int(u.get("threshold") or 1)


def held_off(host):
    """switched_off as the fleet file alone says it, for who looks without the resolved settings (the watchdog, a guard)."""
    fleet = getattr(host, "fleet", None)
    u = host.cfg.get("unlock") or {}
    rings = [str(r) for r in u.get("rings") or []]
    off = set()
    for h in (fleet.hosts.values() if fleet is not None else ()):
        raw = getattr(h, "role_settings_raw", None) or {}
        if "tang" in (raw.get("modules") or []) or "tang" in (getattr(h, "modules", None) or []):
            off |= {str(r) for r in (raw.get("tang") or {}).get("stopped") or []}
    run = [r for r in rings if r not in off]
    return bool(off) and len(run) < len(rings) and len(run) < int(u.get("threshold") or 1)


def write_stopped(fleet_path, server, now_stopped):
    """tang.stopped of the ring's machine, in the fleet file."""
    write_tang(fleet_path, server, "stopped", sorted(now_stopped))


def write_tang(fleet_path, server, key, value):
    """A setting of its `tang` app, in the fleet file; an empty one that is not there yet is not written."""
    util.write_text(fleet_path, tang_text(fleet_path, server, key, value), 0o600)


def tang_text(fleet_path, server, key, value):
    text = util.read_text(fleet_path)
    import yaml
    raw = (yaml.safe_load(text).get("hosts") or {}).get(server.name) or {}
    block = dict((raw.get(server.role) or {}).get("tang") or {})
    if value or key == "stopped":
        block[key] = value
    else:
        block.pop(key, None)
    new = fleettext.put(text, ("hosts", server.name, server.role, "tang"), block)
    if not new:
        raise KiwiError("%s: tang.%s could not be written into the fleet file" % (server.name, key))
    return new


def switch(fleet, server, ring, state, servers):
    """off or on: into the fleet file, and that Tang server told at once whom it may answer for (nobody, or as At boot says).
    The fleet: loaded again after the write. Returns why it was not reached, or ""."""
    from . import config, tangkeys
    off = set(stopped(server))
    off = (off | {ring}) if state == "off" else (off - {ring})
    write_stopped(fleet.path, server, off)
    server.module_settings.setdefault("tang", {})["stopped"] = sorted(off)
    fresh = config.Fleet.load(fleet.path)
    failed = tangkeys.settle(fresh, servers, only=[ring])
    return next(iter(failed.values()), "")
