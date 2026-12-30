"""Names by service (docs/design/scale.md): what a part is called on the network.

By default a part is named after its machine: `paste.quince.home`. With `names: service` under
`defaults:` (or on one machine) a part that runs on one machine only is named for itself:
`paste.home`. The name then stays when the part moves to another machine, and nothing people
keep (a link, a client's server address) changes with the move. The machine's name for it
stays as a second name where the module keeps one.

The control page always has the network's name, `control.home`: machines, desktops, controllers and
Kiwi point at it, and it stays right when another machine is the control node. So has the page of its spare,
`control-spare.home`; the spare's web server knows the control page's name too (its setting control_hostname).

A module says how it is named with `named_by: {setting, word, url}` (kiwi-modules 0.103): the
setting that holds its name, its own word, and whether the setting holds a URL. A name set by
hand in that setting always counts.

The control page's name can change (`control_hostname`). A desktop or a controller that is off then knows only the one before, so
the control node goes on serving its former names (`former`) until each of them has asked at another one. Only names in the network's
domain: after a change of the domain the one before has no DNS record, and the network's CA does not vouch for it.
"""
import os
import re
import socket
import struct
import urllib.parse

from . import fleetstate, spare, store as storemod, util
from .util import KiwiError

KINDS = ("machine", "service")
# these keep their machine's name: the backups point at the backup server's
STAY = ("backup-server",)
# and these never have it
ALWAYS = ("control", "control-spare")


def kind(host):
    return str(host.cfg.get("names") or "machine")


def _named(ms, module):
    m = ms.modules.get(module)
    return getattr(m, "named_by", None) if m is not None else None


def _listed(host):
    """The modules the fleet file lists for this machine (the ones a person put there)."""
    return [str(x) for x in (host.role_settings_raw or {}).get("modules") or []]


def _by_hand(host, module, nb):
    v = ((host.role_settings_raw or {}).get(module) or {}).get(nb["setting"])
    return str(v).strip() if v else ""


def _bare(value):
    """A name without its scheme and path: https://vault.home/ -> vault.home"""
    v = str(value).strip()
    for scheme in ("https://", "http://"):
        if v.startswith(scheme):
            v = v[len(scheme):]
    return v.split("/", 1)[0].lower()


def name_of(fleet, host, module, ms, given=None):
    """The name this part answers to: set by hand, by service, or after its machine. None for a
    module that has no name of its own."""
    nb = _named(ms, module)
    if nb is None:
        return None
    hand = _by_hand(host, module, nb)
    if hand:
        return _bare(hand)
    if given is None and module in ALWAYS:
        given = plan(fleet, ms)
    if given is not None and (host.name, module) in given:
        return given[(host.name, module)]
    return "%s.%s" % (nb["word"], host.hostname)


def plan(fleet, ms):
    """{(machine, module): name} of the parts that are named by service: the machine wants it
    (`names: service`) or the part always is (ALWAYS), its name is not set by hand, and no other machine has the part."""
    where = {}
    for h in fleet.hosts.values():
        for module in _listed(h):
            if _named(ms, module) is not None:
                where.setdefault(module, []).append(h)
    out = {}
    for module, hosts in where.items():
        if len(hosts) != 1 or module in STAY:
            continue                    # the same part twice: each keeps its machine's name
        h, nb = hosts[0], _named(ms, module)
        domain = str(h.cfg.get("domain") or "")
        if (kind(h) == "service" or module in ALWAYS) and domain and not _by_hand(h, module, nb):
            out[(h.name, module)] = "%s.%s" % (nb["word"], domain)
    return out


def words(fleet, ms):
    """{name: word} of the parts that are not named after their machine, by service or by hand: a rule names one as it
    names every other, by its word and its machine (paste.quince for paste.home; access.py)."""
    given, out = plan(fleet, ms), {}
    for h in fleet.hosts.values():
        for module in _listed(h):
            name = name_of(fleet, h, module, ms, given)
            if name and not name.endswith("." + h.hostname):
                out[name] = _named(ms, module)["word"]
            if module == "control" and name:        # (who may open the page may open it at its former names)
                out.update({n: _named(ms, module)["word"] for n in former(fleet, name) if n not in _wanted(fleet, ms, given)})
    return out


def errors(fleet, ms):
    """What is wrong with the names: an unknown kind, or one name for two parts."""
    errs = ["%s: names: %r is not one of %s" % (h.name, h.cfg.get("names"), ", ".join(KINDS))
            for h in fleet.hosts.values() if kind(h) not in KINDS]
    if errs:
        return errs
    given, seen = plan(fleet, ms), {}
    machines = {h.hostname: h.name for h in fleet.hosts.values()}
    for h in fleet.hosts.values():
        for module in _listed(h):
            name = name_of(fleet, h, module, ms, given)
            if name is None:
                continue
            if name in machines:
                errs.append("the name %s is wanted twice: by %s on %s and by the machine %s. Give one of them another name"
                            % (name, module, h.name, machines[name]))
            if name in seen and seen[name] != (h.name, module):
                errs.append("the name %s is wanted twice: by %s on %s and by %s on %s. Give one of them another "
                            "name (its setting %s)" % (name, seen[name][1], seen[name][0], module, h.name,
                                                       _named(ms, module)["setting"]))
            seen.setdefault(name, (h.name, module))
    # a former name of the control page is taken while a desktop or a controller still needs it
    page, state = control_page(fleet, ms, given), fleetstate.read(fleet.dir)
    for name in former_in(state, fleet, page) if page else []:
        who = "the machine %s" % machines[name] if name in machines else "%s on %s" % (seen[name][1], seen[name][0]) if name in seen else ""
        users = needs(fleet, state, name) + logs_in_at(fleet, state, name) if who else []
        if users:
            # (before the page's machine is applied the name is no former one yet, and End refuses it)
            end = ", or end the former one (Controllers, Former address)" if name in (state.get("control_names") or []) else ""
            errs.append("the name %s is wanted twice: by %s and as the control page's former name, which %s still use%s. Give it another name%s"
                        % (name, who, ", ".join(users), "" if len(users) > 1 else "s", end))
    return errs


def _wanted(fleet, ms, given):
    """The names of the machines and of their parts."""
    return {h.hostname for h in fleet.hosts.values()} | {name_of(fleet, h, m, ms, given) for h in fleet.hosts.values() for m in _listed(h)}


def taken(fleet, ms, name):
    """Does a machine or one of its parts have this name?"""
    return name in _wanted(fleet, ms, plan(fleet, ms))


def assign(fleet, ms):
    """Write the names by service into the machines' settings as they are held in memory (never
    into the fleet file): every command then renders, checks and lists the part under that name.
    Returns {(machine, module): name}. Raises on names that clash."""
    errs = errors(fleet, ms) + spare.errors(fleet)
    if errs:
        raise KiwiError("\n".join(errs))
    given = plan(fleet, ms)
    for (host, module), name in given.items():
        h, nb = fleet.hosts[host], _named(ms, module)
        raw = h.role_settings_raw.setdefault(module, {})
        if not isinstance(raw, dict):
            continue
        raw[nb["setting"]] = ("https://" + name) if nb["url"] else name
    page = control_page(fleet, ms, given)
    # (one that no desktop needs is free: errors)
    before = [n for n in former(fleet, page) if n not in _wanted(fleet, ms, given)] if page else []
    for h in fleet.hosts.values():
        if page and spare.MODULE in _listed(h) and _named(ms, spare.MODULE) is not None:
            raw = h.role_settings_raw.setdefault(spare.MODULE, {})
            if isinstance(raw, dict):
                raw["control_hostname"] = page
    for module in ALWAYS if before else ():         # the control node, and its spare for the day it takes over
        for h in fleet.hosts.values():
            if module in _listed(h) and module in ms.modules and any(s.key == FORMER for s in ms.modules[module].settings):
                raw = h.role_settings_raw.setdefault(module, {})
                if isinstance(raw, dict):
                    raw[FORMER] = " ".join(before)
    return given


# ---- the control page's former names ------------------------------------------------------------
# In what the network remembers (fleetstate.py), kept by the control node:
#   control_url     the page's address as its machine was applied with it (cli.record_control_url)
#   control_names   the names before it that desktops or controllers still need
#   desktop_at      {desktop: the name of the page it reported at last, or that its enrolment code names}
#   controller_at   {controller, a phone with Kiwi too: the name of the page it logged in at last}
FORMER = "former_hostnames"         # the setting of the modules control and control-spare: more names of the page
HOST = re.compile(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?")


def host_in(address):
    """The host name in an address or a Host header, "" for none."""
    text = str(address or "")
    try:
        name = (urllib.parse.urlsplit(text if "//" in text else "//" + text).hostname or "").lower()
    except ValueError:
        return ""
    return name if HOST.fullmatch(name) else ""


def needs(fleet, state, name):
    """The desktops that know the page by `name` only: they reported there last, or were enrolled and nobody noted where."""
    from . import clientagent
    at, out, pins = state.get("desktop_at") or {}, [], None
    for d in clientagent.names(fleet):
        if at.get(d) is None:
            if pins is None:
                try:
                    pins = fleet.pins()
                except (KiwiError, OSError, ValueError):
                    pins = False                    # (closed: in doubt it needs the name)
            if pins is False or pins.get(clientagent.SIGNING % d):
                out.append(d)
        elif at[d] == name:
            out.append(d)
    return sorted(out)


NO_LOGIN = ("recovery", storemod.EMERGENCY, "control")      # the paper key and the network password: keys, no devices with an address


def logs_in_at(fleet, state, name):
    """The controllers (Kiwi Server, phones with Kiwi) that may know the page by `name` only: they logged in there last, or
    nobody noted where. Such a one was away since before the notes began, and stays locked out when its name goes."""
    at = state.get("controller_at") or {}
    try:
        ways = storemod.list_ways(util.read_text(os.path.join(fleet.dir, storemod.RECIPIENTS)))
    except (OSError, ValueError):
        return sorted(c for c in at if at[c] == name)
    return sorted(c for c, _key in ways if at.get(c, "" if c in NO_LOGIN else name) == name)


def former(fleet, page):
    """The names the control page is served at beside `page`. One that nobody needs any more goes with the network's next
    whole apply (settle), not at once: nobody is asked to apply for it."""
    return former_in(fleetstate.read(fleet.dir), fleet, page)


def applied(state, fleet, page):
    """The page's machine was applied with the name `page`: noted in `state`, and the one before with the former ones."""
    names = former_in(state, fleet, page)
    state["control_url"] = "https://" + page
    if names:
        state["control_names"] = names
    else:
        state.pop("control_names", None)


def _inside(fleet, name):
    """Is the name in the domain of the control page's machine? Only such a one has a DNS record and a place in the certificate."""
    host = next((h for h in fleet.hosts.values() if "control" in _listed(h)), None)
    domain = str(host.cfg.get("domain") or "") if host is not None else ""
    return bool(domain) and name.endswith("." + domain)


def cut_off(fleet, page):
    """(the page's name before, the desktops that know no other, the controllers that do), where the new one leaves the network's
    domain behind: that name is not served. ("", [], []) for every other change."""
    state = fleetstate.read(fleet.dir)
    was = host_in(state.get("control_url"))
    if not was or was == page or _inside(fleet, was):
        return "", [], []
    return was, needs(fleet, state, was), logs_in_at(fleet, state, was)


def former_in(state, fleet, page):
    was = host_in(state.get("control_url"))
    names = {n for n in state.get("control_names") or [] if n and host_in(n) == n}
    if was and was != page and (needs(fleet, state, was) or logs_in_at(fleet, state, was)):
        names.add(was)
    return sorted(n for n in names if n != page and _inside(fleet, n))


def settle(fleet):
    """Before the whole network is applied: the former names that no desktop and no controller needs any more go."""
    state = fleetstate.read(fleet.dir)
    over = [n for n in state.get("control_names") or [] if not needs(fleet, state, n) and not logs_in_at(fleet, state, n)]
    if over:
        fleetstate.change(fleet.dir, lambda st: end(st, over))
    return over


def end(state, names):
    left = [n for n in state.get("control_names") or [] if n not in names]
    if left:
        state["control_names"] = left
    else:
        state.pop("control_names", None)


def asked(server, name, timeout=1.5, port=53):
    """The IPv4 addresses the DNS server at `server` gives for `name`; None when it does not answer. For the one question
    this machine's own resolver cannot answer: its hosts file keeps the control node's name (zone.kept)."""
    mark = os.urandom(2)
    ask = mark + b"\x01\0\0\x01\0\0\0\0\0\0" + b"".join(bytes([len(x)]) + x for x in name.encode().split(b".")) + b"\0\0\x01\0\x01"
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.connect((server, port))        # (an answer from elsewhere is none)
            sock.send(ask)
            said = sock.recv(1500)
        if said[:2] != mark or not said[2] & 0x80:
            return None
        out, at = [], len(ask)
        for _ in range(struct.unpack(">H", said[6:8])[0]):
            while said[at] and said[at] < 192:  # the record's name: its parts, or where it stands
                at += said[at] + 1
            at += 2 if said[at] else 1
            kind, _class, _ttl, size = struct.unpack(">HHIH", said[at:at + 10])
            if kind == 1 and size == 4:
                out.append(socket.inet_ntoa(said[at + 10:at + 14]))
            at += 10 + size
        return out
    except (OSError, IndexError, ValueError, struct.error):
        return None


def control_page(fleet, ms, given=None):
    """The control page's name, or None without a control node."""
    host = next((h for h in fleet.hosts.values() if "control" in _listed(h)), None)
    return name_of(fleet, host, "control", ms, given) if host is not None else None
