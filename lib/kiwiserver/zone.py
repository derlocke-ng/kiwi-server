"""The network's names as one file, the zone (docs/design/names.md; engine step 3).

Made on the control node with the pieces (`kiwi-server pieces`), kept beside them (pieces.keep_names) and
offered to the machines that answer for names (the masters and each site's gateway: takes) with a signed
line `names SUM AT SIGNATURE`. Their agents keep it (machineagent.SCRIPT's zone_take), and kiwi-stack works out each
one's own view of it (`kiwi-stack names`, once its pieces say so). No machine uses it yet.

Tab-separated, so that a machine without Python (CoreOS) reads it with awk -F'\\t':

    kiwi-zone  1     DOMAIN  MASTER...                   format, the network's domain, the masters in use
    A          NAME  LAN     SITE  FLAGS  ADDRESS...     the name's address on each master, in the header's order
    TXT        NAME  -       -     FLAGS  "TEXT"...      its text on each master; - where that master has none

LAN and SITE: a machine's fixed LAN address and its site. FLAGS, joined by commas: `mesh-only` (its service
answers at the mesh address only), `moving` (a part kept ready on another machine), `extra` (dns.extra_records,
the same on every master). `-`: none. Sorted: the same network makes the same text. No secret is in it.
"""
import ipaddress
import re
import time

from . import pieces as piecesmod, reach as reachmod, util
from .util import KiwiError

HEAD = "kiwi-zone"
FORMAT = 1
NONE = "-"
_NAME = re.compile(r"^[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,62})(?:\.[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,62}))*$")
_TEXT = re.compile(r'^[ !#-\[\]-~]{1,255}$')        # printable, without a quote or a backslash


def takes(host, roles):
    """Does this machine answer for names: a master, or a site's gateway (the `gateway` and `dns` parts)?
    Its parts resolved (Renderer.prepare)."""
    role = roles.get(host.role)
    mods = host.modules or []
    return role is not None and "dns" in mods and (role.node_type == "master" or "gateway" in mods)


def _renderer(fleet, roles, ms, renderer):
    if renderer is not None:
        return renderer
    from . import cli
    return cli.Renderer(fleet, roles, None, None, ms)


def _line(kind, name, lan, site, flags, values):
    if not _NAME.match(name or "") or len(name) > 253:
        return None
    return "\t".join([kind, name, lan or NONE, site or NONE, ",".join(flags) or NONE] + list(values))


def make(fleet, roles, ms, renderer=None):
    """The zone of the network as text. `renderer`: a cli.Renderer of this network (its look at the whole
    network is made once); a new one without."""
    from . import cli
    r = _renderer(fleet, roles, ms, renderer)
    records = r.dns_records()            # the network's own names only: no public one (Renderer._scan)
    masters = fleet.masters()
    views = [cli.records_for_master(fleet, m, records) for m in masters] or [records]
    domain = (masters[0].domain if masters else "") or str(fleet.defaults.get("domain") or "")
    lan = {mesh: (str(ip), site) for mesh, ip, site in r._node_lan}
    mesh_only, moving = set(r._mesh_only), set(r.moving_names())
    lines = set()
    for i, (ip, name) in enumerate(records):
        flags = [f for f, on in (("mesh-only", name in mesh_only), ("moving", name in moving)) if on]
        at = lan.get(ip) or (NONE, NONE)
        lines.add(_line("A", name, at[0], at[1], flags, [v[i][0] for v in views]))

    def under(name):
        return bool(domain) and (name == domain or name.endswith("." + domain))
    # dns.extra_records of every Pi-hole: names under the network's domain (one outside it is that Pi-hole's own)
    for h in fleet.hosts.values():
        if h.standby_of or h.name in r.skipped or "dns" not in (h.modules or []):
            continue
        for name, addr in sorted(((h.module_settings.get("dns") or {}).get("extra_records") or {}).items()):
            name, addr = str(name).strip().rstrip("."), str(addr).strip()
            try:
                ipaddress.ip_address(addr)
            except ValueError:
                continue
            if under(name):
                lines.add(_line("A", name, NONE, NONE, ["extra"], [addr] * len(views)))
    # what a linked network asks this one's masters (docs/design/federation.md): its master, and what it opens
    txt = {}
    for i, m in enumerate(masters):
        fed = (m.module_settings.get("vpn-server") or {}).get("federation") or {}
        if m.name in r.skipped or "dns" not in (m.modules or []) or not fed or not m.domain:
            continue
        txt.setdefault("_kiwi-master." + m.domain, {})[i] = m.hostname
        for p in fed.values():
            if (p or {}).get("mesh"):
                name = re.sub(r"[./]", "-", str(p["mesh"])) + "._kiwi-share." + m.domain
                txt.setdefault(name, {})[i] = ",".join(str(s) for s in p.get("share") or []) or "-"
    for name, by in txt.items():
        if all(_TEXT.match(v) for v in by.values()):
            lines.add(_line("TXT", name, NONE, NONE, [], ['"%s"' % by[i] if i in by else NONE for i in range(len(views))]))
    head = [HEAD, str(FORMAT), domain or NONE] + ([m.name for m in masters] or [NONE])
    return "\t".join(head) + "\n" + "".join(x + "\n" for x in sorted(lines - {None}))


def takers(fleet, roles, ms, renderer=None):
    """The machines that fetch the zone (takes), by name, sorted. A machine whose settings do not resolve
    is not one of them."""
    r = _renderer(fleet, roles, ms, renderer)
    out = []
    for h in fleet.hosts.values():
        if h.role not in roles or h.validate(roles):
            continue
        try:
            with reachmod.unwatched():
                r.prepare(h)
        except KiwiError:
            continue
        if takes(h, roles):
            out.append(h.name)
    return sorted(out)


def keep(fleet, roles, ms, folder, renderer=None, at=None):
    """Make the zone and keep it where the control node serves it from (pieces.keep_names). Its checksum, or
    None when it could not be made: the last one stays."""
    try:
        r = _renderer(fleet, roles, ms, renderer)
        text = make(fleet, roles, ms, r)
        who = takers(fleet, roles, ms, r)
    except (KiwiError, OSError, ValueError) as e:
        util.warn("the network's names (its zone) were not made: %s" % e)
        return None
    return piecesmod.keep_names(folder, text, who, time.time() if at is None else at)


HOSTS_MARK = "# the network's names that came after this container started (kiwi-server)"


def for_hosts(zone, hosts, own=()):
    """A hosts file with the zone's names in it. podman and Docker copy the host's file when a container starts, so the
    control node did not know a machine added later (16 Dec 2026: the Accounts page could not reach its server until the
    next restart). A name that has an address of the zone there keeps it (the LAN's, where the machine is on it), and so
    does one at `own` addresses (the container's own web server). A missing one gets the VPN address, an outdated one too."""
    rows = [ln.split("\t") for ln in zone.splitlines()]
    want = {r[1]: r[2:3] + r[5:] for r in rows if len(r) > 5 and r[0] == "A" and r[5] != NONE}
    lines = hosts.splitlines()
    if HOSTS_MARK in lines:
        lines = lines[:lines.index(HOSTS_MARK)]
    kept, known = [], set()
    for ln in lines:
        parts = ln.split("#", 1)[0].split()
        stale = [n for n in parts[1:] if n in want and parts[0] not in want[n] and parts[0] not in own]
        known.update(n for n in parts[1:] if n not in stale)
        left = [n for n in parts[1:] if n not in stale]
        kept.append(ln if not stale else "\t".join([parts[0], " ".join(left)]) if left else None)
    new = ["%s\t%s" % (addrs[1], n) for n, addrs in sorted(want.items()) if n not in known]
    return "\n".join([ln for ln in kept if ln is not None] + ([HOSTS_MARK] + new if new else [])) + "\n"
