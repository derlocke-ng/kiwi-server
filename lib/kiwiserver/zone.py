"""The network's names as one file, the zone (docs/design/names.md; engine step 3).

Made on the control node with the pieces (`kiwi-server pieces`), kept beside them (pieces.keep_names) and
offered to the machines that answer for names (the masters and each site's gateway: takes) with a signed
line `names SUM AT SIGNATURE`. Their agents keep it (machineagent.SCRIPT's zone_take), and kiwi-stack works out each
one's own view of it (`kiwi-stack names`). Once a server's agent holds a zone, its render leaves the network's records
out of its Pi-hole's names files and says how it answers instead (view; backlog 4, 18 Dec 2026). The other machines
still have the records in their hosts files (step 3's next PR).

Tab-separated, so that a machine without Python (CoreOS) reads it with awk -F'\\t':

    kiwi-zone  1     DOMAIN  MASTER...                   format, the network's domain, the masters in use
    A          NAME  LAN     SITE  FLAGS  ADDRESS...     the name's address on each master, in the header's order
    TXT        NAME  -       -     FLAGS  "TEXT"...      its text on each master; - where that master has none

LAN and SITE: a machine's fixed LAN address and its site. FLAGS, joined by commas: `mesh-only` (its service
answers at the mesh address only), `moving` (a part kept ready on another machine), `extra` (dns.extra_records,
the same on every master). `-`: none. Sorted: the same network makes the same text. No secret is in it.
"""
import ipaddress
import os
import re
import shlex
import time

from . import modules as modmod, pieces as piecesmod, reach as reachmod, roles as rolesmod, util
from .util import KiwiError

HEAD = "kiwi-zone"
FORMAT = 1
NONE = "-"
_NAME = re.compile(r"^[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,62})(?:\.[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,62}))*$")
_TEXT = re.compile(r'^[ !#-\[\]-~]{1,255}$')        # printable, without a quote or a backslash
_MACHINE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]*$")
_SITE = re.compile(r"^[A-Za-z0-9.-]+$")             # a site as kiwi-stack's view and its stack.env both take it
REPORTS = "KIWI_AGENT_REPORTS"                      # the control node's reports of its agents (Control._env)
ON_MACHINE = "/var/lib/kiwi-server/engine/names"    # where a machine's agent keeps the zone (machineagent.SCRIPT's zone_take)


def takes(host, roles):
    """Does this machine answer for names: a master, or a site's gateway (the `gateway` and `dns` parts)?
    Its parts resolved (Renderer.prepare)."""
    role = roles.get(host.role)
    mods = host.modules or []
    return role is not None and "dns" in mods and (role.node_type == "master" or "gateway" in mods)


def holds(name, reports=None):
    """Does this machine's agent hold a zone? Its last report to the control node says one (`kiwi-engine names SUM`; the
    control node's reports, KIWI_AGENT_REPORTS). Any zone it took: it takes a newer one at its next report, and asking for
    the newest would move a server back to the records at every change of a name. False without the reports (an apply
    from a computer: the render keeps the records)."""
    reports = (os.environ.get(REPORTS) or "") if reports is None else reports
    if not reports or not _MACHINE.match(name or ""):
        return False
    try:
        body = util.read_text(os.path.join(reports, name + ".txt"))
    except OSError:
        return False
    return bool(piecesmod.said(body)["names"])


def view(r, host, role):
    """How this machine's Pi-hole answers the network's names from the zone its agent holds (kiwi-stack's
    KS_STACK_NAMES_VIEW; docs/design/names.md, "The move"): "master NAME" on a master (a standby: the master it stands
    by for); "gateway SITE LAN MASTER ADDRESS..." on a site's gateway, with the masters it reaches and their own
    addresses, so that it answers in the range of one that answers now. "": it answers from the records in its render,
    as before: a machine that answers for no names, one whose Pi-hole has no records (dns.fleet_records off), one whose
    agent holds no zone, a gateway without a fixed LAN address. `r`: a cli.Renderer; the host prepared."""
    if not role.stack or not takes(host, r.roles) or not (host.module_settings.get("dns") or {}).get("fleet_records", True):
        return ""
    if not holds(host.name):
        return ""
    masters = r.fleet.masters()
    if role.node_type == "master":
        name = host.standby_of or host.name
        return "master " + name if _MACHINE.match(name) and name in [m.name for m in masters] else ""
    from . import cli
    lan, site = cli.static_lan(host), cli.site_of(host)
    if lan is None or lan.version != 4 or not _SITE.match(site):
        return ""
    own = {n: ip for ip, n in r.dns_records()}
    try:
        spec = rolesmod.stack_spec(host, role, master_ip=r._master_ip)
        reached = set(modmod.master_ips(spec, r.ms.resolve(spec.modules, spec.node_type, spec.without)))
    except KiwiError:
        reached = set()
    pairs = [(m.name, own[m.hostname]) for m in masters if own.get(m.hostname) in reached and _MACHINE.match(m.name)]
    return " ".join(["gateway", site, str(lan.network)] + [x for pair in pairs for x in pair])


def _served_dir():
    """Where the control node serves the zone from (beside its agents' reports), when this runs there; else ""."""
    reports = os.environ.get(REPORTS) or ""
    return os.path.join(os.path.dirname(reports.rstrip("/")), "pieces") if reports else ""


def served(fleet, roles, ms, renderer=None):
    """The zone for a server that takes it over SSH (an apply), as bytes: the one the control node serves when this runs
    there (its agent then has the one it is offered), else made here."""
    folder = _served_dir()
    got = piecesmod.read_zone(folder) if folder else None
    return got or make(fleet, roles, ms, renderer).encode()


def fresh(fleet, roles, ms):
    """The zone made now, as bytes, for a switch that moved a part's name (cli.point_moving_name). On the control node it
    is served at once too (keep): the agents of the servers it is put on fetch no older one. Not while a restored network
    waits there to be published (Control.restored: nothing of it reaches the machines before)."""
    folder = _served_dir()
    if folder and os.path.isdir(folder) and not os.path.lexists(os.path.join(fleet.dir, "control", "restored.json")):
        if keep(fleet, roles, ms, folder):
            got = piecesmod.read_zone(folder)
            if got:
                return got
    return make(fleet, roles, ms).encode()


# The shell lines that put a zone (on their input) where a machine's agent keeps it, the one before beside it, as zone_take
# does: a server whose Pi-hole answers from the zone has it before its role runs. A RAM master has nothing after a boot,
# and its agent fetches only after the role (backlog 4, 18 Dec 2026)
PUT = ("umask 077; d=%s; mkdir -p \"$d\" || exit 1; t=$(mktemp \"$d/zone.ssh.XXXXXX\") || exit 1; "
       "cat > \"$t\" || { rm -f \"$t\"; exit 1; }; "
       "if [ -s \"$d/zone.tsv\" ] && [ \"$(sha256sum < \"$t\")\" = \"$(sha256sum < \"$d/zone.tsv\")\" ]; then rm -f \"$t\"; exit 0; fi; "
       "if [ -s \"$d/zone.tsv\" ]; then mv -f \"$d/zone.tsv\" \"$d/zone.prev.tsv\"; fi; "
       "chmod 0600 \"$t\" && mv -f \"$t\" \"$d/zone.tsv\"" % shlex.quote(ON_MACHINE))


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
