"""The network's names as one file, the zone (docs/design/names.md; engine step 3).

Made on the control node with the pieces (`kiwi-server pieces`), kept beside them (pieces.keep_names) and
offered to every machine with a stack (fetches) with a signed line `names SUM AT SIGNATURE`. Their agents keep it
(machineagent.SCRIPT's zone_take). Once a machine's agent holds a zone, its render moves it (backlog 4, 18 Dec 2026):
a server (a master, a site's gateway: takes) leaves the network's records out of its Pi-hole's names files, and
kiwi-stack writes its view of the zone there instead (view, `kiwi-stack names`); every machine asks the servers for the
network's names through systemd-resolved, its containers too, and its hosts file keeps only the control node's names
and its own (asks, kept).

Tab-separated, so that a machine without Python (CoreOS) reads it with awk -F'\\t':

    kiwi-zone  1     DOMAIN  MASTER...                   format, the network's domain, the masters in use
    A          NAME  -       -     FLAGS  ADDRESS...     the name's one address, then its place in each further master's range
    TXT        NAME  -       -     FLAGS  "TEXT"...      its text on each master; - where that master has none

A name has one address, the same wherever it is asked (docs/design/one-address.md): the first column. A further
master in use has a range for phones with the plain WireGuard app, which it translates; its column holds the name's
place there, and only that master answers it. The two fields after NAME held a machine's fixed LAN address and its site,
which no name server answers any more; they stay `-`. A machine that waits at boot has a name of its own, NAME-boot
(bootrelay.boot_address). FLAGS, joined by commas: `mesh-only` (its service answers at the mesh address only), `moving`
(a part kept ready on another machine), `extra` (dns.extra_records, the same on every master). `-`: none. Sorted: the
same network makes the same text. No secret is in it.
"""
import ipaddress
import json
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
REPORTS = "KIWI_AGENT_REPORTS"                      # the control node's reports of its agents (Control._env)
HELD = "zones-held.json"                             # beside them: who held a zone at its last report before this control node started
ON_MACHINE = "/var/lib/kiwi-server/engine/names"    # where a machine's agent keeps the zone (machineagent.SCRIPT's zone_take)


def takes(host, roles):
    """Does this machine answer for names: a master, or a site's gateway (the `gateway` and `dns` parts)?
    Its parts resolved (Renderer.prepare)."""
    role = roles.get(host.role)
    mods = host.modules or []
    return role is not None and "dns" in mods and (role.node_type == "master" or "gateway" in mods)


def fetches(host, roles):
    """Does this machine's agent fetch the zone: every machine with a stack. A server answers from it (takes, view); for
    every machine, holding one is the sign that its render may move it (asks). Before backlog 4's PR 6 (18 Dec 2026)
    only the servers fetched it."""
    role = roles.get(host.role)
    return role is not None and bool(role.stack)


def holds(name, reports=None):
    """Does this machine's agent hold a zone? Its last report to the control node says one (`kiwi-engine names SUM`; the
    control node's reports, KIWI_AGENT_REPORTS). Any zone it took: it takes a newer one at its next report, and asking for
    the newest would move a server back to the records at every change of a name. False without the reports (see
    _has_zone for a controller). A machine that has not reported since the control node started: what it said before
    (HELD). The reports are in memory, and an update of the network starts right after the control node's
    own: it rendered every container without its name servers and the next one with them, and each restarted Nextcloud
    (kiwi2, 22 Dec 2026)."""
    reports = (os.environ.get(REPORTS) or "") if reports is None else reports
    if not reports or not _MACHINE.match(name or ""):
        return False
    try:
        body = util.read_text(os.path.join(reports, name + ".txt"))
    except OSError:
        return name in held(reports)
    return bool(piecesmod.said(body)["names"])


def held(folder):
    """The machines HELD names in `folder` (the reports', or the control node's own on its disk): names only."""
    try:
        got = json.loads(util.read_text(os.path.join(folder, HELD)))
    except (OSError, ValueError):
        return []
    return [str(n) for n in got] if isinstance(got, list) else []


def _has_zone(r, host):
    """For a name server on a joined controller, use the control node's last word at sync.
    A local report, even one without a zone, always takes precedence."""
    from . import fleetstate
    if os.environ.get(REPORTS):
        return holds(host.name)
    if not takes(host, r.roles) or not fleetstate.kept_elsewhere(r.fleet.dir):
        return False
    names = fleetstate.read(r.fleet.dir).get("zones_held")
    return isinstance(names, list) and host.name in names


def view(r, host, role):
    """How this machine's Pi-hole answers the network's names from the zone its agent holds (kiwi-stack's
    KS_STACK_NAMES_VIEW; docs/design/names.md, "The move"): "master NAME" on a master (a standby: the master it stands
    by for), "one" on a site's gateway. Both answer every name at its one address; a master that is not the first also
    at its place in its own range, to who asks it there. "": it answers from the records in its render, as before: a
    machine that answers for no names, one whose Pi-hole has no records (dns.fleet_records off), one whose agent holds
    no zone. `r`: a cli.Renderer; the host prepared."""
    if not role.stack or not takes(host, r.roles) or not (host.module_settings.get("dns") or {}).get("fleet_records", True):
        return ""
    if not _has_zone(r, host):
        return ""
    if role.node_type == "master":
        name = host.standby_of or host.name
        return "master " + name if _MACHINE.match(name) and name in [m.name for m in r.fleet.masters()] else ""
    return "one"


_DOMAIN = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*$")


def _address(text):
    """An IP address as text, or "" for anything else."""
    try:
        return str(ipaddress.ip_address(str(text or "").strip()))
    except ValueError:
        return ""


def gateway_of(r, host):
    """The address at which `host` reaches its site's gateway (a machine with the `gateway` and `dns` parts) on its LAN:
    the pair's moving address when the gateways have one (docs/design/basics-twice.md), else the first one's fixed LAN
    address, by name. "" for a machine without a fixed LAN address (it does not know its LAN: as today it takes the
    mesh addresses), for one whose LAN holds no gateway of its site, and for a gateway itself (its own Pi-hole)."""
    from . import cli
    own = cli.static_lan(host)
    if own is None or takes(host, r.roles):
        return ""
    r.scan()                # (every machine prepared: its parts resolved)
    here, found = cli.site_of(host), []
    for h in sorted(r.fleet.hosts.values(), key=lambda x: x.name):
        if h.standby_of or h.name == host.name or h.role not in r.roles or h.name in r.skipped:
            continue
        if r.roles[h.role].node_type == "master" or not takes(h, r.roles) or cli.site_of(h) != here:
            continue
        lan = cli.static_lan(h)
        vip = _address(str(((h.role_settings_raw or {}).get("vip") or {}).get("address") or "").split("/")[0]) \
            if "vip" in (h.modules or []) else ""
        for addr in (vip, str(lan.ip) if lan is not None else ""):
            if addr and ipaddress.ip_address(addr) in own.network:
                found.append((0 if addr == vip else 1, len(found), addr))     # (a moving address first, then by name)
                break
    return min(found)[2] if found else ""


def asks(r, host, role, spec=None):
    """KS_STACK_NAMES_ASK for a machine whose agent holds a zone (docs/design/names.md, "What a machine and a part ask"):
    "DOMAIN PIHOLE GATEWAY [MASTER]...", "-" where it has none: the DNS servers it asks for the network's names, in
    this order: its own Pi-hole, its site's gateway (gateway_of), the masters it reaches (a master asks its own Pi-hole
    only). kiwi-stack sets systemd-resolved up with them before its hosts file keeps only the names `kept` says, and its
    containers ask them too. "" for every other machine, which stays as it was: one without a stack, one whose agent
    holds no zone, one with nobody to ask. `spec`: its StackSpec, when the render has one."""
    return servers(r, host, role, spec) if _has_zone(r, host) else ""


def servers(r, host, role, spec=None):
    """The line `asks` gives, also for a machine whose agent holds no zone yet."""
    if not role.stack:
        return ""
    domain = str(getattr(host, "domain", "") or "")
    if not _DOMAIN.match(domain) or len(domain) > 253:
        return ""
    try:
        spec = spec or rolesmod.stack_spec(host, role, master_ip=r._master_ip)
        ordered = r.ms.resolve(spec.modules, spec.node_type, spec.without)
        ips = modmod.Renderer(r.ms).container_ips(spec, ordered)
        pihole = _address(modmod.Renderer._netns_ip(spec, ips, "dns")) if "dns" in ordered else ""
        # (a machine off the VPN, vpn: false, reaches no master's address)
        masters = [] if role.node_type == "master" or not ({"vpn-client", "mesh"} & set(ordered)) else \
            [m for m in (_address(x) for x in modmod.master_ips(spec, ordered)) if m and m != spec.vpn_ip]
    except KiwiError:
        return ""
    gateway = "" if role.node_type == "master" else gateway_of(r, host)
    if not (pihole or gateway or masters):
        return ""
    return " ".join([domain, pihole or NONE, gateway or NONE] + list(dict.fromkeys(masters)))


def asked(line):
    """(domain, its own Pi-hole, the gateway, [the masters]) of a KS_STACK_NAMES_ASK line (asks); "" where none."""
    words = (line or "").split()
    if len(words) < 3:
        return "", "", "", []
    return words[0], "" if words[1] == NONE else words[1], "" if words[2] == NONE else words[2], words[3:]


def site_dns(path, servers):
    """Before a job on the control node: if the site's gateway is silent, put the first master that answers first.
    Its own resolver waits five seconds per name, longer than remote._lookup gives it. SSH asks again itself, so
    change the order in this container's resolver file. Keep the runtime's lines, also across a restart."""
    from . import names
    name, gateway, *masters = servers
    if not _DOMAIN.fullmatch(name) or not all(_address(s) for s in [gateway] + masters):
        return False
    first = ""
    if names.asked(gateway, name, timeout=0.5) is None:       # no such name is an answer too
        first = next((m for m in masters if names.asked(m, name, timeout=0.5) is not None), "")
    was = util.read_text(path)
    mark = "# kiwi-server DNS: "
    text = "".join(line.removeprefix(mark) for line in was.splitlines(True) if not line.endswith(" # kiwi-server DNS\n"))
    if first:
        # glibc takes only three servers. Listing the same master twice would push the other one out.
        text = "nameserver %s # kiwi-server DNS\n" % first + "".join(
            (mark if line.split()[:2] == ["nameserver", first] else "") + line for line in text.splitlines(True))
    if text != was:
        with open(path, "r+") as f:         # mounted into the container: write in place, as for its hosts file
            f.write(text)
            f.truncate()
    return bool(first)


def kept(r, host, records, own_ip):
    """The names a moved machine's hosts file keeps (docs/design/names.md, "What stays written into the machine"): its own
    (at its own VPN address), and the control node's (at its address, and the name its agent reports to): the agent's
    way to its pieces and to the zone must not depend on the zone. `records`: [(address, name)] as its render has them."""
    from . import machineagent
    import urllib.parse
    at = {own_ip} if own_ip else set()
    c = machineagent.control_host(r.fleet)
    if c is not None:
        at |= {ip for ip, n in records if n == c.hostname}
    names = {n for ip, n in records if ip in at}
    if c is not None:
        name = urllib.parse.urlsplit(machineagent.url(r.fleet, r.ms) or "").hostname
        if name:
            names.add(name)
    return names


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
    from . import bootrelay
    r = _renderer(fleet, roles, ms, renderer)
    records = list(r.dns_records())      # the network's own names only: no public one (Renderer._scan)
    # a machine that waits at boot: its boot system's name and address (NAME-boot), which a master passes to its tunnel
    taken = {n for _ip, n in records}
    records += [(ip, n) for ip, n in bootrelay.boot_records(fleet) if n not in taken]
    masters = fleet.masters()
    views = [cli.records_for_master(fleet, m, records) for m in masters] or [records]
    domain = (masters[0].domain if masters else "") or str(fleet.defaults.get("domain") or "")
    mesh_only, moving = set(r._mesh_only), set(r.moving_names())
    lines = set()
    for i, (ip, name) in enumerate(records):
        flags = [f for f, on in (("mesh-only", name in mesh_only), ("moving", name in moving)) if on]
        lines.add(_line("A", name, NONE, NONE, flags, [v[i][0] for v in views]))

    def under(name):
        return bool(domain) and (name == domain or name.endswith("." + domain))
    # dns.extra_records of every Pi-hole: names under the network's domain (one outside it is that Pi-hole's own)
    own = set()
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
                own.add(name.lower())
                lines.add(_line("A", name, NONE, NONE, ["extra"], [addr] * len(views)))
    for name, addr in r.outside_records().items():
        if name not in own:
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
    """The machines that fetch the zone (fetches), by name, sorted. A machine whose settings do not resolve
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
        if fetches(h, roles):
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


def without_copy(hosts):
    """A hosts file without what for_hosts added to it (a container whose machine asks the network's DNS servers)."""
    lines = hosts.splitlines()
    if HOSTS_MARK not in lines:
        return hosts
    return "".join(ln + "\n" for ln in lines[:lines.index(HOSTS_MARK)])


def for_hosts(zone, hosts, own=()):
    """A hosts file with the zone's names in it. podman and Docker copy the host's file when a container starts, so the
    control node did not know a machine added later (16 Dec 2026: the Accounts page could not reach its server until the
    next restart). A name that has its address of the zone there keeps it, and so does one at `own` addresses (the
    container's own web server). A missing one gets the VPN address, an outdated one too."""
    rows = [ln.split("\t") for ln in zone.splitlines()]
    want = {r[1]: r[5:6] for r in rows if len(r) > 5 and r[0] == "A" and r[5] != NONE}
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
    new = ["%s\t%s" % (addrs[0], n) for n, addrs in sorted(want.items()) if n not in known]
    return "\n".join([ln for ln in kept if ln is not None] + ([HOSTS_MARK] + new if new else [])) + "\n"
