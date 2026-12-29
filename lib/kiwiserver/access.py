"""Who may reach what (kiwi-server access).

There are two kinds of "who". A group is a range of VPN client addresses on the master
(`vpn-server.groups` in the fleet file); a device belongs to the group whose range its
address is in, unless `vpn-server.member_of` names its groups: {lea-phone: [family, staff]}. It keeps
its one address then. What its groups give is added up, and what one of them blocks (`block`, in the
same words, and internet, peers, admin) stays blocked. In no group ([]) it reaches nothing. A linked network is a partner in federation.yaml. Both are given the same
things, in the same words:

    all             everything on the VPN (a group only)
    nodes           every node
    apps            the web pages of every node and nothing else of them (a group only)
    papaya          one machine, all of it
    cloud.papaya    one service of a machine: its web address
    papaya:22       one port of a machine

The master's firewall lets through what is given and drops the rest (kiwi-modules,
vpn-server). All services of a machine share one address and port, so a machine that a group
reaches for some services only refuses that group its other names in its own web server:
`node_rules` makes that list for the reverse proxy. For a linked network the same is done
in federation.py.

A third kind is a group of the local network (`lan.groups` in the fleet file's defaults,
docs/design/lans.md): a subnet on site, a guest Wi-Fi or a VLAN, given things in the same
words. What is not in such a group reaches everything at home, as before. Each node keeps it
itself: its nginx refuses the names (as for a VPN group) and its nftables table kiwi_lan the
ports (`lan_ports`), since the local network reaches a node across the switch, not through
the master.

Some pages are not apps but the network's controls: the control page, Portainer, Pi-hole,
the backup server, the cache (`admin: true` in their module). They are
the admin pages. A group opens them only with its `admin` switch on, or when one is named
for it; a linked network only when one is named. "Everything" without the switch is
everything but those.
"""
import ipaddress
import re

from .util import KiwiError

FLAGS = ("peers", "internet", "admin")
NONE = "none"           # the word for no group, where a device's groups are named
# the group of the phones' one-time places on the VPN (docs/design/phone-vpn.md, One QR code): it reaches the
# control page and nothing else; made when the first phone code needs it, never a new device's choice
JOIN_GROUP = "kiwi-join"
FLAG_DEFAULT = {"peers": True, "internet": True, "admin": False}
DEVICE = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")
NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,30}$")
# what a rule's words mean (canon, words): a group with such a name could not be told from it
RESERVED = ("all", "nodes", "nothing", "apps", NONE) + FLAGS
WORD = re.compile(r"^[a-z0-9][a-z0-9.-]{0,120}(:[0-9]{1,5})?$")


def machines(fleet, roles, records, admin=None, words=None):
    """The machines a rule can name, with their services: [{name, hostname, ip, master, services,
    admin}]. `records` are the fleet's DNS records, (address, name); `admin`: {hostname: the
    full names of its admin pages}. `admin` in the result: the services that are admin pages. A page
    that is not named after its machine (`words`, names.words: paste.home) is listed as the others are."""
    words = words or {}
    out = []
    for h in fleet.hosts.values():
        if h.role not in roles or not roles[h.role].stack:
            continue
        ip = next((a for a, n in records if n == h.hostname), None)
        if not ip:
            continue            # not on the VPN yet: nothing to reach
        tail = "." + h.hostname
        short = lambda n: n[:-len(tail)] if n.endswith(tail) else words.get(n)      # noqa: E731
        out.append({"name": h.name, "hostname": h.hostname, "ip": ip, "master": roles[h.role].node_type == "master",
                    "services": sorted({short(n) for a, n in records if a == ip} - {None}),
                    "admin": sorted({short(n) for n in (admin or {}).get(h.hostname, [])} - {None})})
        custom = {n: words[n] for a, n in records if a == ip and n in words and not n.endswith(tail)}
        if custom:
            out[-1]["words"] = custom
    return out


def name_problem(name):
    """Why a new group cannot have this name, in a sentence, or ""."""
    if name in RESERVED:
        return "%s is not a name for a group: access rules use the words %s for what a group may reach" % (name, ", ".join(RESERVED))
    if not isinstance(name, str) or not NAME.fullmatch(name):
        return "a new group needs a name of its own with 1 to 31 lowercase letters, digits or hyphens, starting with a letter or digit"
    return ""


def _address(text):
    try:
        return ipaddress.ip_network(text, strict=False).version == 4
    except ValueError:
        return False


def canon(entry, found, domain, group=True, partners=()):
    """One thing a rule gives, in its short form; KiwiError says what it could be instead. A
    group may also be given a linked network by its name (`partners`): what that one opens."""
    e = str(entry).strip().lower()
    if group and e in partners:
        return e
    if e in ("all", "nodes", "apps"):
        if e in ("all", "apps") and not group:
            raise KiwiError("a linked network is given machines and services, not %s: name them" % e)
        return e
    if group and _address(e):
        return e
    if not WORD.match(e):
        raise KiwiError("%r is not a machine, a service like cloud.papaya or a port like papaya:22" % entry)
    host, _, port = e.partition(":")
    if host.endswith("." + domain):
        host = host[:-len(domain) - 1]
    by_name = {m["name"]: m for m in found}
    by_name.update({m["hostname"][:-len(domain) - 1]: m for m in found if m["hostname"].endswith("." + domain)})
    if host in by_name:
        if port and not 0 < int(port) < 65536:
            raise KiwiError("%s: a port is 1 to 65535" % entry)
        return by_name[host]["name"] + (":" + port if port else "")
    service, _, machine = host.partition(".")
    m = by_name.get(machine)
    if m and not port:
        if m["master"]:
            raise KiwiError("%s: the master's own services are admin services; a group gets them with admin" % entry)
        if service in m["services"]:
            return "%s.%s" % (service, m["name"])
        raise KiwiError("%s has no service called %s (it has: %s)" % (m["name"], service, ", ".join(m["services"]) or "none"))
    have = ", ".join(x["name"] for x in found if not x["master"]) or "none on the VPN yet"
    raise KiwiError("no machine called %s (there is: %s)" % (machine or host, have))


def canon_block(entry, found, domain, partners=()):
    """One thing a group blocks: the words of `canon`, and the switches (internet, peers, admin)."""
    e = str(entry).strip().lower()
    return e if e in FLAGS else canon(e, found, domain, True, partners)


def shape(reach, found):
    """A reach list as a page shows it: {all, machines: {name: {whole, services, ports}}, other}."""
    out = {"all": "all" in reach, "apps": "apps" in reach,
           "machines": {m["name"]: {"whole": False, "services": [], "ports": []} for m in found if not m["master"]}, "other": []}
    for e in reach:
        host, _, port = e.partition(":")
        service, _, machine = host.partition(".")
        if e in ("all", "apps"):
            continue
        if e == "nodes":            # every node, also one added later: ticked, and the word kept where nothing ticks
            for m in out["machines"].values():
                m["whole"] = True
            out["other"].append("nodes")
        elif host in out["machines"]:
            (out["machines"][host]["ports"].append(port) if port else out["machines"][host].__setitem__("whole", True))
        elif machine in out["machines"] and not port and not _address(e):
            out["machines"][machine]["services"].append(service)
        else:
            out["other"].append(e)
    return out


def from_ticks(reach, nodes):
    """A reach list as the page's or the app's ticks give it back: "nodes" (every node, also ones added
    later) stays the word while every node is ticked; with one unticked, the ticked ones by name."""
    if "nodes" not in reach:
        return reach
    if all(n in reach for n in nodes):
        return [e for e in reach if e not in nodes]
    return [e for e in reach if e != "nodes"]


def words(reach):
    """A reach list in a sentence."""
    if "all" in reach:
        return "everything"
    if not reach:
        return "nothing"
    return ", ".join({"nodes": "every node", "apps": "every app"}.get(e, e) for e in reach)


def group_words(row):
    """What a VPN group may reach, in a line beside its name where a device is added: the Access rules
    page's words (`words`), with "admin pages" when its admin switch is on and "not the other devices"
    when its peers switch is off; a group that reaches nothing of the network says where its Internet
    goes. `row`: a "group" row of `view` (reach, admin, peers, internet)."""
    reach = list(row.get("reach") or [])
    blocks = "; blocked: " + row["blocks"] if row.get("blocks") else ""
    if not reach:
        return "nothing of the network" + (", only the Internet through the VPN" if row.get("internet", True) else "") + blocks
    out = [words(reach)]
    if row.get("admin"):
        out.append("admin pages")   # tests/drills/app-walk.py looks for these words
    if not row.get("peers", True):
        out.append("not the other devices")
    return ", ".join(out) + blocks


def block_words(block):
    """What a group blocks, in a few words; "" for nothing."""
    said = {"all": "everything on the VPN", "nodes": "every node", "apps": "every app", "internet": "the Internet", "peers": "other devices",
            "admin": "admin services"}
    return ", ".join(said.get(e, e) for e in block or [])


def _loose(reach, found, domain, group, partners=()):
    """What the file says, in short form where it can be read; the rest as written."""
    out = []
    for e in reach or []:
        try:
            e = canon_block(e, found, domain, partners) if group else canon(e, found, domain, False)
        except KiwiError:
            e = str(e)
        if e not in out:
            out.append(e)
    return out


def _network(text):
    try:
        return ipaddress.ip_network(str(text), strict=False)
    except ValueError:
        return None


def closed_range(groups, mesh, others=()):
    """The /24 of the VPN subnet where a new device without a group gets its address: the one below the boot names' range, or
    the next one below it that no group and none of `others` (the plain range, the isolated subnet) uses. "" in a VPN subnet
    that has no such place (/20 and smaller). Every master refuses it everything from its first apply (vpn-server.no_group_subnet)."""
    from . import bootrelay
    net = _network(mesh)
    if net is None or net.version != 4 or net.prefixlen >= bootrelay.BOOT_BITS:
        return ""
    used = [n for n in [_network((g or {}).get("subnet")) for g in (groups or {}).values()] + [_network(x) for x in others if x]
            if n is not None and n.version == 4]
    at = int(list(net.subnets(new_prefix=bootrelay.BOOT_BITS))[-1].network_address) - 256
    while at > int(net.network_address):        # (the first /24 is the masters' and machines')
        sub = ipaddress.ip_network((at, 24))
        if not any(sub.overlaps(u) for u in used):
            return str(sub)
        at -= 256
    return ""


def closed_of(vs, mesh):
    """closed_range from a master's vpn-server settings."""
    return closed_range(vs.get("groups"), mesh, [vs.get("wg_subnet") or "10.8.0.0/24", vs.get("isolated_subnet")])


def its_groups(groups, member_of, name, address, closed=""):
    """The VPN groups of a device: (their names, the first one first; what a device in none reaches: "" with a group, "nothing" or,
    for one from before, "everything"). `member_of` counts first, then the range its address is in."""
    ip = ipaddress.IPv4Address(checked_address(name, address))
    named = (member_of or {}).get(name)
    if isinstance(named, list):
        return [str(g) for g in named], "" if named else "nothing"
    for g, v in (groups or {}).items():
        net = _network(v if isinstance(v, str) else (v or {}).get("subnet"))
        if net is not None and ip in net:
            return [g], ""
    net = _network(closed) if closed else None
    return [], "nothing" if net is not None and ip in net else "everything"


def exit_group(groups, names, partners=None):
    """The first of a device's groups that names an exit, "" for none: a master (vpn-server.groups.NAME.exit), or a linked network
    that is the exit of some groups (`partners`, federation.yaml). That one's counts."""
    linked = {str(g) for p in (partners or {}).values() if isinstance((p or {}).get("exit"), list) for g in p["exit"]}
    return next((n for n in names if n in linked or ((groups or {}).get(n) or {}).get("exit")), "")


def blocks_admin(g, control=None):
    """Does this group veto another group's way to the control page?"""
    block = _blocks(g)
    return bool(block & {"admin", "all", "apps", "nodes"}) or bool(control and
        (_blocks_web(block, *control) or block & {"control." + n for n in control[:2]}))


def opens_admin(groups, names, control=None):
    """An admin group must itself reach the control node. No other group may block it."""
    have = [(groups or {}).get(n) or {} for n in names]
    if any(blocks_admin(g, control) for g in have):
        return False
    return any(g.get("admin") and g.get("reach", ["all"]) and
               (not control or _may_open([g], "control", True, *control)) for g in have)


class DeviceError(KiwiError):
    """An unreadable device must stop the render even when scanning a different machine."""


def check_device(name, temporary=False):
    if not isinstance(name, str) or not DEVICE.fullmatch(name) or (not temporary and name.endswith("-join")):
        raise DeviceError("%r is not a device name." % name)


def checked_address(name, address):
    try:
        return str(ipaddress.IPv4Address(str(address)))
    except ValueError:
        raise DeviceError("The VPN address of %s could not be read." % name) from None


def member_problems(member_of, groups):
    """What is wrong with vpn-server.member_of, in sentences. `groups`: None where the file names none (the module's own then)."""
    if member_of in (None, {}):
        return []
    if not isinstance(member_of, dict):
        return ["vpn-server.member_of: a device and its groups, like {lea-phone: [family, staff]}"]
    bad = []
    for name, names in member_of.items():
        try:
            check_device(name)
        except DeviceError as e:
            bad.append(str(e))
            continue
        if not isinstance(names, list) or not all(isinstance(g, str) for g in names):
            bad.append("vpn-server.member_of.%s: a list of VPN groups, like [family, staff]; [] is none" % name)
            continue
        gone = [g for g in names if groups is not None and g not in groups]
        if gone:
            bad.append("vpn-server.member_of.%s: there is no VPN group %s (there is: %s)" % (name, ", ".join(gone), ", ".join(groups) or "none"))
        if len(set(names)) != len(names):
            bad.append("vpn-server.member_of.%s: a group is named twice" % name)
        if JOIN_GROUP in names:
            bad.append("vpn-server.member_of.%s: %s is for one-time VPN keys, no device's group" % (name, JOIN_GROUP))
    return bad


def view(groups, partners, found, domain, device_addresses=None, member_of=None):
    """Everyone a rule can be about: [{kind: group|network, name, range, reach, open, devices, …}]."""
    rows = []
    its = {n: its_groups(groups, member_of, n, a)[0] for n, a in (device_addresses or {}).items()}
    for name, g in (groups or {}).items():
        g = g or {}
        reach = _loose(g.get("reach", ["all"]), found, domain, True)
        row = {"kind": "group", "name": name, "range": g.get("subnet") or "", "reach": reach, "open": shape(reach, found),
               "says": words(reach), "devices": []}
        for k in FLAGS:
            row[k] = bool(g.get(k, FLAG_DEFAULT[k]))
        row["exit"] = str(g.get("exit") or "")      # the master its Internet goes through; "": the network's first
        row["block"] = _loose(g.get("block"), found, domain, True, partners)
        row["blocks"] = block_words(row["block"])
        row["devices"] = sorted(n for n, names in its.items() if name in names)
        rows.append(row)
    for name, p in (partners or {}).items():
        reach = _loose(p.get("share"), found, domain, False)
        rows.append({"kind": "network", "name": name, "range": str((p.get("seen_as") or {}).get("mesh") or p.get("mesh") or ""), "reach": reach,
                     "open": shape(reach, found), "says": words(reach), "devices": [], "from": list(p.get("from") or [])})
    return rows


def loose_devices(rules):
    """The devices in no group that reach everything, from before a new one had to be in a group (`access --porcelain`)."""
    return sorted(n for n, d in ((rules or {}).get("devices") or {}).items() if d.get("reaches") == "everything")


class Wrong(KiwiError):
    """What is wrong in a request, by its field ({"kids.admin": why}): the API answers 400 with `wrong`."""

    def __init__(self, wrong):
        super().__init__(next(iter(wrong.values())))
        self.wrong = dict(wrong)


def api_changes(rules, who, new="", new_lan=""):
    """POST /api/access's `who` ({name: {reach, peers, internet, admin, exit, subnet}}) as change_argv takes it, against
    the rules as they are (`access --porcelain`): what a name leaves out stays as it is; the group `new` makes has what is
    named for it only, as `access --new` takes it. KiwiError for a name that is none, or for what is no rule; Wrong
    ({"NAME.KEY": why}) for a switch that is not true or false, and for a subnet a group cannot have: only a LAN group
    has one (a new one by `new_lan`), a VPN group gets the next free range of the VPN (review of #750)."""
    now = {x["name"]: x for x in rules["who"]}
    changes, wrong = {}, {}
    for name, c in (who or {}).items():
        if name not in now and not (new and name == new):
            raise KiwiError("no group or linked network called %s" % name)
        if not isinstance(c, dict) or not isinstance(c.get("reach", []), list):
            raise KiwiError("%s: {reach: [...], peers, internet, admin}" % name)
        for k in FLAGS:
            if k in c and not isinstance(c[k], bool):
                wrong["%s.%s" % (name, k)] = "%s: true or false" % k
        if c.get("subnet"):
            if name not in now and str(c["subnet"]) != str(new_lan or ""):
                wrong["%s.subnet" % name] = ("a new LAN group's subnet on site is new_lan" if new_lan else
                                             "only a LAN group has a subnet on site (new_lan); a VPN group gets the next "
                                             "free range of the VPN")
            elif name in now and now[name]["kind"] != "lan":
                wrong["%s.subnet" % name] = "only a LAN group has a subnet on site to change"
        if name not in now:             # the new group: what was named for it, nothing else
            changes[name] = dict({"reach": [str(e) for e in c.get("reach") or []]},
                                 **{k: c[k] is True for k in FLAGS if k in c})
        else:
            changes[name] = dict({"reach": [str(e) for e in c["reach"]] if "reach" in c else now[name]["reach"]},
                                 **{k: (c[k] is True) if k in c else bool(now[name].get(k)) for k in FLAGS})
        if "block" in c:
            if not isinstance(c["block"], list) or not all(isinstance(e, str) for e in c["block"]):
                wrong["%s.block" % name] = "block: a list of what the group refuses"
            elif (name in now and now[name]["kind"] != "group") or (name == new and new_lan):
                wrong["%s.block" % name] = "only a VPN group blocks something"
            else:
                changes[name]["block"] = list(c["block"])
        if c.get("exit"):
            changes[name]["exit"] = str(c["exit"])
        if c.get("subnet") and name in now:
            changes[name]["subnet"] = str(c["subnet"])
    if wrong:
        raise Wrong(wrong)
    return changes


def change_argv(rules, changes, new="", new_lan="", new_as="nothing"):
    """What `kiwi-server access` is told for changes of the Access rules ({who: {reach, peers, internet, admin, exit}},
    kiwiserver.ui.access_changes) against the rules as they are (`access --porcelain`), and a new group (its name, a
    subnet for a LAN group, its initial access: nothing, apps, all): [(name, argv)], only what differs. KiwiError for
    a name that is none. The control node and Kiwi Server run the same commands.

    What it reaches changes by what was added (--add) and taken away (--remove), not the whole list again: an entry
    it keeps that names a machine no longer on the VPN would be refused when named again. The whole list where
    that cannot be said so: everything, nothing, or such an entry taken away.

    The new group's own rules in `changes` (`access NETWORK NAME --new …` on a computer): it is made with them, as that
    command makes it (what it reaches, the switches named; `new_as` does not count then). A LAN group's `subnet` in
    `changes`: its subnet on site, changed (`--lan`)."""
    now = {x["name"]: x for x in rules["who"]}
    in_use = list(rules.get("masters") or [rules.get("master")])
    partners = [x["name"] for x in rules["who"] if x["kind"] == "network"]

    def nameable(e, group):
        try:
            canon(e, rules.get("machines") or [], "", group, partners)
            return True
        except (KiwiError, ValueError):
            return False

    def reach_of(name, c):
        reach = [str(e) for e in c.get("reach") or []]
        for e in reach:
            if not (WORD.match(e) or _address(e)) or e.startswith("-"):
                raise KiwiError("%r is not a machine, a service like cloud.papaya or a port like papaya:22" % e)
        return reach

    def block_of(c):
        block = [str(e) for e in c.get("block") or []]
        for e in block:
            if e.lower() == "nothing" or not (WORD.match(e) or _address(e)) or e.startswith("-"):
                raise KiwiError("%r is nothing a group can block: a machine, a service like cloud.papaya, a port like papaya:22, internet, "
                                "peers or admin" % e)
        return ["--block"] + (block or ["nothing"])

    def subnet_of(text):
        if not _address(str(text)) or str(text).startswith("-"):
            raise KiwiError("%r is not a subnet on site, like 192.168.20.0/24" % text)
        return str(text)
    todo = []
    if new not in ("", None):
        problem = name_problem(new)
        if problem:
            raise KiwiError(problem)
        if new in now:
            raise KiwiError("a new group needs a name of its own")
        lan = ["--lan", subnet_of(new_lan)] if new_lan else []      # a group of the local network (docs/design/lans.md)
        if new in changes:      # its own rules, as `access --new` takes them: what it reaches, the switches named
            c = changes[new]
            flags = [w for k in FLAGS if k in c for w in ("--%s" % k, "yes" if c[k] else "no")]
            way = str(c.get("exit") or "")
            if way and way not in in_use:
                raise KiwiError("%s: %s is not a master in use (there is: %s)" % (new, way, ", ".join(in_use)))
            todo.append((new, [new, "--new"] + lan + reach_of(new, c) + flags + (["--exit", way] if way else [])
                         + (block_of(c) if c.get("block") else [])))
        # else what a new group starts with: nothing, every app, or everything with the admin pages
        elif new_lan:
            todo.append((new, [new, "--new"] + lan + {"apps": ["apps"], "all": ["all", "--admin", "yes"]}.get(new_as, [])))
        else:
            todo.append((new, [new, "--new"] + {"apps": ["apps", "--peers", "yes"],
                                                 "all": ["all", "--peers", "yes", "--admin", "yes"]}.get(new_as, [])))
    for name, c in changes.items():
        if new and name == new:
            continue            # (made above, with its rules)
        x = now.get(name)
        if x is None:
            raise KiwiError("no group or linked network called %s" % name)
        reach = reach_of(name, c)
        argvs = []
        if sorted(reach) != sorted(x["reach"]):
            more = [e for e in reach if e not in x["reach"]]
            less = [e for e in x["reach"] if e not in reach]
            if not reach or "all" in reach + list(x["reach"]) or not all(nameable(e, x["kind"] != "network") for e in less):
                argvs = [[name] + (reach or ["nothing"])]
            else:
                # what comes first: a name that is none is refused before anything is taken away
                argvs = ([[name, "--add"] + more] if more else []) + ([[name, "--remove"] + less] if less else [])
        last = argvs.pop() if argvs else []
        if x["kind"] in ("group", "lan"):
            keys = FLAGS if x["kind"] == "group" else ("admin",)       # the site's router decides the rest
            flags = [("--%s" % k, "yes" if c.get(k) else "no") for k in keys if bool(c.get(k)) != bool(x[k])]
            if flags:
                last = (last or [name, "--add"]) + [w for f in flags for w in f]
        way = str(c.get("exit") or "")
        if x["kind"] == "group" and way and len(in_use) > 1 and way != (x.get("exit") or in_use[0]):
            if way not in in_use:
                raise KiwiError("%s: %s is not a master in use (there is: %s)" % (name, way, ", ".join(in_use)))
            last = (last or [name, "--add"]) + ["--exit", way]
        if c.get("subnet") and str(c["subnet"]) != str(x.get("range") or ""):
            if x["kind"] != "lan":
                raise KiwiError("%s: only a LAN group has a subnet on site to change" % name)
            last = (last or [name, "--add"]) + ["--lan", subnet_of(c["subnet"])]
        if x["kind"] == "group" and "block" in c and sorted(map(str, c["block"])) != sorted(x.get("block") or []):
            last = (last or [name, "--add"]) + block_of(c)
        todo += [(name, argv) for argv in argvs + ([last] if last else [])]
    return todo


def lan_view(lan, found, domain):
    """The groups of the local network as rows like the VPN's groups (kind lan)."""
    rows = []
    for name, g in (lan or {}).items():
        g = g or {}
        reach = _loose(g.get("reach", ["all"]), found, domain, True)
        rows.append({"kind": "lan", "name": name, "range": str(g.get("subnet") or ""), "reach": reach,
                     "open": shape(reach, found), "says": words(reach), "devices": [],
                     "admin": bool(g.get("admin", FLAG_DEFAULT["admin"]))})
    return rows


def vlan_problems(vlans, address="", mesh="", lan=None):
    """What is wrong with a machine's network.vlans (docs/design/lans.md, step 2), in sentences:
    each {id: 1-4094, address: 192.168.20.5/24, name, interface}; a VLAN named as a group of the
    local network has its address in that group's subnet."""
    if not isinstance(vlans, list):
        return ["network.vlans: a list, like [{id: 20, address: 192.168.20.5/24, name: iot}]"]
    bad, ids, nets = [], set(), []
    try:
        home = ipaddress.ip_interface(str(address)).network if address else None
    except ValueError:
        home = None
    for v in vlans:
        if not isinstance(v, dict):
            bad.append("network.vlans: %r is not {id, address}" % (v,))
            continue
        vid = v.get("id")
        if not isinstance(vid, int) or isinstance(vid, bool) or not 1 <= vid <= 4094:
            bad.append("network.vlans: id %r is not a VLAN number (1 to 4094)" % (vid,))
            continue
        if vid in ids:
            bad.append("network.vlans: VLAN %d twice" % vid)
        ids.add(vid)
        try:
            ifc = ipaddress.ip_interface(str(v.get("address") or ""))
        except ValueError:
            bad.append("network.vlans: VLAN %d: address %r is not like 192.168.20.5/24" % (vid, v.get("address")))
            continue
        net = ifc.network
        if ifc.version != 4 or not net.is_private or net.prefixlen > 30 or ifc.ip in (net.network_address, net.broadcast_address):
            bad.append("network.vlans: VLAN %d: %s is not a private IPv4 address in a network like /24" % (vid, ifc))
            continue
        if home is not None and net.overlaps(home):
            bad.append("network.vlans: VLAN %d: %s is in the machine's own network %s" % (vid, net, home))
        if mesh:
            try:
                if net.overlaps(ipaddress.ip_network(str(mesh), strict=False)):
                    bad.append("network.vlans: VLAN %d: %s is in the VPN subnet %s" % (vid, net, mesh))
            except ValueError:
                pass
        for other, o in nets:
            if net.overlaps(o):
                bad.append("network.vlans: VLAN %d: %s overlaps VLAN %d's" % (vid, net, other))
        nets.append((vid, net))
        name = v.get("name")
        if name is not None and not NAME.match(str(name)):
            bad.append("network.vlans: VLAN %d: %r is not a name (lowercase letters, digits and hyphens)" % (vid, name))
        g = (lan or {}).get(str(name)) if name else None
        if isinstance(g, dict) and g.get("subnet"):
            try:
                if ifc.ip not in ipaddress.ip_network(str(g["subnet"]), strict=False):
                    bad.append("network.vlans: VLAN %d is called %s, but %s is not in that group's subnet %s"
                               % (vid, name, ifc.ip, g["subnet"]))
            except ValueError:
                pass
        card = v.get("interface")
        if card is not None and not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", str(card)):
            bad.append("network.vlans: VLAN %d: interface %r is not a network interface's name like eth0" % (vid, card))
        for k in set(v) - {"id", "address", "name", "interface"}:
            bad.append("network.vlans: VLAN %d: %s is not a setting of a VLAN (id, address, name, interface)" % (vid, k))
    return bad


def stack_vlans(network):
    """kiwi-stack's KS_STACK_VLANS of a machine's network block: "ID ADDRESS [CARD]" per VLAN, the
    card its own or the machine's network.interface; none: the card of the default route."""
    out = []
    for v in network.get("vlans") or []:
        card = str(v.get("interface") or network.get("interface") or "")
        out.append(("%s %s %s" % (v["id"], v["address"], card)).strip())
    return out


def lan_problems(lan, mesh="", vpn_groups=(), ranges=()):
    """What is wrong with the groups of the local network, in sentences. `ranges`: [(what, network)], every other range
    the network uses (config.Fleet.ranges_in_use), the VPN subnet `mesh` among them when not named there: a LAN group
    that overlaps one would take its addresses, said with the first it meets, the most particular ("10.112.4.0/25
    overlaps the VPN group family (10.112.4.0/24)"). A site's own LAN is none of them: a LAN group may be all of it."""
    uses = list(ranges)
    try:
        own = ipaddress.ip_network(str(mesh), strict=False) if mesh else None
    except ValueError:
        own = None
    if own is not None and all(o != own for _w, o in uses):
        uses.append(("the VPN subnet", own))
    bad, seen = [], []
    for name, g in (lan or {}).items():
        if name in RESERVED:
            bad.append("lan.groups.%s: %s" % (name, name_problem(name)))
            continue
        if not NAME.match(str(name)):
            bad.append("lan.groups: %r is not a name for a LAN group (lowercase letters, digits and hyphens)" % name)
            continue
        if name in (vpn_groups or ()):
            bad.append("lan.groups.%s: a VPN group has that name too: one of them needs another" % name)
        g = g if isinstance(g, dict) else {}
        try:
            net = ipaddress.ip_network(str(g.get("subnet") or ""), strict=False)
        except ValueError:
            bad.append("lan.groups.%s: subnet %r is not a network like 192.168.20.0/24" % (name, g.get("subnet")))
            continue
        if net.version != 4 or not net.is_private:
            bad.append("lan.groups.%s: %s is not a private IPv4 network" % (name, net))
            continue
        hit = next(((w, o) for w, o in uses if net.overlaps(o)), None)
        if hit:
            bad.append("lan.groups.%s: %s overlaps %s (%s)" % (name, net, hit[0], hit[1]))
        for other, o in seen:
            if net.overlaps(o):
                bad.append("lan.groups.%s: %s overlaps %s's" % (name, net, other))
        seen.append((name, net))
        for k in set(g) - {"subnet", "reach", "admin"}:
            bad.append("lan.groups.%s: %s is not a setting of a LAN group (subnet, reach, admin)" % (name, k))
    return bad


def lan_ports(lan, name, hostname):
    """kiwi-stack's lan_rules for one node: per group of the local network "SUBNET all|none|tcp:…".
    The whole node (all, nodes, it by name): all; its web pages (apps, one of its services): 80 and
    443, the names are its nginx's to refuse; a port of it: that port."""
    out = []
    for g in (lan or {}).values():
        g = g or {}
        if not g.get("subnet"):
            continue
        reach = [str(e).lower() for e in (g.get("reach", ["all"]) or [])]
        if "all" in reach or "nodes" in reach or name in reach or hostname in reach:
            out.append("%s all" % g["subnet"])
            continue
        ports = []
        if "apps" in reach or any(":" not in e and (e.endswith("." + name) or e.endswith("." + hostname)) for e in reach):
            ports += ["tcp:443", "tcp:80"]
        for e in reach:
            host, _, port = e.partition(":")
            if port and host in (name, hostname) and ("tcp:" + port) not in ports:
                ports.append("tcp:" + port)
        out.append("%s %s" % (g["subnet"], ",".join(ports) if ports else "none"))
    return out


def gateway_lan(lan, machines):
    """The gateway module's lan_groups: what each group of the local network may reach in the mesh
    through a gateway (the machines it reaches only there: masters, machines at another site,
    nodes by their mesh address). machines: [{name, hostname, ip, master}]."""
    out = []
    for g in (lan or {}).values():
        g = g or {}
        net = str(g.get("subnet") or "")
        if not net:
            continue
        reach = [str(e).lower() for e in (g.get("reach", ["all"]) or [])]
        if "all" in reach:
            out.append("%s all" % net)
            continue
        for m in machines:
            ip = m.get("ip")
            if not ip:
                continue
            mine = {m["name"], m["hostname"]}
            if not m.get("master") and ("nodes" in reach or mine & set(reach)):
                out.append("%s to %s any" % (net, ip))
                continue
            ports = []
            if not m.get("master") and ("apps" in reach or any(":" not in e and e.rsplit(".", 1)[-1] in mine for e in reach)
                                        or any(":" not in e and e.endswith("." + m["hostname"]) for e in reach)):
                ports += ["tcp:443", "tcp:80"]
            ports += ["tcp:" + e.partition(":")[2] for e in reach if ":" in e and e.partition(":")[0] in mine]
            if ports:
                out.append("%s to %s %s" % (net, ip, ",".join(dict.fromkeys(ports))))
        out.append("%s drop" % net)
    return out


def _less(ranges, devices, refused):
    """The refused ranges of a web server's `deny` lines, with the single devices worked in: out of a range that is refused goes a
    device (its address) whose own groups are not; one that is refused, in no refused range, comes to them."""
    if not devices:
        return sorted(ranges)
    nets = [_network(r) for r in ranges]
    for a in sorted(set(devices) - set(refused)):
        ip = _network(a)
        nets = [x for n in nets for x in (n.address_exclude(ip) if ip != n and ip.subnet_of(n) else [] if ip == n else [n])]
    out = list(nets)
    for a in sorted(refused):
        if not any(_network(a).subnet_of(n) for n in nets):
            out.append(_network(a))
    return [str(n) for n in sorted(out)]


def entries(groups):
    """`groups` as cli gives them to a node (kiwimodules.modules.vpn_devices): (the ranges {name: group}, the single devices
    {address: [their groups]}, each with what it blocks)."""
    ranges = {n: g or {} for n, g in (groups or {}).items() if "of" not in (g or {})}
    single = {str(g["subnet"]): [ranges[n] for n in g["of"] if n in ranges] for g in (groups or {}).values() if "of" in (g or {})}
    return ranges, single


def _blocks(g):
    return {str(e).lower() for e in g.get("block") or []}


def _blocks_web(block, name, hostname, ip):
    return bool(block & {"all", "nodes", "apps", name, hostname, name + ":443", hostname + ":443", name + ":80", hostname + ":80"}
                or (ip and any(_holds(e, ip) for e in block)))


def _node_open(g, name, hostname, ip=""):
    """What a group gives of one node, past its own blocks: (the whole web server, the services it names, does it open admin services
    here). A port or an address can lead to the web server too."""
    block, reach = _blocks(g), [str(e).lower() for e in (g.get("reach", ["all"]) or [])]
    if _blocks_web(block, name, hostname, ip):
        return False, set(), False
    mine = {e.rsplit(".", 1)[0] for e in reach if ":" not in e and e.endswith("." + name)}
    mine |= {e[:-len(hostname) - 1] for e in reach if ":" not in e and e.endswith("." + hostname)}
    whole = bool({"all", "nodes", "apps", name, hostname, name + ":443", hostname + ":443"} & set(reach)) \
        or bool(ip and any(_address(e) and _holds(e, ip) for e in reach))
    return whole, mine, bool(g.get("admin", FLAG_DEFAULT["admin"])) and "admin" not in block


def _holds(text, ip):
    net, address = _network(text), _network(ip)
    return net is not None and address is not None and net.version == address.version and address.subnet_of(net)


def _may_open(of, service, is_admin, name, hostname, ip=""):
    """May a device in the groups `of` open this service of a node (its word; None: no rule can name it)? One of them gives it, and none blocks
    it. An admin service counts by group: from one with admin that gives it, or one that names it."""
    said = {service + "." + name, service + "." + hostname} if service else set()
    if any(_blocks(g) & (said | ({"admin"} if is_admin else set())) or _blocks_web(_blocks(g), name, hostname, ip) for g in of):
        return False
    for g in of:
        whole, mine, admin = _node_open(g, name, hostname, ip)
        if service in mine or (whole and (admin or not is_admin)):
            return True
    return False


def node_rules(groups, name, hostname, admin=(), words=None, ip=""):
    """reverse-proxy's `access` for one node: which client ranges it refuses where. names:
    site -> the ranges refused there; others: the ranges refused at every site not listed.
    Two reasons to refuse. A group that reaches the node for some services only is refused
    the others. And an admin page (`admin`: their full names) is refused to every group
    that has not the admin switch, whatever else it reaches here, unless the page is named
    for it. `words`: {full name: word} of the pages of this node that are not named after it (names.words: a rule says
    paste.papaya, the page is paste.home). Empty when nothing is refused. A device in several groups is refused by its own address what
    they do not give together (_may_open; `ip`: this node's VPN address)."""
    ranges, single = entries(groups)
    tail = "." + hostname
    full = {w: n for n, w in (words or {}).items()}         # a service's word -> its page's name
    rules, blocked = _range_rules(ranges, name, hostname, admin, words, ip)
    if not single and not blocked:
        return rules
    everywhere = blocked.pop("", set())
    # the pages that need a line of their own: those with one already, the admin pages, and what a group names or blocks here
    said = {e[:-len(t)] for g in ranges.values() for e in list(_blocks(g)) + [str(e).lower() for e in g.get("reach", ["all"]) or []]
            for t in ("." + name, tail) if ":" not in e and e.endswith(t)}
    pages = set((rules.get("names") or {})) | set(admin) | {full.get(s) or s + tail for s in said}
    shut = lambda service, is_admin: [a for a, of in single.items() if not _may_open(of, service, is_admin, name, hostname, ip)]     # noqa: E731
    names = {}
    for page in sorted(pages):
        s = page[:-len(tail)] if page.endswith(tail) else (words or {}).get(page)
        refused = set((rules.get("names") or {}).get(page, rules.get("others") or [])) | blocked.get(s, set()) | everywhere
        names[page] = _less(refused, single, shut(s, page in admin))
    # (a page without a line is no admin page and nobody names it: "" is a word that no rule has)
    others = _less(set(rules.get("others") or []) | everywhere, single, shut("", False))
    return {"names": names, "others": others} if others or any(names.values()) else {}


def _range_rules(groups, name, hostname, admin=(), words=None, ip=""):
    """node_rules for the groups' ranges as such, and what they block here: {service: ranges, "": the ranges that are refused all of it}."""
    limited, plain = {}, []     # range -> the services of this node it has; ranges without the admin pages
    named = {}                  # range -> the sites of this node named for it
    blocked = {"": set()}
    for g in (groups or {}).values():
        g = g or {}
        for e in _blocks(g) if g.get("subnet") else ():
            if _blocks_web({e}, name, hostname, ip):
                blocked[""].add(str(g["subnet"]))
            elif ":" not in e and (e.endswith("." + hostname) or e.endswith("." + name)):
                blocked.setdefault(e[:-len(hostname if e.endswith("." + hostname) else name) - 1], set()).add(str(g["subnet"]))
        reach = [str(e).lower() for e in (g.get("reach", ["all"]) or [])]
        if not g.get("subnet"):
            continue
        mine = {e.rsplit(".", 1)[0] for e in reach if ":" not in e and e.endswith("." + name)}
        mine |= {e[:-len(hostname) - 1] for e in reach if ":" not in e and e.endswith("." + hostname)}
        named[str(g["subnet"])] = mine
        whole = "all" in reach or "nodes" in reach or name in reach or hostname in reach
        # A port or an address can lead here too. The admin pages have the same rule however the group gets here.
        if not g.get("admin", FLAG_DEFAULT["admin"]) or "admin" in _blocks(g):
            plain.append(str(g["subnet"]))
        if "admin" in _blocks(g):
            named[str(g["subnet"])] = mine - {(p[:-len(hostname) - 1] if p.endswith("." + hostname) else (words or {}).get(p)) for p in admin}
        if mine and not whole and "apps" not in reach:
            limited[str(g["subnet"])] = mine
    tail = "." + hostname
    full = {w: n for n, w in (words or {}).items()}         # a service's word -> its page's name
    names = {}
    for s in sorted(set().union(*limited.values()) if limited else set()):
        names[full.get(s) or "%s.%s" % (s, hostname)] = sorted(r for r, has in limited.items() if s not in has)
    for page in sorted(admin) if (plain or limited) else []:
        s = page[:-len(tail)] if page.endswith(tail) else (words or {}).get(page)       # (None: no rule can name it)
        names[page] = sorted(r for r in set(plain) | set(limited) if s is None or s not in named.get(r, ()))
    if not limited and not any(names.values()):
        return {}, (blocked if len(blocked) > 1 or blocked[""] else {})
    return {"names": names, "others": sorted(limited)}, (blocked if len(blocked) > 1 or blocked[""] else {})


def default_group(groups):
    """The group a new device lands in unless someone chooses another: `family` (the apps), or else
    the first group without the admin pages. A device outside every group reaches everything,
    admin pages included, so that is never the default."""
    groups = {n: g for n, g in (groups or {}).items() if n != JOIN_GROUP}
    if "family" in groups and not (groups["family"] or {}).get("admin", FLAG_DEFAULT["admin"]):
        return "family"
    return next((n for n in sorted(groups) if not (groups[n] or {}).get("admin", FLAG_DEFAULT["admin"])), None)


def suggested_group(groups, folder, member_of=None, closed="", control=None, mesh=""):
    """The group the pages suggest for a new device: default_group, but for the first one of a network a group that
    opens the admin pages (`devices`). It is the device of the person who makes the network; in `family` it could not
    open the control page, and nothing else could either (the first-use walk, 15 Dec 2026)."""
    import os
    from . import machtable, util
    usual = default_group(groups)
    admin = [n for n in groups or {} if n != JOIN_GROUP and opens_admin(groups, [n], control)]
    first = "devices" if "devices" in admin else min(admin, default=None)
    if not first:
        return usual
    for name in machtable.device_names(folder):
        if name.endswith("-join"):
            continue
        try:
            address = checked_address(name, device_address(util.read_text(os.path.join(folder, name + ".conf")), mesh))
        except (OSError, UnicodeError, DeviceError):
            continue            # (nobody can say what it opens)
        names, reaches = its_groups(groups, member_of, name, address, closed)
        if reaches == "everything" or opens_admin(groups, names, control):
            return usual
    return first


def admin_ranges(groups, name="", hostname="", ip=""):
    """The client ranges of the VPN groups without the admin switch: refused the admin areas
    inside a site (ejabberd's /admin, Vaultwarden's /admin), whatever else they reach there.
    A site that is an admin page as a whole goes by node_rules (it may be named for a group).
    A device in several groups: refused unless one with the switch gives it this node (`name`; "": a master, whose
    admin pages the switch alone opens)."""
    ranges, single = entries(groups)
    refused = [str(g["subnet"]) for g in ranges.values()
               if g and g.get("subnet") and (not g.get("admin", FLAG_DEFAULT["admin"]) or _blocks(g) & {"admin", "all"})]

    def opens(of):
        if any(_blocks(g) & {"admin", "all"} for g in of):
            return False
        return any(g.get("admin", FLAG_DEFAULT["admin"]) and (not name or _node_open(g, name, hostname, ip)[0]) for g in of)
    return _less(refused, single, [a for a, of in single.items() if not opens(of)])


def next_range(groups, mesh, reserved=()):
    """A free /24 of the mesh for a new group: after the highest one in use."""
    from . import bootrelay
    net = ipaddress.ip_network(mesh, strict=False)
    try:
        used = [ipaddress.IPv4Network(str(x), strict=False) for x in reserved if x]       # (str: YAML's true is no 0.0.0.1)
    except ValueError as e:
        raise KiwiError("check the VPN and isolated subnets: %s" % e)
    if net.version == 4 and net.prefixlen < bootrelay.BOOT_BITS:        # where machines that wait at boot answer (NAME-boot)
        used.append(list(net.subnets(new_prefix=bootrelay.BOOT_BITS))[-1])
    closed = closed_range(groups, mesh, reserved)       # where a new device without a group is
    if closed:
        used.append(ipaddress.IPv4Network(closed))
    for g in (groups or {}).values():
        try:
            used.append(ipaddress.IPv4Network(str((g or {}).get("subnet")), strict=False))
        except (ValueError, TypeError):         # (not IPv4: no VPN group's range here)
            pass
    for sub in list(net.subnets(new_prefix=24))[1:255]:      # the first is the plain mesh, the last the partners' addresses
        if not any(sub.overlaps(u) for u in used):
            return str(sub)
    raise KiwiError("no free VPN subnet left in %s" % mesh)


def change(groups, name, found, domain, mesh, reach=None, add=(), remove=(), new=False, flags=None, partners=(), exit=None,
           masters=(), reserved=(), block=None):
    """The groups with one of them changed (a copy). `block`: what it blocks from now on, all of it. `reach` replaces what it has; `add`
    and `remove` change it by entries; `new` makes the group with the next free range. `exit`:
    the master its Internet goes through, one of `masters` (the masters in use, the network's
    first first); the first master is the one without it, so naming it takes `exit` away."""
    groups = {k: dict(v or {}) for k, v in (groups or {}).items()}
    if not isinstance(name, str) or name not in groups:
        if not new:
            raise KiwiError("no group called %s (there is: %s). --new makes it; --new --lan 192.168.20.0/24 a LAN "
                            "group" % (name, ", ".join(groups) or "none"))
        problem = name_problem(name)
        if problem:
            raise KiwiError(problem)
        groups[name] = {"subnet": next_range(groups, mesh, reserved), "reach": [], "peers": False}
    g = groups[name]
    have = _loose(g.get("reach", ["all"]), found, domain, True, partners)
    if reach is not None:
        have = []
        add = reach
    for e in add:
        e = canon(e, found, domain, True, partners)
        if e not in have:
            have.append(e)
    gone = [canon(e, found, domain, True, partners) for e in remove]
    if gone and "all" in have:
        raise KiwiError("%s reaches everything: say what it may reach instead, e.g. access <network> %s nodes" % (name, name))
    have = [e for e in have if e not in gone]
    if "all" in have:
        have = ["all"]
    g["reach"] = have
    if block is not None:
        blocked = list(dict.fromkeys(canon_block(e, found, domain, partners) for e in block))
        g.pop("block", None)
        if blocked:
            g["block"] = blocked
    for k, v in (flags or {}).items():
        if v is not None:
            g[k] = bool(v)
    if exit is not None:
        e = str(exit).strip()
        if e not in masters:
            raise KiwiError("%s is not a master in use (there is: %s)" % (e or "\"\"", ", ".join(masters) or "none"))
        if e == masters[0]:
            g.pop("exit", None)
        else:
            g["exit"] = e
    return groups


def device_address(text, mesh=""):
    """A device's address from its WireGuard config: the one in `mesh` (the network's first master's range)
    when its config has an address on several masters, else its first."""
    m = re.search(r"^\s*Address\s*=\s*(.*)$", text or "", re.M)
    found = [a.strip().split("/")[0] for a in (m.group(1).split(",") if m else []) if a.strip()]
    try:
        net = ipaddress.ip_network(mesh, strict=False) if mesh else None
    except ValueError:
        net = None
    for a in found:
        try:
            if net is not None and ipaddress.ip_address(a) in net:
                return a
        except ValueError:
            pass
    return found[0] if found else ""


def put(data, master, role, groups, everywhere=False):
    """The groups into the fleet file's data, where it has them: the master's own settings,
    or the defaults when they are set there and not on the master. `everywhere` (several
    masters in use): always the defaults, so every master has them;
    each master's own block loses them."""
    host = (data.get("hosts") or {}).get(master)
    own = isinstance(host, dict) and isinstance(host.get(role), dict) and isinstance(host[role].get("vpn-server"), dict) \
        and "groups" in host[role]["vpn-server"]
    d = data.get("defaults") if isinstance(data.get("defaults"), dict) else {}
    shared = isinstance(d.get(role), dict) and isinstance(d[role].get("vpn-server"), dict) and "groups" in d[role]["vpn-server"]
    if everywhere:
        # A master's own groups override the defaults on that master alone. Standbys live under their master.
        before = host[role]["vpn-server"]["groups"] if own else d[role]["vpn-server"]["groups"] if shared else None
        overrides = []
        for name, cfg in (data.get("hosts") or {}).items():
            if not isinstance(cfg, dict) or (name != master and (cfg.get("role") or d.get("role")) != role):
                continue
            block = cfg.get(role)
            vs = block.get("vpn-server") if isinstance(block, dict) else None
            if isinstance(vs, dict) and "groups" in vs:
                if name != master and vs["groups"] not in (before, groups):
                    raise KiwiError("%s and %s have different VPN groups. Give them the same groups before changing access." % (master, name))
                overrides.append(vs)
        for vs in overrides:
            del vs["groups"]
        own = False
        if not isinstance(data.get("defaults"), dict):
            d = data["defaults"] = {}
        if not isinstance(d.get(role), dict):
            d[role] = {}
        if not isinstance(d[role].get("vpn-server"), dict):
            d[role]["vpn-server"] = {}
        shared = True
    if shared and not own:
        d[role]["vpn-server"]["groups"] = groups
        return
    if not isinstance(host, dict):
        host = data.setdefault("hosts", {})[master] = {}
    block = host.setdefault(role, {})
    if not isinstance(block.get("vpn-server"), dict):
        block["vpn-server"] = {}
    block["vpn-server"]["groups"] = groups


def put_members(data, master, role, member_of, everywhere=False):
    """vpn-server.member_of into the fleet file's data, beside the groups: in the defaults when they are there, or with
    several masters in use (every master needs the same), else in the master's own settings. {}: the key goes."""
    d = data.get("defaults") if isinstance(data.get("defaults"), dict) else {}
    hosts = {n: h for n, h in (data.get("hosts") or {}).items() if isinstance(h, dict)}

    def of(block):
        vs = (block.get(role) or {}).get("vpn-server") if isinstance(block.get(role), dict) else None
        return vs if isinstance(vs, dict) else {}
    own, shared = of(hosts.get(master) or {}), of(d)
    to_defaults = everywhere or "member_of" in shared or ("groups" in shared and "groups" not in own)
    for vs in [of(h) for n, h in hosts.items() if n == master or everywhere] + [shared]:
        vs.pop("member_of", None)
    if not member_of:
        return
    top = data
    for k in (("defaults",) if to_defaults else ("hosts", master)) + (role, "vpn-server"):
        if not isinstance(top.get(k), dict):
            top[k] = {}
        top = top[k]
    top["member_of"] = {k: list(v) for k, v in member_of.items()}


def rewrite_members(text, master, role, member_of, everywhere=False):
    """The fleet file's text with vpn-server.member_of as given; (text, comments kept) as rewrite."""
    import yaml

    from . import fleettext, form
    doc = form.Doc.parse(text)
    put_members(doc.data, master, role, member_of, everywhere)
    want = yaml.safe_load(doc.dump())
    if want == yaml.safe_load(text):
        return text, True
    places = (["defaults", role, "vpn-server"], ["hosts", master, role, "vpn-server"])
    for path in places:
        out = text
        for p in places:
            if out is not None and _block(out.split("\n"), p + ["member_of"]) and (p != path or not member_of):
                out = fleettext.drop(out, p + ["member_of"])
        if out is not None and member_of:
            out = fleettext.put(out, path + ["member_of"], {k: list(v) for k, v in member_of.items()})
        try:
            if out is not None and yaml.safe_load(out) == want:
                return out, True
        except yaml.YAMLError:
            pass
    return doc.dump(), False


def _block(lines, path):
    """Where a mapping key lives in a YAML text, by indentation: (first line, line after its
    block, indent) for the key at `path`, or None when the text is not laid out so plainly."""
    top, start, end, indent = 0, 0, len(lines), -1
    for key in path:
        hit = None
        child = None
        for i in range(start, end):
            line = lines[i]
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            ind = len(line) - len(line.lstrip())
            if child is None:
                if ind <= indent:
                    return None
                child = ind
            if ind == child and re.match(r"%s\s*:(\s|$)" % re.escape(key), line.lstrip()):
                hit = i
                break
        if hit is None:
            return None
        stop = end
        for j in range(hit + 1, end):
            line = lines[j]
            if line.strip() and not line.lstrip().startswith("#") and len(line) - len(line.lstrip()) <= child:
                stop = j
                break
        while stop > hit + 1 and (not lines[stop - 1].strip() or lines[stop - 1].lstrip().startswith("#")):
            stop -= 1               # comments and blank lines before the next key belong to that key
        top, start, end, indent = hit, hit + 1, stop, child
    return top, end, indent


def rewrite(text, master, role, groups, everywhere=False):
    """The fleet file's text with the groups changed. Only their lines are replaced where the
    file has them as a block of their own, so its comments stay; otherwise the whole file is
    written anew. Returns (text, comments kept)."""
    import yaml

    from . import form
    doc = form.Doc.parse(text)
    put(doc.data, master, role, groups, everywhere)
    lines = text.split("\n")
    for path in (["hosts", master, role, "vpn-server", "groups"], ["defaults", role, "vpn-server", "groups"]):
        at = _block(lines, path)
        if not at or lines[at[0]].split("#")[0].rstrip().split(":", 1)[1].strip():
            continue                # not there, or written on one line with its key
        pad = " " * at[2]
        new = [pad + "groups:"] + ["%s  %s: %s" % (pad, name, yaml.safe_dump(g, default_flow_style=True, width=1000, sort_keys=False).strip())
                                   for name, g in groups.items()]
        out = "\n".join(lines[:at[0]] + new + lines[at[1]:])
        try:
            same = yaml.safe_load(out) == yaml.safe_load(doc.dump())
        except yaml.YAMLError:
            same = False
        if same:
            return out, True
    return doc.dump(), False
