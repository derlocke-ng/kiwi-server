"""Starting a fleet: the questions `kiwi-server init` asks, in a terminal or through the app,
and the fleet file the answers make.

A fleet made here validates as far as it can before anything is installed: its admin key
exists, nothing points at a placeholder. What cannot exist yet (a node's WireGuard config,
which its master issues once it runs) is a next step, not an error. The app asks the same
questions: `init --questions` prints them as JSON with what this computer already knows
filled in, and `init --answers FILE` takes them back.
"""
import fcntl
import functools
import ipaddress
import json
import os
import random
import re
import socket
import struct
import subprocess

import yaml

from . import targets as systems
from . import config, fleettext, privacy, providers, util
from .util import KiwiError

# design/control-plane.md, Names: fruit dishes for masters, fruits for nodes (DNS-safe, no "kiwi")
MASTERS = ["sorbet", "crumble", "trifle", "parfait", "compote", "pavlova", "strudel", "cobbler",
           "sundae", "clafoutis", "galette", "tartlet", "fool", "jelly", "mousse"]
NODES = ["papaya", "lychee", "mango", "quince", "guava", "damson", "medlar", "loquat", "feijoa",
         "rambutan", "longan", "pomelo", "tamarind", "salak", "jujube", "cherimoya"]
PRESETS = {         # what a machine on site does, in the words the wizard shows; the first is the suggestion
    "cloud": "Files and passwords (Nextcloud and a password manager)",
    "cloud-gateway": "Files, passwords and gateway (one machine does both)",
    "gateway": "Gateway (DNS server that blocks ads, and the site's way into the VPN)",
    "minimal": "VPN only (on the VPN, no apps yet)",
}



GATEWAYS = ("gateway", "cloud-gateway")
FILES_PRESETS = ("cloud", "cloud-gateway")    # the first of these gets the Accounts app (with_accounts)      # the presets that lead a home into the VPN: they need a master
# apps that keep nobody's files: a machine with another one is what the first run backs up
VPN_APPS = ("mesh", "vpn-client")          # a node's way onto the VPN: one of them, the mesh app in every preset
PLUMBING = ("vpn-client", "vpn-server", "dns", "dhcp-relay", "reverse-proxy", "gateway", "mesh", "vip", "cache", "netboot",
            "tang", "tor", "turn", "onion", "control", "fail2ban", "authenticator", "portainer", "backup", "backup-server")
NEED_MASTER = ("gateway", "mesh", "turn", "onion", "tor", "btcpay", "downloader", "hub", "xmpp")      # apps that go through the VPN
ASKED = ("backup",)         # an app the first run has a question of its own for (its backup server comes with the answer)


def store_keys_default():
    """The secret store's keys when nobody chooses (the owner, 12 Dec 2026: "hybrids as default, yes"): hybrid,
    classic and post-quantum combined, where this machine's age makes them (1.3 or later); else classic."""
    from . import store as storemod
    return "combined" if storemod.pq_possible() else "classic"

def router_on_record(data):
    """The router's address a machine of the fleet file names (`network.gateway`), or "": what a new
    machine with a fixed address takes without being asked."""
    nets = [h.get("network") or {} for h in ((data or {}).get("hosts") or {}).values() if isinstance(h, dict)]
    return next((str(n["gateway"]) for n in nets if isinstance(n, dict) and n.get("gateway")), "")


def _adding(fn):
    @functools.wraps(fn)
    def add(path, *args, **kwargs):
        with config.vpn_lock(path):
            return fn(path, *args, **kwargs)
    return add


@_adding
def add_home_machine(path, preset, address="", name="", target="", gateway="", dry=False, modules=None, as_is=False,
                     arch="", board="", accept_plain=False, builder="", dns=""):
    """A machine on site, added to the fleet file as the first run's questions add one: its name
    (made up when none is given). `address`: its fixed address at home, with the prefix and gateway
    of the machines the file has. `gateway`: the router's address, typed by the person: needed with a
    fixed address when no machine of the file names one and this computer does not know it either.
    target coreos: a starter's system as it is (no install). `dry`: everything but the writing
    (what would be refused is said before a waiting machine is told anything). `modules`: the parts
    ticked for it (Add a machine), in place of the preset's; its VPN connection comes with them
    while the network has a master. `as_is`: a machine that runs its system already and is taken over
    (adopt): nothing is installed, so no disk to erase and no install key for its disk. `accept_plain`:
    a person accepted that its disk is not encrypted (atrest.py): without, such a machine gets no secret. A board
    (target armbian) is encrypted as every machine: its image is built on `builder`, a machine of the network (targets/
    armbian_build.py); Armbian's own image, not encrypted, only with `accept_plain`. `dns`: the DNS server of a machine with
    a static IP address (network.dns), else its default gateway's."""
    import ipaddress
    import yaml
    if preset not in PRESETS:
        raise KiwiError("which preset? %s or %s" % (", ".join(list(PRESETS)[:-1]), list(PRESETS)[-1]))
    system = systems.get(target)
    board_media = system.MEDIA == "board"
    if target not in [""] + [x.NAME for x in systems.every() if not x.IN_RAM]:
        raise KiwiError("the operating system is ucore, coreos, debian or armbian")
    if board_media and not re.fullmatch(r"[a-z0-9][a-z0-9-]{1,40}", board or ""):
        raise KiwiError("which board? Its name at dl.armbian.com, like odroidm1 or rockpi-e")
    builder = (builder or "").strip().lower()
    if board_media and not accept_plain and not re.fullmatch(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?", builder):
        raise KiwiError("Which machine builds its encrypted image? One with 4 GB RAM and 30 GB free, set up; or "
                        "accept an unencrypted SD card.")
    data = yaml.safe_load(util.read_text(path)) or {}
    taken = set(data.get("hosts") or {})
    if board_media and not accept_plain and builder not in taken and builder != "control":
        raise KiwiError("The machine that builds its encrypted image is one of this network: there is no %s." % builder)
    name = (name or "").strip().lower() or free_name("node", taken)
    dns = (dns or "").strip()
    if dns:
        try:
            dns = str(ipaddress.ip_address(dns))
        except ValueError:
            raise KiwiError("A DNS server looks like 192.168.1.1.")
    nets = [h.get("network") or {} for h in (data.get("hosts") or {}).values() if isinstance(h, dict)]
    typed = (gateway or "").strip()
    if typed:
        try:
            typed = str(ipaddress.ip_address(typed))
        except ValueError:
            raise KiwiError("A default gateway looks like 192.168.1.1.")
    gateway = typed or next((str(n["gateway"]) for n in nets if n.get("gateway")), "")     # as the machines it has
    like = next((str(n["address"]) for n in nets if "/" in str(n.get("address") or "")), "")
    address = (address or "").strip()
    net = None
    if address:
        try:
            ip = ipaddress.ip_interface(address)
        except ValueError:
            raise KiwiError("An address looks like 192.168.1.30.")
        home = None
        if not gateway:
            # no machine in the file says where the router is (a network of a master only so far): this
            # computer's own local network does, when the address is in it. Where this computer does not
            # know either (a control node's container), the person is asked for it.
            found = detect(probe=False)
            try:
                home = ipaddress.ip_network(found.get("subnet") or "")
            except ValueError:
                home = None
            if home is not None and found.get("gateway") and ip.ip in home:
                gateway = found["gateway"]
            else:
                home = None
        if not gateway:         # (it was written without one, and the network no longer validated)
            raise KiwiError("A static IP address needs the default gateway (your router's address), and no machine of this "
                            "network names it yet: give it too, like 192.168.1.1. Or leave the address empty: your router "
                            "gives the machine one.")
        # the prefix of the machines the file has, where this one is in their network: a machine at another
        # place (behind another router) got theirs (/16 at home for a lab of /24, 2 Dec 2026)
        near = like and ip.ip in ipaddress.ip_interface(like).network
        prefix = ip.network.prefixlen if "/" in address else int(like.rsplit("/", 1)[1]) if near else home.prefixlen if home else 24
        if typed and ipaddress.ip_address(typed) not in ipaddress.ip_interface("%s/%d" % (ip.ip, prefix)).network:
            raise KiwiError("The default gateway %s is not in the machine's network %s. (A larger local network: "
                            "write the machine's address with its size, like %s/16.)" % (
                                typed, ipaddress.ip_interface("%s/%d" % (ip.ip, prefix)).network, ip.ip))
        net = "{ dhcp: false, address: %s/%d, gateway: %s%s }" % (ip.ip, prefix, gateway, ", dns: [%s]" % dns if dns else "")
    if alone(data):         # no master: off the VPN, so its address at home is where it answers
        if not net:
            raise KiwiError("Without a master, a machine needs its static IP address on site: its services answer there.")
        if preset in GATEWAYS:
            raise KiwiError("A gateway node leads the site into the VPN: it comes with a master.")
    more = [] if board_media or system.ADOPT == "starter" or as_is else ["    disk: auto"]    # a starter's system is installed already
    if as_is and system.MEDIA == "preseed" and (data.get("defaults") or {}).get("disk"):
        more = ['    disk: ""']         # (nothing is installed on it, whatever disk the others are installed on)
    if board_media:         # an image written to its card, made for its board (docs/boards.md)
        more.append("    armbian: { board: %s }" % board if accept_plain else
                    "    armbian: { board: %s, encrypt: true, builder: %s }" % (board, builder))
    # encrypted, as every machine: the network's ring at home opens it at boot (both on the LAN with
    # fixed addresses); without, the key for its screen (docs/design/encryption.md)
    at_home = rings_at_home(data) if net else {}
    ring = ", ".join(at_home)
    # the second machine on site runs a Tang server too, for the first one and the master (second_tang): where its disk is
    # encrypted, since its Tang keys are on it
    serves = "home" in at_home and "house" not in at_home and not board_media and not (as_is and system.MEDIA == "preseed")
    if net:
        more.append("    network: %s" % net)
    if board_media and not accept_plain:
        # its image is made with a one-time LUKS password, which Unlock disk gives its boot system at the first start
        # (Boot SSH); the first apply binds it to the Tang servers at home
        more.append("    unlock: { ssh: true%s }" % (", rings: [%s]" % ring if ring else ""))
    elif board_media:
        pass                # (not encrypted: nothing to bind, and rings on a plain board do not validate)
    elif system.MEDIA == "preseed" and not as_is:
        # encrypted, as every machine. Debian has no TPM to stand in: it is installed with a one-time
        # key, which `next` gives it over SSH in its boot system at its first start, as a master.
        # (Written with the ring alone the file no longer validated; without a ring it was plain.)
        more += ["    debian: { encrypt: true }", "    unlock: { ssh: true%s }" % (", rings: [%s]" % ring if ring else "")]
    elif ring and not (as_is and system.MEDIA == "preseed"):      # (a Debian taken over as it is has no disk of ours to bind)
        more.append("    unlock: { rings: [%s] }" % ring)
    elif net and systems.get(target or "ucore").MEDIA == "ignition" and not accept_plain:
        more.append("    unlock: { ssh: true }")        # alone on site: its LUKS password over the network, as below
    if arch and system.MEDIA == "preseed" and as_is:      # a board's Debian or Armbian, taken over: arm64
        if arch not in ("amd64", "arm64"):
            raise KiwiError("its processor is amd64 or arm64")
        more.append("    debian: { arch: %s }" % arch)
    if accept_plain:        # its disk is not encrypted and a person accepted that: the warning left out (atrest.py)
        more.append("    quiet: [disk-plain]")
    # (as lines of its block: put at the file's end afterwards, they landed under `clients:` in a network
    # with a person's computer, and the file no longer read)
    if serves:
        modules = [m for m in (preset_modules(preset) if modules is None else modules) if m != "tang"
                   and not (modules is None and alone(data) and m in VPN_APPS)] + ["tang"]
        more.insert(0, '      tang: { rings: { house: "%s" } }' % AT_HOME["house"])       # (under its `node:`)
    if modules is not None:
        modules = [str(m) for m in modules if m]
        if not alone(data) and not set(VPN_APPS) & set(modules):
            modules = ["mesh"] + modules
        if "backup" in modules:
            # where its backups go: to the network's backup server (one with an offsite copy first), or to its own. Without,
            # the machine got its VPN place and then failed: "node.backup.servers is required" (the first-use walk)
            server = backup_server_of(data) or (name if "backup-server" in modules else "")
            if not server and as_is:        # (installed later: its settings can name one until then; its card says so)
                raise KiwiError("Backups need a backup server, and this network has none yet. Add the app Backup server to this "
                                "machine or to another one first, or leave the app Backup client out for now.")
            if server:
                more.insert(0, "      backup: { servers: [\"https://backup.%s.%s\"], restore_test: weekly }"
                            % (server, (data.get("defaults") or {}).get("domain") or "home"))      # (under its `node:`)
    add_host(path, name, "node", preset, target or "ucore", network=not net, more=more, dry=dry, modules=modules)
    if serves and not dry:
        from . import fleettext
        text = util.read_text(path)
        for machine, unlock in second_tang(yaml.safe_load(text) or {}, name):
            text = fleettext.put(text, ["hosts", machine, "unlock"], unlock) or text
        util.write_text(path, text, 0o600)
    return name


@_adding
def add_standby(path, address, name=""):
    """A second rented server that stands by for the master (docs/design/standby.md): its block in the
    master's `standby:`, at the address its hoster gave it. Its name."""
    import ipaddress
    import yaml
    from . import fleettext
    try:
        ip = str(ipaddress.ip_address((address or "").strip()))
    except ValueError:
        raise KiwiError("A public IP address looks like 203.0.113.8.")
    data = yaml.safe_load(util.read_text(path)) or {}
    hosts = data.get("hosts") or {}
    master = next((n for n, h in hosts.items() if isinstance(h, dict) and h.get("role") == "master"), None)
    if not master:
        raise KiwiError("this network has no master yet: add the master first")
    taken = set(hosts) | {n for h in hosts.values() if isinstance(h, dict) for n in (h.get("standby") or {})}
    name = (name or "").strip().lower() or "%s-b" % master
    if name in taken:
        raise KiwiError("there is already a machine called %s" % name)
    if not config._LABEL.match(name):
        raise KiwiError("%r is not a machine name: lowercase letters, digits and hyphens" % name)
    have = dict((hosts[master] or {}).get("standby") or {})
    # its own disk and unlock, as a master's block has them (add_host): without, it got no install media ("disk: is
    # required to build an ISO"), and once written in, media without Boot SSH, which waited at its console for a LUKS
    # password while Set up said nothing of it (the simulated network, 25 Dec 2026, backlog 523)
    in_ram = systems.get((hosts[master] or {}).get("target") or (data.get("defaults") or {}).get("target")).IN_RAM
    have[name] = {"endpoint": ip} if in_ram else {"endpoint": ip, "disk": "auto", "unlock": master_unlock(list(rings_at_home(data)))}
    text = fleettext.put(util.read_text(path), ["hosts", master, "standby"], have)
    if text is None:
        raise KiwiError("the fleet file could not be changed in place: add standby: {%s: {endpoint: %s}} to %s"
                        % (name, ip, master))
    util.write_text(path, text, 0o600)
    return name


def back_up_to(fleet, host, server):
    """`host` backs up to `server` from now on, beside where it does already: the app Backup client for the one and Backup
    server for the other, where they lack it, and the server's address among the machine's backup servers. What a person
    typed in two machines' settings (the first-use walk, 15 Dec 2026, backlog 114). Returns the machines changed, the
    server first; none: it does so already."""
    import yaml
    from . import fleettext
    h, s = fleet.hosts.get(host), fleet.hosts.get(server)
    for name, x in ((host, h), (server, s)):
        if x is None:
            raise KiwiError("there is no machine called %s" % name)
        if x.role != "node":
            raise KiwiError("%s is the network's master: machines on site or at another place back up and keep backups" % name
                            if x.role == "master" else "%s has no role yet: set it in its settings first" % name)
    if host == server:
        raise KiwiError("%s cannot be its own second copy: pick another machine" % host)
    url = "https://" + str((s.role_settings_raw.get("backup-server") or {}).get("backup_domain") or "backup." + s.hostname)
    text = before = util.read_text(fleet.path)
    changed = []

    def put(machine, path, value):
        nonlocal text
        new = fleettext.put(text, ["hosts", machine, "node"] + path, value)
        if new is None:
            raise KiwiError("%s is written in the network's file in a way that cannot be changed here: set it in its settings" % machine)
        text = new
        if machine not in changed:
            changed.append(machine)

    def block(machine):
        return ((yaml.safe_load(text) or {}).get("hosts") or {}).get(machine, {}).get("node") or {}

    def part(machine, name):
        node = block(machine)
        have = list(node.get("modules") or (preset_modules(node["preset"]) if node.get("preset") in PRESETS else []))
        if name in have:
            return False
        put(machine, ["modules"], have + [name])
        return True
    part(server, "backup-server")
    new = part(host, "backup")
    mine = dict(block(host).get("backup") or {})
    to = [str(x).rstrip("/") for x in mine.get("servers") or ([mine["server"]] if mine.get("server") else [])]
    if url not in to:
        mine["servers"] = to + [url]
        mine.pop("server", None)
        if new and "restore_test" not in mine:
            mine["restore_test"] = "weekly"
        put(host, ["backup"], mine)
    if text != before:
        util.write_text(fleet.path, text, 0o600)
    return [m for m in (server, host) if m in changed or (m == server and changed)]


def backup_server_of(data):
    """The machine a new one backs up to: a backup server of the network, one with an offsite copy before others."""
    found = []
    for n, h in (data.get("hosts") or {}).items():
        node = (h or {}).get("node") if isinstance(h, dict) else None
        if not isinstance(node, dict) or (h or {}).get("hostname") or (node.get("backup-server") or {}).get("backup_domain"):
            continue                    # (a name of its own: its address is not backup.<name>.<domain>)
        if "backup-server" in (node.get("modules") or (preset_modules(node["preset"]) if node.get("preset") in PRESETS else [])):
            found.append((not (node.get("backup-server") or {}).get("offsite_url"), len(found), n))
    return min(found)[2] if found else ""


# The Tang servers at home and their ports: the first machine's, and the second one's, which unlocks the first
AT_HOME = {"home": "7500", "house": "7502"}
# Where a master away from home finds one while it boots: at itself. The control node and the Tang server's own machine
# bring it through SSH (docs/design/unlock.md, openers)
FORWARDED = {ring: "http://127.0.0.1:" + port for ring, port in AT_HOME.items()}


def rings_at_home(data):
    """{Tang server: its machine}, of those the machines on site bind (AT_HOME), where a machine with a fixed address runs it."""
    out = {}
    for name, h in (data.get("hosts") or {}).items():
        node = (h or {}).get("node") if isinstance(h, dict) else None
        if isinstance(node, dict) and "/" in str((h.get("network") or {}).get("address") or ""):
            for ring in (node.get("tang") or {}).get("rings") or {}:
                if ring in AT_HOME:
                    out[ring] = name
    return {r: out[r] for r in AT_HOME if r in out}


def master_unlock(rings):
    """`unlock` of a master away from home: the Tang servers at home, one of them is enough."""
    return {"ssh": True, "rings": list(rings), "via": {r: FORWARDED[r] for r in rings}} if rings else {"ssh": True}


def second_tang(data, name):
    """The second machine on site gets a Tang server too (`name`, with a fixed address and an encrypted disk; its own block
    has it already): [(machine, its new `unlock`)] for the first machine, which had none to unlock it, and for the master."""
    first = rings_at_home(data).get("home")
    hosts = data.get("hosts") or {}
    out = []
    if not first or first == name:
        return out
    u = dict(hosts[first].get("unlock") or {})
    cfg = config.deep_merge(data.get("defaults") or {}, hosts[first])
    if not u.get("rings") and systems.get(cfg.get("target")).encrypted(cfg):        # (else nothing to unlock)
        out.append((first, dict(u, rings=["house"])))
    for n, h in hosts.items():
        u = (h or {}).get("unlock") if isinstance(h, dict) else None
        if isinstance(u, dict) and h.get("role") == "master" and u.get("rings") == ["home"] and u.get("via") == {"home": FORWARDED["home"]}:
            out.append((n, dict(u, rings=["home", "house"], via=dict(FORWARDED))))
    return out


def remove_host(path, name):
    """A host's block out of the fleet file, as text, so the comments of the others stay."""
    util.write_text(path, without_host(util.read_text(path), path, name), 0o600)


def without_host(text, path, name):
    """The fleet file's text (of `path`) without that host's block; a KiwiError when it cannot be taken out as text."""
    import yaml
    lines = text.splitlines(keepends=True)
    start = next((i for i, x in enumerate(lines) if re.match(r"  (['\"]?)%s\1:(\s|$)" % re.escape(name), x)), None)
    data = yaml.safe_load(text) or {}
    if isinstance(data, dict) and isinstance(data.get("hosts"), dict) and name not in data["hosts"]:
        for of, block in data["hosts"].items():         # a standby master: in its master's block
            waits = block.get("standby") if isinstance(block, dict) else None
            if isinstance(waits, dict) and name in waits:
                new = fleettext.drop(text, ("hosts", of, "standby") + ((name,) if len(waits) > 1 else ()))
                if new is None:
                    raise KiwiError("%s could not be taken out of %s as text: remove it from the standby block of %s by hand" % (name, path, of))
                return new
    if not isinstance(data, dict) or not isinstance(data.get("hosts") or {}, dict) or name not in (data.get("hosts") or {}):
        raise KiwiError("there is no machine called %s in %s" % (name, path))
    if start is None:       # indented otherwise, or hosts: on one line
        raise KiwiError("%s is written in %s in a way it cannot be taken out as text: remove its block by hand"
                        % (name, path))
    at = start                                  # its name's line; what is under it is its block
    while start > 0 and lines[start - 1].startswith("  #"):     # the comment right above a host is that host's
        start -= 1
    # (from the name's line, not from the comment above it plus two: a host written on one line,
    # `lime: { role: node }`, took the next host's name with it and was refused, or, as the file's
    # last line, ended in an IndexError)
    end = at + 1
    while end < len(lines):
        x = lines[end]
        if x.strip() and not x.startswith("   ") and not x.startswith("  #"):      # the next host, or a new section
            break
        end += 1
    while end > at + 1 and lines[end - 1].lstrip().startswith("#") and lines[end - 1].startswith("  #"):
        end -= 1                                # a comment right above the next host is that host's
    new = "".join(lines[:start] + lines[end:])
    left = yaml.safe_load(new) or {}
    want = {k: v for k, v in (data.get("hosts") or {}).items() if k != name}
    rest = lambda d: {k: v for k, v in d.items() if k != "hosts"}       # noqa: E731
    if not isinstance(left, dict) or (left.get("hosts") or {}) != want or rest(left) != rest(data):
        raise KiwiError("%s could not be taken out of %s as text without touching another machine: remove its block by hand"
                        % (name, path))
    if not want:                                # hosts: with nothing under it is not a mapping any more
        kept = new.split("\n")
        at = next((i for i, x in enumerate(kept) if re.match(r"hosts:\s*(#.*)?$", x)), None)
        if at is None:
            raise KiwiError("%s could not be taken out of %s as text: remove its block by hand" % (name, path))
        kept[at] = "hosts: {}"                  # (only that line: a section after hosts:, as clients:, stays)
        new = "\n".join(kept).rstrip("\n") + "\n"
        if (yaml.safe_load(new) or {}) != dict(data, hosts={}):
            raise KiwiError("%s could not be taken out of %s as text without touching something else: remove its "
                            "block by hand" % (name, path))
    return new


def free_name(role, taken=()):
    """A name for a new machine nobody uses yet: a fruit dish for a master, a fruit otherwise."""
    pool = MASTERS if role == "master" else NODES
    for name in pool:
        if name not in taken:
            return name
    n = 2
    while "%s%d" % (pool[0], n) in taken:
        n += 1
    return "%s%d" % (pool[0], n)


def alone(data):
    """A fleet's data without a master (docs/design/no-master.md)?"""
    hosts = (data or {}).get("hosts") or {}
    return bool(hosts) and not any((h or {}).get("role") == "master" for h in hosts.values())


def onto_the_vpn(path, said=None):
    """A network without a master gets one: each machine on site that is off the VPN (`vpn: false`)
    goes back on it. The mesh app comes back (`enroll` fetches its config once the master runs)
    and leads its own module list when it has one. Changed in the text, so comments stay; where
    the text is laid out otherwise, the file is written from its data. The machines that changed.
    `said`: a list that gets what became of a VPN provider, a short sentence each."""
    import yaml
    from . import fleettext
    said = [] if said is None else said
    text = util.read_text(path)
    data = yaml.safe_load(text) or {}
    edits, changed = [], []
    hosts = data.get("hosts") or {}
    masters = [n for n, h in hosts.items() if (h or {}).get("role") == "master"]
    exit_taken = any(isinstance((hosts[m] or {}).get("master"), dict) and hosts[m]["master"].get("vpn-client")
                     for m in masters)
    for name, h in hosts.items():
        node = (h or {}).get("node")
        if not isinstance(node, dict) or node.get("vpn") is not False:
            continue
        changed.append(name)
        # a commercial VPN as this machine's exit: its one VPN client now goes to the network, so the
        # provider moves to the new master and is the whole network's exit there (once: a WireGuard
        # key of a provider is good for one device)
        own = node.get("vpn-client") if isinstance(node.get("vpn-client"), dict) else {}
        if own.get("vpn_provider") and own["vpn_provider"] != "custom" and masters:
            if not exit_taken:
                m = masters[0]
                edits.append((["hosts", m, "master", "vpn-client"], dict(own)))
                mods = (hosts[m].get("master") or {}).get("modules")
                if isinstance(mods, list) and "vpn-client" not in mods:
                    edits.append((["hosts", m, "master", "modules"], ["vpn-client"] + list(mods)))
                exit_taken = True
                said.append("%s's VPN provider (%s) is the exit of %s now, for the whole network" % (name, own["vpn_provider"], m))
                util.say(said[-1])
            else:
                said.append("%s's VPN provider (%s) is not used any more: the network leaves through its master's exit; "
                            "its WireGuard key may go back to the VPN provider" % (name, own["vpn_provider"]))
                util.warn(said[-1])
        edits.append((["hosts", name, "node", "vpn"], True))
        control = node.get("control") if isinstance(node.get("control"), dict) else {}
        at = str((h.get("network") or {}).get("address") or "")
        if "control" in (node.get("modules") or []) and "/" in at and not control.get("controller_lans"):     # as in make(): from now on the page is on the VPN
            edits.append((["hosts", name, "node", "control"], dict(control, controller_lans=[str(ipaddress.ip_network(at, strict=False))])))
        if "vpn-client" in node:            # (left in, the machine would have that client in place of the mesh app)
            edits.append((["hosts", name, "node", "vpn-client"], None))
        if isinstance(node.get("modules"), list) and "mesh" not in node["modules"]:
            edits.append((["hosts", name, "node", "modules"], ["mesh"] + [m for m in node["modules"] if m != "vpn-client"]))
    for keys, value in edits:
        d = data
        for k in keys[:-1]:
            d = d[k]
        if value is None:
            del d[keys[-1]]
        else:
            d[keys[-1]] = value
        if text is not None:
            text = fleettext.drop(text, keys) if value is None else fleettext.put(text, keys, value)
    if changed:
        util.write_text(path, text if text is not None else
                        yaml.safe_dump(data, sort_keys=False, default_flow_style=False), 0o600)
    return changed


def master_target(provider):
    """The operating system of a new master at a provider, where it is not Debian: "" for that. Without a drive for its install media
    Kiwi installs CoreOS there (reinstall.py)."""
    return "coreos" if provider in providers.PROVIDERS and providers.reinstalls(provider) else ""


@_adding
def add_host(path, name, role, preset="", target="", address="", network=True, more=(), dry=False, modules=None, provider=""):
    """A new host block at the end of `hosts:`, written as text so the file's comments stay.
    `address`: a master's public address or name (its vpn-server.wg_host). `more`: further lines
    of its block, at four spaces. `modules`: a node's parts, written in place of its preset's. `provider`: where a master is rented."""
    target = target or master_target(provider)
    text = util.read_text(path)
    import yaml
    data = yaml.safe_load(text) or {}
    if not isinstance(data, dict) or not isinstance(data.get("hosts") or {}, dict):
        raise KiwiError("hosts: in %s does not hold machines by name; write it as\nhosts:\n  NAME:\n    role: node" % path)
    off = alone(data)       # a network without a master: a new node is off the VPN too
    if name in (data.get("hosts") or {}):
        raise KiwiError("there is already a machine called %s" % name)
    if not config._LABEL.match(name):
        raise KiwiError("%r is not a machine name: lowercase letters, digits and hyphens" % name)
    from . import fleetstate
    if not dry and name in (fleetstate.read(os.path.dirname(os.path.abspath(path))).get("erase") or {}):      # (of the one that had the name before)
        fleetstate.change(os.path.dirname(os.path.abspath(path)), lambda state: (state.get("erase") or {}).pop(name, None) and None)
    lines = ["  %s:" % name, "    role: %s" % role]
    if target:
        lines.append("    target: %s" % target)
    if role == "master":
        address = str(address or "").strip()     # one YAML string, even a name like yes or 123
        debian = not target or systems.get(target).MEDIA == "preseed"
        if debian or master_target(provider) and not systems.get(target).IN_RAM:   # encrypted, its key given over SSH in its initramfs (docs/design/encryption.md)
            rings = list(rings_at_home(data))       # the Tang servers at home open it, as every machine (FORWARDED)
            lines += ["    debian: { encrypt: true }"] if debian else []
            lines += ["    unlock: { ssh: true%s }" % (", rings: [%s], via: { %s }" % (
                ", ".join(rings), ", ".join('%s: "%s"' % (r, FORWARDED[r]) for r in rings)) if rings else "")]
        lines += ["" if target else "    target: debian", "    master:",
                  "      modules: [vpn-server, dns, tor, reverse-proxy]",
                  "      vpn-server: { wg_host: %s }" % json.dumps(address) if address else     # (empty: `validate` asks for it)
                  '      vpn-server: { wg_host: "" }        # its public address or name']
    elif role == "node" and off:
        lines += ["    node:", "      preset: %s" % (preset or "minimal"), "      vpn: false"]
        if modules is not None:
            lines.append("      modules: [%s]" % ", ".join(m for m in modules if m not in VPN_APPS))
        if network:         # the caller writes its own
            lines += ["    network:", "      dhcp: false", '      address: ""        # its static IP address on site, like 192.168.1.31/24']
    elif role == "node":
        lines += ["    node:", "      preset: %s" % (preset or "minimal")]
        if modules is not None:
            lines.append("      modules: [%s]" % ", ".join(modules))
    block = "\n".join([x for x in lines if x] + list(more)) + "\n"

    def fits(changed):      # the file then says what it said before, and the new machine
        try:
            new = (yaml.safe_load("hosts:\n" + block) or {}).get("hosts") or {}
            hosts = dict(data.get("hosts") or {})
            hosts.update(new)
            return list(new) == [name] and yaml.safe_load(changed) == dict(data, hosts=hosts)
        except (yaml.YAMLError, TypeError, ValueError):
            return False

    file_lines = text.split("\n")
    if not data.get("hosts"):
        # an empty section, as taking the last machine out leaves it (`hosts: {}`): the block is its
        # first. (It was refused: after the last machine no machine could be added any more.)
        at = next((i for i, x in enumerate(file_lines) if re.match(r"hosts:\s*\{\s*\}\s*(#.*)?$", x)), None)
        if at is not None:
            file_lines[at] = re.sub(r"\s*\{\s*\}", "", file_lines[at], count=1)
            text = "\n".join(file_lines)
    last_top = [line for line in text.splitlines() if line and not line[0].isspace() and not line.startswith("#")]
    if last_top and last_top[-1].startswith("hosts:"):
        # (checked like the other way since 2 Dec 2026: with hosts: on one line, or its names indented by
        # four, the block was put under it as it was and the file no longer read)
        changed = text.rstrip("\n") + "\n" + block
        if fits(changed):
            if not dry:
                util.write_text(path, changed, 0o600)
            return
    # hosts: is not the last section: a person's computer was added (`client add` writes clients: at the
    # file's end), or someone wrote it so. The block goes to the end of hosts:. (It was refused: a
    # network with one person's computer could take no machine any more.)
    start = next((i for i, x in enumerate(file_lines) if re.match(r"hosts:\s*(#.*)?$", x)), None)
    if start is not None:
        end = next((i for i in range(start + 1, len(file_lines))
                    if file_lines[i].strip() and not file_lines[i][0].isspace() and not file_lines[i].startswith("#")),
                   len(file_lines))
        # blank lines and comments at the margin lead to the next section; an indented comment is the
        # last machine's (its settings left commented out) and stays with it
        while end > start + 1 and (not file_lines[end - 1].strip() or file_lines[end - 1].startswith("#")):
            end -= 1
        changed = "\n".join(file_lines[:end] + block.rstrip("\n").split("\n") + file_lines[end:]).rstrip("\n") + "\n"
        if fits(changed):
            if not dry:
                util.write_text(path, changed, 0o600)
            return
    raise KiwiError("hosts: is written in a way the block cannot be added to without losing the file's comments; "
                    "add it under hosts: by hand:\n" + block)


def _run(argv, timeout=10):
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return r.stdout if r.returncode == 0 else ""


def free_addresses(subnet, gateway="", want=6, run=_run):
    """Addresses at home that do not answer right now, so they look free: .30 and up in the
    router's own /24, which routers rarely hand out. Each is pinged once, all at the same
    time, and the neighbour table is asked as well (a machine may not answer a ping)."""
    import threading
    cands = [a for a in (suggest(subnet, n, gateway) for n in range(want * 3)) if a]
    taken = set()

    def look(addr):
        ip = addr.split("/")[0]
        if run(["ping", "-c", "1", "-W", "1", ip], 3):
            taken.add(addr)
            return
        seen = run(["ip", "neigh", "show", ip])
        if seen.strip() and "FAILED" not in seen and "INCOMPLETE" not in seen:
            taken.add(addr)
    threads = [threading.Thread(target=look, args=(a,), daemon=True) for a in cands]
    for t in threads:
        t.start()
    for t in threads:
        t.join(5)
    return [a for a in cands if a not in taken][:want]


def _from_proc(table="/proc/net/route"):
    """((address, prefix length) or None, gateway) of the interface the default route leaves by,
    from the kernel's own table: for where the `ip` command is not installed."""
    try:
        with open(table) as fh:
            rows = [x.split() for x in fh.read().splitlines()[1:]]
        dev, gw = next((r[0], r[2]) for r in rows if len(r) > 7 and r[1] == "00000000" and int(r[3], 16) & 2)
        gateway = socket.inet_ntoa(struct.pack("<L", int(gw, 16)))
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            name = struct.pack("256s", dev[:15].encode())
            address = socket.inet_ntoa(fcntl.ioctl(sock.fileno(), 0x8915, name)[20:24])        # SIOCGIFADDR
            mask = socket.inet_ntoa(fcntl.ioctl(sock.fileno(), 0x891b, name)[20:24])           # SIOCGIFNETMASK
        return (address, ipaddress.ip_network("0.0.0.0/%s" % mask).prefixlen), gateway
    except (OSError, StopIteration, ValueError, struct.error):
        return None, ""


def detect(probe=True):
    """What this computer knows that a new fleet needs: its LAN with addresses that look free,
    time zone, keyboard, language, SSH key."""
    found = {"subnet": "", "gateway": "", "timezone": "UTC", "keyboard": "us", "locale": "en_US.UTF-8",
             "ssh_key": "", "addresses": []}
    try:
        routes = json.loads(_run(["ip", "-j", "route", "show", "default"]) or "[]")
    except ValueError:
        routes = []
    own = None
    if routes:
        found["gateway"] = routes[0].get("gateway", "")
        dev = routes[0].get("dev", "")
        try:
            addrs = json.loads(_run(["ip", "-j", "-4", "addr", "show", "dev", dev]) or "[]")
        except ValueError:
            addrs = []
        for a in (addrs[0].get("addr_info", []) if addrs else []):
            if a.get("family") == "inet":
                own = (a["local"], a["prefixlen"])
                break
    elif os.environ.get("KIWI_STARTER") == "1":
        # the control image has no `ip`, and on a starter its container has the machine's own network
        # (in any other container this would find the container's, not the home's)
        own, found["gateway"] = _from_proc()
    if own:
        found["subnet"] = str(ipaddress.ip_interface("%s/%s" % own).network)
        if os.environ.get("KIWI_STARTER") == "1":
            # on a machine the starter stick installed, the network's first node is this machine
            found["this"] = own[0]
    link = os.path.realpath("/etc/localtime")
    if "zoneinfo/" in link:
        found["timezone"] = link.split("zoneinfo/", 1)[1]
    status = _run(["localectl", "status"])
    m = re.search(r"X11 Layout:\s*([a-z][a-z0-9_-]*)", status) or re.search(r"VC Keymap:\s*([a-z]+)", status)
    if m:
        found["keyboard"] = m.group(1)
    lang = os.environ.get("LC_ALL") or os.environ.get("LANG") or ""
    if re.fullmatch(r"[a-z]{2,3}_[A-Z]{2}\.(UTF-8|utf8)", lang):
        found["locale"] = lang.replace("utf8", "UTF-8")
    for name in ("id_ed25519.pub", "id_ecdsa.pub", "id_rsa.pub"):
        p = os.path.expanduser("~/.ssh/" + name)
        if os.path.isfile(p):
            found["ssh_key"] = p
            break
    if probe and found["subnet"]:
        found["addresses"] = free_addresses(found["subnet"], found["gateway"])
    return found


MESH_LOW, MESH_HIGH = 10, 250      # 10.X: below 10 sit the default VPN subnet 10.8 and many routers' 10.0, 10.1


def meshes_in_use(home=None):
    """The 10.X of the meshes of the fleets in this user's ~/kiwi* folders (one may link with the new one)."""
    home = home or os.path.expanduser("~")
    out = set()
    try:
        names = os.listdir(home)
    except OSError:
        return out
    for d in names:
        if not d.startswith("kiwi"):
            continue
        try:
            data = yaml.safe_load(util.read_text(os.path.join(home, d, "fleet.yaml"))) or {}
            mesh = (((data.get("defaults") or {}).get("master") or {}).get("mesh_subnet")) or "10.8.0.0/16"
            out.add(int(str(mesh).split(".")[1]))
        except (OSError, ValueError, IndexError, AttributeError, yaml.YAMLError):
            continue
    return out


def free_mesh(lan="", taken=None, rnd=random):
    """A /16 for a new network's VPN, 10.X.0.0/16 with X at random: two networks that link one day
    must not have the same one (`federate` refuses it), and almost every network once took 10.8.
    Not this home's LAN, not a mesh of the fleets on this computer."""
    used = set(meshes_in_use() if taken is None else taken)
    try:
        net = ipaddress.ip_network(lan, strict=False) if lan else None
    except ValueError:
        net = None
    if net is not None and net.version == 4:
        used |= {x for x in range(256) if ipaddress.ip_network("10.%d.0.0/16" % x).overlaps(net)}
    free = [x for x in range(MESH_LOW, MESH_HIGH + 1) if x not in used]
    return "10.%d.0.0/16" % rnd.choice(free or list(range(MESH_LOW, MESH_HIGH + 1)))


def mesh_settings(mesh):
    """What a network on the mesh 10.X.0.0/16 writes into its defaults: the master's VPN server and
    its groups, Tor's allow list, every node's mesh and master. 10.8 is what the modules assume."""
    x = mesh.split(".")[1]
    p = "10.%s." % x
    groups = {"guests": {"subnet": p + "1.0/24", "reach": ["nodes"], "peers": False},
              "pentest": {"subnet": p + "2.0/24", "reach": [], "peers": False},
              "devices": {"subnet": p + "3.0/24", "reach": ["all"], "admin": True},
              "routers": {"subnet": p + "4.0/24", "reach": ["all"]},
              "family": {"subnet": p + "5.0/24", "reach": ["apps"]}}
    # the stacks' bridge networks of a new network: 198.18.0.0/15 is for benchmarks (RFC 2544), routed nowhere and used by
    # no LAN, VPN, Docker or podman; the defaults of before (172.64.0.0/24, 172.128.0.0/24) are public ranges, 172.64/13
    # Cloudflare's: a machine could not reach real servers there (the owner, 18 Dec 2026: "move them to anything that is
    # better"). A network made before keeps its own.
    return {"master": {"mesh_subnet": mesh, "docker_subnet": "198.18.0.0/24",
                       "vpn-server": {"server_ip": p + "0.1", "wg_subnet": p + "0.0/24", "wg_default_address": p + "0.x",
                                      "groups": groups},
                       "tor": {"socks_policy_accept": mesh}},
            "node": {"mesh_subnet": mesh, "master_ip": p + "0.1", "docker_subnet": "198.18.1.0/24"}}


def suggest(subnet, n, gateway=""):
    """A fixed address to suggest for the n-th machine: .30 and up in the router's own /24,
    which routers rarely hand out."""
    try:
        net = ipaddress.ip_network(subnet)
        near = ipaddress.ip_network("%s/24" % gateway, strict=False) if gateway and net.prefixlen < 24 else net
    except ValueError:
        return ""
    addr = ipaddress.ip_address(int(near.network_address) + (30 if near.prefixlen <= 24 else 2) + n)
    return "%s/%d" % (addr, net.prefixlen) if addr in net else ""


def apps_catalogue():
    """The apps a machine on site may run, for the first run's picker: ([{category, apps: [{name, title, text}]}],
    [{preset, title, apps}]), as Add machine has them (addflow.parts, addflow.starts)."""
    from kiwimodules import modules as modmod
    from . import addflow, roles as rolesmod
    ms = modmod.discover()
    mods = [{"name": n, "title": m.title, "summary": m.summary, "description": m.description, "category": m.category, "node_types": m.node_types}
            for n, m in ((n, ms.get(n)) for n in ms.names())]
    groups = [{"category": g, "apps": [x for x in xs if x["name"] not in ASKED]} for g, xs in addflow.parts(mods)]
    starts = addflow.starts([{"name": "node", "presets": rolesmod.discover()["node"].presets}])
    return [g for g in groups if g["apps"]], [{"preset": k, "title": PRESETS.get(k, t),
                                               "apps": list(ms_) + (["accounts"] if k in FILES_PRESETS and "accounts" not in ms_ else [])}
                                              for k, t, ms_ in starts]


def apps_of(n):
    """The apps a person ticked for a machine of the answers, or None: the preset's."""
    v = n.get("apps")
    if v is None or v == "":
        return None
    return list(dict.fromkeys(x for x in (re.split(r"[\s,]+", v) if isinstance(v, str) else [str(x) for x in v]) if x))


def machine_modules(n):
    """What a machine of the answers runs, its way onto the VPN with it: the mesh app, or the VPN client where it is named."""
    apps = apps_of(n)
    if apps is None:
        return preset_modules(n.get("preset") or "cloud")
    return ["vpn-client" if "vpn-client" in apps else "mesh"] + [x for x in apps if x not in VPN_APPS]


def _keeps_files(n):
    return any(x not in PLUMBING for x in machine_modules(n))


def picked_words(row):
    """What the pick of a server from the provider's list says. The page and Kiwi Server show the same."""
    out = "%s: its address is %s" % (row["label"], row["address"]) if row.get("address") else "%s: %s" % (
        row["label"], row.get("note") or providers.NO_ADDRESS)
    return out + (". Its login user is %s" % row["login"] if row.get("login") not in (None, "", "root") else "")


def questions(found=None):
    """The steps of a new fleet: what the terminal asks and what the app shows. A question
    marked `advanced` has an answer that works; it is asked only on request (`init --all`,
    the app's More settings). `check()` says what is wrong with an answer."""
    from . import unlock as unlock_words
    found = found or detect()
    groups, starts = apps_catalogue()
    hosters = providers.hosters()
    have_lan = bool(found["subnet"] and found["gateway"])
    keys = [{"value": "generate", "label": "Make a new SSH key for this network (recommended)"}]
    if found["ssh_key"]:
        keys.append({"value": found["ssh_key"], "label": "My own SSH key, %s" % found["ssh_key"].replace(os.path.expanduser("~"), "~", 1)})
    lan = ("your local network %s behind the router %s" % (found["subnet"], found["gateway"]) if have_lan
           else "no local network (this computer has no connection right now)")
    return [
        {"step": "Requirements", "id": "start",
         "intro": "Kiwi Server builds your own private network: your files, photos and passwords on machines of your "
                  "own, reachable from anywhere through your own VPN. You need three things.",
         "notes": ["A master: the one machine that is reachable from the Internet and that everything connects to. A "
                   "small rented server for a few euros a month is the usual choice. Your files are kept on site, not on it. "
                   "It can come later: until then your services open on site only.",
                   "A node: a machine on site that stays on, for your files: a mini PC or an old laptop. It can come later. For "
                   "an encrypted install of uCore or CoreOS it needs TPM 2.0 switched on and 4 GB of memory at first boot.",
                   "A USB stick (4 GB or more) for the install media of each machine on site, and about an hour.",
                   "Found on this computer: time zone %s, keyboard %s, %s."
                   % (found["timezone"], found["keyboard"], lan)],
         "questions": [
            {"id": "timezone", "label": "Time zone", "default": found["timezone"], "advanced": True},
            {"id": "keyboard", "label": "Keyboard of the machines", "default": found["keyboard"], "advanced": True,
             "help": "de, us, fr …: it matters when you type on one of them."},
            {"id": "locale", "label": "Language of the machines", "default": found["locale"], "advanced": True,
             "help": "Like de_DE.UTF-8 or en_US.UTF-8."},
            {"id": "domain", "label": "Name ending", "default": "home", "advanced": True,
             "help": "Your machines are called <name>.home. Keep home unless you know you need another; internal, corp "
                     "and mail are the other safe ones (not local)."},
            {"id": "mesh", "label": "VPN subnet", "default": free_mesh(found["subnet"]), "advanced": True,
             "help": "10.X.0.0/16, X chosen at random: a network you link with one day needs another one. "
                     "Change it only if X is in use where you are."},
            {"id": "admin_key", "label": "Admin SSH key", "type": "choice", "options": keys, "default": "generate",
             "advanced": True,
             "help": "This controller reaches your machines with an SSH key instead of a password. The network's own "
                     "SSH key travels with it when you later add another controller."},
            {"id": "store_keys", "label": "Keys of the secret store", "type": "choice", "default": store_keys_default(),
             "advanced": True,
             "options": [{"value": "combined", "label": "Hybrid (X25519 + ML-KEM-768)"},
                         {"value": "classic", "label": "Classic (X25519)"}],
             "help": "Hybrid stays safe if one of the two is broken, by a quantum computer too. Every controller then "
                     "needs age 1.3 or later."},
            {"id": "lan_subnet", "label": "Your local network", "default": found["subnet"], "advanced": have_lan,
             "help": "Like 192.168.1.0/24. Your router's settings page shows it."},
            {"id": "lan_gateway", "label": "Default gateway", "default": found["gateway"], "advanced": have_lan,
             "help": "Your router's address, like 192.168.1.1."}]},
        {"step": "The master", "id": "master",
         "intro": "The master is the machine reachable from the Internet that every other machine connects to over the VPN. Where does it run?",
         "questions": [
            {"id": "master_where", "label": "Where it runs", "type": "choice", "default": next(iter(hosters), "vps"),
             **({"help": "No master yet needs this machine's static IP address at home, and it could not find it here (it is "
                         "reached through a forwarded port): give it under On site."}
                if os.environ.get("KIWI_STARTER") == "1" and not found.get("this") else {}),
             "options": [{"value": p.id, "label": "A rented server at %s (untested). %s" % (p.name, "Kiwi Server installs it for you" if providers.installs(p.id) else
                                                                                         providers.iso_way(p.id)) if p.untested else
                          "A rented server at %s (%s)" % (p.name, "Kiwi Server installs it for you" if providers.installs(p.id) else "you start it from the install media")}
                         for p in hosters.values()] + [
                {"value": "vps", "label": "A rented server somewhere else (you start it from the install media)"},
                {"value": "home", "label": "A machine on site (your router must pass a port on to it)"},
                {"value": "none", "label": "No master yet: my services open on site only (a master can come later)"}]},
            {"id": "provider_server", "label": "Your server there", "type": "lookup", "lookup": "master_where",
             "when": "master_where in %s" % ",".join(hosters),
             "names": {p.id: p.name for p in hosters.values()},
             "keys": {p.id: [dict(f) for f in p.fields] for p in hosters.values() if p.fields},
             "installs": {k: providers.iso_words(k) for k in hosters if providers.iso_words(k)},
             "help": "Log in at the hosting provider, in your browser or with an API key. Kiwi Server then lists your servers and takes the address "
                     "of the one you pick; nothing is changed there yet. Without it, type the address below."},
            {"id": "master_address", "label": "Public IP address", "required": True, "when": "master_where in %s" % ",".join(list(hosters) + ["vps", "home"]),
             "help": "A rented server: a DNS name of yours that points at it, or the IPv4 address your hosting provider shows, "
                     "like 203.0.113.7. At home: a name from a dynamic DNS service that points at your router, like "
                     "myhome.example.org. Your phones and machines connect to it: by a name they also find it at another IP "
                     "address, by an IP address only there."},
            {"id": "exit", "label": "How your devices reach the Internet on the VPN", "type": "choice", "default": "direct", "when": "master_where in %s" % ",".join(list(hosters) + ["vps", "home"]),
             # (a second VPN behind the master is a choice, not the default: the owner, 24 Dec 2026)
             "options": [{"value": "direct", "label": "Through the master's own connection (simplest)"},
                         {"value": "riseup", "label": "Through Riseup (free, no account; run by volunteers, slower)"}] + [
                # (`group` and `short`: a list that can have headings puts the providers under one, after the two simple
                # ways. Kiwi's session, 16 Dec 2026: eleven choices in a row for a first network)
                {"value": k, "label": ("Through " + v[0] + " (more private; needs an account there)") if k != "custom" else
                 "Through another VPN provider (its WireGuard config)",
                 "group": "Through a VPN provider (more private; needs an account there)",
                 "short": v[0] if k != "custom" else "Another one, with its WireGuard config"} for k, v in EXITS.items()]},
            {"id": "exit_key", "label": "WireGuard private key", "secret": True, "required": True, "when": "exit in mullvad,protonvpn,nordvpn,surfshark,airvpn,windscribe,ivpn,fastestvpn,custom",
             "help": "The PrivateKey line of a WireGuard config from your provider: Mullvad at mullvad.net, Proton at "
                     "account.proton.me, NordVPN in your Nord Account, the others on their account's WireGuard or manual "
                     "setup page. It is kept in the secret store (a network made without one keeps it in its fleet file)."},
            {"id": "exit_address", "label": "Tunnel address", "required": True, "when": "exit in mullvad,surfshark,airvpn,windscribe,ivpn,fastestvpn,custom",
             "help": "The Address line of the same config, its IPv4 part, like 10.66.1.2/32."},
            {"id": "exit_psk", "label": "Pre-shared key", "secret": True, "when": "exit in airvpn,windscribe,custom",
             "help": "The PresharedKey line of the same config. AirVPN and Windscribe have one; another provider's config may. "
                     "It is kept in the secret store (a network made without one keeps it in its fleet file)."},
            {"id": "exit_peer", "label": "Server public key", "required": True, "when": "exit == 'custom'",
             "help": "The PublicKey line under [Peer] in the same config."},
            {"id": "exit_endpoint", "label": "Server address and port", "required": True, "when": "exit == 'custom'",
             "help": "The Endpoint line under [Peer], like 185.65.135.1:51820. An address, not a name."},
            {"id": "exit_country", "label": "Exit country", "default": "Germany", "when": "exit in mullvad,protonvpn,nordvpn,surfshark,airvpn,windscribe,ivpn,fastestvpn"},
            {"id": "master_name", "label": "Name", "default": random.choice(MASTERS), "advanced": True, "when": "master_where in %s" % ",".join(list(hosters) + ["vps", "home"])},
            {"id": "master_disk", "label": "Its disk", "default": "auto", "advanced": True, "when": "master_where in %s" % ",".join(list(hosters) + ["vps", "home"]),
             "help": "auto: the install finds the machine's one disk. A device like /dev/vda when it has several. "
                     "Everything on it is erased."}]},
        {"step": "On site", "id": "home",
         "intro": ("The machines on site. This machine is the first: it keeps your files. More can come later."
                   if found.get("this") else
                   "The machines on site. Add the one that will keep your files; more can come later."),
         "questions": [
            {"id": "nodes", "label": "Machines on site", "type": "machines", "default": [],
             "add": "Add machine",
             "none": "Without a machine on site you get the VPN and the DNS server (Pi-hole), and no place for your files yet.",
             "fields": [{"id": "preset", "label": "Preset", "type": "choice", "default": "cloud",
                         "options": [{"value": k, "label": v} for k, v in PRESETS.items()]},
                        {"id": "apps", "label": "Apps", "type": "apps", "preset": "preset", "groups": groups, "starts": starts,
                         "help": "The preset's, and what else it runs. You can change them later too."},
                        {"id": "address", "label": "Static IP address", "default_from": "suggest",
                         "help": "A static IP address in your local network. The one suggested does not answer right now, "
                                 "so it looks free. Empty: your router gives it one."},
                        {"id": "name", "label": "Name", "default_from": "fruits", "advanced": True},
                        {"id": "target", "label": "Operating system", "type": "choice", "default": "ucore", "advanced": True,
                         "options": [{"value": "ucore", "label": "uCore (updates itself, rolls back)"},
                                     {"value": "debian", "label": "Debian 13"}]},
                        {"id": "disk", "label": "Its disk", "default": "auto", "advanced": True,
                         "help": "auto: the install finds the machine's one disk. A device like /dev/nvme0n1 when it has "
                                 "several. Everything on it is erased."}]},
            # When the machines unlock their disks without a person (docs/design/unlock.md): the network's default
            {"id": "at_boot", "label": "At boot", "type": "choice", "default": "automatic", "advanced": True,
             "options": [{"value": v, "label": label, "sub": line} for v, label, line in unlock_words.AT_BOOT],
             "help": "First machine here: you unlock it in Kiwi. A second machine here adds Tang for this one."}]},
        {"step": "Backups", "id": "backups",
         "intro": "Choose where to keep your encrypted nightly backups. Later leaves your files with no backup.",
         "questions": [
            {"id": "backup", "label": "Where backups go", "type": "choice", "default": "later",
             "options": [{"value": "machine", "label": "Another machine on site"},
                         {"value": "outside", "label": "An outside provider (a storage box, a WebDAV folder)"},
                         {"value": "later", "label": "Later (until then a broken disk takes your files with it)"}]},
            {"id": "backup_url", "label": "Offsite URL", "required": True, "when": "backup == 'outside'",
             "help": "A Hetzner Storage Box: sftp://u12345.your-storagebox.de:23/kiwi. A Nextcloud: "
                     "https://HOST/remote.php/dav/files/USER/kiwi. Any other WebDAV folder: https://HOST/PATH. Any SFTP "
                     "account: sftp://HOST:PORT/FOLDER. The provider cannot read what it keeps, not even the names."},
            {"id": "backup_user", "label": "Offsite user name", "required": True, "when": "backup == 'outside'"},
            {"id": "backup_password", "label": "Offsite password", "secret": True, "required": True, "when": "backup == 'outside'",
             "help": "It is kept in the secret store (a network made without one keeps it in its fleet file). A Nextcloud "
                     "with a second login factor needs an app password."}]},
        {"step": "Keys", "id": "keys",
         "intro": "Kiwi Server now makes every key and password of your network and keeps them in the secret store on "
                  "this controller. You get a recovery key, shown once: write it down. It opens the secret store if "
                  "this controller is lost. (kiwi-server init --no-store makes none: then they stay in plain files.)",
         "notes": ["If you have a master, set it up first. Put your phone or computer on its VPN before you set up the first node."],
         "questions": [
            {"id": "admin_account", "label": "Admin account", "default": admin_name(), "advanced": True,
             "help": "Your account in the Accounts app: logs in to the control page, admin in its apps. Empty: none."}]},
    ]


def admin_name():
    """The first admin's account name, from this computer's user name: lowercase letters, digits, - and _."""
    import getpass
    try:
        n = re.sub(r"[^a-z0-9_-]", "", getpass.getuser().lower())
    except (KeyError, OSError):
        n = ""
    return n if re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", n) and n not in ("root", "core", "kiwi", "admin") else ""


def with_accounts(nodes, on=True):
    """The Accounts app on the first machine that keeps files (backlog 187, the owner 17 Dec 2026: the default for
    organisations), so admins log in by their own account from the start. One per network: a second one ticked is
    dropped. A machine whose apps were ticked without it keeps them so: taken off on purpose."""
    out = [dict(n) for n in nodes]
    have = [i for i, n in enumerate(out) if "accounts" in machine_modules(n)]
    for i in have[1:]:
        out[i]["apps"] = [x for x in machine_modules(out[i]) if x not in ("accounts", "mesh")]
    if have or not on:
        return out
    first = next((i for i, n in enumerate(out) if apps_of(n) is None and _keeps_files(n)), None)
    if first is not None:
        out[first]["apps"] = [x for x in machine_modules(out[first]) if x != "mesh"] + ["accounts"]
    return out


# addresses that only exist inside a home or a provider's network: no master can be reached there
_AT_HOME = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10")


def _name_ok(n):
    return bool(config._LABEL.match(n or ""))


def master_problem(addr):
    """What is wrong with a master's public address or name, in a sentence, or ""."""
    addr = str(addr or "").strip()
    if not addr:
        return "The master's address is needed: it is what your phones and machines connect to."
    try:
        ip = ipaddress.ip_address(addr)
        if any(ip in ipaddress.ip_network(n) for n in _AT_HOME if ip.version == 4) or ip.is_loopback or ip.is_link_local:
            return ("%s is an address inside a local network: nothing on the Internet can reach it. "
                    "Give the public IP address your hosting provider shows, or a dynamic DNS name for a master on site." % addr)
    except ValueError:
        if not re.fullmatch(r"(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", addr.lower()):
            return "That is neither an address like 203.0.113.7 nor a name like vpn.example.org."
    return ""


def check(a):
    """{question id: what is wrong, in a sentence} for these answers; a machine's fields are
    `nodes.<number>.<field>`. Empty when all is well."""
    bad = {}
    d = str(a.get("domain") or "home").strip(".").lower()
    if not d or not all(config._LABEL.match(x) for x in d.split(".")):
        bad["domain"] = "The name ending is made of letters, digits and hyphens, like home or my.corp."
    else:
        adv = config.domain_advice(d)
        if adv and adv[0] == "error":
            bad["domain"] = adv[1]
    if a.get("at_boot") not in (None, "", "automatic", "planned", "on-demand"):
        bad["at_boot"] = "At boot is Automatic, Planned restarts or On demand."
    mesh = str(a.get("mesh") or "").strip()
    if mesh:
        m = re.fullmatch(r"10\.(\d{1,3})\.0\.0/16", mesh)
        if not m or not (1 <= int(m.group(1)) <= 254):
            bad["mesh"] = "Like 10.37.0.0/16: 10, a number from 1 to 254, then 0.0/16."
        else:
            try:
                lan = ipaddress.ip_network(str(a.get("lan_subnet") or ""), strict=False) if a.get("lan_subnet") else None
            except ValueError:
                lan = None
            if lan and lan.version == 4 and lan.overlaps(ipaddress.ip_network(mesh)):
                bad["mesh"] = "%s is your local network's: take another number." % mesh
    addr = str(a.get("master_address") or "").strip()
    if a.get("master_where") == "none":     # a network without a master (yet): docs/design/no-master.md
        if not [n for n in a.get("nodes") or [] if n.get("address")]:
            bad["nodes"] = ("Without a master, the network is the machines on site: add one, with its address. "
                            "Its services answer there.")
        for i, n in enumerate(a.get("nodes") or []):
            if not n.get("address"):
                bad["nodes.%d.address" % i] = "Without a master, each machine needs its static IP address on site."
            apps = [x for x in apps_of(n) or [] if x in NEED_MASTER]
            if apps:
                bad["nodes.%d.apps" % i] = "%s need%s the VPN, which comes with a master: untick %s for now." % (
                    " and ".join([", ".join(apps[:-1])] * (len(apps) > 1) + apps[-1:]), "s" if len(apps) == 1 else "", "it" if len(apps) == 1 else "them")
            elif apps_of(n) is None and n.get("preset") in GATEWAYS:
                bad["nodes.%d.preset" % i] = ("A gateway node leads the site into the VPN and out through it: it comes "
                                              "with a master. Take Files and passwords for now.")
    elif master_problem(addr):
        bad["master_address"] = master_problem(addr)
    if a.get("exit") in EXITS:
        _exit_answers(a)
        name, needs_addr, needs_psk, where = EXITS[a["exit"]]
        # (a key is letters and digits: blanks around it are cut off here as in make, never kept as part of it)
        if not str(a.get("exit_key") or "").strip():
            bad["exit_key"] = "The PrivateKey line of a WireGuard config is needed: %s." % where
        if needs_addr:
            try:
                ipaddress.ip_interface(str(a.get("exit_address") or ""))
            except ValueError:
                bad["exit_address"] = "The Address line of the same config is needed, like 10.66.1.2/32."
        if needs_psk and not str(a.get("exit_psk") or "").strip():
            bad["exit_psk"] = "%s needs the PresharedKey line of the same config." % name
        if a["exit"] == "custom":
            if not re.fullmatch(r"[A-Za-z0-9+/]{42,43}=?", str(a.get("exit_peer") or "").strip()):
                bad["exit_peer"] = "The PublicKey line under [Peer] is needed: 44 letters and digits ending in =."
            host, _, port = str(a.get("exit_endpoint") or "").strip().rpartition(":")
            try:
                ipaddress.ip_address(host.strip("[]"))
                if not 0 < int(port) < 65536:
                    raise ValueError
            except ValueError:
                bad["exit_endpoint"] = "The Endpoint line under [Peer] is needed as an address and port, like 185.65.135.1:51820."
    names = []          # (without a master its name is no machine's: a machine on site may have it)
    if a.get("master_where") != "none":
        names.append(a.get("master_name") or "")
        if not _name_ok(names[0]):
            bad["master_name"] = "A name is made of lowercase letters, digits and hyphens."
    net = None
    try:
        net = ipaddress.ip_network(str(a.get("lan_subnet") or ""))
    except ValueError:
        if a.get("nodes"):
            bad["lan_subnet"] = "Your local network is needed for a machine on site, like 192.168.1.0/24."
    if a.get("lan_gateway"):
        try:
            ipaddress.ip_address(str(a["lan_gateway"]))
        except ValueError:
            bad["lan_gateway"] = "A default gateway looks like 192.168.1.1."
    if not a.get("lan_gateway"):
        # (a machine with a fixed address and no gateway was written, and the file did not validate)
        for i, n in enumerate(a.get("nodes") or []):
            if n.get("address"):
                bad.setdefault("lan_gateway", "The default gateway is needed for a machine with a static IP address, like 192.168.1.1.")
                if a.get("master_where") != "none":
                    bad.setdefault("nodes.%d.address" % i, "A static IP address needs the default gateway, and that one is empty. "
                                                           "Leave this empty: your router gives the machine an address.")
    seen = set()
    for i, n in enumerate(a.get("nodes") or []):
        name = n.get("name") or ""
        if not _name_ok(name):
            bad["nodes.%d.name" % i] = "A name is made of lowercase letters, digits and hyphens."
        elif name in names:
            bad["nodes.%d.name" % i] = "Two machines are called %s." % name
        names.append(name)
        if n.get("preset", "cloud") not in PRESETS:
            bad["nodes.%d.preset" % i] = "%s is not one of %s." % (n.get("preset"), ", ".join(PRESETS))
        elif apps_of(n) is not None:
            known = {x["name"] for g in apps_catalogue()[0] for x in g["apps"]} | set(VPN_APPS)
            odd = [x for x in apps_of(n) if x not in known]
            if odd:
                bad["nodes.%d.apps" % i] = "%s is no app a machine on site can run here." % ", ".join(odd)
            elif not apps_of(n):
                bad["nodes.%d.apps" % i] = "Tick one app at least, or take the preset VPN only."
        if n.get("address"):
            try:
                iface = ipaddress.ip_interface(str(n["address"]) if "/" in str(n["address"]) or net is None
                                               else "%s/%d" % (n["address"], net.prefixlen))
                if net is not None and iface.ip not in net:
                    bad["nodes.%d.address" % i] = "%s is not in your local network %s." % (iface.ip, net)
                elif str(iface.ip) == str(a.get("lan_gateway") or ""):
                    bad["nodes.%d.address" % i] = "%s is the default gateway." % iface.ip
                elif str(iface.ip) in seen:
                    bad["nodes.%d.address" % i] = "Two machines have the address %s." % iface.ip
                seen.add(str(iface.ip))
            except ValueError:
                bad["nodes.%d.address" % i] = "An address looks like 192.168.1.30."
        for key in ("disk",):
            v = str(n.get(key) or "auto")
            if v != "auto" and not v.startswith("/dev/"):
                bad["nodes.%d.%s" % (i, key)] = "auto, or a device like /dev/nvme0n1."
    backup = a.get("backup") or "later"
    if backup not in ("later", "machine", "outside"):
        bad["backup"] = "%s is not one of machine, outside, later." % backup
    elif backup != "later" and a.get("master_where") == "none":
        bad["backup"] = "Backups go over the VPN: they come with a master. Take Later for now."
    elif backup != "later" and not a.get("nodes"):
        bad["backup"] = "There is no machine on site yet, so nothing to back up. Take Later for now."
    elif backup == "machine" and len(a.get("nodes") or []) < 2:
        bad["backup"] = "That needs a second machine on site. Take an outside provider, or Later."
    if backup == "outside":
        if not re.fullmatch(r"(https|sftp)://[^\s/]+(/\S*)?", str(a.get("backup_url") or "").strip()):
            bad["backup_url"] = "It starts with sftp:// or https://, like sftp://u12345.your-storagebox.de:23/kiwi."
        if not str(a.get("backup_user") or "").strip():
            bad["backup_user"] = "The user name of your account there is needed."
        if not a.get("backup_password"):
            bad["backup_password"] = "The password of your account there is needed."
    v = str(a.get("master_disk") or "auto")
    if v != "auto" and not v.startswith("/dev/"):
        bad["master_disk"] = "auto, or a device like /dev/vda."
    if a.get("this_address") and [str(n.get("address") or "").split("/")[0] for n in a.get("nodes") or []].count(
            str(a["this_address"])) != 1:
        bad["nodes"] = "This machine is the first one on site, at %s: it cannot be left out." % a["this_address"]
    return bad


def _answers_valid(a):
    bad = check(a)
    if bad:
        raise KiwiError(next(iter(bad.values())))
    return str(a.get("domain") or "home").strip(".").lower()


def preset_modules(preset):
    """The parts a preset of the node role stands for."""
    from . import roles as rolesmod
    with open(os.path.join(rolesmod.roles_dir(), "node", "role.yaml")) as fh:
        return list(yaml.safe_load(fh)["presets"][preset]["modules"])


def _back_up(a, hosts, domain):
    """The answer about backups, as apps of the machines on site: every one gets `backup` (a gateway has settings of
    its own, and a Tang server its keys), with a restore test every week. With another machine: the files go to one
    that keeps no files, else to the next that does, and that one's own go to the first with files; a machine with Backup
    server ticked takes them all instead. With an outside provider: one machine is the backup server of all, its own too
    (the ticked one first), and its offsite copy goes there. (A backup server takes every machine that names it:
    cli.backup_clients_of.)"""
    if (a.get("backup") or "later") == "later":
        return
    nodes = [n["name"] for n in a.get("nodes") or []]
    keep = [n["name"] for n in a.get("nodes") or [] if _keeps_files(n)] or nodes[:1]
    rest = [n for n in nodes if n not in keep]
    # a machine with Backup server ticked is the one meant: it comes first (the lab of backlog 510: the gateway got it)
    ticked = [n["name"] for n in a.get("nodes") or [] if "backup-server" in (apps_of(n) or []) and n["name"] in rest]
    rest = ticked + [n for n in rest if n not in ticked]

    def give(name, part, settings):
        node = hosts[name]["node"]
        node["modules"] = [x for x in node.get("modules") or preset_modules(node["preset"]) if x != part] + [part]
        node.setdefault(part, {}).update(settings)

    if a["backup"] == "outside":
        server = (rest or keep)[0]
        to = {n: server for n in nodes}
        give(server, "backup-server", {"offsite_url": str(a["backup_url"]).strip(), "offsite_user": str(a["backup_user"]).strip(),
                                       "offsite_password": str(a["backup_password"])})
    elif ticked:        # every machine's backups go there, and its own to the first with files
        to = {n: ticked[0] for n in nodes}
        to[ticked[0]] = keep[0]
    else:
        to = {n: rest[0] if rest else keep[(i + 1) % len(keep)] for i, n in enumerate(keep)}
        to.update({n: keep[0] for n in rest})
    if a["backup"] != "outside":
        for server in dict.fromkeys(to.values()):
            give(server, "backup-server", {})
    for name in nodes:
        give(name, "backup", {"servers": ["https://backup.%s.%s" % (to[name], domain)], "restore_test": "weekly"})


def make(answers, fleet_dir, run=None):
    """The fleet file's data for these answers, and what was made beside it. With `this_address`
    (a machine the starter stick installed), the node at that address is the machine this runs
    on: it is not installed again and carries the control part. `run`: the util.Made that notes each file made."""
    run = run or util.Made()
    a = dict(answers)
    a.setdefault("master_name", random.choice(MASTERS))
    domain = _answers_valid(a)
    made = []
    a["nodes"] = with_accounts(a.get("nodes") or [], a.get("accounts", True) is not False)
    first_admin = str(a.get("admin_account") or "").strip().lower()
    if first_admin:
        if not re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", first_admin):
            raise KiwiError("admin account: lowercase letters, digits, - and _, starting with a letter")
        # (the control node makes it once the Accounts app answers: control.first_admin_tick). Also without the app among
        # the answers: it comes later (the simulated network, 26 Dec 2026: added later, it had no admin account)
        pending = os.path.join(fleet_dir, "secrets", "accounts", "first-admin")
        run.folder(os.path.dirname(pending))
        with run.file(pending):
            util.write_text(pending, first_admin + "\n", 0o600)
        made.append(pending)
    if a.get("admin_key", "generate") == "generate":
        key = os.path.join(fleet_dir, "secrets", "admin_ed25519")
        if not os.path.isfile(key):
            run.folder(os.path.dirname(key))
            with run.file(key), run.file(key + ".pub"):
                r = subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "kiwi-%s" % domain, "-f", key],
                                   capture_output=True, text=True)
            if r.returncode != 0:
                raise KiwiError("ssh-keygen: %s" % r.stderr.strip()[:200])
            made.append(key)
        ssh_key = "secrets/admin_ed25519.pub"
    else:
        ssh_key = a["admin_key"]
    # the network's SSH CA (sshca.py), from the start: a login at a machine says with its certificate who it is
    # (sshlogins.py), and a machine is known at a new address (trust, once the fleet file is written). The machines
    # trust it with their first apply
    ca = os.path.join(fleet_dir, "secrets", "ssh_ca")
    if not os.path.isfile(ca):
        run.folder(os.path.dirname(ca))
        with run.file(ca), run.file(ca + ".pub"):
            r = subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "kiwi ssh ca (%s)" % domain, "-f", ca],
                               capture_output=True, text=True)
        if r.returncode != 0:
            raise KiwiError("ssh-keygen: %s" % r.stderr.strip()[:200])
        made.append(ca)
    defaults = {
        "target": "ucore", "role": "bare", "domain": domain,
        "timezone": a.get("timezone") or "UTC", "locale": a.get("locale") or "en_US.UTF-8", "keyboard": a.get("keyboard") or "us",
        "admin": {"user": "core", "ssh_keys": [ssh_key], "groups": ["docker"], "ssh_password_auth": False},
        "network": {"dhcp": True},
        "updates": {"enabled": True, "days": ["Sun"], "time": "03:30", "length_minutes": 90},
        "install": {"on_done": "poweroff"},
        "tls": {"auto": True, "ca_dir": "secrets/ca", "name_constraints": [domain]},
        # a new network keeps the logs that name people briefly (privacy.py); one made before has none set
        "privacy": dict(privacy.NEW),
    }
    # the VPN's /16, at random unless chosen: two networks that link need their own
    defaults.update(mesh_settings(str(a.get("mesh") or "").strip() or free_mesh(str(a.get("lan_subnet") or ""))))
    m = a["master_name"]
    addr = str(a.get("master_address") or "").strip()
    master = {"modules": ["vpn-server", "dns", "tor", "reverse-proxy"], "dns": {"mullvad_socks": False},
              "vpn-server": {"wg_host": addr}}
    if a.get("exit") in EXITS:
        _exit_answers(a)
        name, needs_addr, _psk, _where = EXITS[a["exit"]]
        vc = {"vpn_provider": a["exit"], "wireguard_private_key": str(a["exit_key"]).strip()}
        if needs_addr:
            vc["wireguard_addresses"] = str(a["exit_address"]).strip()
        if str(a.get("exit_psk") or "").strip():
            vc["wireguard_preshared_key"] = str(a["exit_psk"]).strip()
        if a["exit"] == "custom":
            host, _, port = str(a["exit_endpoint"]).strip().rpartition(":")
            vc.update(wireguard_public_key=str(a["exit_peer"]).strip(), wireguard_endpoint_ip=host.strip("[]"),
                      vpn_endpoint_port=int(port))
        else:   # Windscribe sorts its servers by region, which are countries there
            vc["server_regions" if a["exit"] == "windscribe" else "server_countries"] = a.get("exit_country") or "Germany"
        master = {"vpn-client": vc, "vpn-server": {"wg_host": addr}}
    elif a.get("exit") == "riseup":     # its certificate comes at the first apply (riseup.py)
        master = {"vpn-client": {"vpn_provider": "riseup"}, "vpn-server": {"wg_host": addr}}
    alone = a.get("master_where") == "none"
    if a.get("master_where") == "home":     # its own connection is the home line: Tor only through a VPN exit there
        master["at_home"] = True
    # encrypted, as every machine (docs/design/encryption.md): its first start waits for the one-time
    # key of its media, which `next` gives it over SSH in its initramfs; the first apply puts its own
    # key in place, and the control node gives it that key after a restart
    if a.get("at_boot") in ("planned", "on-demand"):       # (automatic: as kiwi-server has it)
        defaults["unlock"] = dict(defaults.get("unlock") or {}, at_boot=a["at_boot"])
    hosts = {} if alone else {m: {"role": "master", "target": "debian", "disk": a.get("master_disk") or "auto", "master": master,
                                  "debian": {"encrypt": True}, "unlock": {"ssh": True}}}
    if hosts and master_target(a.get("master_where")):
        hosts[m]["target"] = master_target(a["master_where"])
        del hosts[m]["debian"]
    if a.get("master_where") in providers.PROVIDERS:
        hosts[m]["vps"] = {"provider": a["master_where"]}
        if a.get("provider_server"):    # picked from the hoster's list: the install knows which one
            hosts[m]["vps"]["server"] = a["provider_server"]
    try:
        prefix = ipaddress.ip_network(str(a.get("lan_subnet") or "")).prefixlen
    except ValueError:
        prefix = 24
    ring_host = None    # the first machine on site with a fixed address: it serves the ring `home`
    served = {}         # {Tang server at home: its machine} (AT_HOME)
    # A ring on the master for that first machine (`away`), only when the answers ask for it
    # (`master_ring: true`): a master is usually rented, and it then holds a key to the home. The first
    # run gave it to every network (2.169.0 to 2.332.0); the questions do not offer it.
    master_ring = bool(a.get("master_ring")) and not alone
    for n in a.get("nodes") or []:
        name = n["name"]
        node = {"preset": n.get("preset") or "cloud"}
        if sorted(machine_modules(n)) != sorted(preset_modules(node["preset"])):       # other apps than its preset's
            node["modules"] = machine_modules(n)
        if alone:       # no VPN: its home address stands in, and the first machine answers for the names
            node["vpn"] = False
            if node.get("modules"):
                node["modules"] = [x for x in node["modules"] if x not in VPN_APPS]
            if not [x for x in hosts.values() if "dns" in x["node"].get("modules", [])]:
                node["modules"] = ["dns"] + [x for x in node.get("modules") or preset_modules(node["preset"])
                                             if x not in VPN_APPS + ("dns",)]
        h = {"role": "node", "target": n.get("target") or "ucore", "disk": n.get("disk") or "auto", "node": node}
        if n.get("address"):
            address = str(n["address"]) if "/" in str(n["address"]) else "%s/%d" % (n["address"], prefix)
            h["network"] = {"dhcp": False, "address": address}
            if a.get("lan_gateway"):
                h["network"]["gateway"] = a["lan_gateway"]
            if a.get("this_address") and address.split("/")[0] == str(a["this_address"]):
                # the starter's system as it is, its address as the router gave it, and the control part:
                # `modules` replaces the preset's list, so it is that list and one more
                h["target"] = "coreos"
                del h["disk"]
                node["modules"] = (node.get("modules") or [x for x in preset_modules(node["preset"])
                                                          if not (alone and x in VPN_APPS)]) + ["control"]
                if a.get("lan_gateway"):
                    h["network"]["dns"] = [a["lan_gateway"]]
            # encrypted, as every machine (docs/design/encryption.md): the first machine with a fixed
            # address serves the ring `home`; the others open with it at boot, by themselves. The first
            # one opens with the key for its screen (a ring of its own cannot open itself)
            if ring_host is None:
                ring_host = name
                node["modules"] = (node.get("modules") or [x for x in preset_modules(node["preset"])
                                                           if not (alone and x in VPN_APPS)]) + ["tang"]
                node["tang"] = {"rings": {"home": AT_HOME["home"]}}
                served["home"] = name
                if master_ring:     # the master's ring `away` opens it, answering the home's address only
                    h["unlock"] = {"rings": ["away"]}
            else:
                h["unlock"] = {"rings": [r for r in AT_HOME if r in served]}
                if "house" not in served:       # the second machine runs one too: it unlocks the first
                    served["house"] = name
                    node["modules"] = (node.get("modules") or [x for x in preset_modules(node["preset"])
                                                               if not (alone and x in VPN_APPS)]) + ["tang"]
                    node["tang"] = {"rings": {"house": AT_HOME["house"]}}
                    if not hosts[ring_host].get("unlock", {}).get("rings"):
                        hosts[ring_host]["unlock"] = dict(hosts[ring_host].get("unlock") or {}, rings=["house"])
        if systems.get(h["target"]).MEDIA == "preseed":
            # encrypted, as every machine. Debian has no TPM to stand in: it is installed with a one-time
            # key of its media, which `next` gives it over SSH in its boot system at its first start, as
            # the master. (With a ring and no encrypted disk the new network did not validate; without
            # a ring it was installed plain.)
            h["debian"] = {"encrypt": True}
            h["unlock"] = dict({"ssh": True}, **(h.get("unlock") or {}))
        hosts[name] = h
    if ring_host and "unlock" in hosts.get(m, {}) and a.get("master_where") != "home":     # (one in RAM has no disk)
        # a rented master opens with the Tang server at home too, brought to it at boot: one way for every machine, and the
        # Tang server's own machine does it while the control node is away (the owner, 16 Dec 2026: "tang should be normal").
        # It is set up before that Tang server runs: the control node binds it as soon as it answers (Control.bind_tick)
        hosts[m]["unlock"].update(master_unlock([r for r in AT_HOME if r in served]))
    alone_there = hosts.get(ring_host) or {}
    if systems.get(alone_there.get("target")).MEDIA == "ignition" and not (alone_there.get("unlock") or {}).get("rings"):
        # no Tang server for it: after a power cut Kiwi sends its LUKS password to its boot system, so nobody has to stand
        # at its screen (backlog 133). Debian has Boot SSH above
        alone_there["unlock"] = dict(alone_there.get("unlock") or {}, ssh=True)
    if ring_host and master_ring:   # the ring `away` the first machine on site opens with (docs/design/encryption.md)
        master["modules"] = (master.get("modules") or ["vpn-client", "vpn-server", "dns", "tor", "reverse-proxy", "fail2ban"]) + ["tang"]
        master["tang"] = {"rings": {"away": "7501"}}
    _back_up(a, hosts, domain)
    for h in hosts.values():        # (ticked, and given anyway: once)
        if h["role"] == "node" and h["node"].get("modules"):
            h["node"]["modules"] = list(dict.fromkeys(h["node"]["modules"]))
        # the control node at home: Kiwi and Kiwi Server reach it from the home network by their token while the VPN is
        # away (never the page's login; backlog 116, the owner's yes 18 Dec 2026). Without a master the home network stands in for
        # the VPN: the page's own way in, so nothing of it is left to controllers alone (onto_the_vpn writes it when a master comes)
        if not alone and h["role"] == "node" and "control" in (h["node"].get("modules") or []) and a.get("lan_subnet") \
                and not (h["node"].get("control") or {}).get("controller_lans"):
            h["node"].setdefault("control", {})["controller_lans"] = [str(ipaddress.ip_network(str(a["lan_subnet"]), strict=False))]
    return {"defaults": defaults, "hosts": hosts}, made


def take_secrets(data, ms):
    """The passwords and keys the answers wrote for the machines' apps (a VPN provider's WireGuard key, the offsite
    password), taken out of `data`: [(machine, app, key, value)]. They go into the secret store and never into the fleet
    file (cli.cmd_init, control.Control.first_run), as `secrets keep` moves them for a file that has them. A block that
    is no app's (`variables`) is left as it is; an app `ms` does not know is an error, before anything of it is written."""
    out = []
    for name, h in (data.get("hosts") or {}).items():
        for m, given in (h.get(h.get("role")) or {}).items():
            if not isinstance(given, dict) or m == "variables":
                continue
            mod = ms.modules.get(m)
            if mod is None:         # which of its settings are secret is not known: none may reach the fleet file
                raise KiwiError("the app %s is missing in this Kiwi Server: update it. The fleet file was not written" % m)
            for st in mod.settings:
                if st.type == "secret" and given.get(st.key) not in (None, ""):
                    out.append((name, m, st.key, str(given.pop(st.key))))
    return out


def pins_there(folder):
    """The pins file of a folder that is to get a network, looked at before anything is written: KiwiError when it is
    broken (first_pins would stop at it halfway)."""
    path = os.path.join(folder, "secrets", "pins.json")
    if not os.path.lexists(path):
        return
    try:
        good = isinstance(json.loads(util.read_text(path)), dict)
    except (OSError, ValueError):
        good = False
    if not good:
        raise KiwiError("%s cannot be read as a pins file. Nothing was written: repair it, or move it away" % path)


def first_pins(path, held):
    """What take_secrets took, as the secret store's pins file for the fleet file at `path` (hostname/module/key, as
    `secrets keep` keeps them): {"pins.json": bytes} for Store.init(more=…), or {} when nothing was taken. A pins file
    that is there already keeps its pins; one the answers set too takes the answer, as typed now."""
    if not held:
        return {}
    fleet = config.Fleet.load(path)
    pins = dict(fleet.pins(), **{"%s/%s/%s" % (fleet.hosts[n].hostname, m, k): v for n, m, k, v in held})
    return {"pins.json": (json.dumps(pins, indent=1, sort_keys=True) + "\n").encode()}


def write(path, data, run=None):
    head = ("# A Kiwi Network fleet file, made by `kiwi-server init`. Every machine is under hosts: below;\n"
            "# what a machine does not set comes from defaults. kiwi-server validate checks it,\n"
            "# kiwi-server list says what each machine needs next. Docs: README.md, docs/modules.md\n")
    import yaml
    with (run or util.Made()).file(path, new=run is not None):
        util.write_text(path, head + yaml.safe_dump(data, sort_keys=False, default_flow_style=False), 0o600)


def trust(path, run=None):
    """The line that lets ssh believe the new network's SSH CA, into its known_hosts (sshca.trust, as a rotation and
    an apply write it). After `write`: the line names the machines of the fleet file at `path`."""
    from . import sshca
    fleet = config.Fleet.load(path)
    known = fleet.resolve_path("secrets/known_hosts")
    with (run or util.Made()).file(known):
        sshca.trust(fleet, known)


def next_steps(fleet_path):
    """What to say after the wizard: one command does the steps, one after the other."""
    return ["Your network is described. Now it gets built, one machine after the other:",
            "",
            "  kiwi-server next %s" % fleet_path,
            "",
            "It does the next step and says what it did. Run it again until it says everything runs.",
            "In Kiwi Server the same steps are buttons."]


def _wrap(text, indent=""):
    import textwrap
    return "\n".join(textwrap.wrap(text, 78, initial_indent=indent, subsequent_indent=indent))


# The exits a master can take: every VPN provider gluetun runs with WireGuard, and any other
# provider's WireGuard config ("custom"). (name, needs the Address line, needs a PresharedKey, where the config is made)
EXITS = {
    "mullvad": ("Mullvad", True, False, "mullvad.net: Account, WireGuard configuration"),
    "protonvpn": ("Proton VPN", False, False, "account.proton.me: VPN, WireGuard configuration"),
    "nordvpn": ("NordVPN", False, False, "your Nord Account: NordVPN, Manual setup"),
    "surfshark": ("Surfshark", True, False, "your Surfshark account: VPN, Manual setup, WireGuard"),
    "airvpn": ("AirVPN", True, True, "the AirVPN Client Area: Config Generator"),
    "windscribe": ("Windscribe", True, True, "windscribe.com: Config Generator, WireGuard"),
    "ivpn": ("IVPN", True, False, "ivpn.net: Account, WireGuard"),
    "fastestvpn": ("FastestVPN", True, False, "a WireGuard config FastestVPN's support sends you"),
    "custom": ("Another provider", True, False, "your provider's website: a WireGuard config file"),
}


def _exit_answers(a):
    """The answers of an earlier release (exit: mullvad, mullvad_key, …) as today's."""
    for old, new in (("mullvad_key", "exit_key"), ("mullvad_address", "exit_address"), ("mullvad_country", "exit_country")):
        if a.get(old) and not a.get(new):
            a[new] = a[old]
    return a


def _when(q, values):
    """Is this question asked? `key == 'value'`, or `key in a,b,c`."""
    w = q.get("when")
    if not w:
        return True
    if " in " in w:
        key, _, vals = w.partition(" in ")
        return str(values.get(key)) in vals.split(",")
    key, _, val = w.partition(" == ")
    return str(values.get(key)) == val.strip("'")


def ask(found=None, read=input, show=print, everything=False, lookup=None):
    """The questions in a terminal: Enter takes what is in brackets, a wrong answer is asked
    again. `everything` also asks what has an answer that works (the advanced ones).
    `lookup(provider, show)` looks a hoster account's servers up instead of asking for an
    address: it returns (rows of {id, address, label}, where the login's token is)."""
    found = found or detect()
    answers = {}

    def yes(prompt, default):
        """A yes or a no; Enter takes the default. Anything else is asked again: an address typed
        one line too early is not a no (seen in a dry run of the first steps, 17 Nov 2026)."""
        while True:
            got = read(prompt).strip().lower()
            if not got:
                return default
            if got in ("y", "yes", "j", "ja"):
                return True
            if got in ("n", "no", "nein"):
                return False
            show("   y or n, please.")

    def one(q, values, key, problems):
        """Ask until the answer passes. `problems()` is check() for the answers as they would be."""
        kind = q.get("type", "string")
        if q.get("help"):
            show(_wrap(q["help"], "   "))
        while True:
            if kind == "apps":
                base = next((s["apps"] for s in q["starts"] if s["preset"] == values.get(q["preset"])), [])
                show(_wrap("Now: %s." % (", ".join(base) or "none"), "   "))
                got = read("More apps, by name (? lists them, -NAME leaves one out, Enter: as it is): ").strip()
                if got == "?":
                    for g in q["groups"]:
                        show("   %s" % g["category"])
                        for x in g["apps"]:
                            show(_wrap("%s: %s" % (x["name"], x["text"] or x["title"]), "     "))
                    continue
                words = [w for w in re.split(r"[\s,]+", got) if w]
                out = {w[1:] for w in words if w.startswith("-")}
                value = [x for x in dict.fromkeys(base + [w for w in words if not w.startswith("-")]) if x not in out] if words else None
            elif kind == "choice":
                opts = q["options"]
                for n, o in enumerate(opts, 1):
                    show("   %d) %s" % (n, o["label"]))
                default = next((n for n, o in enumerate(opts, 1) if o["value"] == q.get("default")), 1)
                got = read("%s [%d]: " % (q["label"], default)).strip() or str(default)
                if not got.isdigit() or not 1 <= int(got) <= len(opts):
                    show("   A number from 1 to %d, please." % len(opts))
                    continue
                value = opts[int(got) - 1]["value"]
            elif kind == "bool":
                value = yes("%s [%s]: " % (q["label"], "Y/n" if q.get("default") else "y/N"), bool(q.get("default", False)))
            else:
                prompt = "%s%s: " % (q["label"], " [%s]" % q["default"] if q.get("default") else "")
                got = __import__("getpass").getpass(prompt) if q.get("secret") else read(prompt)
                # a password is taken as typed, "-" and blanks too; "-" leaves any other answer out, a WireGuard key as well
                if not q.get("secret") or q["id"] in ("exit_key", "exit_psk"):
                    got = got.strip()
                    value = "" if got == "-" else (got or q.get("default", ""))
                else:
                    value = got
                if q.get("required") and not value:
                    show("   This one is needed.")
                    continue
            values[q["id"]] = value
            msg = problems().get(key)
            if not msg:
                return value
            show(_wrap(msg, "   "))

    for step in questions(found):
        if step["id"] == "backups" and not answers.get("nodes"):
            answers["backup"] = "later"         # no machine on site: nothing to back up yet
            continue
        show("\n== %s ==" % step["step"])
        show(_wrap(step["intro"]))
        for note in step.get("notes") or []:
            show(_wrap(note, "  - ").replace("\n  - ", "\n    "))
        for q in step["questions"]:
            if not _when(q, answers):
                continue
            kind = q.get("type", "string")
            if kind == "machines":
                nodes = answers[q["id"]] = []
                taken = {answers.get("master_name")}
                while yes("\n%s? [%s]: " % (q.get("add", "Add machine"), "Y/n" if not nodes else "y/N"), not nodes):
                    node = {}
                    nodes.append(node)
                    free = [x for x in found.get("addresses") or [] if x not in [m.get("address") for m in nodes]]
                    for f in q["fields"]:
                        f = dict(f)
                        if f.get("default_from") == "fruits":
                            f["default"] = next((x for x in NODES if x not in taken), "node%d" % len(nodes))
                        elif f.get("default_from") == "suggest":
                            f["default"] = free[0] if free else ""
                            f["label"] += " (- for none)" if f["default"] else ""
                        if not _when(f, node):
                            continue
                        if f.get("advanced") and not everything:
                            node[f["id"]] = f.get("default", "")
                            continue
                        one(f, node, "nodes.%d.%s" % (len(nodes) - 1, f["id"]), lambda: check(answers))
                    taken.add(node["name"])
                    show("   %s: %s%s" % (node["name"], PRESETS.get(node.get("preset"), node.get("preset")),
                                          ", at %s" % node["address"] if node.get("address") else ""))
                if not nodes and q.get("none"):
                    show(_wrap(q["none"], "   "))
                continue
            if kind == "lookup":
                if lookup is None:
                    continue
                if q.get("help"):
                    show(_wrap(q["help"], "   "))
                who = providers.get(answers[q["lookup"]])
                if providers.iso_words(who.id):
                    show(_wrap(providers.iso_words(who.id), "   "))
                if not yes("Log in to %s now and pick your server from a list? [Y/n]: " % who.name, True):
                    continue
                try:
                    rows, token = lookup(who.id, show)
                except KiwiError as e:
                    show(_wrap("That did not work (%s). Type the address instead." % e, "   "))
                    continue
                if not rows:
                    show("   %s lists no server for this account. Type the address instead." % who.name)
                    continue
                pick = 0
                if len(rows) > 1:
                    for n, r in enumerate(rows, 1):
                        show("   %d) %s" % (n, r["label"]))
                    while True:
                        got = read("Which one becomes the master [1]: ").strip() or "1"
                        if got.isdigit() and 1 <= int(got) <= len(rows):
                            pick = int(got) - 1
                            break
                        show("   A number from 1 to %d, please." % len(rows))
                answers.update({q["id"]: rows[pick]["id"], "provider_token": token})
                if rows[pick]["address"]:       # (without one yet: the address is asked for below)
                    answers["master_address"] = rows[pick]["address"]
                show("   " + picked_words(rows[pick]))
                continue
            if q["id"] in answers:              # a lookup gave the answer already
                continue
            if (q.get("advanced") and not everything) or (kind == "choice" and len(q["options"]) == 1):
                answers[q["id"]] = q["options"][0]["value"] if kind == "choice" and len(q["options"]) == 1 else q.get("default", "")
                continue
            one(q, answers, q["id"], (lambda: check(answers)) if step["id"] == "backups" else
                (lambda: check(dict(answers, nodes=[]))))
    return answers
