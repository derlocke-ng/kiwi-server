"""Fleet configuration: load fleet.yaml, merge defaults into hosts, validate.

A fleet file has two sections:

    defaults:   applies to every host
    hosts:      name -> overrides (same keys as defaults, plus hostname)

Everything a role needs beyond the base system lives under a key named after
the role (`node-cloud:`, `master:`) and is described by that role's role.yaml —
this module only merges those blocks; roles.py validates them.
"""
import contextlib
import copy
import hashlib
import ipaddress
import difflib
import json
import os
import sys
import re
import time
import unicodedata
import urllib.parse

import yaml

from . import targets as systems
from .targets.armbian import armbian_build_ref, armbian_builder_problem  # noqa: F401 (public names)
from . import util
from .util import KiwiError
from kiwimodules.util import deep_merge as _deep_merge

TARGETS = {s.NAME: s.ABOUT for s in systems.every()}

_BLOCKS = sorted(systems.every(), key=lambda s: s.BLOCK_ORDER)

DAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")

DEFAULTS = {
    "target": systems.DEFAULT,
    "role": "bare",
    "hostname": None,
    "domain": "home",      # names are <service>.<host>.<domain>; see domain_advice() for the choice
    # machine: a part is named after its machine (paste.quince.home). service: a part that runs on
    # one machine only is named for itself (paste.home), and keeps that name when it moves (names.py)
    "names": "machine",
    "timezone": "UTC",
    "locale": "en_US.UTF-8",
    "keyboard": "us",
    "motd": "",
    "disk": None,
    # the disk encrypted (docs/design/encryption.md): its rings or, until they answer, the machine's
    # TPM open it at boot. false: installed plain, by choice, and said so on every page
    "encryption": True,
    "standby": {},        # a master's standby machines (docs/design/standby.md)
    "becomes_standby": False,     # a second master in use on its way back to a standby master (masters.stand_by writes it)
    "keep_ready": {},     # parts of this machine another machine keeps ready: {part: machine} (partstandby.py)
    "admin": {
        "user": "core",
        "password": None,
        "password_hash": None,
        "ssh_keys": [],
        "groups": [],
        "ssh_password_auth": False,
        "ssh_port": 22,
    },
    "network": {
        "interface": "",
        "dhcp": True,
        "address": None,
        "gateway": None,
        "dns": [],
        "iprange": None,
        "mask": None,
        # where the machine stands: machines of one site with fixed addresses in one LAN reach
        # each other there; a machine at another site (a branch office, for one) over the VPN, also
        # when its LAN has the same numbers as the home's (two routers of one make)
        "site": "home",
        # tagged interfaces (docs/design/lans.md, step 2): [{id: 20, address: 192.168.20.5/24, name: iot}]
        "vlans": [],
        # Wake-on-LAN: switched on at the card, so `kiwi-server wake` can start it when it is off;
        # its MAC is learned at each apply, or given here
        "wol": False,
        "mac": "",
    },
    # a machine that sleeps by day and wakes for the night's backups: {from: "06:00", until: "02:30"}
    # (asleep.py); empty: always awake
    "asleep": {},
    # off unless someone starts it (a workstation booted into the fleet's system now and then, for
    # its local AI, docs/design/ai.md): off is no problem, Wake (Wake-on-LAN) starts it
    "on_demand": False,
    "updates": {
        # When an update may REBOOT the machine. Updates themselves are fetched
        # continuously on every target; the window only gates the reboot.
        "enabled": True,
        "days": ["Sun"],
        "time": "03:30",
        "length_minutes": 90,
        # a new kiwi-server release: the control node updates itself and the network by itself, in its own
        # maintenance window (control.release_tick). Off: it says the release is out, and a person presses Update
        "release": False,
    },
    "install": {
        # What the install media do when the install is finished. poweroff: the
        # machine turns off, so the stick or the provider's ISO can be removed
        # before it ever boots again — media that stay first in the boot order
        # would otherwise reinstall on every boot. reboot: straight into the
        # installed system (a VM whose ISO you detach by hand).
        "on_done": "poweroff",
        # a machine at another site, behind a router nothing at home reaches: its install media
        # bring a one-time way onto the VPN, and its first apply comes over the mesh (join.py)
        "over_vpn": False,
    },
    "vps": {
        # the machine at a provider, for `kiwi-server vps`: netcup's id, name or
        # nickname of the server. Empty: looked up by a master's wg_host.
        "server": None,
        # the hoster, when kiwi-server can install there by itself (providers.py)
        "provider": None,
    },
    **{s.BLOCK: s.DEFAULTS for s in _BLOCKS},
    "unlock": {
        # the Tang rings that may open this machine's disk at boot (the tang module serves them)
        "rings": [],
        "threshold": 1,
        # At boot (docs/design/unlock.md, tangkeys.py): automatic, unlocked without a person after every restart; planned,
        # only after a restart that Kiwi made (an update, Reboot, Power on); on-demand, it waits for Unlock disk every time.
        # Nothing of it touches the disk: its Tang servers stay silent for it
        "at_boot": "automatic",
        # how long Unlock disk, "Unlock it too" and a planned restart let its Tang servers answer for it, in minutes
        "minutes": 5,
        # under defaults: only: Pause automatic unlock, the network's one switch: every automatic machine acts as planned
        "paused": False,
        # under defaults: only: At boot of a VPN group's PCs and laptops, {secure-dev: on-demand}: after a PC's own, before the network's
        "groups": {},
        "via": {},        # ring -> URL, where the LAN is not the way to it
        "ssh": None,      # Boot SSH, an SSH server in the initramfs for its LUKS password: None lets the fleet decide
        "ssh_from": [],   # where it may be used from (CoreOS only: Dropbear has no from=)
        # a control node: the ring (on another machine) that opens its secret store by itself after a
        # restart, so that nobody has to log in after a power cut. Empty: the password, every time.
        "control": "",
        # how many of those rings must answer at once (clevis sss): 1, any one of them
        "control_threshold": 1,
        # the leash (docs/design/control-plane.md): this machine restarts into its locked state when
        # the rings at its own site have not answered for this many minutes, after it saw them since
        # boot: carried off, it locks itself. 0: no leash. A whole house without its network for that
        # long restarts too, so it is for machines that hold something worth it.
        "leash": 0,
        # Self-unlock (selfunlock.py): its TPM unlocks its disk at one restart. How many hours it waits for that restart
        # once a person turned it on; `self: updates`: turned on for the restart of an update too, in its maintenance
        # window and by Update. Off by default: a machine stolen while it is on unlocks its own disk.
        "self_hours": 8,
        "self": "off",
        # openers (docs/design/unlock.md): the machines that open the way into this one's boot system
        # for a ring of theirs when it waits away from home. Empty (None): every ring's own machine
        # whose disk is encrypted; a list: only those.
        "openers": None,
    },
    "tls": {
        # certificates for hosts that run the reverse proxy and bring none:
        # one fleet CA in ca_dir (next to the fleet file), one wildcard
        # certificate per host, the CA trusted on every machine built
        "auto": True,
        "ca_dir": "secrets/ca",
        "days": 3650,          # the CA
        "cert_days": 825,      # each host certificate (what browsers still accept)
        "name_constraints": [],  # e.g. [kiwi]: the CA may only sign names under these domains
        "ca_key": "rsa4096",   # the CA's key: rsa4096, ecdsa-p384, ecdsa-p256 or ed25519 (certs.CA_KEYS); a
                               # new CA (a new network, or `rotate ca`) is made with it
    },
    "post_script": "",
    # the hardware watchdog, where the machine has one: a machine that hangs, also in the
    # middle of a restart, is reset by it (roles.render_script, ks_watchdog)
    "watchdog": True,
    # the machine's own firewall (baseline.py, docs/design/debian-baseline.md): only SSH and what its modules open may
    # reach it. false: no firewall from the network. Debian, Armbian and Fedora CoreOS; uCore has firewalld
    "firewall": True,
    # more ports open on this machine, for a service of a person's own: [8123/tcp, 5000-5010/udp]. On uCore in firewalld
    "open_ports": [],
    # data disks beside the system disk: "LABEL=data /mnt/data" or {device, at, format}. Mounted
    # before the role and its services start; never erased (mounts_of, roles.render_script)
    "mounts": [],
    # warnings this machine does not show (facts.QUIETABLE): an unencrypted disk on purpose, say.
    # They stay as notes; nothing that says something is broken can be left out
    "quiet": [],
    # what the control node may do by itself when a machine is gone (watchdog.py, design/recovery.md)
    "recovery": {
        "master": {"after": 15, "do": "tell"},
        "node": {"after": 60, "do": "tell"},
        "unlock": True,
        # days the old data of a moved app stays on the machine it left; then the control node removes it (partmove.py,
        # the owner, 18 Dec 2026). 0: kept
        "old_data_days": 30,
    },
    # how much the network needs each app: {part: {need}} (policy.py ignores an old lost key)
    "parts": {},
    # what happens in which case, as the admins wrote it beforehand (runbook.py, design/runbook.md)
    "runbook": [],
    # where messages go when something is wrong, and when it is fine again (notify.py, health.py)
    "notify": {
        "mail": {"to": [], "host": "", "port": 0, "tls": "starttls", "user": "", "password": "", "from": ""},
        "ntfy": {"url": "", "token": ""},
        # who else gets an emergency: other members of the network, or the company that runs it
        "team": {"mail": [], "ntfy": "", "ntfy_token": ""},
        "webhook": {"url": ""},
        "heartbeat": "",
        "after": 10,
    },
    # how many days the logs that name people are kept (privacy.py; docs/design/compliance.md).
    # None: as before, each log as its program keeps it
    "privacy": {"logs_days": None, "dns_days": None, "audit_days": None},
    # when the control page locks itself (pagelock.py): 5, 15, 30, 60 minutes unused or never. None: pagelock.DEFAULT
    "security": {"lock_after": None},
    "lan": {
        # groups of the local network: a subnet on site given what it may reach (docs/design/lans.md)
        "groups": {},
    },
    "backup": {
        # the fleet directory itself (fleet file, secrets/, the CA), encrypted,
        # to these hosts after every render or build — kiwi-server restore
        # brings it back on a fresh machine
        "hosts": [],
        "passphrase_file": "",
        "keep": 10,
        "extra": [],
    },
}

# The top-level label of the fleet's domain decides whether a name can leak or
# be registered by a stranger:
#   home corp mail   not given out today
#   internal         reserved for private use (2024); arpa: home.arpa is the IETF's
#   test             reserved for testing, never delegated
#   local            mDNS (RFC 6762): Apple devices and systemd-resolved never ask a DNS server
#   lan              unreserved, and what OpenWrt and many routers call their own LAN
#   anything public  a lookup that escapes the mesh reaches the registry, and anyone can
#                    register the name with a browser-trusted certificate (.kiwi, .dev, .box …)
PRIVATE_TLDS = frozenset(("home", "corp", "mail", "internal", "arpa", "test"))
with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "tlds.txt")) as _fh:
    PUBLIC_TLDS = frozenset(x for line in _fh if not line.startswith("#") for x in line.split()) - PRIVATE_TLDS


def public_domain(domain):
    """Is this a name of the Internet, which belongs to whoever registered it? (None of PRIVATE_TLDS, .local, .lan, or a name
    of one's own making.)"""
    tld = str(domain or "").strip().strip(".").lower().rsplit(".", 1)[-1]
    with contextlib.suppress(UnicodeError):
        tld = tld.encode("idna").decode()
    return tld in PUBLIC_TLDS


def network_label(value):
    """The private display name, independent of the domain and of links to other networks."""
    if value is None:
        return ""
    if not isinstance(value, str) or re.search(r"[\x00-\x1f\x7f-\x9f\u2028\u2029\ud800-\udfff]", value):
        raise KiwiError("Use one line of text without control characters.")
    value = value.strip()
    if len(value) > 40:
        raise KiwiError("Use at most 40 characters.")
    return value


def dns_label(name):
    """The short label shared by setup and link files. An empty label needs a fallback."""
    name = unicodedata.normalize("NFC", name).casefold().translate(str.maketrans({
        "ä": "ae", "ö": "oe", "ü": "ue", "æ": "ae", "œ": "oe", "ø": "o", "ł": "l"}))
    plain = "".join(c for c in unicodedata.normalize("NFKD", name) if not unicodedata.combining(c))
    return re.sub("[^a-z0-9]+", "-", plain).strip("-")[:20].rstrip("-")


DOMAIN_HELP = ".internal is reserved for private networks. .home, .corp and .mail are not given out today."


def domain_advice(domain):
    """(level, message) about a fleet domain, or None when it is a safe choice."""
    d = str(domain or "").strip().strip(".").lower()
    if not d:
        return None
    tld = d.rsplit(".", 1)[-1]
    if tld in PRIVATE_TLDS:
        return None
    if tld == "local":
        return ("error", "The ending .local is mDNS. Apple devices and systemd-resolved do not ask your DNS server for it. "
                         "Use .internal instead.")
    if tld == "lan":
        return ("warning", "domain %r: .lan is what OpenWrt and many routers use for their own LAN names; "
                           "such a router answers *.lan itself and never forwards the network's names to the "
                           "master unless its local domain is changed" % d)
    if public_domain(d):
        return ("warning", ".%s is a public top-level domain. DNS requests outside the VPN can reveal your names. "
                           "Others can register names there and get certificates for them. " % tld + DOMAIN_HELP)
    return ("warning", ".%s is not reserved for private use. If it becomes public, others could register your names. " % tld
            + DOMAIN_HELP)


# Lists where a host ADDS to the defaults instead of replacing them.
EXTEND_LISTS = {("admin", "ssh_keys")} | {(s.BLOCK, key) for s in _BLOCKS for key in s.EXTEND}

_LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$", re.I)
_USER = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
_KEY_PREFIXES = ("ssh-ed25519 ", "ssh-rsa ", "ecdsa-sha2-", "sk-ssh-ed25519@", "sk-ecdsa-sha2-")

# the blocks whose keys are fixed: a misspelled one is an error, not a silently ignored line
_FIXED_BLOCKS = ("admin", "network", "updates", *(s.BLOCK for s in _BLOCKS), "unlock", "tls", "backup", "vps", "privacy", "security")
# Nothing used to check these four. Say what was ignored, even for a name far from any known one, without stopping an apply.
_WARN_BLOCKS = ("install", "recovery", "notify", "lan")


def unknown_keys(block, roles, where):
    """Keys of a fleet file block that nothing reads: a typo like `rol:` would
    otherwise build a bare machine. Role blocks (the role's own name) and
    their contents are checked by the role's schema instead."""
    if not isinstance(block, dict):
        return []
    known = set(DEFAULTS) | set(roles or ())
    if where == "defaults":
        known.update(("network_label", "outside_name", "install_media_days"))
    else:
        known.add("auto_data_disk")
    errs = []
    for k in block:
        if k in known:
            continue
        hint = difflib.get_close_matches(str(k), sorted(known), n=1, cutoff=0.6)
        errs.append("%s: unknown key %r%s" % (where, k, (" (did you mean %s?)" % hint[0]) if hint else ""))
    return errs + _unknown_in(block, where, _FIXED_BLOCKS, 0.6)


def _unknown_in(block, where, sections, cutoff):
    found = []
    for k in sections:
        sub = block.get(k)
        if not isinstance(sub, dict):
            continue
        for kk in sub:
            if kk in DEFAULTS[k]:
                continue
            hint = difflib.get_close_matches(str(kk), sorted(DEFAULTS[k]), n=1, cutoff=cutoff)
            found.append("%s.%s: unknown key %r%s" % (where, k, kk, (" (did you mean %s?)" % hint[0]) if hint else ""))
    return found


_MOUNT_DEVICE = re.compile(r"^(LABEL|UUID|PARTUUID|PARTLABEL)=[A-Za-z0-9._:-]+$|^/dev/[A-Za-z0-9._:/-]+$")
_MOUNT_AT = re.compile(r"^/[A-Za-z0-9._/-]+$")
_NOT_A_MOUNT = ("/", "/boot", "/etc", "/usr", "/var", "/home", "/root", "/sysroot", "/dev", "/proc", "/sys", "/run", "/tmp")


def same_place(at):
    """A folder as CoreOS has it: /mnt, /srv, /home and /opt are links into /var there, so /var/mnt/data is /mnt/data."""
    return re.sub(r"^/var(?=/(mnt|srv|home|opt)(/|$))", "", str(at))


def mounts_of(cfg, system_plain=False):
    """A machine's data disks: [(device, where, format or "", encrypt)]. An entry is "DEVICE WHERE"
    (as a line of fstab begins) or {device, at, format, encrypt}. The device by its label, its
    UUID or a /dev path that does not change (by-id); `format` (xfs, ext4) makes a filesystem on
    a disk that has none, and is never used on one that has: in LUKS first, as the system disk,
    unless the machine has `encryption: false` or the entry says `plain` (a fourth word) or
    `encrypt: false`. A disk that holds data stays as it is; one in LUKS is opened.
    `system_plain`: the machine's system disk is not encrypted (unlock.plain_system). Then no data disk
    of it is encrypted either: its key would lie on that disk in the clear."""
    out = []
    machine = cfg.get("encryption", True) is not False and not system_plain
    for e in cfg.get("mounts") or []:
        if isinstance(e, dict):
            dev, at, fmt = str(e.get("device") or ""), str(e.get("at") or ""), str(e.get("format") or "")
            enc = machine and e.get("encrypt", True) is not False
        else:
            parts = str(e).split()
            plain = parts[-1:] == ["plain"]
            parts = parts[:-1] if plain else parts
            dev, at, fmt = (parts + ["", "", ""])[:3] if 2 <= len(parts) <= 3 else ("", "", "")
            enc = machine and not plain
        at = at.rstrip("/") if len(at) > 1 else at
        if not _MOUNT_DEVICE.match(dev) or not _MOUNT_AT.match(at):
            raise KiwiError("mounts: %r is not a disk and a place, like LABEL=data /mnt/data "
                            "(the disk as LABEL=…, UUID=… or /dev/disk/by-id/…)" % (e,))
        if at in _NOT_A_MOUNT or {"", ".", ".."} & set(at.split("/")[1:]):
            raise KiwiError("mounts: %s is the system's own; a data disk goes under /mnt or /srv, e.g. /mnt/data" % at)
        if fmt not in ("", "xfs", "ext4"):
            raise KiwiError("mounts: format is xfs or ext4 (got %r)" % fmt)
        there = next((x[1] for x in out if same_place(x[1]) == same_place(at)), None)
        if there:                           # (the second would lie over the first and hide its files)
            raise KiwiError("mounts: two disks at %s" % at if there == at else
                            "mounts: two disks at one place: %s and %s are the same folder on CoreOS" % (there, at))
        # (its volume, its key file and the note of its formatting are named by the place: unlock.data_name)
        there = next((x[1] for x in out if same_place(x[1]).replace("/", "-") == same_place(at).replace("/", "-")), None)
        if there:
            raise KiwiError("mounts: %s and %s get one name on the machine: choose another place for one of them" % (there, at))
        if dev in [x[0] for x in out]:      # (two Use for data for one disk at once would write it twice)
            raise KiwiError("mounts: %s is there twice: one disk is one data disk" % dev)
        out.append((dev, at, fmt, enc))
    return out


def deep_merge(base, over, path=()):
    """The fleet's merge: lists replace, except the ones in EXTEND_LISTS."""
    return _deep_merge(base, over, path, EXTEND_LISTS)


def _range_ends(spec):
    """A range's first address as written, and both ends. Said in words when it is no range: a text
    without a dash, or an end that is no address, ended every command in a Python error."""
    try:
        a, b = [s.strip() for s in str(spec or "").split("-", 1)]
        return a, ipaddress.IPv4Address(a), ipaddress.IPv4Address(b)
    except ValueError:
        raise KiwiError("network.iprange must look like 192.168.1.10-192.168.1.100")


def ip_range(spec):
    """'192.168.1.10-192.168.1.100' -> iterator of addresses, inclusive."""
    _a, start, end = _range_ends(spec)
    if end < start:
        raise KiwiError("network.iprange: end is before start")
    cur = int(start)
    while cur <= int(end):
        yield str(ipaddress.IPv4Address(cur))
        cur += 1


def smallest_supernet(spec):
    a, start, end = _range_ends(spec)
    for prefix in range(32, -1, -1):
        net = ipaddress.IPv4Network("%s/%d" % (a, prefix), strict=False)
        if net.network_address <= start and net.broadcast_address >= end:
            return net
    raise KiwiError("cannot find a network covering %s" % spec)


def is_ssh_key(s):
    return isinstance(s, str) and s.strip().startswith(_KEY_PREFIXES)


# Sections of the defaults and of a machine that hold settings on lines under them. One left empty
# (`network:` with its lines deleted or commented out) or written as one value (`unlock: away`) ended
# validate, list and status in a Python error (2 Dec 2026). An empty one counts as not written; any
# other kind is said in words. (The sections that took such a value without an error are left alone.)
_SECTIONS = tuple(sorted(("admin", "network", "privacy", "security", "unlock", "updates", *(s.BLOCK for s in _BLOCKS if s.MAPPING))))
_SECTIONS_KIND = _SECTIONS + ("install", "tls")


def _kind(value):
    return "a list" if isinstance(value, list) else "the value %s" % json.dumps(value) if isinstance(value, (str, int, float, bool)) \
        else "a mapping" if isinstance(value, dict) else "nothing"


def wg_host(address):
    return address.strip() if isinstance(address, str) else address


def _sections(block, where):
    """`block` (the defaults, or a machine's own settings) with its sections as mappings."""
    out = dict(block)
    for key in _SECTIONS_KIND:
        value = out.get(key)
        if value is None:
            if key in out and key in _SECTIONS:
                del out[key]
        elif not isinstance(value, dict):
            raise KiwiError("%s.%s holds its settings on lines under it (a mapping); it is written as %s"
                            % (where, key, _kind(value)))
    # Recovery and SSH read the master's address even before its role is resolved. Leave the file's own copy alone.
    for role, settings in block.items():
        vpn = settings.get("vpn-server") if isinstance(settings, dict) else None
        if isinstance(vpn, dict) and "wg_host" in vpn:
            out[role] = {**settings, "vpn-server": dict(vpn, wg_host=wg_host(vpn["wg_host"]))}
    return out


def dns_servers(net):
    """The DNS servers of a machine with a static IP address: the ones set, else its router. Without one its own were
    gone as soon as its network was configured anew: a machine added later with a fixed address pulled no image
    (the first-use walk, 15 Dec 2026; only Debian's installer asked the router then)."""
    return [str(d) for d in (net or {}).get("dns") or []] or ([str(net["gateway"])] if (net or {}).get("gateway") else [])


def repeated_tang(rings):
    """Refuse a new duplicate at Save. Existing files are read by disk_unlock."""
    if isinstance(rings, list) and len(set(map(str, rings))) != len(rings):
        return "List each Tang server only once."
    return ""


def disk_unlock(settings):
    """Count each server once without editing the file or invalidating an existing threshold."""
    rings = settings.get("rings")
    if not repeated_tang(rings):
        return settings
    unique = list(dict.fromkeys(map(str, rings)))
    out = dict(settings, rings=unique)
    try:
        need = int(settings.get("threshold"))
    except (TypeError, ValueError, OverflowError):
        return out
    if len(unique) < need <= len(rings):
        out["threshold"] = len(unique)
    return out


class Host:
    """One resolved machine: defaults merged with its overrides, plus the
    values computed from them (hostname, password hash, assigned address)."""

    def __init__(self, fleet, name, overrides):
        if not isinstance(overrides, dict):
            raise KiwiError("hosts.%s must be a mapping (use {} for no overrides)" % name)
        overrides = _sections(overrides, "hosts.%s" % name)
        self.fleet = fleet
        self.name = name
        self.overrides = overrides
        self.cfg = deep_merge(fleet.defaults, overrides)
        c = self.cfg
        hn = c.get("hostname") or (name + ("." + c["domain"] if c.get("domain") else ""))
        self.hostname = str(hn)
        self.target = str(c.get("target") or "")
        self.role = str(c.get("role") or "")
        # Keep the disk check here, in the same order as the other settings. The choice needs the whole fleet.
        c["unlock"] = disk_unlock(dict(c["unlock"]))
        self.boot_ssh_disk = bool(systems.get(self.target).boot.SERVER) and self._disk_encrypted()
        # (an apply: its Boot SSH could not be put in or taken out; and what waits for its next start, unlock.next_start)
        self.boot_ssh_failed, self.boot_ssh_next = False, ""
        self.bound_way = ""         # (after its binding: unlock.way_print of what is on its disk now)
        self.bound_note = ""        # (...and unlock.bound_note)
        for where, block in (("defaults.%s" % self.role, fleet.defaults.get(self.role)),
                             ("hosts.%s.%s" % (name, self.role), overrides.get(self.role))):
            if self.role and block is not None and not isinstance(block, dict):      # (`node: cloud`: a Python error)
                raise KiwiError("%s holds its settings on lines under it (a mapping); it is written as %s" % (where, _kind(block)))
        self.role_settings_raw = deep_merge(fleet.defaults.get(self.role) or {},
                                            overrides.get(self.role) or {}) if self.role else {}
        self.role_settings = {}   # filled by roles.resolve_settings
        self.role_files = {}      # key -> bytes, embedded into the role script
        self.secrets = fleet      # what the resolver asks for derived secrets, file paths and the seed
        self.modules = []         # module roles: the resolved module list
        self.standby_of = None    # the master this machine stands by for (docs/design/standby.md)
        self.standby_endpoint = ""  # a standby's address its master's nodes reach
        self.module_settings = {}  # module -> {key: value}
        self.module_files = {}    # "module/key" -> bytes
        self.key_warnings = _unknown_in(overrides, "hosts.%s" % name, _WARN_BLOCKS, 0)
        self.warnings = []

    @property
    def data_disk_pending(self):
        return self.overrides.get("auto_data_disk") is True and not self.standby_of and not systems.get(self.target).IN_RAM

    def _disk_encrypted(self):
        """Its disk is encrypted, by the fleet file. CoreOS and uCore with `encryption: false`: by the LUKS password on record too,
        turned off in the settings it still opens the disk that is in the machine (as unlock._way)."""
        c, s = self.cfg, systems.get(self.target)
        return bool((c.get("unlock") or {}).get("rings")) or bool(s.boot.SERVER) and s.encrypted(c) \
            or (hasattr(self.fleet, "resolve_path") and s.disk.saved_key(self))

    # ---- derived values -------------------------------------------------
    @property
    def short_name(self):
        return self.hostname.split(".", 1)[0]

    @property
    def domain(self):
        return self.hostname.split(".", 1)[1] if "." in self.hostname else self.cfg.get("domain") or ""

    @property
    def admin(self):
        return self.cfg["admin"]

    def password_hash(self):
        a = self.admin
        if a.get("password_hash"):
            return str(a["password_hash"])
        if a.get("password"):
            salt = util.derive_salt("kiwi-server", self.hostname, str(a["password"]))
            return util.sha512_crypt(str(a["password"]), salt)
        return None

    def ssh_keys(self):
        """Keys as given, or read from files (`~/.ssh/id_ed25519.pub`)."""
        out = []
        for k in self.admin.get("ssh_keys") or []:
            if is_ssh_key(k):
                out.append(k.strip())
                continue
            p = self.fleet.resolve_path(str(k))
            if not os.path.isfile(p):
                raise KiwiError("admin.ssh_keys entry is neither an SSH key nor a readable file: %s" % k)
            for line in util.read_text(p).splitlines():
                if is_ssh_key(line):
                    out.append(line.strip())
        seen, uniq = set(), []
        for k in out:
            if k not in seen:
                seen.add(k)
                uniq.append(k)
        return uniq

    def static_network(self):
        """None for DHCP, else dict(address=cidr, gateway, dns=[...], interface)."""
        n = self.cfg["network"]
        if n.get("dhcp", True):
            return None
        return {
            "interface": n.get("interface") or "",
            "address": n.get("address"),
            "gateway": n.get("gateway"),
            "dns": dns_servers(n),
        }

    def provider(self):
        """The hoster of a rented machine: vps.provider, or netcup where vps.server names one there (`kiwi-server vps`
        speaks netcup's API; kiwi2, 13 Dec 2026: crumble had only vps.server, and its ⋮ offered no Restart at provider)."""
        from . import providers
        v = self.cfg.get("vps") or {}
        return str(v.get("provider") or (providers.DEFAULT if v.get("server") else ""))

    def updates(self):
        """Its maintenance window as it keeps it: as set, or after the windows of the machines that run its Tang
        servers when it has no updates.time of its own (windows.py)."""
        from . import windows
        u = dict(windows.of(self)["updates"])
        u["days"] = [str(d) for d in (u.get("days") or [])]
        return u

    def role_setting(self, key, default=None):
        return self.role_settings.get(key, default)

    # ---- validation -----------------------------------------------------
    def validate(self, roles):
        errs = []
        self.warnings = list(self.key_warnings)
        c = self.cfg
        errs += unknown_keys(self.overrides, roles, "hosts.%s" % self.name)
        port = (c.get("admin") or {}).get("ssh_port", 22)
        if not isinstance(port, int) or not 0 < port < 65536:
            errs.append("admin.ssh_port must be a port number (got %r)" % (port,))
        if self.target not in TARGETS:
            errs.append("target must be one of %s (got %r)" % (", ".join(TARGETS), self.target))
        from .facts import QUIETABLE
        quiet = c.get("quiet") or []
        if not isinstance(quiet, list) or any(q not in QUIETABLE for q in quiet):
            errs.append("quiet: warnings to mute, from %s (got %r)" % (", ".join(sorted(QUIETABLE)), quiet))
        if not self.role:
            errs.append("role is missing")
        elif roles is not None and self.role not in roles:
            errs.append("unknown role %r (known: %s)" % (self.role, ", ".join(sorted(roles))))
        elif roles is not None and self.target in TARGETS and \
                self.target not in roles[self.role].targets:
            errs.append("role %s does not support the operating system %s" % (self.role, self.target))
        for label in self.hostname.split("."):
            if not _LABEL.match(label):
                errs.append("hostname %r is not a valid DNS name" % self.hostname)
                break
        a = c["admin"]
        if not _USER.match(str(a.get("user") or "")):
            errs.append("admin.user %r is not a valid unix user name" % a.get("user"))
        if a.get("password") and a.get("password_hash"):
            errs.append("admin: give password OR password_hash, not both")
        if a.get("password_hash") and not str(a["password_hash"]).startswith("$"):
            errs.append("admin.password_hash does not look like a crypt hash")
        if str((c.get("install") or {}).get("on_done") or "poweroff") not in ("poweroff", "reboot"):
            errs.append("install.on_done must be poweroff or reboot (got %r)" % c["install"]["on_done"])
        try:
            keys = self.ssh_keys()
        except KiwiError as e:
            errs.append(str(e))
            keys = []
        if not keys and not (a.get("password") or a.get("password_hash")):
            errs.append("admin: no ssh_keys and no password — nobody could log in")
        system = systems.get(self.target)
        if a.get("user") == "root" and getattr(system, "ROOT_ERROR", ""):
            errs.append(system.ROOT_ERROR)
        n = c["network"]
        if not n.get("dhcp", True):
            if n.get("address"):
                try:
                    ipaddress.ip_interface(str(n["address"]))
                except ValueError:
                    errs.append("network.address must be CIDR like 192.168.1.20/24")
            elif not self.fleet.defaults["network"].get("iprange"):
                errs.append("network: static (dhcp: false) needs address: or a defaults network.iprange")
            if not n.get("gateway"):
                errs.append("network: static needs gateway:")
            for d in n.get("dns") or []:
                try:
                    ipaddress.ip_address(str(d))
                except ValueError:
                    errs.append("network.dns entry %r is not an IP address" % d)
        uc = c.get("unlock") or {}
        ct = uc.get("control_threshold", 1)
        from .unlock import control_rings as _control_rings
        if not isinstance(ct, int) or isinstance(ct, bool) or ct < 1:
            errs.append("unlock.control_threshold is a number, 1 or more: how many of its Tang servers must answer")
        elif _control_rings(self) and ct > len(_control_rings(self)):
            errs.append("unlock.control_threshold is %d, but unlock.control names %d Tang server(s)" % (ct, len(_control_rings(self))))
        op = uc.get("openers")
        if op is not None:
            if not isinstance(op, list) or not all(isinstance(x, str) for x in op):
                errs.append("unlock.openers is a list of machines: the ones that open the way for this one at boot")
            else:
                for x in op:
                    if x not in self.fleet.hosts:
                        errs.append("unlock.openers: %s is no machine of this network" % x)
                    elif x == self.name:
                        errs.append("unlock.openers: a machine cannot open the way for itself")
        ov = (c.get("install") or {}).get("over_vpn", False)
        if not isinstance(ov, bool):
            errs.append("install.over_vpn must be true or false")
        elif ov and not system.INSTALLS:
            names = [s.SHORT_SECTION or s.LABEL for s in sorted(systems.every(), key=lambda s: s.LABEL) if s.INSTALLS]
            errs.append("install.over_vpn is for %s machines" % systems.listed(names, "and"))
        from . import asleep as asleepmod, pagelock, privacy as privacymod
        errs += asleepmod.problems(c)
        errs += privacymod.problems(self.overrides, machine=True) + pagelock.problems(self.overrides, machine=True)
        if not isinstance(n.get("wol", False), bool):
            errs.append("network.wol must be true or false")
        if not isinstance(self.overrides.get("auto_data_disk", False), bool):
            errs.append("auto_data_disk must be true or false.")
        if not isinstance(c.get("firewall", True), bool):
            errs.append("firewall must be true or false (got %r)" % (c.get("firewall"),))
        from . import baseline as baselinemod
        errs += baselinemod.port_problems(c.get("open_ports"))
        if n.get("mac") and not re.match(r"^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}$", str(n["mac"])):
            errs.append("network.mac must be like aa:bb:cc:dd:ee:ff")
        if n.get("vlans"):
            from . import access as accessmod
            fd = self.fleet.defaults
            errs += accessmod.vlan_problems(n["vlans"], n.get("address") or "",
                                            (fd.get("master") or {}).get("mesh_subnet") or "",
                                            (fd.get("lan") or {}).get("groups") or {})
        from . import windows
        errs += windows.problems(c["updates"])
        short = windows.restart_warning(self)
        if short:
            self.warnings.append(short)
        self.warnings += windows.of(self)["warnings"]       # a window kept where a Tang server's machine restarts
        try:
            mounts_of(self.cfg)
        except KiwiError as e:
            errs.append(str(e))
        if not isinstance(self.cfg.get("encryption", True), bool):
            errs.append("encryption must be true or false")
        if self.cfg.get("disk") and str(self.cfg["disk"]) != "auto" and not str(self.cfg["disk"]).startswith("/dev/"):
            errs.append("disk must be auto (the machine's one disk) or a device path like /dev/sda or /dev/nvme0n1")
        if not c.get("disk") and (system.INSTALLS or system is systems.NONE):
            self.warnings.append("no disk: set — configs render, but no install media can be built")
        # Check the specific system before inherited blocks, preserving the order of diagnostics.
        checks = sorted(systems.every(), key=lambda s: s is not system)
        for s in checks:
            if hasattr(s, "validate_disk"):
                errs += s.validate_disk(self)
        for s in (s for s in systems.every() if s.PASSPHRASE):
            block = c[s.BLOCK]
            value = block.get("reencrypt") if isinstance(block, dict) else None
            if value is not None and not isinstance(value, bool):
                # 0 and 1 already work as switches. An unused Armbian block never stopped another system either.
                warn = value in (0, 1) or (not s.MAPPING and self.target != s.NAME)
                (self.warnings if warn else errs).append("%s.reencrypt must be true or false" % s.BLOCK)
        u = c["unlock"]
        if not isinstance(u.get("rings"), list):
            errs.append("unlock.rings must be a list of Tang server names")
        from . import tangkeys
        if u.get("at_boot") not in tangkeys.MODES:
            errs.append("unlock.at_boot is automatic, planned or on-demand")
        if not isinstance(u.get("minutes"), int) or isinstance(u.get("minutes"), bool) or not 1 <= u["minutes"] <= 1440:
            errs.append("unlock.minutes must be 1 to 1440")
        if isinstance(self.overrides.get("unlock"), dict) and "paused" in self.overrides["unlock"]:
            errs.append("unlock.paused is the whole network's switch: it goes under defaults:")
        if isinstance(self.overrides.get("unlock"), dict) and "groups" in self.overrides["unlock"]:
            errs.append("unlock.groups is for the VPN groups' PCs: it goes under defaults:")
        if u.get("self") not in ("off", "updates", False, "", None):       # (off without quotes is False in YAML)
            errs.append("unlock.self is off or updates")
        if not isinstance(u.get("self_hours", 8), int) or isinstance(u.get("self_hours"), bool) or not 1 <= u.get("self_hours", 8) <= 168:
            errs.append("unlock.self_hours must be 1 to 168")
        if u["rings"]:
            if not isinstance(u.get("threshold"), int) or not 1 <= u["threshold"] <= len(u["rings"]):
                errs.append("unlock.threshold must be between 1 and the number of Tang servers")
            if getattr(system, "PLAIN_RINGS_ERROR", "") and not system.encrypted(c):
                errs.append(system.PLAIN_RINGS_ERROR)
            # its own Tang server, refused here as Disk unlock's row refuses it (unlockset.typed), not first at an apply
            from .machtable import ring_holders
            held = ring_holders(getattr(self.fleet, "raw", None) or {})
            if any(held.get(str(r)) == self.name for r in u["rings"]):
                errs.append("unlock.rings: %s runs this Tang server: it cannot unlock itself" % self.name)
        if u.get("ssh_from") and getattr(system, "SSH_FROM_ERROR", ""):
            errs.append(system.SSH_FROM_ERROR)
        leash = u.get("leash")
        if not (leash is None or isinstance(leash, bool)) and (not isinstance(leash, int) or not (leash == 0 or 5 <= leash <= 60)):
            errs.append("unlock.leash is 0 (off) or 5 to 60 minutes")
        for s in checks:
            if hasattr(s, "validate_image"):
                errs += s.validate_image(self)
        t = c.get("tls") or {}
        from .certs import constraint_domains
        try:
            constraint_domains(t.get("name_constraints"))
        except KiwiError as e:
            errs.append(str(e))
        if str(t.get("ca_key") or "rsa4096").strip().lower() not in ("rsa4096", "ecdsa-p384", "ecdsa-p256", "ed25519"):
            errs.append("tls.ca_key must be rsa4096, ecdsa-p384, ecdsa-p256 or ed25519")
        for k in ("days", "cert_days"):
            try:
                if int(t.get(k) or 0) <= 0:
                    raise ValueError
            except (TypeError, ValueError):
                errs.append("tls.%s must be a positive integer" % k)
        return ["%s: %s" % (self.name, e) for e in errs]


def vpn_lock(path, reading=False):
    """Adding a machine or a device and removing an unknown VPN peer must see each other's changes, even from two terminals."""
    folder = os.path.dirname(os.path.realpath(path))
    return util.dir_lock(folder, ".vpn.lock", read=reading)        # (a reader leaves no file, and waits all the same)


def vpn_conf(host):
    """Where a machine's WireGuard config lies, as its file says it (the mesh app's or the VPN client's), else where its
    master puts it: secrets/<hostname>.conf."""
    raw = getattr(host, "role_settings_raw", None) or {}
    for app, key in (("mesh", "config_a"), ("vpn-client", "wireguard_config")):
        block = raw.get(app)
        if isinstance(block, dict) and block.get(key):
            return str(block[key])
    return "secrets/%s.conf" % host.hostname


def needs_mesh(host):
    """Why the mesh app does not help a machine that is on one master's VPN only, and what does: an app that keeps it on the
    VPN client (kiwi-modules' vpn_client_for). "" where the mesh app does help."""
    apps = getattr(host, "vpn_client_for", None) or []
    return "%s runs in the VPN client's network, which reaches one master: move it to another machine" % " and ".join(apps) if apps else ""


def control_on_one_words(on, others, name="", host=None):
    """(what, what to do) for a control node with a place on one master only (Fleet.control_on_one): the machine's
    warning says it without its name, the recovery report with it."""
    who = "%s, the control node," % name if name else "the control node"
    return ("%s is on the VPN of %s only: when %s is unreachable, desktops, devices and people's browsers lose the control page"
            % (who, on, on),
            needs_mesh(host) or
            "give %s the `mesh` app instead of `vpn-client`, so it is on the VPN of %s too" % (name or "it", " and ".join(others)))


PC_BOOT_KEY = ".boot-ssh/desktop/%s"


def change_pins(path, change):
    """secrets/pins.json (`path`) changed by `change(pins)`, one writer at a time: a rotation's job, a command, a form that is
    saved and the control node that hears a desktop with its new key write at once, and the last one put back what the other
    had taken out. Nothing else writes that file."""
    with util.dir_lock(os.path.dirname(path)):
        pins = json.loads(util.read_text(path)) if util.there(path) else {}
        was = dict(pins)
        change(pins)
        if pins != was:
            # A boot host key belongs to one enrolment. Drop it in the same
            # locked write that replaces or removes the desktop signing key.
            from . import clientagent
            for key, old in was.items():
                if key.startswith(clientagent.SIGNING % "") and pins.get(key) != old:
                    pins.pop(PC_BOOT_KEY % key.split("/")[-1], None)
            util.write_text(path, json.dumps(pins, indent=1, sort_keys=True) + "\n", 0o600)
    return pins


MOVED = ".moved/"       # + pin, in the pins: what an app that was moved had on the machine it left (partmove.leave_secrets)


def pin_aside(pins, key, value):
    """A secret that nothing should need any more, kept under removed/ with the date and never deleted: another value that was
    set aside for the same thing on the same day stays beside it."""
    day, n = time.strftime("%Y-%m-%d"), 1
    at = "removed/%s/%s" % (day, key)
    while pins.get(at, value) != value:
        n += 1
        at = "removed/%s.%d/%s" % (day, n, key)
    pins[at] = value


def old_seeds(pins):
    """The pins that hold a seed from before (rotate.seed_begin), the oldest first. Not a data disk's key set aside whose path has
    a folder of that name."""
    return sorted(k for k in pins if re.fullmatch(r"removed/[^/]+/seed/[0-9a-f]+", k))


# settings of the VPN server's web interface of before: read past, never an error
VPN_UNUSED = {"wg_easy", "wg_password", "wg_hostname", "ui_traffic_stats"}
VPN_WARNING = "wg-easy is gone. The VPN server is plain WireGuard."


def configured_modules(host):
    """The apps named in the merged role, before resolving roles or reading their secrets."""
    raw = getattr(host, "role_settings_raw", None) or {}
    mods = raw.get("modules") if isinstance(raw, dict) else None
    return mods.split() if isinstance(mods, str) else mods if isinstance(mods, list) else []


def serves_rings(host):
    if "tang" not in configured_modules(host):
        return []
    tang = host.role_settings_raw.get("tang")
    rings = tang.get("rings") if isinstance(tang, dict) else None
    return [str(r) for r in (rings if isinstance(rings, dict) and rings else {"infra": "7500"})]


def _opens_after(h, ring, holders, gates):
    """The machines that must be up before this Tang server can answer `h` at its boot; None: not surely, without Boot SSH. Only its own
    LAN is a full way, and no master (`gates`: their addresses): its gate, in front of the Tang servers behind it and of its own, lets in
    the addresses that WireGuard's peers have now, and forgets them with its container. A machine at its boot has no WireGuard to show
    its own."""
    from . import unlock
    via, server = str(h.cfg["unlock"]["via"].get(ring) or ""), holders.get(ring)
    if server is h or server is not None and server.role == "master":
        return None
    if not via:
        return {server.name} if server is not None and unlock.one_lan(h, server) else None
    lan = unlock._lan(h)
    try:
        there = ipaddress.ip_address(urllib.parse.urlsplit(via).hostname or "")
    except ValueError:                  # (a name, or nothing an address can be read from)
        return None
    return ({server.name} if server else set()) if lan is not None and there in lan.network and str(there) not in gates else None


def boot_ssh_reasons(fleet):
    """Which machines need Boot SSH: all but those that Tang opens at every start by itself. Grow the set that can open first until no more
    can join it."""
    from . import tangkeys, unlock
    hosts = fleet.hosts.values()
    holders, gates = {}, set()
    for h in hosts:
        for r in serves_rings(h):
            holders.setdefault(r, h)
        if h.role == "master":
            vpn, lan = h.role_settings_raw.get("vpn-server"), unlock._lan(h)
            gates |= {str(vpn.get("wg_host") if isinstance(vpn, dict) else ""), str(lan.ip) if lan else ""}
    reasons, opened, waiting = {}, set(), {}
    for h in hosts:
        u = h.cfg["unlock"]
        reason = "set" if u.get("ssh") is not None else ""
        # (malformed settings are left to validate(), in the usual order)
        rings = u["rings"] if isinstance(u.get("rings"), list) and all(isinstance(r, str) for r in u["rings"]) else []
        sound = bool(rings) and isinstance(u.get("threshold"), int) and isinstance(u.get("via"), dict)
        ways = [_opens_after(h, r, holders, gates) for r in rings] if sound else []
        if not reason and h.boot_ssh_disk:
            if "control" in configured_modules(h):
                reason = "control-node"
            elif not u.get("rings"):
                reason = "no-tang"
            elif tangkeys.mode(u) != tangkeys.MODES[0]:
                reason = "person"           # (Planned restarts, On demand: with a dead control node only its LUKS password opens it)
            elif sound and (unlock._forwarded_rings(h) or len([w for w in ways if w is not None]) < u["threshold"]):
                reason = "tunnel"           # (a spare way that somebody wrote down needs it as much as the only one)
        reasons[h.name] = reason
        if not h.boot_ssh_disk or (u.get("ssh") if reason == "set" else reason):
            opened.add(h.name)
        elif sound:
            waiting[h.name] = (ways, u["threshold"])
    fleet.__dict__.pop("_reported_sites", None)     # (read for the LANs above; whoever loaded this fleet may write it yet)
    while waiting:
        ready = {name for name, (ways, need) in waiting.items() if sum(w is not None and w <= opened for w in ways) >= need}
        if not ready:
            break
        opened.update(ready)
        for name in ready:
            del waiting[name]
    for h in hosts:
        if reasons[h.name] != "set":
            if h.boot_ssh_disk and h.name not in opened:
                reasons[h.name] = "circle"
            h.cfg["unlock"]["ssh"] = bool(reasons[h.name])
        h.boot_ssh_reason = reasons[h.name]
    return reasons


class Fleet:
    def __init__(self, path, data):
        if not isinstance(data, dict):
            raise KiwiError("%s: top level must be a mapping with defaults: and hosts:" % path)
        self.path = os.path.abspath(path)
        self.dir = os.path.dirname(self.path)
        self.raw = self.as_file = data      # (as_file: without what the links fill in, see `of`; the one that may be written back)
        if not isinstance(data.get("defaults") or {}, dict):
            raise KiwiError("%s: defaults: must be a mapping" % path)
        self.defaults_raw = data.get("defaults") or {}
        # A display name belongs to the fleet alone. No machine inherits it.
        defaults = _sections(self.defaults_raw, "defaults")
        label = defaults.pop("network_label", None)
        defaults.pop("outside_name", None)
        self.defaults = deep_merge(DEFAULTS, defaults)
        # These are read from the defaults alone. An empty value has always meant there is nothing to do.
        for key in ("recovery", "lan"):
            if not isinstance(self.defaults.get(key) or {}, dict):
                raise KiwiError("defaults.%s holds its settings on lines under it (a mapping)" % key)
        hosts = data.get("hosts")
        if not isinstance(hosts, dict) or not hosts:
            raise KiwiError("%s: hosts: must be a mapping with at least one machine" % path)
        # False: a missing seed is an error instead of being made (what only reads the fleet, compliance.py)
        self.make_seed = not os.environ.get("KIWI_COMPLETING")     # bash completion writes nothing
        self.hosts = {}
        for name, over in hosts.items():
            if not _LABEL.match(str(name)):
                raise KiwiError("machine name %r must be a plain DNS label (letters, digits, hyphens)" % name)
            self.hosts[str(name)] = Host(self, str(name), over or {})
        for primary in list(self.hosts.values()):
            for sname, sover in (primary.overrides.get("standby") or {}).items():
                self._add_standby(primary, str(sname), sover)
        boot_ssh_reasons(self)
        self._assign_addresses()
        # fleet-wide findings: the domain choice, the backup block, the module sources
        self.errors, self.warnings = [], _unknown_in(self.defaults_raw, "defaults", _WARN_BLOCKS, 0)
        try:
            self.network_label = network_label(label)
        except KiwiError as e:
            self.network_label = ""
            self.errors.append("defaults.network_label: %s" % e)
        for h in self.hosts.values():
            vpn = h.role_settings_raw.get("vpn-server")
            if isinstance(vpn, dict) and VPN_UNUSED.intersection(vpn):
                # Only what the resolver reads. The fleet file and the secrets in it stay as written.
                h.role_settings_raw["vpn-server"] = {k: v for k, v in vpn.items() if k not in VPN_UNUSED}
                if VPN_WARNING not in self.warnings:
                    self.warnings.append(VPN_WARNING)
        from . import sources as sourcesmod
        self.module_sources, errs = sourcesmod.check(data.get("module_sources"))
        self.errors += errs
        for d in sorted({h.domain for h in self.hosts.values()} | {str(self.defaults.get("domain") or "")}):
            adv = domain_advice(d)
            if adv:
                (self.errors if adv[0] == "error" else self.warnings).append(adv[1])
        self.errors += self._masters_problems() + self._exits_problems() + self._boot_range_problems() + self._address_problems() \
            + self._member_problems() + self._unlock_groups_problems()
        self.warnings += self._groups_on_one()
        if data.get("clients"):         # (desktops: what the network has more of than their kill switch takes in its file)
            from . import clientagent
            from . import away, pcboot
            self.errors += clientagent.tunnel_problems(data["clients"]) + away.problems(data["clients"]) + pcboot.problems(data["clients"])
            self.warnings += clientagent.killswitch_problems(self)
        b = self.defaults.get("backup") or {}
        if not isinstance(b.get("hosts") or [], list):
            self.errors.append("backup.hosts must be a list of machine names")
        else:
            for h in b.get("hosts") or []:
                if str(h) not in self.hosts:
                    self.errors.append("backup.hosts: no such machine %r" % h)
        keep = b.get("keep")
        try:
            if int(10 if keep is None else keep) < 1:
                raise ValueError
        except (TypeError, ValueError):
            self.errors.append("backup.keep must be a positive integer")
        from . import pagelock, privacy as privacymod
        from . import mediaexpiry
        try:
            self.defaults["install_media_days"] = mediaexpiry.days(self.defaults_raw)
        except ValueError as e:
            self.errors.append(str(e))
        self.errors += privacymod.problems(self.defaults_raw) + pagelock.problems(self.defaults_raw)
        from . import watchdog
        recovery = self.defaults.get("recovery") or {}
        if not isinstance(recovery, dict):
            raise KiwiError("defaults.recovery holds its settings on lines under it (a mapping)")
        for kind in watchdog.DEFAULT:        # a machine's own line may replace it, so a bad default need not block an apply
            try:
                watchdog.policy(self, kind)
            except KiwiError as e:
                self.warnings.append(str(e))
        days = recovery.get("old_data_days")
        if days is not None and (isinstance(days, bool) or not isinstance(days, int) or not 0 <= days <= 3650):
            self.errors.append("recovery.old_data_days is a number of days, 0 to 3650; 0 keeps a moved app's old data (got %r)"
                               % (days,))
        lan = (self.defaults.get("lan") or {}).get("groups") or {}
        if not isinstance(lan, dict):
            self.errors.append("lan.groups: a name per group, each with a subnet")
        elif lan:
            from . import access as accessmod
            mesh = ((self.defaults.get("master") or {}).get("mesh_subnet")) or ""
            errs = accessmod.lan_problems(lan, mesh)
            self.errors += errs
            # A final newline used to pass the name check. Keep an existing group's rules in force.
            self.warnings += ["lan.groups: the name %r ends with a line break" % n for n in lan
                              if accessmod.NAME.match(str(n)) and not accessmod.NAME.fullmatch(str(n))]
            # the other ranges the network uses (backlog 98): a LAN group made or changed is refused in one (`access`);
            # one that was there before is said, and the network goes on as it went
            self.warnings += [] if errs else accessmod.lan_problems(lan, mesh, ranges=self.ranges_in_use())

    # what a standby does not take from its master: it is a machine of its own there
    STANDBY_OWN = ("standby", "vps", "disk", "mac", "network", "install", "unlock", "auto_data_disk")

    def _add_standby(self, primary, name, over):
        """A machine that renders as `primary` (same name on the mesh, stack, secrets and WireGuard
        identity) with its own disk, address and unlock. At home (a private address) it runs no
        Tor, and never the federation link: the partner would see the link's key at two places."""
        if not _LABEL.match(name):
            raise KiwiError("%s.standby: %r must be a plain DNS label" % (primary.name, name))
        if name in self.hosts:
            raise KiwiError("%s.standby: %s is a machine of the network already" % (primary.name, name))
        if not isinstance(over, dict):
            raise KiwiError("%s.standby.%s must be a mapping" % (primary.name, name))
        base = {k: v for k, v in primary.overrides.items() if k not in self.STANDBY_OWN}
        over = dict(over)
        endpoint = str(over.pop("endpoint", "") or "")     # where nodes reach it, when not its network.address
        merged = deep_merge(deep_merge(base, over), {"hostname": primary.hostname})
        addr = endpoint or str(((merged.get("network") or {}).get("address")) or "").split("/")[0]
        try:
            home = bool(addr) and ipaddress.ip_address(addr).is_private
        except ValueError:
            home = False
        h = Host(self, name, merged)
        # A misspelling inherited from its master is already reported there.
        h.key_warnings = _unknown_in(over, "hosts.%s.standby.%s" % (primary.name, name), _WARN_BLOCKS, 0)
        h.standby_of = primary.name
        h.standby_endpoint = addr
        raw = dict(h.role_settings_raw or {})       # its master's settings, the fleet's defaults in them
        if isinstance(raw.get("vpn-server"), dict):
            raw["vpn-server"] = {k: v for k, v in raw["vpn-server"].items() if k not in ("federation", "local_rings")}
        if isinstance(raw.get("modules"), list) and "tang" in raw["modules"]:     # a ring has one place: the master's
            raw["modules"] = [m for m in raw["modules"] if m != "tang"]
        raw.pop("tang", None)
        if home and h.role:
            if isinstance(raw.get("modules"), list):
                raw["modules"] = [m for m in raw["modules"] if m not in ("tor", "onion")]
            for m in ("tor", "onion"):
                raw.pop(m, None)
            raw["at_home"] = True
        h.role_settings_raw = raw
        self.hosts[name] = h

    def standbys(self, name):
        return [h for h in self.hosts.values() if h.standby_of == name]

    # ---- several masters, both in use (docs/design/two-masters.md) -------------------------
    def masters(self):
        """The network's masters in use, not their standbys: the one whose mesh range is the network's
        own (defaults' master.mesh_subnet) first, then by name. With two, each is a hub of its own: every
        machine and device has a place on each."""
        own = self.mesh_default()
        ms = [h for h in self.hosts.values() if h.role == "master" and not h.standby_of]
        return sorted(ms, key=lambda h: (self.mesh_of(h) != own, h.name))

    def going_back(self):
        """The second master in use that becomes a standby master again (masters.stand_by), else None. It is a master in use with
        its own keys and peers until the first one was seen to carry the network without it."""
        return next((m for m in self.masters()[1:] if m.cfg.get("becomes_standby") is True), None)

    def mesh_default(self):
        return str(((self.defaults.get("master") or {}).get("mesh_subnet")) or "10.8.0.0/16")

    def vpn_subnet(self):
        """The network's one VPN subnet: its first master's."""
        every = self.masters()
        return self.mesh_of(every[0]) if every else self.mesh_default()

    def mesh_of(self, master):
        """A master's mesh range: its own `master.mesh_subnet`, else the network's."""
        return str(((getattr(master, "role_settings_raw", None) or {}).get("mesh_subnet")) or self.mesh_default())

    def _address_problems(self):
        """Each master's VPN address is its own (masters.address_problems)."""
        from . import masters
        return masters.address_problems(self)

    def _boot_range_problems(self):
        """The last /20 of the VPN subnet is where machines that wait at boot answer (NAME-boot, docs/design/one-address.md):
        no VPN group and no range of devices has a place there. (The linked networks' addresses, its last /24, stay:
        connections come from there, nothing is asked there.)"""
        from . import bootrelay
        boot = bootrelay.boot_range(self)
        if boot is None:
            return []
        out = []
        for m in self.masters():
            vs = (m.role_settings_raw or {}).get("vpn-server") or {}
            named = [("vpn-server.groups.%s" % n, (g or {}).get("subnet")) for n, g in sorted((vs.get("groups") or {}).items())
                     if isinstance(g, dict)] if isinstance(vs.get("groups"), dict) else []
            for what, value in named + [("vpn-server.wg_subnet", vs.get("wg_subnet")), ("vpn-server.isolated_subnet", vs.get("isolated_subnet"))]:
                try:
                    net = ipaddress.ip_network(str(value), strict=False) if value else None
                except ValueError:
                    continue
                msg = "%s: %s overlaps %s, where machines that wait at boot answer (NAME-boot): give it another range" % (what, net, boot)
                if net is not None and net.overlaps(boot) and msg not in out:
                    out.append(msg)
        return out

    def _masters_problems(self):
        """A second master in use needs a range of its own, which overlaps nothing: the one it translates for phones with
        the plain WireGuard app, which can tell two masters apart by range only (docs/design/one-address.md)."""
        ms = self.masters()         # (the network's first one first: the advice is for the other)
        if len(ms) < 2:
            return []
        out, seen = [], []
        for h in ms:
            try:
                net = ipaddress.ip_network(self.mesh_of(h), strict=False)
            except ValueError:
                out.append("%s: master.mesh_subnet %r is not a VPN subnet like 10.9.0.0/16" % (h.name, self.mesh_of(h)))
                continue
            for other, onet in seen:
                if net.overlaps(onet):
                    out.append("%s and %s are both masters in use, and their ranges overlap (%s, %s): the second one needs "
                               "a range of its own for phones with the plain WireGuard app (hosts.%s.master.mesh_subnet, like "
                               "10.9.0.0/16)" % (other, h.name, onet, net, h.name))
            if seen and net.prefixlen != seen[0][1].prefixlen:      # each address at the same place: as big as the VPN subnet
                out.append("%s: its range for phones %s is not as big as the VPN subnet %s, which it stands for: give it a /%d "
                           "(hosts.%s.master.mesh_subnet)" % (h.name, net, seen[0][1], seen[0][1].prefixlen, h.name))
            seen.append((h.name, net))
        return out

    def vpn_groups(self):
        """The VPN's groups as the fleet file gives them to the network's first master (vpn-server.groups): {} when it
        names none. A second master in use has the same."""
        every = self.masters()
        groups = ((every[0].role_settings_raw or {}).get("vpn-server") or {}).get("groups") if every else None
        return groups if isinstance(groups, dict) else {}

    def member_of(self):
        """The groups of single devices (vpn-server.member_of), as the file gives them to the network's first master."""
        every = self.masters()
        got = ((every[0].role_settings_raw or {}).get("vpn-server") or {}).get("member_of") if every else None
        return got if isinstance(got, dict) else {}

    def device_ips(self, names):
        """{device: its VPN address} for those of `names` that are on the VPN: from their WireGuard configs (secrets/devices), else
        as the first master's VPN server has them."""
        from . import access, wgplain
        out, clients = {}, None
        for name in names:
            access.check_device(name)
            if name in self.hosts:
                raise access.DeviceError("%s is a machine and cannot have device groups." % name)
            path = self.resolve_path("secrets/devices/%s.conf" % name)
            try:
                try:
                    address = access.device_address(util.read_text(path), self.vpn_subnet())
                except FileNotFoundError:
                    if clients is None:
                        state = wgplain.state_path(self, self.masters()[0].name)
                        clients = {c["name"]: c["address"] for c in json.loads(util.read_text(state))["clients"].values()}
                    address = clients[name]
            except (OSError, ValueError, KeyError, TypeError, AttributeError, IndexError) as e:
                raise access.DeviceError("The VPN address of %s could not be read." % name) from e
            out[name] = access.checked_address(name, address)
        return out

    def fill_members(self, vs):
        """What a master's vpn-server settings need for the devices with groups of their own, and for those in none: the devices'
        addresses, and the range that is closed (access.closed_range). A device whose address says the same as its entry is left out:
        in the closed range and in no group, or in the one group its range is of. Its rules are there already."""
        from . import access
        vs["no_group_subnet"] = access.closed_of(vs, self.vpn_subnet())
        named = vs.get("member_of") if isinstance(vs.get("member_of"), dict) else {}
        problems = access.member_problems(vs.get("member_of"), vs.get("groups"))
        if problems:
            raise access.DeviceError(problems[0])
        ips = self.device_ips(named)
        vs["device_ips"] = {n: a for n, a in ips.items() if access.its_groups(vs.get("groups"), {}, n, a, vs["no_group_subnet"])
                            != access.its_groups(vs.get("groups"), named, n, a)}

    def _unlock_groups_problems(self):
        """defaults.unlock.groups: At boot of the PCs of a VPN group (tangkeys.group_modes)."""
        from . import tangkeys
        block = self.defaults.get("unlock") if isinstance(self.defaults, dict) else None
        got = (block or {}).get("groups") if isinstance(block, dict) else None
        if got in (None, {}):
            return []
        if not isinstance(got, dict):
            return ["defaults.unlock.groups: a VPN group and its At boot, like {secure-dev: on-demand}"]
        return ["defaults.unlock.groups.%s is automatic, planned or on-demand" % g for g, v in got.items() if v not in tangkeys.MODES]

    def _member_problems(self):
        from . import access
        out = []
        for m in self.masters():
            vs = (m.role_settings_raw or {}).get("vpn-server") or {}
            groups = vs.get("groups")
            out += [x for x in access.member_problems(vs.get("member_of"), groups if isinstance(groups, dict) else None) if x not in out]
        return out

    def ranges_in_use(self):
        """Every address range the network uses besides its sites' LANs, each with what it is in the words a sentence
        says it with: [(what, ip_network)], the most particular first. A LAN group keeps out of all of them
        (access.lan_problems): the VPN groups, the range of the VPN devices in no group and the isolated subnet, each
        linked network's groups, the VPN subnet, a second master's range for phones, each linked network's VPN subnet as it is seen
        here, each machine's Docker subnet, Docker's default bridge and podman's default network (a container a machine
        runs by itself, outside its stack). A site's LAN and a machine's VLANs are none of them: a LAN group is a piece of
        a site's network (a guest Wi-Fi, a VLAN), and may be the whole of it."""
        out = []

        def add(what, net):
            try:
                n = ipaddress.ip_network(str(net), strict=False)
            except ValueError:
                return
            if n.version == 4 and all(n != o for _w, o in out):
                out.append((what, n))
        every = self.masters()
        whose = lambda m: "the " if m is every[0] else "%s's " % m.name     # noqa: E731  (a second master's are the network's: said once)
        partners = {}
        for m in every:
            # its VPN server's settings as resolved, the module's defaults in them (an older network's groups keep 10.8
            # whatever its VPN subnet says), once roles.resolve_settings ran; else as the fleet file gives them
            vs = (m.module_settings or {}).get("vpn-server") or (m.role_settings_raw or {}).get("vpn-server") or {}
            for name, g in sorted((vs.get("groups") or {}).items()) if isinstance(vs.get("groups"), dict) else []:
                if isinstance(g, dict) and g.get("subnet"):
                    add("the VPN group %s" % name, g["subnet"])
            add(whose(m) + "range of the VPN devices in no group", vs.get("wg_subnet") or "10.8.0.0/24")
            if vs.get("isolated_subnet"):
                add(whose(m) + "isolated VPN subnet", vs["isolated_subnet"])
            if isinstance(vs.get("federation"), dict):
                partners.update(vs["federation"])
        for name, p in sorted(partners.items()):        # (federation.yaml, as it was given to the master: inject)
            seen = (p.get("seen_as") or {}).get("mesh")
            for g, sub in sorted((p.get("groups") or {}).items()):
                try:            # a translated network's group: where it is seen here (federation.moved)
                    net = ipaddress.ip_network(str(sub), strict=False)
                    own = ipaddress.ip_network(str(p.get("mesh")), strict=False)
                    if seen and net.subnet_of(own):
                        to = ipaddress.ip_network(str(seen), strict=False)
                        net = ipaddress.ip_network((int(to.network_address) + int(net.network_address) - int(own.network_address),
                                                    net.prefixlen))
                except (ValueError, TypeError):
                    continue
                add("%s's VPN group %s" % (name, g), net)
        for i, m in enumerate(every):       # (the boot names' range is a part of the first)
            add("the VPN subnet" if i == 0 else "%s's range for phones" % m.name, self.mesh_of(m))
        for name, p in sorted(partners.items()):
            add("the linked network %s" % name, (p.get("seen_as") or {}).get("mesh") or p.get("mesh"))
        from kiwimodules.modules import DEFAULT_SUBNET      # (a machine's stack network when it sets none)
        stacks = {}
        for h in sorted(self.hosts.values(), key=lambda x: x.name):
            if h.role and h.role != "bare" and not h.standby_of:
                sub = (h.role_settings_raw or {}).get("docker_subnet") or DEFAULT_SUBNET["master" if h.role == "master" else "node"]
                stacks.setdefault(str(sub), []).append(h.name)
        for sub, names in stacks.items():
            add("the Docker subnet of %s" % (", ".join(names) if len(names) <= 3 else "%s and %d more" % (", ".join(names[:3]), len(names) - 3)), sub)
        add("Docker's default bridge", "172.17.0.0/16")
        add("podman's default network", "10.88.0.0/16")
        return out

    def exit_of(self, address, name=""):
        """The master a peer's Internet goes through (docs/design/two-masters.md): the one its group names
        (vpn-server.groups.NAME.exit), by the peer's address on the network's first master; else the first master.
        A device (`name`) in several groups: the first of them that names one."""
        every = self.masters()
        named = self.member_of().get(name) if name else None
        if len(every) > 1 and isinstance(named, list):
            from . import access
            groups = self.vpn_groups()
            g = access.exit_group(groups, named, ((every[0].role_settings_raw or {}).get("vpn-server") or {}).get("federation"))
            to = str((groups.get(g) or {}).get("exit") or "")
            return next((m for m in every if m.name == to), every[0])
        if len(every) < 2 or not address:
            return every[0] if every else None
        try:
            ip = ipaddress.ip_interface(str(address).strip()).ip
        except ValueError:
            return every[0]
        for g in self.vpn_groups().values():
            if not isinstance(g, dict) or not g.get("exit") or not g.get("subnet"):
                continue
            try:
                inside = ip in ipaddress.ip_network(str(g["subnet"]), strict=False)
            except ValueError:
                continue
            if inside:
                return next((m for m in every if m.name == str(g["exit"])), every[0])
        return every[0]

    def exit_order(self, address, name=""):
        """The masters in use, the one a peer's Internet goes through first (exit_of), then the others."""
        every = self.masters()
        first = self.exit_of(address, name)
        return [m for m in every if m is first] + [m for m in every if m is not first]

    def _groups_on_one(self):
        """Two masters in use and VPN groups in one master's own block: the other one has the module's groups,
        so what a group may reach is not kept there. They belong in the defaults."""
        every = self.masters()
        if len(every) < 2:
            return []
        members = [((m.role_settings_raw or {}).get("vpn-server") or {}).get("member_of") or {} for m in every]
        warnings = []
        if any(m != members[0] for m in members):
            warnings.append("The masters have different device groups. Put member_of in defaults.master.vpn-server.")
        own = [m for m in every if "groups" in (((m.overrides.get(m.role) or {}).get("vpn-server") or {}))]
        if not own or len(own) == len(every):
            return warnings
        return warnings + ["%s has VPN groups of its own, %s has not: put them in the defaults (defaults.master.vpn-server.groups), "
                "so both masters keep them; kiwi-server access moves them there with its next change"
                % (", ".join(m.name for m in own), ", ".join(m.name for m in every if m not in own))]

    def control_on_one(self, host):
        """Two masters in use and a control node with a place on one of them only (docs/design/two-masters.md): its
        vpn-client has a place on the network's first master, the mesh part one on each. From its parts as resolved (a
        preset adds some), so after roles.resolve_settings: (the master it is on, [the others]), or None. (Lab, 8 Dec
        2026: a desktop whose tunnel to that master did not start could not reach the control node for a new profile.)"""
        every = self.masters()
        mods = getattr(host, "modules", None) or []
        if len(every) < 2 or "control" not in mods or "mesh" in mods or "vpn-client" not in mods:
            return None
        vpn = ((host.role_settings_raw or {}).get("vpn"), (getattr(host, "role_settings", None) or {}).get("vpn"))
        if host.role == "master" or host.standby_of or any(v is False for v in vpn):
            return None         # (vpn: false: its vpn-client is an exit only, it has no place on a master)
        return every[0], every[1:]

    def gateway_on_one(self, host):
        """Two masters in use and a gateway whose LAN leaves through vpn-client: that reaches the network's first
        master only, while the mesh app reaches each (kiwi-modules' gateway with mesh). From its parts as resolved, as
        control_on_one: the first master, or None. vpn: false (a VPN provider's tunnel, no master): None."""
        every = self.masters()
        mods = getattr(host, "modules", None) or []
        if len(every) < 2 or "gateway" not in mods or "mesh" in mods or "vpn-client" not in mods:
            return None
        vpn = ((host.role_settings_raw or {}).get("vpn"), (getattr(host, "role_settings", None) or {}).get("vpn"))
        if host.role == "master" or host.standby_of or any(v is False for v in vpn):
            return None
        return every[0]

    def _exits_problems(self):
        """A VPN group's exit names a master in use."""
        every = self.masters()
        names = [m.name for m in every]
        out = []
        for h in every:
            groups = ((h.role_settings_raw or {}).get("vpn-server") or {}).get("groups")
            for name, g in (groups.items() if isinstance(groups, dict) else ()):
                e = g.get("exit") if isinstance(g, dict) else None
                if e in (None, "") or (isinstance(e, str) and e in names):
                    continue
                msg = "vpn-server.groups.%s: exit %s is not a master in use (there is: %s)" % (name, e, ", ".join(names))
                if msg not in out:
                    out.append(msg)
        return out

    @classmethod
    def load(cls, path):
        if not os.path.isfile(path):
            raise KiwiError("fleet file not found: %s" % util.shown_path(os.path.abspath(path)))
        try:
            text = util.read_text(path)
            data = yaml.load(text, Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader))     # libyaml: 10x
        except yaml.YAMLError as e:
            raise KiwiError("%s: not valid YAML: %s" % (path, e))
        fleet = cls.of(path, data)
        fleet.text_sum = hashlib.sha256(text.encode()).hexdigest()      # of the file as it was read (cli._inputs_now)
        return fleet

    @classmethod
    def of(cls, path, data):
        """The network as this data has it: `load` with the file read. What federation.yaml says goes into a copy and never into `data`,
        which may be written: an app moved, and the link's rules stood in the fleet file, in force after the link had ended."""
        from . import federation
        there = os.path.dirname(os.path.abspath(path))
        full = copy.deepcopy(data) if os.path.isfile(os.path.join(there, federation.FILE)) else data
        federation.inject(there, full)
        fleet = cls(path, full)
        fleet.as_file = data
        return fleet

    def resolve_path(self, p):
        p = os.path.expanduser(str(p))
        private = os.environ.get("KIWI_SECRETS_DIR")       # a store opened for one process alone (watch)
        if private and not os.path.isabs(p) and (p == "secrets" or p.startswith("secrets/")):
            return os.path.join(private, p[len("secrets"):].lstrip("/"))
        return p if os.path.isabs(p) else os.path.join(self.dir, p)

    def preview_secrets(self):
        """Let the resolver check a new network without saving a seed. Use only on a disposable fleet."""
        self._preview_seed = os.urandom(32)

    def seed(self):
        """32 random bytes in secrets/seed, made on first use: what generated
        secrets (database passwords and the like) are derived from, so every
        render of the fleet gives the same values. Backed up with the fleet;
        a new seed rotates every generated secret."""
        p = self.resolve_path("secrets/seed")
        made = util.there(p)
        if not made and hasattr(self, "_preview_seed"):
            return self._preview_seed
        if not made and not getattr(self, "make_seed", True):
            raise KiwiError("this network has no seed yet (secrets/seed): nothing is made here")
        if not made:
            from . import store
            st = store.Store.for_fleet(self.path)
            if st.exists() and not st.is_open() and not os.environ.get("KIWI_SECRETS_DIR"):
                # never a new seed beside a locked store: every generated secret would differ
                # (found: a watch run whose store was locked under it made one in a plain secrets/)
                raise util.NamedError("store-locked", "the secret store is closed: kiwi-server secrets open %s" % util.typed_path(self.path),
                                      page=util.STORE_CLOSED)
            util.make_folder(os.path.dirname(p))
            util.write_bytes(p, os.urandom(32), 0o600)
            # stderr: `script` and --porcelain keep stdout for their payload
            print(":: made %s — the generated secrets (database passwords and the like) derive from it; "
                  "it is in the network backup, and a different seed means different secrets" % p, file=sys.stderr)
        data = util.read_bytes(p)
        if len(data) < 16:
            raise KiwiError("%s is too short to be a seed — remove it to make a new one" % p)
        return data

    def has_seed(self):
        return os.path.isfile(self.resolve_path("secrets/seed"))

    def seed_id(self):
        """A short name for the seed, carried onto the machines: an apply with
        another seed would hand running databases passwords they do not know."""
        from kiwimodules.machine import seed_id
        return seed_id(self.seed())

    def pins(self):
        """{"hostname/module/key": value}: generated secrets that keep their value although
        the seed was replaced, because they live somewhere a restart does not reach (a
        database, an account). Written by `rotate seed`."""
        p = self.resolve_path("secrets/pins.json")
        if not util.there(p):
            return {}
        return json.loads(util.read_text(p))

    def change_pins(self, change):
        return change_pins(self.resolve_path("secrets/pins.json"), change)

    def old_keys(self, kind, name):
        """The keys from before a new seed (rotate.seed_begin) that a machine ("machine", its host name: its report key) may
        still have, or the sums of the ones a desktop ("desktop", its name) may still check its answers with (answers.OLD), until
        it reported with the one of now."""
        return [v for k, v in sorted(self.pins().items()) if k.startswith(".old-key/%s/%s/" % (kind, name))]

    def seed_from(self):
        """The ids of the seeds before this one, a space between them, or "": a machine takes a changed seed from one of
        them only. All that the store keeps (rotate.seed_begin), so one that was off or skipped in several rotations too."""
        p = self.resolve_path("secrets/rotation.json")
        state = json.loads(util.read_text(p)) if util.there(p) else {}
        ids = [k.rsplit("/", 1)[1] for k in old_seeds(self.pins())]
        ids += [str((state.get("last") or {}).get("seed_from") or ""), str((state.get("seed") or {}).get("from") or "")]
        now = self.seed_id() if self.has_seed() else ""
        return " ".join(x for x in dict.fromkeys(ids) if x and x != now)

    def derive_secret(self, *parts, length=32):
        """A generated secret, stable for the same seed and the same parts:
        the derivation lives in kiwimodules.machine, shared with the
        standalone render. A pinned one keeps its value."""
        from kiwimodules.machine import derive_secret
        key = "/".join(str(x) for x in parts)
        pin = self.pins().get(key) or self.pins().get(MOVED + key)      # (back on a machine it was moved from: its old data)
        return pin[:length] if pin else derive_secret(self.seed(), *parts, length=length)

    def older_secrets(self, hostname, module, key):
        """What this generated secret of an app was before, the newest first: an app that is restored from an older backup has one of
        them in its data, and the machine sets the one in force there (kiwi-modules' backup.sh; rotate.in_place). From the seeds
        before this one, and values that were set aside. Of this machine alone: what a moved app had where it was before came along
        under this one's name (partmove.pin_secrets)."""
        from kiwimodules.machine import derive_secret
        pins, own = self.pins(), "%s/%s/%s" % (hostname, module, key)
        aside = [k for k in sorted(pins, reverse=True) if re.fullmatch(r"(?:removed/[^/]+/|%s)%s" % (re.escape(MOVED), re.escape(own)), k)]
        out = (pins.get(".tried/" + own) or "").split()[::-1] + [pins.get(".given/" + own)]
        out += [derive_secret(bytes.fromhex(pins[k]), hostname, module, key) for k in reversed(old_seeds(pins))]
        out += [pins[k] for k in aside]
        now = self.derive_secret(hostname, module, key)
        return [x for x in dict.fromkeys(out) if x and x != now]

    def name_mark(self, kind, name):
        """What the report key of a machine ("machine", its host name), its hidden services ("onion", its name) or the LUKS password of a
        desktop ("desktop", its name) is derived with besides its name: () for the first one of that name, (MARK,) for one added after another was removed. A machine's key opens
        the pieces made for it, its secrets among them: by the name alone, a removed one held its successor's."""
        mark = self.pins().get(".again/%s/%s" % (kind, name))
        return (mark,) if mark else ()

    def machine_mark(self, host):
        """The line a machine keeps that says which one it is, of which network (roles.whose_lines), or "" where this network has
        no secret yet. It stays through a rotation of the service secrets; a machine that gets a removed one's name has another.
        An id, not a secret (it opens nothing), and as short as one: the page's mask for key material leaves it readable."""
        import hmac
        try:
            salt = self.derive_secret("box", "salt")
        except KiwiError:
            return ""
        text = "/".join(("machine", host.name, host.hostname) + tuple(self.name_mark("machine", host.hostname)))
        return "%s %s" % (host.name, hmac.new(salt.encode(), text.encode(), hashlib.sha256).hexdigest()[:16])

    def name_is_free(self, kind, name, kept=None):
        """One of that name leaves the network: the next one derives others (name_mark), and the keys it had before a
        new seed count no more, nor a desktop's signing key and the one-time key of its enrolment code. A desktop's LUKS
        passwords, the one of now (`kept`: clientagent.disk_kept, by the name mark it had) and those from before, are set aside with
        the date, as a machine's are."""
        import secrets
        from . import clientagent
        now = kept if kept is not None else clientagent.disk_kept(self, name) if kind == "desktop" and self.has_seed() else {}

        def free(pins):
            for k, v in now.items():
                pins.setdefault(k, v)
            pins[".again/%s/%s" % (kind, name)] = secrets.token_hex(16)
            for k in [k for k in pins if k.startswith(".old-key/%s/%s/" % (kind, name))]:
                del pins[k]
            for k in (".signing-key/%s/%s" % (kind, name), ".enrol/%s/%s" % (kind, name), ".had-disk/%s/%s" % (kind, name)):
                pins.pop(k, None)
            if kind == "desktop":
                pins.pop(PC_BOOT_KEY % name, None)
                pins.pop(clientagent.DISK_STEP % name, None)
                pins.pop(clientagent.DISK_DOTS % name, None)
                clientagent.disk_aside(pins, [k for k in pins if k.startswith("%s/client-disk/" % name)])
        self.change_pins(free)
        if kind == "desktop":
            from . import unlock
            unlock.forget_pc_keys(self, name, os.environ.get("KIWI_AGENT_REPORTS"))

    def names(self):
        return list(self.hosts)

    def select(self, names):
        if not names:
            return list(self.hosts.values())
        out = []
        for n in dict.fromkeys(names):       # two applies of the same machine would run side by side
            if n not in self.hosts:
                import difflib
                near = difflib.get_close_matches(n, list(self.hosts), n=1, cutoff=0.7)
                raise KiwiError("no such machine in %s: %s%s (have: %s)" % (
                    os.path.basename(self.path), n, " — did you mean %s?" % near[0] if near else "",
                    ", ".join(self.hosts)))
            out.append(self.hosts[n])
        return out

    def _assign_addresses(self):
        """Static hosts without an address take the next free one from
        defaults.network.iprange, in file order. Explicit addresses are
        reserved first so a later host never collides with an earlier one."""
        spec = self.defaults["network"].get("iprange")
        if not spec:
            return
        used = set()
        for h in self.hosts.values():
            a = h.cfg["network"].get("address")
            if a:
                used.add(str(a).split("/", 1)[0])
        mask = self.defaults["network"].get("mask") or smallest_supernet(spec).prefixlen
        pool = ip_range(spec)
        for h in self.hosts.values():
            n = h.cfg["network"]
            if n.get("dhcp", True) or n.get("address"):
                continue
            for ip in pool:
                if ip not in used:
                    used.add(ip)
                    n["address"] = "%s/%s" % (ip, n.get("mask") or mask)
                    break
            else:
                raise KiwiError("network.iprange %s has no free address left for %s" % (spec, h.name))

    def validate(self, roles=None):
        errs = []
        for h in self.hosts.values():
            errs += h.validate(roles)
        return errs
