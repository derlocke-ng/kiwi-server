"""The command line. bin/kiwi-server execs this; kiwi-server-gui calls it
with --porcelain and parses JSON, so the CLI stays the single source of truth."""
import argparse
import copy
import concurrent.futures
import threading
import ipaddress
import getpass
import hashlib
import socket
import datetime
import json
import os
import re
import shlex
import shutil
import contextlib
import subprocess
import sys
import time
import urllib.parse

from . import VERSION, access as accessmod, address as addressmod, adopt as adoptmod, atrest as atrestmod, pieces as piecesmod, qr as qrmod, backup as backupmod, certs, config, federation as fedmod, iso as isomod, modules as modmod, plan as planmod, roles as rolesmod, sshca, sshport
from . import facts, fleettext, form as formmod, logins as loginsmod, onion as onionmod, luks, mtu, netcup, providers, remote, router as routermod, setup as setupmod, store, toolchain as tcmod, unlock, util, wgeasy, wgplain
from . import machineagent as agentmod, stick as stickmod, netboot as netbootmod, partstandby, asleep as asleepmod, names as namesmod, health as healthmod, join as joinmod, recovery as recoverymod, compliance as compliancemod, sources as sourcesmod, starter as startermod, wake as wakemod, fleetstate as statemod, reach as reachmod, spare as sparemod
from . import careful as carefulmod, linkinfo, seedline as seedlinemod
from . import baseline as baselinemod, front as frontmod, masters as mastersmod, may, thin, timeline, windows as windowsmod, selfupdate as selfupdatemod, unitsh as unitshmod, shape as shapemod
from . import osimage as osimagemod, renew as renewmod, selfunlock
from .areas import NOT_REMOVED
from .config import TARGETS
from .targets import armbian as armbian_t, armbian_build, coreos as coreos_t, debian as debian_t, ram as ram_t
from .util import KiwiError

EXIT_INVALID = 2


def cache_dir_for(args):
    return (getattr(args, "cache", None) or os.environ.get("KIWI_SERVER_CACHE")
            or os.path.join(os.environ.get("XDG_CACHE_HOME") or os.path.expanduser("~/.cache"), "kiwi-server"))


def media_dir_for(args, fleet):
    """Where ISOs go: on disk, since they have to reach a stick or a provider anyway."""
    # KIWI_MEDIA_DIR: a control node keeps them in memory, since nothing of the fleet rests on its disk in the clear
    return os.path.abspath(getattr(args, "output_dir", None) or os.environ.get("KIWI_MEDIA_DIR")
                           or os.path.join(fleet.dir, "output"))


def out_dir_for(args, fleet):
    """Where rendered files go: while the secret store is open, into its tmpfs beside it, since
    they hold the fleet's secrets and nothing in them is a source; else output/ on disk."""
    if getattr(args, "output_dir", None):
        return os.path.abspath(args.output_dir)
    st = store.Store.for_fleet(fleet.path)
    if st.exists() and st.is_open():
        return os.path.join(st.runtime(), "output")
    return media_dir_for(args, fleet)


RENDERED = (".role.sh", ".bu", ".ign", ".preseed.cfg", ".post-install.sh", ".kiwi-server", ".stack")


def retire_rendered(media, name):
    """The rendered files an older release left on disk beside the ISO, now that they live in
    the store's tmpfs: plain copies of the fleet's secrets."""
    for suffix in RENDERED:
        p = os.path.join(media, name + suffix)
        if os.path.isdir(p) and not os.path.islink(p):
            shutil.rmtree(p, ignore_errors=True)
        elif os.path.isfile(p):
            os.remove(p)
    readme = os.path.join(media, "README.txt")
    if os.path.isfile(readme):
        os.remove(readme)


def make_tc(args):
    return tcmod.Toolchain(mode=getattr(args, "toolchain", "auto") or "auto",
                           image=getattr(args, "image", None), verbose=bool(getattr(args, "verbose", False)))


def mask(value):
    return "********" if value else value


def static_lan(host):
    """The host's static LAN address as an interface (address and network), or None."""
    net = host.cfg["network"]
    if net.get("dhcp", True) or not net.get("address"):
        return None
    try:
        return ipaddress.ip_interface(str(net["address"]))
    except ValueError:
        return None


REPORTED = "reported"      # the fleet's state: {machine: {site, since}}, kept by the control node (Control.note_sites)


def lan_seen(host):
    """A machine's address on its LAN: its fixed one, else the one it reported last (stands); "" while neither is known."""
    lan = static_lan(host)
    return str(lan.ip) if lan is not None else (stands(getattr(host, "fleet", None)).get(host.name) or {}).get("lan") or ""


def reported_sites(fleet):
    """{machine: {site, since}}: the machines that report from another site than their settings say, `since` the first
    look that found them there (proposal of 13 Dec 2026, backlog 12). The control node works it out after each look
    (machtable.reported) and keeps it in the fleet's state, so its copies have it too. Read once per fleet."""
    got = getattr(fleet, "_reported_sites", None) if fleet is not None else {}
    if isinstance(got, dict):
        return got
    d = getattr(fleet, "dir", None)
    raw = statemod.read(d).get(REPORTED) if isinstance(d, str) and d else None
    got = {str(n): e for n, e in raw.items() if isinstance(e, dict) and isinstance(e.get("site"), str) and e["site"]} \
        if isinstance(raw, dict) else {}
    try:
        fleet._reported_sites = got
    except AttributeError:
        pass
    return got


def stands(fleet):
    """{machine: {place, here, lan, since}}: the router each machine stood behind when it reported last, and its LAN address
    then (machtable.stands), kept in the fleet's state by the control node."""
    d = getattr(fleet, "dir", None)
    raw = statemod.read(d).get("stands") if isinstance(d, str) and d else None
    return {str(n): {"place": str(e["place"]), "here": str(e.get("here") or ""), "lan": str(e.get("lan") or ""), "since": e.get("since") or 0} for n, e in raw.items()
            if isinstance(e, dict) and e.get("place") and isinstance(e.get("since") or 0, (int, float))} if isinstance(raw, dict) else {}


def site_of(host, written=False):
    """Where a machine stands: the site it reports from (reported_sites) when there is one, else `network.site` ("home"
    unless said). Masters keep their written site (a hoster). LANs are one only within a site. `written`: the settings'
    site only, for what says what a site has (its moving address, its cache, its clocks) and not where a machine is."""
    mine = str(((getattr(host, "cfg", None) or {}).get("network") or {}).get("site") or "home")
    if written or getattr(host, "standby_of", None) or getattr(host, "role", "") == "master":
        return mine
    got = reported_sites(getattr(host, "fleet", None)).get(getattr(host, "name", None))
    return str(got["site"]) if isinstance(got, dict) else mine


def host_aliases(host):
    """The other names of a machine: what a linked network with this network's own domain calls it
    (papaya.home -> papaya.kiwi.home), for its certificate; its nginx says the same (federation alias)."""
    al = (((host.module_settings or {}).get("reverse-proxy") or {}).get("federation") or {}).get("alias") or {}
    suffix = "." + str(al.get("domain") or "")
    if al.get("as") and host.hostname.endswith(suffix):
        return [host.hostname[:-len(suffix)] + "." + str(al["as"])]
    return []


def alias_cert(host, key, alias):
    """The certificate a partner's CA signed for this machine's name under that partner's alias
    (secrets/ca/hosts/<hostname>/alias-<partner>.pem, `federate` writes it), when it fits: this
    machine's key now (a new key leaves nginx unable to start with the old one), both names, and
    not run out. None: the alias name shows the machine's own certificate, as before."""
    import glob
    mine = None
    for path in sorted(glob.glob(os.path.join(os.path.dirname(key), "alias-*.pem"))):
        partner = os.path.basename(path)[len("alias-"):-len(".pem")]
        pem = util.read_text(path)
        mine = mine or certs.public_key(key, private=True)
        if certs.public_key(pem) != mine:
            util.warn("%s: the certificate %s signed for %s is for its old key: link again (kiwi-server link) for a "
                      "new one; until then that name shows this network's own" % (host.name, partner, alias))
        elif not {alias, "*." + alias} <= set(certs.cert_names(path)):
            util.warn("%s: the certificate %s signed is for other names than %s: link again" % (host.name, partner, alias))
        elif not certs.cert_valid(path, 0):
            util.warn("%s: the certificate %s signed for %s has run out: link again" % (host.name, partner, alias))
        else:
            if not certs.cert_valid(path, 30):
                util.warn("%s: the certificate %s signed for %s runs out within 30 days: link again" % (host.name, partner, alias))
            return pem
    return None


def linked_networks(fleet):
    """[{name, mesh, exit, internet, shared, reach}] of the networks linked to this one, nothing
    secret: for the picture of the network (reach: what each may reach here, as `share` names it).
    [] when there are none, or the file cannot be read."""
    try:
        found = fedmod.partners(os.path.dirname(os.path.abspath(fleet.path)))
    except KiwiError:
        return []
    # its mesh and domain as this network sees them (an alias where they are this network's own)
    return [{"name": n, "mesh": fedmod.seen(x)[0], "exit": bool(x.get("exit")), "internet": bool(x.get("internet")),
             "shared": len(x.get("share") or []), "reach": [str(e) for e in x.get("share") or []],
             "domain": fedmod.seen(x)[1], "translated": bool(x.get("seen_as"))}
            for n, x in sorted(found.items())]


def has_master(fleet, roles):
    return any(h.role in roles and roles[h.role].node_type == "master" and not h.standby_of for h in fleet.hosts.values())


# the control module's image as its settings name it by default; an apply pins it to this release
CONTROL_IMAGE_MAJOR = "ghcr.io/derlocke-ng/kiwi-server-control:2"
# the network's own copy of Docker Hub's core images (kiwi-modules images/mirror, refreshed daily): every machine asks
# it before Docker Hub, masters too (the owner, 13 Dec 2026, after Docker Hub away for a minute failed an update)
IMAGE_MIRROR = "ghcr.io/derlocke-ng/mirror"


def built_image_end(host):
    """A board's disk image as it is fetched: .img.xz when it is built encrypted on its builder (targets/armbian_build.py),
    else .img (Armbian's own image with the first start written in)."""
    a = host.cfg.get("armbian") or {}
    return ".img.xz" if a.get("encrypt") and a.get("builder") else ".img"


class Outputs:
    """Where a host's files go and which of them exist."""

    def __init__(self, out_dir, host, media_dir=None):
        self.dir = os.path.join(out_dir, host.name)
        self.media = os.path.join(media_dir or out_dir, host.name)
        n = host.name
        self.script = os.path.join(self.dir, n + ".role.sh")
        self.bu = os.path.join(self.dir, n + ".bu")
        self.ign = os.path.join(self.dir, n + ".ign")
        self.preseed = os.path.join(self.dir, n + ".preseed.cfg")
        self.files = os.path.join(self.dir, n + ".kiwi-server")
        self.stack = os.path.join(self.dir, n + ".stack")
        # the install media; on a board, the image to flash
        self.iso = os.path.join(self.media, n + (built_image_end(host) if host.target == "armbian" else ".iso"))
        self.bare_mark = self.iso + ".bare"        # the ISO carries no role and no secrets of it
        self.readme = os.path.join(self.dir, "README.txt")
        self.work = os.path.join(self.media, ".work")
        self.host = host

    def status(self):
        debian = self.host.target == "debian"
        return {
            "script": os.path.isfile(self.script),
            "config": os.path.isfile(self.script if self.host.target == "armbian" else self.preseed if debian else self.bu),
            "ignition": (not debian) and os.path.isfile(self.ign),
            "stack": os.path.isfile(os.path.join(self.stack, "docker-compose.yml")),
            "iso": bool(thin.find(self.iso)),
            "iso_size": thin.size(thin.find(self.iso)) if thin.find(self.iso) else 0,
        }


def host_readme(host, o, bundle=None):
    disk = host.cfg.get("disk") or "<disk: not set>"
    disk = "the machine's one disk (found at the install)" if disk == "auto" else disk
    L = ["%s — %s" % (host.name, host.hostname),
         "OS: %s    role: %s    %s" % (host.target, host.role,
                                              "in RAM, no disk" if host.target == "coreos-ram" else "install disk: %s" % disk)]
    if host.modules:
        L.append("modules: %s" % ", ".join(host.modules))
    L += ["",
          "%s.role.sh" % host.name,
          "    The first-boot script: runs once as root on the installed machine",
          "    (kiwi-role.service). Also usable on an existing %s system:" % (
              "Debian" if host.target in ("debian", "armbian") else "CoreOS/uCore"),
          "        scp %s.role.sh MACHINE:  &&  ssh MACHINE sudo bash %s.role.sh" % (host.name, host.name),
          "    It contains this machine's secrets — keep it private.", ""]
    if bundle is not None:
        L += ["%s.stack/" % host.name,
              "    The rendered Compose project the script unpacks into %s:" % (host.role_settings.get("docker_dir") or "/home/user/docker"),
              "    docker-compose.yml and the module configs — for review; the script carries a copy.",
              "    quadlets/: the systemd units podman runs (runtime: podman); the compose file is the source."
              if getattr(bundle, "quadlets", None) else "    runtime: docker compose.",
              "    Container addresses: %s" % ", ".join("%s=%s" % kv for kv in bundle.container_ips.items()),
              "    On the machine: sudo kiwi-stack start|stop|update|status|logs", ""]
    if host.target == "coreos-ram":
        L += ["%s.bu / %s.ign" % (host.name, host.name),
              "    Butane and Ignition of the live system, which runs from RAM and touches no disk.",
              "    No role in it; its one secret is the SSH host key in secrets/ram/%s/." % host.name, "",
              "%s.iso" % host.name,
              "    The whole system: boot from it every time (a hosting provider's CD-ROM, a USB stick).",
              "    After every boot it waits; kiwi-server ram-watch (or apply) applies its role.",
              "    A new OS image is the OS update: kiwi-server update makes it and starts the master from it.", ""]
        return "\n".join(L)
    if host.target == "armbian" and built_image_end(host) == ".img.xz":
        L += ["%s.img.xz" % host.name,
              "    The board's encrypted Armbian (%s), built on %s. Write it to the SD card with any image writer" % (
                  host.cfg["armbian"].get("board"), host.cfg["armbian"].get("builder")),
              "    (balenaEtcher, Raspberry Pi Imager, GNOME Disks) or:",
              "        xzcat %s.img.xz | sudo dd of=/dev/sdX bs=4M status=progress conv=fsync" % host.name,
              "    Its first start waits for its LUKS password: kiwi-server next sets it up (unlock, adopt, apply).", ""]
        return "\n".join(L)
    if host.target == "armbian":
        L += ["%s.img" % host.name,
              "    The board's Armbian (%s) with the first boot written in. Flash it to the SD card" % host.cfg["armbian"].get("board"),
              "    or the eMMC and boot: it makes the local admin user with the network's SSH keys, then the role runs.",
              "        kiwi-server stick %s.img /dev/sdX" % host.name, "",
              "On the board:",
              "    journalctl -u kiwi-adopt -u kiwi-role -f   follow the first boot", ""]
        return "\n".join(L)
    if host.target == "debian":
        L += ["%s.preseed.cfg + %s.kiwi-server/" % (host.name, host.name),
              "    What the Debian installer reads. The preseed is written for the ISO:",
              "    its late command copies the files from /cdrom/kiwi-server.", ""]
    else:
        L += ["%s.bu / %s.ign" % (host.name, host.name),
              "    Butane and Ignition. The ISO embeds the Ignition for the installed system."]
        if host.target == "ucore":
            L += ["    First boot rebases to %s (unsigned, reboot," % host.cfg["ucore"]["image"],
                  "    then signed, reboot); the role runs on the third boot."]
        L.append("")
    L += ["%s.iso" % host.name,
          "    Boot it and walk away: it installs to %s WITHOUT ASKING, reboots, and" % disk,
          "    the role runs on first boot. Write it with:",
          "        kiwi-server stick %s.iso /dev/sdX" % host.name, "",
          "On the machine:",
          "    journalctl -u kiwi-role -f            follow the first boot",
          "    cat /var/lib/kiwi-server/role.done    when it finished",
          "From this controller:",
          "    kiwi-server apply <network> %s    run the role again (the machine keeps no copy of it: its secrets)" % host.name, ""]
    return "\n".join(L)


def tls_problem(host):
    """Why this host's TLS settings cannot work, or None. Checked by validate,
    so the surprise does not wait for render."""
    if "reverse-proxy" not in host.modules:
        return None
    tls = host.cfg.get("tls") or {}
    have = [k for k in ("tls_fullchain", "tls_privkey") if "reverse-proxy/" + k in host.module_files]
    if len(have) == 1:
        return "%s: reverse-proxy: tls_fullchain and tls_privkey go together — give both or neither" % host.name
    if not have and not tls.get("auto", True):
        return ("%s: reverse-proxy needs tls_fullchain and tls_privkey, or tls.auto: true "
                "for a certificate from the network's CA" % host.name)
    return None


NOT_ENROLLED = "not enrolled yet"


def not_enrolled(error):
    """A node whose WireGuard config is not there yet: its master issues it once it runs.
    A step still to take, not a mistake in the fleet file."""
    return NOT_ENROLLED in error


def fill_ai(host):
    """ai.allow from ai.listen: lan, the machine's local network (from its fixed address); vpn,
    the mesh. A machine on DHCP has no known local network: lan needs network.address. And
    Studio's API key from the secret store (`ai key`), where ai.studio_key does not set one: its
    machine loads its model with it after a start (backlog 41, 18 Dec 2026)."""
    import ipaddress
    a = host.module_settings.get("ai")
    if a is None:
        return
    if a.get("engine") != "llama" and not a.get("studio_key") and getattr(host, "fleet", None) is not None:
        from . import ai as aimod
        kept = aimod.key_path(host.fleet, host)
        if os.path.isfile(kept):
            a["studio_key"] = util.read_text(kept).strip()
    if a.get("allow"):
        return
    allow = []
    listen = [str(x) for x in (a.get("listen") or [])]
    if "lan" in listen:
        addr = str((host.cfg.get("network") or {}).get("address") or "")
        if "/" not in addr:
            raise KiwiError("%s: ai.listen lan: the machine's local network is known from network.address "
                            "(with its prefix, like 192.168.2.40/24)" % host.name)
        allow.append(str(ipaddress.ip_interface(addr).network))
    if "vpn" in listen:
        mesh = ((host.fleet.defaults.get("master") or {}).get("mesh_subnet")) or "10.8.0.0/16"
        allow.append(str(mesh))
    a["allow"] = allow


def to_enroll(host):
    # (read on the page and in the apps too: their button, never a command to type, F5 of backlog 539)
    return "%s: %s: %s, once its master runs" % (host.name, NOT_ENROLLED, util.do(
        "Connect to VPN on its page", "kiwi-server device add %s %s" % (os.path.basename(host.fleet.path), host.name)))


def waits_for_master(role, host):
    """A node of which the fleet file says nothing of its WireGuard config, and none is there: its master issues it, as for
    one whose file is named and missing. It was two mistakes "mesh address" and "provider custom needs …" (17 Dec 2026)."""
    if role.node_type != "master" and "mesh" in (host.modules or []) and "mesh/config_a" not in host.module_files:
        return any(h.role == "master" for h in host.fleet.hosts.values())
    vc = host.module_settings.get("vpn-client") if "vpn-client" in (host.modules or []) else None
    return (role.node_type != "master" and vc is not None and (vc.get("vpn_provider") or "custom") == "custom"
            and (vc.get("vpn_type") or "wireguard") == "wireguard" and "vpn-client/wireguard_config" not in host.module_files
            and not any(vc.get(k) for k in ("wireguard_config", "wireguard_private_key", "wireguard_addresses", "wireguard_public_key"))
            and any(h.role == "master" for h in host.fleet.hosts.values()))


def no_config_yet(role, host):
    """A node on the VPN (not `vpn: false`) whose WireGuard config is not there, in a network with a master."""
    raw = host.role_settings_raw if isinstance(host.role_settings_raw, dict) else {}
    return (role.node_type != "master" and raw.get("vpn") is not False
            and any(h.role == "master" for h in host.fleet.hosts.values())
            and not os.path.isfile(host.secrets.resolve_path(config.vpn_conf(host))))


def settings_errors(roles, ms, host):
    """Resolve the host's role and module settings; the errors, as strings."""
    if host.role not in roles or host.target not in TARGETS:
        return []
    role = roles[host.role]
    try:
        rolesmod.resolve_settings(role, host, ms)
    except KiwiError as e:
        if getattr(e, "name", None) == util.NOT_INSTALLED:
            return [to_enroll(host)]
        if str(e).endswith(" is required") and no_config_yet(role, host):
            return [to_enroll(host)]            # (one step after the other: the first run asks for no app's folders)
        return [str(e)]
    if waits_for_master(role, host):
        return [to_enroll(host)]
    p = tls_problem(host)
    if p:
        return [p]
    if "ai" in (host.modules or []):
        try:
            fill_ai(host)               # as the render fills it in, before the module's own checks
        except KiwiError as e:
            return [str(e)]
    if "backup-server" in (host.modules or []):
        fill_backup_clients(host)
    if "backup" in (host.modules or []):
        fill_backup_history(host)
    return stack_errors(ms, host, role)


def stack_errors(ms, host, role):
    """The stack rendered once and thrown away: a module's own validate:
    rules, a mesh address a module needs, two services on one port, a
    compose key the quadlet converter does not know — the errors `render`
    and `apply` would stop on, so `validate` reports them too."""
    if not role.stack:
        return []
    # a node open to the internet: checked as it will be rendered, with a master that hands on
    rp = host.module_settings.get("reverse-proxy") if "reverse-proxy" in host.modules else None
    stand_in = (rp is not None and role.node_type != "master" and rp.get("public") and not rp.get("via")
                and any(h.role == "master" for h in host.fleet.hosts.values()))
    if stand_in:
        rp["via"] = "192.0.2.1"
    # https at its hidden services: the certificate is issued at the render; here something stands in for it
    files, cert = host.module_files, []
    if rp is not None and "onion" in host.modules and (host.module_settings.get("onion") or {}).get("tls"):
        cert = [k for k in ("reverse-proxy/onion_fullchain", "reverse-proxy/onion_privkey") if k not in files]
        for k in cert:
            files[k] = b"stand-in\n"
    try:
        modmod.Renderer(ms).render(rolesmod.stack_spec(host, role))
    except KiwiError as e:
        return [str(e)]
    finally:
        if stand_in:
            rp.pop("via", None)
        for k in cert:
            files.pop(k, None)
    return []


def tls_needs_ca(host):
    """Does this host get its certificate from the fleet CA?"""
    tls = host.cfg.get("tls") or {}
    return ("reverse-proxy" in host.modules and tls.get("auto", True)
            and "reverse-proxy/tls_fullchain" not in host.module_files)


def _plain(x):
    """For a fingerprint: sets sorted, a machine by its name, anything else by its fields."""
    if isinstance(x, (set, frozenset)):
        return sorted(x, key=repr)
    if isinstance(x, bytes):
        return hashlib.sha256(x).hexdigest()
    if isinstance(x, config.Host):
        return "host:" + x.name
    if hasattr(x, "__dict__"):
        return {k: v for k, v in vars(x).items() if not k.startswith("__")}
    return repr(x)


class Renderer:
    def __init__(self, fleet, roles, out_dir, tc, modset=None, media_dir=None):
        self.fleet, self.roles, self.out_dir, self.tc = fleet, roles, out_dir, tc
        self.media_dir = media_dir or out_dir
        self.ms = modset or modmod.discover(extra=sourcesmod.folders(fleet))
        self._scanned = False
        self.reads = {}             # name -> what its render read of the other machines' parts
        self._records = []
        self._names = {}        # every name a host's sites answer for, its public ones too: {hostname: [name]}
        self._waits = {}        # those of them it answers for only once it took over (spare.py): {hostname: [name]}
        self.skipped = {}       # the machines the name scan could not read: {name: why} (refuse_names_left_out)
        self._needs_ca = False
        self._master_ip = ""
        self._turn = {}         # the master's turn module as a hub elsewhere names it (ice, its shared secret)
        self._status_page = ""  # the network's status page (the control node's), where each machine's own name leads
        self._groups = {}
        # the groups of the local network (docs/design/lans.md): each node keeps them itself
        self._lan = dict(((fleet.defaults.get("lan") or {}).get("groups") or {})) if fleet else {}
        self._partners = {}
        self._leases = None     # lease.links: the parts that run by a permission
        self._admin = {}        # hostname -> the full names of its admin pages
        self._words = {}        # hostname -> {name: word} of its sites that are not named after it (names.words)
        self.aliases = set()     # VPN names that send on to a public name (no service of their own)
        self._told = set()      # (machine, service): what was said once about a hidden service

    def vip_pair(self, host):
        """The machines of `host`'s site that share its moving address, by name: [(host, LAN address)]."""
        def addr_of(h):
            return str(((h.role_settings_raw or {}).get("vip") or {}).get("address") or "").split("/")[0]
        mine = addr_of(host)
        if not mine:
            return []
        out = []
        for h in sorted(self.fleet.hosts.values(), key=lambda x: x.name):
            if h.standby_of or "vip" not in (((h.role_settings_raw or {}).get("modules")) or []):
                continue
            if site_of(h, written=True) != site_of(host, written=True) or addr_of(h) != mine:
                continue
            net = h.cfg.get("network") or {}
            lan = str(net.get("address") or "").split("/")[0] if not net.get("dhcp", True) else ""
            out.append((h, lan))
        return out

    def fill_vip(self, host):
        """The moving address's settings that come from the pair (docs/design/basics-twice.md): the
        other machine's LAN address, who holds it (the first by name), one password for both, the
        gateway's check, and for a Pi-hole that hands out leases: the moving address as router and
        DNS server, and its relay only while it holds the address."""
        vs = host.module_settings["vip"]
        address = str(vs.get("address") or "")
        if not address:
            raise KiwiError("%s: vip.address: the virtual IP is needed (an address nothing else on the LAN uses)" % host.name)
        pair = self.vip_pair(host)
        names = [h.name for h, _lan in pair]
        if not vs.get("peers"):
            missing = [h.name for h, lan in pair if h.name != host.name and not lan]
            if missing:
                util.warn("%s: %s of its pair has no static IP address (network.address): the virtual IP cannot "
                          "reach it" % (host.name, ", ".join(missing)))
            vs["peers"] = [lan for h, lan in pair if h.name != host.name and lan]
        if len(pair) < 2:
            util.warn("%s: the virtual IP %s has no second machine at this site yet: it stays here" % (host.name, address))
        if not vs.get("priority"):
            vs["priority"] = 150 - 50 * min(names.index(host.name), 2) if host.name in names else 100
        if not vs.get("password"):
            vs["password"] = self.fleet.derive_secret(address.split("/")[0], "vip", "password", length=8)
        if not vs.get("check_ping") and "gateway" in host.modules and self._master_ip:
            vs["check_ping"] = self.check_addresses(host)
        ds = host.module_settings.get("dns") if "dns" in host.modules else None
        if ds is not None and ds.get("dhcp_enabled"):
            bare = address.split("/")[0]
            ds["dhcp_router"] = ds.get("dhcp_router") or bare
            extra = dict(ds.get("extra_env") or {})
            key = next((k for k in extra if k.upper() == "FTLCONF_MISC_DNSMASQ_LINES"), "FTLCONF_misc_dnsmasq_lines")
            lines = [x for x in str(extra.get(key) or "").split(";") if x.strip()]
            extra[key] = ";".join(lines + ["dhcp-option=option:dns-server,%s" % bare])
            ds["extra_env"] = extra
            # one Pi-hole at a time hands out leases: the relay of the machine that holds the moving
            # address (kiwi-modules' dhcp-relay `follow`). Both keep the whole range; the one that takes
            # over gives a device the address it asks for again. Halves on both at once gave devices
            # another address at nearly every restart (tests/drills/dhcp-pair.sh, 22 Nov 2026).
            rs = host.module_settings.get("dhcp-relay") if "dhcp-relay" in host.modules else None
            if rs is not None and not rs.get("follow"):
                rs["follow"] = bare

    def check_addresses(self, host):
        """What a gateway's moving address checks (vip.check_ping): the master's VPN address. With the mesh app and two
        masters in use, each master's own, the first one first: the gateway works while any of them answers, and with
        the first one's alone both gateways of a pair failed the check while it was down. Several only where the vip
        app takes a list (its check_ping a list); else the first master's, one address, as before."""
        setting = next((s for s in self.ms.get("vip").settings if s.key == "check_ping"), None)
        if setting is None or setting.type != "list":
            return self._master_ip
        every = [x["address"] for x in masters_seen(self.fleet) if x["address"]] if "mesh" in host.modules else []
        return every[:2] if len(every) > 1 else [self._master_ip]

    def fill_ai(self, host):
        fill_ai(host)

    def fill_netboot(self, host):
        """The netboot app: its LAN address, and a certificate of the network's CA for it. The installers fetch a
        machine's own file from that address over HTTPS and check the certificate against the CA."""
        ns = host.module_settings["netboot"]
        lan = netbootmod.lan_address(host)
        if not lan:
            raise KiwiError("%s: the netboot app needs this machine's static LAN address (network.address): the installers "
                            "fetch from it, and its certificate names it" % host.name)
        ns["address"] = lan
        ns["noswap"] = netbootmod.takes_noswap(host)        # its installers in RAM never go to a swap device
        tls = host.cfg.get("tls") or {}
        if "netboot/tls_fullchain" in host.module_files or not tls.get("auto", True):
            return
        key, full = certs.ensure_names_cert(self.ca_dir(host), "%s.netboot" % host.hostname, [lan, host.hostname],
                                            days=int(tls.get("cert_days") or certs.CERT_DAYS),
                                            ca_days=int(tls.get("days") or certs.DAYS),
                                            name_constraints=tls.get("name_constraints") or [])
        host.module_files["netboot/tls_fullchain"] = util.read_bytes(full)
        host.module_files["netboot/tls_privkey"] = util.read_bytes(key)
        ns["tls_fullchain"], ns["tls_privkey"] = "fullchain.pem", "privkey.pem"

    def standby_endpoints(self):
        """address:WireGuard port:SSH port of the master, then of each of its standbys; [] without one."""
        master = next((h for h in self.fleet.hosts.values() if h.role in self.roles and not h.standby_of
                       and self.roles[h.role].node_type == "master"), None)
        standbys = self.fleet.standbys(master.name) if master else []
        if not standbys:
            return []
        self.prepare(master)
        vs = master.module_settings.get("vpn-server") or {}
        port = int(vs.get("wg_port") or 51820)
        ends = ["%s:%d:%d" % (vs.get("wg_host"), port, int(master.admin.get("ssh_port") or 22))]
        for s in standbys:
            if s.standby_endpoint:
                ends.append("%s:%d:%d" % (s.standby_endpoint, port, int(s.admin.get("ssh_port") or 22)))
        return ends if len(ends) > 1 else []

    def prepare(self, host, second=True):
        role = self.roles.get(host.role)
        if role is None:        # as validate says it: `list` came here first and ended in a KeyError
            raise KiwiError("%s: %s" % (host.name, "role is missing" if not host.role else "unknown role %r (known: %s)"
                                        % (host.role, ", ".join(sorted(self.roles)))))
        mesh_settings(self.fleet, host, role, second)
        with reachmod.own(host.name):       # a machine's own settings, resolved: its own reads
            rolesmod.resolve_settings(role, host, self.ms)
            master_range_settings(self.fleet, host)
            mastersmod.link(self.fleet, host)
            mastersmod.home(self.fleet, host)
            # its own copy: resolved values can be a module's default or the fleet file's block itself,
            # and a render writes into them (access rules), which then leaked into every later machine
            host.module_settings = copy.deepcopy(dict(host.module_settings))
        reachmod.watch(host, self.ms.modules)     # what another machine's render reads of its parts is written down
        p = tls_problem(host)
        if p:
            raise KiwiError(p)
        return role

    # ---- fleet-wide knowledge ------------------------------------------------------
    def scan(self):
        """Every valid host once: the fleet's DNS records — (address, name)
        for every mesh host and every service name its reverse proxy answers
        for — and whether any host gets a certificate from the fleet CA. An
        invalid host elsewhere in the fleet is skipped with a warning."""
        if self._scanned:
            return
        self._scanned = True
        self._plain_confs()
        with reachmod.unwatched():      # what it found is in every fingerprint instead (scan_print)
            self._scan()

    def _plain_confs(self):
        """Plain WireGuard (docs/design/wireguard-plain.md): each such master's wg0.conf from the network's peers, which
        its vpn-server ships (server_config), and a master that never ran wg-easy gets its own key here. Before any
        setting is read: a conf first written while a machine rendered made its first script one without it, and the
        master counted as changed at once (backlog 181)."""
        for master in self.fleet.masters():
            if not master.modules:          # (what it runs is known once its settings were read; they are read again after this)
                with reachmod.unwatched(), contextlib.suppress(KiwiError):
                    self.prepare(master)
            if not wgplain.plain(master):
                continue
            if not os.path.isfile(wgplain.state_path(self.fleet, master.name)):
                wgplain.Peers(self.fleet, master).save()
            wgplain.write_confs(self.fleet, master)

    # what is not what the fleet-wide look found (scan_print)
    _NOT_FOUND = frozenset(("fleet", "roles", "out_dir", "tc", "media_dir", "ms", "reads", "_told", "_leases", "_scanned",
                            "updating", "also_moving"))

    # and what it found of the network's names: each machine's fingerprint holds what it reads of them (names_print)
    _NAMES_FOUND = frozenset(("_records", "_mesh_only", "_names", "aliases", "_admin", "_waits", "_words"))

    def scan_print(self, names=True):
        """A fingerprint of what the fleet-wide look found (records, masters, neighbours, relays…):
        every machine's script reads it, so it is in every machine's fingerprint (reach.py). `names`: False
        without what it found of the network's names (_NAMES_FOUND): each machine's own fingerprint holds what it
        reads of them then (names_print)."""
        self.scan()
        skip = self._NOT_FOUND if names else self._NOT_FOUND | self._NAMES_FOUND
        found = {k: v for k, v in sorted(vars(self).items()) if k not in skip}
        return hashlib.sha256(json.dumps(found, sort_keys=True, default=_plain).encode()).hexdigest()

    def names_print(self, host):
        """What `host`'s render reads of the network's names (_NAMES_FOUND), for its fingerprint (host_print): all of it,
        with how its Pi-hole answers them (zone.view) and whom it asks for them (zone.asks), which its agent's report
        decides. A machine that asks (its agent holds the zone) and has no part that lists the names (names_readers; a
        master, a gateway) reads only the names its hosts file keeps (zone.kept) and whether they
        answer at the mesh address only, its own names and admin pages, and every machine's address (fail2ban's): a
        changed name elsewhere does not render it again (backlog 4, 18 Dec 2026)."""
        from . import zone as zonemod
        self.scan()
        full = {k: getattr(self, k) for k in sorted(self._NAMES_FOUND)}
        role = self.roles.get(host.role)
        if role is None or not role.stack or host.standby_of or host.name in self.skipped:
            return full
        try:
            spec = rolesmod.stack_spec(host, role, master_ip=self._master_ip)
            ordered = self.ms.resolve(spec.modules, spec.node_type, spec.without)
            view, ask = zonemod.view(self, host, role), zonemod.asks(self, host, role, spec)
            if not ask or role.node_type == "master" or "gateway" in ordered or names_readers(self.ms, ordered):
                return dict(full, view=view, ask=ask)
            keep = zonemod.kept(self, host, self._records, spec.vpn_ip)
        except Exception:       # (a fingerprint never fails: in doubt it reads them all)
            return full
        return {"view": view, "ask": ask, "records": sorted((ip, n) for ip, n in self._records if n in keep),
                "mesh_only": sorted(n for n in self._mesh_only if n in keep),
                "names": self._names.get(host.hostname), "admin": self._admin.get(host.hostname), "words": self._words.get(host.hostname),
                "aliases": sorted(a for a in self.aliases if a in keep), "addresses": sorted({ip for ip, _n in self._records})}

    def _scan(self):
        recs, needs_ca, master_ip = [], False, ""
        master_host, public_host, vpn_ips = None, "", {}
        self._caches = []       # (LAN interface or None, hostname, registries, apt, site, its LAN address or "") of the nodes with the cache module
        self._clocks = []       # (LAN interface, name, site) of the nodes whose Pi-hole serves the time (dns.ntp)
        self._master_clock = False      # the master's Pi-hole serves the time at its mesh address
        open_nodes = []         # (name, mesh address, public names, ports) of the nodes open to the internet
        mesh_only = []          # names whose service answers at the mesh address only: never a home address for them
        for h in self.fleet.hosts.values():
            try:
                if h.standby_of or h.role not in self.roles or h.validate(self.roles):     # a standby is its master's twin
                    continue
                try:
                    role = self.prepare(h)
                except util.NamedError as e:
                    # its place on the second master in use is not given yet (masters --places): its names are the same,
                    # at its one address. Left out, every Pi-hole lost them: the second master answered for the two
                    # masters alone (the simulated network, 25 Dec 2026, backlog 523). Its own apply still says so
                    if e.name != util.NOT_INSTALLED or "mesh.config_b: file not found" not in str(e.cli):
                        raise
                    role = self.prepare(h, second=False)
                if not role.stack:
                    continue
                needs_ca = needs_ca or tls_needs_ca(h)
                spec = rolesmod.stack_spec(h, role)
                if not spec.vpn_ip:
                    continue
                vpn_ips[h.name] = spec.vpn_ip
                if role.node_type == "master" and master_host is None:
                    master_host = h
                    public_host = str((h.module_settings.get("vpn-server") or {}).get("wg_host") or "")
                if "control" in h.modules and not self._status_page:
                    c = h.module_settings.get("control") or {}
                    if c.get("status_page", True):
                        self._status_page = "https://%s/" % (c.get("status_hostname") or "status." + h.hostname)
                if role.node_type == "master" and not master_ip:
                    master_ip = spec.vpn_ip   # the nodes' DNS upstream and the mesh route's far end
                    self._groups = (h.module_settings.get("vpn-server") or {}).get("groups") or {}
                    self._partners = (h.module_settings.get("vpn-server") or {}).get("federation") or {}
                    if "turn" in h.modules:
                        t = h.module_settings["turn"]
                        name = t.get("turn_domain") or (h.module_settings.get("vpn-server") or {}).get("wg_host") or h.hostname
                        port = int(t.get("port") or 3478)
                        self._turn = {"ice": ["stun:%s:%d" % (name, port), "turn:%s:%d?transport=udp" % (name, port),
                                              "turn:%s:%d?transport=tcp" % (name, port)],
                                      "ice_secret": str(t.get("secret") or "")}
                lan = static_lan(h)
                if role.node_type != "master" and "cache" in h.modules:
                    c = h.module_settings["cache"]
                    self._caches.append((lan, h.hostname, list(c.get("registries") or []), bool(c.get("apt")), site_of(h, written=True),
                                         lan_seen(h)))
                if lan and role.node_type != "master":      # a master's stack lives on the mesh, not its LAN
                    if "dns" in h.modules and (h.module_settings.get("dns") or {}).get("ntp", True):
                        self._clocks.append((lan, h.name, site_of(h, written=True)))
                if role.node_type == "master" and not h.standby_of and "dns" in h.modules \
                        and (h.module_settings.get("dns") or {}).get("ntp", True):
                    self._master_clock = True
                names = [h.hostname] + modmod.Renderer(self.ms).service_names(spec)
                self._admin[h.hostname] = modmod.Renderer(self.ms).admin_names(spec)
                # a VPN name that sends on to a public one: in the DNS and the certificate, but no service of its own
                rr = modmod.Renderer(self.ms)
                ordered = self.ms.resolve(spec.modules, spec.node_type, spec.without)
                _up, blocks = rr.nginx_blocks(spec, ordered, rr.base_context(spec, ordered))
                self.aliases.update(b["alias"] for b in blocks if b.get("alias") and b["alias"] != b["server_name"])
                self.aliases.update(str((h.module_settings.get("control") or {}).get(namesmod.FORMER) or "").split())     # (names of the page before)
                self.aliases.update(b["server_name"] for b in blocks if b.get("same_as"))       # (the VPN's own name of a public app)
                mesh_only += modmod.Renderer(self.ms).mesh_only_names(spec)
                if role.node_type != "master":      # its public names (with a public proxy) and the ports its modules ask for
                    public, ports = modmod.Renderer(self.ms).exposure(spec)
                    if public or ports:
                        open_nodes.append((h.name, spec.vpn_ip, public, ports))
                # only the network's own names: a public name (status.example.org) is the Internet's, on
                # the LAN and the VPN too, so that it always leads to the public service through the master
                # and never to what the network keeps for itself (the owner, 18 Nov 2026: "public IP!")
                inside = "." + h.domain
                self._names[h.hostname] = [n for n in names if "*" not in n]
                # the control page's name at its spare: in the certificate and in its web server, and the records lead to
                # the control node (docs/design/control-twice.md)
                if sparemod.MODULE in h.modules:
                    self._waits[h.hostname] = " ".join(
                        str((h.module_settings.get(sparemod.MODULE) or {}).get(k) or "") for k in ("control_hostname", namesmod.FORMER)).split()
                    names = [n for n in names if n not in self._waits[h.hostname]]
                for n in names:
                    if "*" not in n and (n == h.hostname or n.endswith(inside)) and (spec.vpn_ip, n) not in recs:
                        recs.append((spec.vpn_ip, n))
            except KiwiError as e:
                if getattr(e, "name", None) != util.NOT_INSTALLED:      # not enrolled yet: no mesh name yet
                    util.warn("dns records: skipping %s: %s" % (h.name, e))
                    self.skipped[h.name] = str(e)
        # a node open to the internet: the master hands its public names and ports on. They are
        # not in the records above: on the VPN and at home too they lead to the master's public
        # address, as for everyone
        exposed = {"names": {}, "ports": []}
        for name, ip, public, ports in open_nodes if master_ip else []:
            for n in public:
                exposed["names"][n] = ip
            for p in ports:
                proto = p.get("proto") or "tcp"
                taken = next((x for x in exposed["ports"] if (x["port"], x["proto"]) == (p["port"], proto)), None)
                if taken:
                    raise KiwiError("%s: the master's port %d/%s is handed on to %s already: one machine per public port"
                                    % (name, p["port"], proto, taken["to"].split(":")[0]))
                exposed["ports"].append({"port": p["port"], "to": "%s:%d" % (ip, p["to"]),
                                         "proxy_protocol": p["proxy_protocol"], "proto": proto})
        self._exposed = exposed
        self._mesh_only = mesh_only
        words = namesmod.words(self.fleet, self.ms)
        self._words = {h: {n: words[n] for n in names if n in words} for h, names in self._names.items()}
        # rings that machines at another site reach only through the master: it relays them over the
        # mesh and keeps no key; such a machine finds them at the master's public address
        self._relays = {}
        if master_host is not None and public_host:
            try:
                servers = unlock.ring_servers(self.fleet, lambda x: self.prepare(x))
                self._relays = unlock.relays(self.fleet, servers, lambda s: vpn_ips.get(s.name, ""))
            except KiwiError as e:
                util.warn("the Tang servers at other sites get no Tang port forward: %s" % e)
            for ring, e in self._relays.items():
                for c in e["clients"]:
                    c.cfg["unlock"] = dict(c.cfg["unlock"], via=dict(c.cfg["unlock"].get("via") or {},
                                                                     **{ring: "http://%s:%d" % (public_host, e["port"])}))
        self._records, self._needs_ca, self._master_ip = recs, needs_ca, master_ip

    def dns_records(self):
        self.scan()
        return self._records

    def use_cache(self, host, role):
        """The cache node of this host's site, when the fleet has one, as the host's registry mirrors and package proxy,
        unless the fleet file sets them (docs/design/local-first.md). Whether it is on the host's own LAN the host finds out
        itself, right before it fetches (kiwi-stack cache-near): over the mesh every byte would cross the master. Two fixed
        addresses in different networks say already that it is not. Then, for every machine with a stack, masters
        too: the network's copy of Docker Hub's core images (IMAGE_MIRROR), before Docker Hub itself."""
        self.scan()
        # its installer too (install media, netboot): the package proxy of its site's cache, used when it answers then
        own = static_lan(host)
        here = [c for c in self._caches if c[4] == site_of(host, written=True) and not (own and c[0] and c[0].ip not in own.network)] \
            if role.node_type != "master" else []
        apt = next((c for c in here if c[3] and c[5]), None) if host.target == "debian" else None
        host.install_cache = "http://%s:3142" % apt[5] if apt else None
        if not role.stack:
            return
        rs = host.role_settings
        if rs.get("registry_mirrors"):          # (set in the fleet file: as it says)
            return
        mirrors = {}
        if here:
            _lan, name, registries, apt, _site, at = here[0]
            mirrors = {r: ["cache.%s/%s" % (name, r)] for r in registries or ()}
            rs["cache_at"] = ["cache.%s %s" % (name, at)] if at else []     # (tried while the machine has no VPN to ask it)
            if not rs.get("apt_proxy") and apt and host.target in ("debian", "armbian"):
                rs["apt_proxy"] = "http://cache.%s:3142" % name
        mirrors.setdefault("docker.io", []).append(IMAGE_MIRROR)
        rs["registry_mirrors"] = {r: " ".join(v) for r, v in mirrors.items()}

    def time_servers(self, host, role):
        """The time servers this machine asks first (kiwi-stack puts them before the public pool):
        a Pi-hole that serves the time on its own LAN at its site, else the master's at its mesh
        address for a machine on the VPN. None for a machine that serves the time itself, and for
        the master: they ask the public pool."""
        self.scan()
        if role.node_type == "master":
            return []
        mine = "dns" in (host.modules or []) and (host.module_settings.get("dns") or {}).get("ntp", True)
        if mine:
            return []
        own = static_lan(host)
        here = site_of(host, written=True)
        near = [str(lan.ip) for lan, name, site in self._clocks if own and lan.ip in own.network and site == here and name != host.name]
        if near:
            return near[:2]
        if self._master_clock and self._master_ip and {"vpn-client", "mesh"} & set(host.modules or []):
            return [self._master_ip]
        return []

    def ca_dir(self, host):
        tls = host.cfg.get("tls") or {}
        return self.fleet.resolve_path(tls.get("ca_dir") or "secrets/ca")

    def tls_for(self, host):
        if not tls_needs_ca(host):
            return
        tls = host.cfg.get("tls") or {}
        mf = host.module_files
        # the names of its parts that its own name does not cover: a part named by service (vault.home),
        # or one that moved here and kept its name (vault.quince.home). Without them in the certificate
        # the part answers and every browser refuses it (found by the move drill, 20 Nov 2026).
        self.scan()
        under = "." + host.hostname
        own = "." + host.domain if getattr(host, "domain", "") else None
        more = [n for n in self._names.get(host.hostname, []) + self.ready_names(host)
                if own and n.endswith(own) and n != host.hostname and not (n.endswith(under) and "." not in n[:-len(under)])]
        more = list(dict.fromkeys(more))
        crt = os.path.join(self.ca_dir(host), "hosts", host.hostname, "cert.pem")
        due = util.read_bytes(crt) if os.path.isfile(crt) and not certs.kept(crt) else None
        key, full = certs.ensure_host_cert(self.ca_dir(host), host.hostname,
                                           days=int(tls.get("cert_days") or certs.CERT_DAYS),
                                           ca_days=int(tls.get("days") or certs.DAYS),
                                           name_constraints=tls.get("name_constraints") or [],
                                           aliases=host_aliases(host), names=more)
        if due is not None and util.read_bytes(crt) != due:
            # renewed by this render: the control node applies the machine (certificates_due)
            try:
                statemod.note_renewed(self.fleet.dir, host.name, time.time())
            except OSError as e:
                util.warn("%s: its renewed certificate was not noted: %s" % (host.name, e))
        mf["reverse-proxy/tls_fullchain"] = util.read_bytes(full)
        mf["reverse-proxy/tls_privkey"] = util.read_bytes(key)
        host.module_settings["reverse-proxy"]["tls_fullchain"] = "fullchain.pem"
        host.module_settings["reverse-proxy"]["tls_privkey"] = "privkey.pem"
        aliases = host_aliases(host)
        pem = alias_cert(host, key, aliases[0]) if aliases else None
        if pem:         # the name a partner gives it, with a certificate the partner's CA signed
            mf["reverse-proxy/alias_fullchain"] = pem.encode()
            host.module_settings["reverse-proxy"]["alias_fullchain"] = "alias-fullchain.pem"

    def ca_cert(self, host):
        """The fleet CA, embedded so the machine trusts the others' services.
        Created here when any host in the fleet gets a certificate from it,
        so a bare host rendered first trusts it too; a fleet that never
        issues a certificate has no CA and embeds nothing."""
        tls = host.cfg.get("tls") or {}
        if not tls.get("auto", True):
            return None
        self.scan()
        pem = os.path.join(self.ca_dir(host), "kiwiCA.pem")
        if self._needs_ca:
            _key, pem = certs.ensure_ca(self.ca_dir(host), int(tls.get("days") or certs.DAYS),
                                        tls.get("name_constraints") or [], tls.get("ca_key"))
        return util.read_bytes(pem) if os.path.isfile(pem) else None

    def control_release(self):
        """The release the control node's own update takes: the newest of this release's major whose image the
        registry has (selfupdate.newest) when that is a later one, else this one. Never the next major: a person
        starts that. Asked once, and said in the job's log: which one it names, and when nobody could be asked (it
        stays on this one then, which nobody saw before)."""
        if getattr(self, "_control_release", None) is None:
            to = selfupdatemod.newest(major=selfupdatemod.version(VERSION)[0])
            self._control_release = to if selfupdatemod.takes(VERSION, to) else VERSION
            if not to:
                util.warn("the control node's own update: nobody answered which kiwi-server release is the newest (%s): "
                          "it stays on %s" % (selfupdatemod.ASKED, VERSION))
            elif self._control_release != VERSION:
                util.say("the control node's own update: kiwi-server %s is out: its page moves to it" % to)
            else:
                util.say("the control node's own update: kiwi-server %s is the newest release" % VERSION)
        return self._control_release

    def bundle(self, host, role):
        if not role.stack:
            return None
        records = self.dns_records()   # the scan re-resolves every host, this one included,
        self.tls_for(host)             # so the certificate files are injected afterwards
        # (a plain WireGuard master's wg0.conf: written by the scan, _plain_confs)
        if "onion" in host.modules:
            # its hidden services: their keys and addresses from the seed, and the proxy's site for each
            keys, sites = {}, {}
            mine, usable, owner = site_names(self.ms, host, role, with_usable=True)
            for k in onionmod.for_host(self.fleet, host):
                if k["service"] not in mine:
                    raise KiwiError("%s: onion.services: it has no service called %s (it has: %s)"
                                    % (host.name, k["service"], ", ".join(sorted(mine)) or "none"))
                if k["service"] not in usable and (host.name, k["service"]) not in self._told:
                    self._told.add((host.name, k["service"]))       # an old one keeps working: said once, not refused
                    util.warn("%s: the onion service %s points at a service not marked as usable over Tor: it may send "
                              "visitors to its name on the VPN, or not work at all" % (host.name, k["service"]))
                keys[k["service"]] = {"address": k["address"], "secret": k["secret"], "public": k["public"],
                                      "clients": {c["name"]: c["public"] for c in k["clients"]}}
                sites[mine[k["service"]]] = k["address"]
            host.module_settings["onion"]["keys"] = keys
            host.module_settings["reverse-proxy"]["onion"] = sites
            if host.module_settings["onion"].get("tls") and keys:
                # https at the hidden services: one certificate for this machine's addresses. From the
                # fleet's CA when it may vouch for them; a CA limited to the fleet's names may not, and
                # then the certificate is its own (a stranger's browser warns in both cases)
                tls = host.cfg.get("tls") or {}
                limits = tls.get("name_constraints") or []
                own = bool(limits) and not any(str(x).lstrip(".") == "onion" for x in limits)
                key, full = certs.ensure_names_cert(self.ca_dir(host), "%s.onion-services" % host.hostname,
                                                    [k["address"] for k in keys.values()],
                                                    days=int(tls.get("cert_days") or certs.CERT_DAYS),
                                                    ca_days=int(tls.get("days") or certs.DAYS), name_constraints=limits, own=own)
                host.module_files["reverse-proxy/onion_fullchain"] = util.read_bytes(full)
                host.module_files["reverse-proxy/onion_privkey"] = util.read_bytes(key)
                host.module_settings["reverse-proxy"]["onion_fullchain"] = "onion-fullchain.pem"
                host.module_settings["reverse-proxy"]["onion_privkey"] = "onion-privkey.pem"
            # a module that wants to know the addresses of its own sites (a setting `onion`) is told:
            # Jabber answers at its hidden service's name too, Paperless takes a login sent from there
            for module in {owner.get(n) for n in keys} - {"", "onion", "reverse-proxy"}:
                if any(s.key == "onion" for s in self.ms.get(module).settings):
                    host.module_settings[module]["onion"] = {n: k["address"] for n, k in keys.items() if owner.get(n) == module}
        if "reverse-proxy" in host.modules:
            # a node open to the internet: its public names and ports come in through the master
            rp = host.module_settings["reverse-proxy"]
            if role.node_type == "master" and (self._exposed["names"] or self._exposed["ports"]):
                rp["exposed"] = self._exposed
            elif role.node_type != "master" and rp.get("public") and self._master_ip:
                rp["via"] = self._master_ip
        for module in set(CONNECTABLE) | {m for m in host.modules if m in self.ms.modules and getattr(self.ms.get(m), "accounts", None)}:
            # the network's accounts sign people in here (kiwi-server accounts connect)
            path = accounts_file(self.fleet, host.name, module)
            if module in host.modules and os.path.isfile(path):
                a = json.loads(util.read_text(path))
                host.module_settings[module].update(accounts_client=a["client"], accounts_issuer=a["issuer"],
                                                    accounts_secret=a["secret"])
            path = accounts_file(self.fleet, host.name, module, public=True)
            if module in PUBLIC_CALLBACKS and module in host.modules and os.path.isfile(path):      # (accounts connect --public)
                a = json.loads(util.read_text(path))
                host.module_settings[module].update(public_accounts_client=a["client"], public_accounts_issuer=a["issuer"],
                                                    public_accounts_secret=a["secret"])
        if "reverse-proxy" in host.modules and self._status_page:
            # the machine's own name (https://papaya.home) leads to its part of the network's status page
            host.module_settings["reverse-proxy"]["machine_page"] = "%s?machine=%s" % (self._status_page, host.name)
            # and for the apps (kiwi-app): https://<name>/.well-known/kiwi and the machine's LAN address lead to the registry
            host.module_settings["reverse-proxy"]["machine_registry"] = "%sapi/registry?machine=%s" % (self._status_page, host.name)
        if role.node_type != "master" and "hub" in host.modules and self._turn and not host.module_settings["hub"].get("ice"):
            # a hub on a node: its calls go through the master's turn server, as a hub on the master's would
            host.module_settings["hub"].update(self._turn)
        host.release_image = None
        if "control" in host.modules and host.module_settings["control"].get("image") == CONTROL_IMAGE_MAJOR:
            # The control part of this very kiwi-server: always one exact release, never the major tag. An apply
            # brings the page of the release that applies it (an image already there is not pulled again). The
            # control node updating its own machine names the newest release there is, exactly too: pinned to
            # itself it never got a newer one (20 Nov 2026: it stayed three releases behind). Until 22 Dec 2026
            # its own update named the major tag: its unit named its image otherwise at every other apply and
            # the page restarted each time, and once the weekly build had moved the major tag those were two
            # images, each apply bringing back the other one.
            release = VERSION
            if getattr(self, "updating", False) and host.name == os.environ.get("KIWI_CONTROL_HOST"):
                release = self.control_release()
            host.module_settings["control"]["image"] = CONTROL_IMAGE_MAJOR.rsplit(":", 1)[0] + ":" + release
            # the same image as the settings name it: the data print names it so (roles.render_script)
            host.release_image = (host.module_settings["control"]["image"], CONTROL_IMAGE_MAJOR)
        if role.node_type != "master" and "dns" in host.modules and self._partners:
            # a node's Pi-hole asks its master for the linked networks' names (the master asks the partner)
            host.module_settings["dns"]["partner_domains"] = sorted({fedmod.seen(p)[1] for p in self._partners.values() if fedmod.seen(p)[1]})
        if sparemod.MODULE in host.modules and host.module_settings[sparemod.MODULE].get("image") == CONTROL_IMAGE_MAJOR:
            # the spare control node: the control node's release, which rendered this, at each apply and update. It has to open
            # that one's data at a takeover, and the major tag moves with its machine's weekly update
            host.module_settings[sparemod.MODULE]["image"] = CONTROL_IMAGE_MAJOR.rsplit(":", 1)[0] + ":" + VERSION
            host.release_image = (host.module_settings[sparemod.MODULE]["image"], CONTROL_IMAGE_MAJOR)
        if role.node_type == "master" and "vpn-server" in host.modules:
            self.scan()
            if self._relays:            # rings at home for machines at another site: passed on, no key kept here
                vs = host.module_settings["vpn-server"]
                vs["unlock_relay"] = dict({str(e["port"]): e["to"] for e in self._relays.values()},
                                          **{str(k): v for k, v in (vs.get("unlock_relay") or {}).items()})
        if role.node_type == "master" and "vpn-server" in host.modules:
            from . import bootrelay
            if bootrelay.serves(host):  # machines waiting at boot reached through here from the VPN (backlog 209, 18 Dec 2026)
                # the ports given out, each machine's own, and no other (the review of 18 Dec 2026)
                host.module_settings["vpn-server"]["unlock_tunnels"] = [str(p) for p in bootrelay.ports_on(host)]
        if role.node_type == "master" and "tang" in host.modules and "vpn-server" in host.modules:
            # a ring here (away): the VPN server publishes it, to the home's addresses only
            host.module_settings["vpn-server"]["local_rings"] = dict(host.module_settings["tang"].get("rings") or {})
        everyone = dict(self._groups, **{"lan:" + k: v for k, v in self._lan.items()})      # the VPN's groups and the home's
        if "reverse-proxy" in host.modules and accessmod.admin_ranges(everyone):
            # the admin areas inside a site (a master's too): not for the groups without the admin pages
            host.module_settings["reverse-proxy"].setdefault("access", {})["admin"] = accessmod.admin_ranges(everyone)
        if "vip" in host.modules:
            self.fill_vip(host)     # the site's moving address: its pair, password, checks (basics-twice.md)
        if "ai" in host.modules:
            self.fill_ai(host)      # who reaches the local AI: its LAN, the VPN (docs/design/ai.md)
        if "netboot" in host.modules:
            self.fill_netboot(host)     # its LAN address and its certificate (the installers fetch over HTTPS)
        if "vpn-server" in host.modules and self._partners:
            # what its linked networks are told over the link: this network's CA, the certificates signed for them
            host.module_settings["vpn-server"]["link_info"] = linkinfo.told(self.fleet)
        if "backup-server" in host.modules:
            fill_backup_clients(host)
        if "backup" in host.modules:
            fill_backup_history(host)
        if role.node_type != "master" and "reverse-proxy" in host.modules:
            # a VPN group that reaches this node for some services only: refused at its other names
            pages = self._admin.get(host.hostname) or []
            words = self._words.get(host.hostname) or {}
            rules = accessmod.node_rules(everyone, host.name, host.hostname, pages, words)
            if rules:
                host.module_settings["reverse-proxy"]["access"] = dict(rules, **{
                    k: v for k, v in (host.module_settings["reverse-proxy"].get("access") or {}).items() if k == "admin"})
            if pages and self._partners:        # a linked network opens an admin page only when it is named for it
                rp = host.module_settings["reverse-proxy"]
                rp["federation"] = fedmod.admin_rules(rp.get("federation"), self._partners, host.name, pages,
                                                     str(self.fleet.defaults.get("domain") or "home"), words)
        if host.cfg["network"].get("vlans"):
            # its tagged interfaces: kiwi-stack makes them (docs/design/lans.md, step 2)
            host.role_settings["vlans"] = accessmod.stack_vlans(host.cfg["network"])
        if role.stack:
            # the time: its site's Pi-hole first, else the master's (kiwi-stack, before the public pool)
            host.role_settings["ntp_servers"] = self.time_servers(host, role)
        if role.node_type != "master" and self._lan:
            # what each group of the local network may open here: kiwi-stack's nftables kiwi_lan
            host.role_settings["lan_rules"] = accessmod.lan_ports(self._lan, host.name, host.hostname)
        if "gateway" in host.modules and self._lan:
            # and what it may reach in the mesh through this gateway
            ips = {n: ip for ip, n in self.dns_records()}
            machines = []
            for h in self.fleet.hosts.values():
                if h.standby_of:
                    continue
                master = h.role in self.roles and self.roles[h.role].node_type == "master"
                machines.append({"name": h.name, "hostname": h.hostname, "ip": ips.get(h.hostname), "master": master})
            host.module_settings["gateway"]["lan_groups"] = accessmod.gateway_lan(self._lan, machines)
        if role.node_type != "master" and "vpn-client" in host.modules and self._master_ip:
            # its master has a standby: the tunnel moves there when the master is gone (docs/design/standby.md)
            vc = host.module_settings["vpn-client"]
            if vc.get("vpn_provider") == "custom" and vc.get("wireguard_config") and vc.get("vpn_type", "wireguard") == "wireguard":
                ends = self.standby_endpoints()
                if ends:
                    vc.update(standby_endpoints=ends, standby_ping=self._master_ip)
                # its master is named, not numbered (a dynamic DNS name, a master whose address may change):
                # gluetun takes only an address in its config, so the machine resolves the name itself before
                # its VPN client starts, and again when it changes (`kiwi-stack endpoint`). Found in the lab,
                # 7 Dec 2026: with a name every node's VPN client ended at once
                conf = (host.module_files or {}).get("vpn-client/wireguard_config") or b""
                conf = conf if isinstance(conf, bytes) else str(conf).encode()
                m = re.search(rb"(?m)^\s*Endpoint\s*=\s*(\S+):\d+\s*$", conf)
                if m and not re.fullmatch(rb"[0-9.]+|\[[0-9a-fA-F:]+\]", m.group(1)):
                    vc["endpoint_named"] = True
        if role.node_type != "master" and "mesh" in host.modules:
            ends = self.standby_endpoints()     # the mesh app moves there itself, and follows a master's name (mesh 0.5.0)
            if ends:
                host.module_settings["mesh"]["standby_endpoints"] = ends
        from . import zone as zonemod
        view = zonemod.view(self, host, role)
        if view:
            # its Pi-hole answers the network's names from the zone its agent holds (kiwi-stack's view of it): the records
            # are not in its names files, or it would answer with both after a change (backlog 4, 18 Dec 2026)
            host.module_settings["dns"]["fleet_records"] = False
        spec = rolesmod.stack_spec(host, role, records, master_ip=self._master_ip, ca_cert=self.ca_cert(host),
                                   mesh_only=self._mesh_only,
                                   ready=self.ready_parts(host), moving=self.moving_names(),
                                   leased=self.leased_parts(host))
        # a machine whose agent holds the zone asks the network's DNS servers for its names, and its containers too
        # (zone.asks; backlog 4, 18 Dec 2026)
        ask = zonemod.asks(self, host, role, spec)
        if ask:
            _domain, _own, gateway, masters = zonemod.asked(ask)
            spec.name_servers = [x for x in [gateway] + masters if x]
        # (kiwi-modules' renderer, which notes the module each opened port is for: the firewall names it, baseline.py)
        b = baselinemod.Renderer(self.ms).render(spec)
        b.no_resolved_stub = any(bool(self.ms.get(m).host.get("disable_resolved_stub")) for m in b.modules)
        b.names_view = view         # (KS_STACK_NAMES_VIEW: roles.stack_manifest, render_script)
        if ask:
            # its hosts file keeps the control node's names and its own: the rest is asked, so a changed name makes no
            # new pieces for it, and with two masters it is answered in the range of one that answers
            keep = zonemod.kept(self, host, records, spec.vpn_ip)
            b.hosts = [(a, n) for a, n in b.hosts if n in keep]
            b.hosts += control_on_others(self.fleet, b.hosts, masters)
        b.names_ask = ask           # (KS_STACK_NAMES_ASK: roles.stack_manifest, render_script)
        if self.fleet.has_seed():
            # what the machine keeps itself of its service secrets: a network restored from an older backup goes on from there
            b.add_file(seedlinemod.GIVEN_FILE, seedlinemod.given_text(self.fleet, self.ms, host), 0o600)
        return b

    def leased_parts(self, host):
        """This machine's parts that run by a permission (lease.py): those with a standby and a
        witness. Nothing starts them but that permission."""
        from . import lease as leasemod
        if self._leases is None:
            self._leases = leasemod.links(self.fleet, self.roles) if self.fleet else {}
        return sorted(p for (m, p) in self._leases if m == host.name)

    def ready_parts(self, host):
        """{part: (settings, files)} of the parts this machine keeps ready for the one that runs them
        (keep_ready), resolved as there: its settings, its secrets. Their containers are made here and
        not started; a switch starts them (kiwi-stack ready start)."""
        out = {}
        for src_name, part, dst_name in partstandby.links(self.fleet):
            src = self.fleet.hosts.get(src_name)
            if dst_name != host.name or part in (host.modules or []) or src is None or src.role not in self.roles:
                continue
            try:
                self.prepare(src)
            except KiwiError as e:
                util.warn("%s: no warm standby of %s here: %s cannot be rendered (%s)" % (host.name, part, src_name, str(e)[:120]))
                continue
            if part in src.modules:
                # what the part needs must be among this machine's own parts: else it is not kept ready here,
                # and this machine renders as it is (an error here would stop its applies altogether)
                node_type = self.roles[host.role].node_type
                without = ("vpn-client",) if (host.role_settings or {}).get("vpn") is False and node_type != "master" else ()
                try:          # as kiwi-modules works it out (StackSpec.ready): its needs beside this machine's own parts
                    need = self.ms.resolve(list(host.modules or []) + [part], node_type, without)
                except KiwiError:
                    need = [part]
                lacking = [n for n in need if n != part and n not in (host.modules or [])]
                if self.ms.get(part).in_vpn_client and "vpn-client" not in (host.modules or []) + lacking:
                    lacking.append("vpn-client")            # (the mesh app does not do for it)
                if lacking:
                    util.warn("%s: no warm standby of %s of %s here: it needs %s, which %s does not run"
                              % (host.name, part, src_name, ", ".join(lacking), host.name))
                    continue
                settings = dict(src.module_settings[part])
                nb = getattr(self.ms.modules.get(part), "named_by", None)
                if nb and not settings.get(nb["setting"]):
                    # its name as it answers there (after that machine): its site here answers to the same
                    name = namesmod.name_of(self.fleet, src, part, self.ms, namesmod.plan(self.fleet, self.ms))
                    if name:
                        settings[nb["setting"]] = ("https://" + name) if nb.get("url") else name
                out[part] = (settings, reachmod.files_of(src, part))
        return out

    def moving_names(self):
        """The names of the parts kept ready on another machine (and any a switch is moving now,
        `also_moving`): the machines that answer for names serve them from a file of their own,
        which a switch rewrites in a moment."""
        out = set(getattr(self, "also_moving", ()) or ())
        for src_name, part, _dst in partstandby.links(self.fleet):
            src = self.fleet.hosts.get(src_name)
            if src is not None:
                name = namesmod.name_of(self.fleet, src, part, self.ms, namesmod.plan(self.fleet, self.ms))
                if name:
                    out.add(name)
        return sorted(out)

    def ready_names(self, host):
        """The names of the parts this machine keeps ready: its certificate carries them, so that they
        answer here the moment a switch starts them (kiwi-stack ready start)."""
        out = []
        for src_name, part, dst_name in partstandby.links(self.fleet):
            src = self.fleet.hosts.get(src_name)
            if dst_name == host.name and src is not None:
                name = namesmod.name_of(self.fleet, src, part, self.ms, namesmod.plan(self.fleet, self.ms))
                if name:
                    out.append(name)
        return out

    def script(self, host):
        seen = set()
        with reachmod.reading(host.name, seen):       # the others' part-level data it reads (reach.py)
            role = self.prepare(host)
            self.use_cache(host, role)
            b = self.bundle(host, role)
            out = rolesmod.render_script(host, role, VERSION, bundle=b, ca_cert=self.ca_cert(host)), b
        self.reads[host.name] = seen
        return out

    def pieces(self, host, extra=None):
        """The two pieces a machine fetches itself (pieces.py): the folder of its stack, split by what is
        secret. None for a machine without a stack. `extra`: more files for its folder ({path: (bytes, mode)}),
        what its agent takes from there (its SSH host certificate)."""
        from . import machineagent
        self.scan()             # (before its settings are read: it writes a master's wg0.conf, _plain_confs)
        seen = set()
        with reachmod.reading(host.name, seen):
            role = self.prepare(host)
            self.use_cache(host, role)
            b = self.bundle(host, role)
            if b is not None:
                ca = self.ca_cert(host)
                # the script an apply would send: what these pieces are, by its fingerprints
                full = rolesmod.render_script(host, role, VERSION, bundle=b, ca_cert=ca)
                script = rolesmod.render_script(host, role, VERSION, bundle=b, folder=True)
        self.reads[host.name] = seen
        if b is None:
            return None
        # the whole role travels with the stack: the machine's own system follows too, kiwi-stack and its
        # library come with every release, and a machine from install media sets itself up from them
        whole = piecesmod.role_files(script, _system_print(full), rolesmod.stack_cli(), rolesmod.common_lib(), ca=ca,
                                     agent=machineagent.install_text(self.fleet, host, self.ms),
                                     key=machineagent.key(self.fleet, host))
        # a master's new WireGuard key, announced (docs/design/rotate-ca-vpn.md): the machine agent takes it when the
        # tunnel to that master stays silent, also when the control node is reachable only through it
        from . import rotate as rotatemod
        announced = rotatemod.next_lines(self.fleet)
        if announced:
            whole[rotatemod.NEXT_FILE] = (announced.encode(), 0o644)
        # the keys of its data disks, where the machine keeps them as files (unlock.data_way): in its secrets bundle,
        # never in its role script
        for at, way in unlock.data_rows(host):
            if way == "file":
                whole["kiwi/disks/%s.key" % unlock.data_name(at)] = (unlock.data_key(host, at).encode(), 0o600)
        whole.update(extra or {})
        made = piecesmod.make(host, role, b, VERSION, self.ms, whole)
        made["parts"] = dict(b.service_modules)     # container -> the part it is of: what the page names
        made["print"], made["system"], made["data"] = _fingerprint(full), _system_print(full), _data_note(full)
        return made

    def write_stack(self, o, bundle, host, role):
        if os.path.isdir(o.stack):
            shutil.rmtree(o.stack)
        os.makedirs(o.stack, mode=0o700)
        for rel, (content, mode) in bundle.files.items():
            p = os.path.join(o.stack, rel)
            if isinstance(content, bytes):
                util.write_bytes(p, content, mode)
            else:
                util.write_text(p, content, mode)
        for name, text in bundle.units.items():
            util.write_text(os.path.join(o.stack, "host-units", name), text)
        for name, text in getattr(bundle, "quadlets", {}).items():
            util.write_text(os.path.join(o.stack, "quadlets", name), text)
        util.write_text(os.path.join(o.stack, "stack.sh"), rolesmod.stack_manifest(host, role, VERSION, bundle), 0o644)
        self.check_compose(os.path.join(o.stack, "docker-compose.yml"))

    def check_compose(self, path):
        """`docker compose config` is a real validator and needs no daemon;
        when the plugin is around, a broken compose never leaves here."""
        if not util.which("docker"):
            return
        r = subprocess.run(["docker", "compose", "-f", path, "config", "-q"],
                           capture_output=True, text=True, env={**os.environ, "DOCKER_HOST": "unix:///nonexistent"})
        if r.returncode != 0:
            err = (r.stderr or "").strip()
            if "is not a docker command" in err or "unknown command" in err:
                return
            raise KiwiError("rendered docker-compose.yml is invalid:\n  %s" % err.replace("\n", "\n  "))

    def render(self, host):
        o = Outputs(self.out_dir, host, self.media_dir)
        os.makedirs(o.dir, exist_ok=True)
        if o.media != o.dir:
            retire_rendered(o.media, host.name)
        script, bundle = self.script(host)
        from . import rotate as rotatemod
        rotatemod.note_given(self.fleet, self.ms, [host])
        util.write_text(o.script, script, 0o600)
        produced = [o.script]
        if bundle is not None:
            self.write_stack(o, bundle, host, self.roles[host.role])
            produced.append(o.stack)
        elif os.path.isdir(o.stack):
            shutil.rmtree(o.stack)
        # the machine agent on the install media: it reports from its first start and keeps the machine current,
        # no first push over SSH (docs/design/engine.md, "A new machine")
        host.agent_install = agentmod.install_text(self.fleet, host, self.ms)
        # (not the machine's own key: one of these media's own, good for their first contact; machineagent.first_key)
        host.agent_key = agentmod.media_install_key(self.fleet, host) if host.agent_install else None
        host.join_conf = None
        if joinmod.wanted(host):
            jp = joinmod.path(self.fleet, host)
            if os.path.isfile(jp):
                host.join_conf = util.read_text(jp)
            else:
                util.warn("%s: install.over_vpn, but its one-time VPN key is not made yet: kiwi-server build "
                          "makes it" % host.name)
        if host.target == "debian":
            util.write_text(o.preseed, debian_t.preseed(host, VERSION), 0o600)
            if os.path.isdir(o.files):
                shutil.rmtree(o.files)
            for rel, (text, mode) in debian_t.iso_files(host, script).items():
                util.write_text(os.path.join(o.files, rel), text, mode)
            os.chmod(o.files, 0o700)
            produced += [o.preseed, o.files]
            for stale in (o.bu, o.ign):
                if os.path.exists(stale):
                    os.unlink(stale)
        elif host.target == "armbian":
            for stale in (o.bu, o.ign, o.preseed, o.files):     # the image is made at build time from the script
                if os.path.isdir(stale):
                    shutil.rmtree(stale)
                elif os.path.exists(stale):
                    os.unlink(stale)
        else:
            host.unlock_standin = False
            if unlock.wanted(host):      # the thumbprints go into the Ignition: Ignition binds the disk
                self.scan()             # a ring at another site: through the master's relay (unlock.via filled in)
                try:
                    host.unlock_pins = unlock.pins(host, unlock.ring_servers(
                        self.fleet, lambda x: rolesmod.resolve_settings(self.roles[x.role], x, self.ms)))
                except KiwiError as e:
                    # its rings do not answer yet (the machine serving them is installed later): the
                    # machine's TPM opens the disk until the first apply binds them
                    host.unlock_pins = None
                    host.unlock_standin = host.target in ("coreos", "ucore")
                    if not host.unlock_standin:
                        raise
                    util.warn("%s: its Tang servers do not answer yet (%s): its TPM unlocks the disk until the first apply makes its Clevis binding to them"
                              % (host.name, e))
            elif host.cfg.get("encryption", True) and host.target in ("coreos", "ucore"):
                # encrypted as every machine is: no ring yet, so the TPM until the first apply leaves the
                # key for its screen instead (docs/design/encryption.md)
                host.unlock_standin = True
            # coreos-ram: the live system's Ignition, without the role (watch or apply sends it after every boot)
            util.write_text(o.bu, ram_t.render(host) if host.target == "coreos-ram" else coreos_t.render(host, script), 0o600)
            produced.append(o.bu)
            how, why = self.tc.how("butane")
            if how:
                coreos_t.to_ignition(self.tc, o.bu, o.ign)
                os.chmod(o.ign, 0o600)
                produced.append(o.ign)
            else:
                if self.tc.image_missing("butane"):
                    util.tell("tools-missing")      # the app offers to build them
                util.warn("%s: Ignition not generated — %s" % (host.name, why))
            for stale in (o.preseed, o.files):
                if os.path.isdir(stale):
                    shutil.rmtree(stale)
                elif os.path.exists(stale):
                    os.unlink(stale)
        util.write_text(o.readme, host_readme(host, o, bundle))
        return o, produced

    def build(self, host, cache_dir):
        o, _ = self.render(host)
        if host.target == "coreos-ram":
            if not os.path.isfile(o.ign):
                raise util.Worded("%s: no Ignition config — butane is needed (see kiwi-server doctor)" % host.name,
                                  "%s: no Ignition config: butane is missing here (Check tools, under Help)" % host.name)
            os.makedirs(o.media, exist_ok=True)
            ram_t.iso(self.tc, host, o.ign, o.iso, cache_dir)
            # the live system carries no role; its one secret is the machine's SSH host key
            util.write_text(o.bare_mark, "this ISO carries no role and none of its secrets, only the machine's SSH host key\n", 0o644)
            return o
        if host.target != "armbian" and not host.cfg.get("disk"):
            raise KiwiError("%s: disk: is required to build an ISO (it is wiped on boot)" % host.name)
        os.makedirs(o.media, exist_ok=True)
        isomod.room_for(os.path.dirname(o.media), host.name, isomod.THIN_ROOM if thin.wanted() and host.target in ("coreos", "ucore") else isomod.MEDIA_ROOM)
        thin.drop(o.iso)        # made anew, and maybe the other way than before (another operating system)
        if host.target == "armbian":        # (a board's image of the other kind, encrypted or not, would be found first)
            for end in (".img", ".img.xz"):
                thin.drop(os.path.join(o.media, host.name + end))
        if host.target == "armbian" and host.cfg["armbian"].get("encrypt") and host.cfg["armbian"].get("builder"):
            # encrypted: built with Armbian's framework on its builder; the rest comes with adopt and apply
            armbian_build.image(host, o.iso)
        elif host.target == "armbian":       # the board's own image, the first boot written in
            base = armbian_t.base_image(self.tc, host.cfg["armbian"], cache_dir)
            armbian_t.image(self.tc, host, util.read_text(o.script), base, o.iso, o.work)
        elif host.target == "debian":
            base = isomod.debian_base_iso(self.tc, host.cfg["debian"], cache_dir)
            isomod.debian_iso(self.tc, host, o.preseed, o.files, o.iso, base, o.work)
        else:
            if not os.path.isfile(o.ign):
                raise util.Worded("%s: no Ignition config — butane is needed (see kiwi-server doctor)" % host.name,
                                  "%s: no Ignition config: butane is missing here (Check tools, under Help)" % host.name)
            isomod.coreos_iso(self.tc, host, o.ign, o.iso, cache_dir)
        # what the ISO carries, kept beside it: the rendered role may be gone with the tmpfs
        if "KS_STACK=0" in util.read_text(o.script):
            util.write_text(o.bare_mark, "this ISO carries no role and none of its secrets\n", 0o644)
        elif os.path.isfile(o.bare_mark):
            os.remove(o.bare_mark)
        return o


# ---- commands -----------------------------------------------------------------------

# what the control page, Kiwi and Kiwi Server say where the command line names a command (util.Worded), said alike in
# several places (the secret store's: util.STORE_CLOSED, util.NO_STORE)
NOT_JOINED = "%s: join it as a controller first"


def load(args, need_roles=True):
    st = store.Store.for_fleet(args.fleet)
    if st.locked() and not os.environ.get("KIWI_SECRETS_DIR"):     # (a private copy is open for this process)
        # before anything looks in secrets/: a missing seed would be made anew
        raise util.NamedError("store-locked", "the secret store is closed: kiwi-server secrets open %s" % typed_path(args.fleet),
                              page=util.STORE_CLOSED)
    fleet = config.Fleet.load(args.fleet)
    ssh_configure(fleet)
    if st.exists() and st.is_open() and not getattr(args, "porcelain", False):
        store.touch(st, args.fleet)     # in use: it locks itself the idle time from now (the app's looks do not count)
        store.keep_open(st, args.fleet)     # and stays open while this command runs (a long pull outlived 30m)
    roles = rolesmod.discover() if need_roles else None
    ms = modset(fleet) if need_roles else None
    if ms is not None:
        namesmod.assign(fleet, ms)      # names by service: in memory, before anything renders or lists
    return fleet, roles, ms


def ssh_configure(fleet):
    """ssh as this network's commands use it (remote.py): its known_hosts, its own SSH keys, and with each key the
    certificate that says who uses it here (sshca.own_certificate), so that the machines' logs and the control node's
    audit log name the controller and not only the key."""
    keys = fleet_identities(fleet)
    remote.configure(fleet.resolve_path("secrets/known_hosts"), keys, [sshca.own_certificate(fleet, k) for k in keys])


def modset(fleet=None):
    """The modules: the built-in ones, and the fleet's module sources (sources.py), fetched where needed."""
    if fleet is None:
        return modmod.discover()
    return modmod.discover(extra=sourcesmod.folders(fleet))


def modset_for(args):
    """The modules for a command whose fleet is optional (--fleet): the schema of the page and the app."""
    path = getattr(args, "fleet_file", None)
    return modset(config.Fleet.load(path) if path else None)


def warn_literal_secrets(h, ms):
    """Passwords written in the fleet file that need not be there. A warning, not an error: `secrets keep`
    moves them into the secret store unchanged, and a network that has no store yet still works."""
    msgs = []
    if h.cfg["admin"].get("password"):
        msgs.append("admin.password is a literal in the fleet file: kiwi-server secrets admin-password <network> keeps "
                    "its hash there and the password in the secret store")
    names = []
    for m in h.modules:
        given = h.role_settings_raw.get(m) or {}
        names += ["%s.%s" % (m, s.key) for s in ms.get(m).settings if s.type == "secret" and given.get(s.key)]
    if names:
        msgs.append("%s: a password written in the fleet file: kiwi-server secrets keep <network> moves it into the "
                    "secret store, unchanged" % ", ".join(names))
    for msg in msgs:
        if msg not in h.warnings:      # settings are checked more than once per command
            h.warnings.append(msg)


# what a master runs to move traffic: nothing of the people's data in it
ROUTING = {"vpn-client", "vpn-server", "dns", "tor", "reverse-proxy", "fail2ban", "tang", "backup", "onion", "portainer"}


def warn_data_on_master(h, roles, ms):
    """The master routes, the nodes keep the data: a master that runs a service with data of its
    own is told so, once, with the way out. A warning: the owner may want it there."""
    if h.role not in roles or roles[h.role].node_type != "master":
        return
    there = []
    for m in h.modules:
        if m in ROUTING or m not in ms.modules:
            continue
        if "node" in (ms.get(m).node_types or []):
            there.append(m)
    if there:
        msg = ("%s keep%s data on the master, a server you may not fully trust. %s on a node instead, "
               "and open %s to the Internet through the master (reverse-proxy: public: true on the node)"
               % (", ".join(there), "s" if len(there) == 1 else "", "It can run" if len(there) == 1 else "They can run",
                  "it" if len(there) == 1 else "them"))
        if msg not in h.warnings:
            h.warnings.append(msg)


def warn_control_on_one(h):
    """Two masters in use and the control node with a place on one of them only (config.Fleet.control_on_one): when
    that master is gone, nothing that reaches the network through the masters finds the control page. A warning:
    the machine renders and applies as before."""
    x = h.fleet.control_on_one(h)
    if x is None:
        return
    what, fix = config.control_on_one_words(x[0].name, [m.name for m in x[1]], host=h)
    msg = "%s. %s" % (what, fix[:1].upper() + fix[1:])
    if msg not in h.warnings:
        h.warnings.append(msg)


def warn_gateway_on_one(h):
    """Two masters in use and a gateway with vpn-client (config.Fleet.gateway_on_one): its LAN reaches the first
    master only. A warning: the machine renders and applies as before."""
    first = h.fleet.gateway_on_one(h)
    if first is None:
        return
    fix = config.needs_mesh(h) or "give it `mesh` instead of `vpn-client`"
    msg = ("with two masters in use, a gateway runs with `mesh`: `vpn-client` reaches the first master (%s) only. %s"
           % (first.name, fix[:1].upper() + fix[1:]))
    if msg not in h.warnings:
        h.warnings.append(msg)


def warn_master_at_lan(h):
    """Two masters in use, and this one's VPN server is a LAN address (lan_endpoint): machines at other sites, a guest network and
    phones on mobile data reach it only through the other master. A warning, once, on that master: nothing is refused."""
    every = h.fleet.masters() if h.fleet else []
    if len(every) < 2 or h not in every:
        return
    lan, port = lan_endpoint(h)
    if not lan:
        return
    other = next(m.name for m in every if m is not h)
    msg = ("its public endpoint %s (vpn-server.wg_host) is a LAN address: machines at other sites and phones on mobile data reach "
           "it only through %s, and lose the VPN when %s is down. Set vpn-server.wg_host to the line's public address or a dynamic "
           "DNS name, and forward UDP %d on the router to %s. The machines at its own site go on dialling it at %s, also where the "
           "router does not send its own public address back into the LAN" % (lan, other, other, port, lan, lan))
    if msg not in h.warnings:
        h.warnings.append(msg)


def warn_provider_key_shared(h):
    """A second master in use starts with the settings the first one has, the key at the VPN provider too. Providers give one per
    device (Mullvad: "generate a separate key for each device. You will otherwise likely run into connectivity issues"). A
    warning: it may hold for years with another provider, and nothing is refused."""
    def key(m):
        s = (m.role_settings_raw or {}).get("vpn-client")
        s = s if isinstance(s, dict) else {}
        return None if str(s.get("vpn_type") or "wireguard") != "wireguard" else s.get("wireguard_private_key") or s.get("wireguard_config")
    every = h.fleet.masters() if h.fleet else []
    if h not in every[1:] or not key(h):
        return
    other = next((m for m in every[:every.index(h)] if key(m) == key(h)), None)
    if other is None:
        return
    msg = ("it uses the VPN provider key of %s. Give it a key of its own or take its VPN client out: with one key on two machines "
           "connections may drop" % other.name)
    if msg not in h.warnings:
        h.warnings.append(msg)


def warn_unknown_peers(h):
    if h.role != "master" or h.standby_of:
        return
    for name in mastersmod.unknown_peers(h.fleet, h.name):
        msg = "%s is a VPN peer that belongs to nothing in the network" % name
        if msg not in h.warnings:
            h.warnings.append(msg)


NOT_KNOWN_HERE = ("unknown setting", "unknown key", "unknown module")


def check(fleet, roles, ms, hosts, porcelain=False, strict=True):
    errs = list(fleet.errors) + config.unknown_keys(getattr(fleet, "defaults_raw", {}), roles, "defaults")
    errs += partstandby.errors(fleet, roles)
    from . import policy as policymod, runbook as runbookmod
    try:
        policymod.table(fleet)
    except KiwiError as e:
        errs.append(str(e))
    errs += runbookmod.errors(fleet)
    for h in hosts:
        errs += h.validate(roles)
        errs += settings_errors(roles, ms, h)
        errs += netbootmod.errors(h)        # the netboot app holds others' secrets: never on a plain disk
        warn_literal_secrets(h, ms)
        warn_data_on_master(h, roles, ms)
        warn_control_on_one(h)
        warn_gateway_on_one(h)
        warn_master_at_lan(h)
        warn_provider_key_shared(h)
        warn_unknown_peers(h)
    if errs and any(k in e for e in errs for k in NOT_KNOWN_HERE):
        # a setting or module this release does not know: most often the fleet was saved by a newer
        # one (another computer, the control node), and the cure is an update, not an edit of the file
        # (27 Nov 2026: one new setting on one machine, and the installed release refused the fleet)
        errs.append("this is kiwi-server %s. What it does not know usually comes from a newer release that saved this "
                    "network, on another controller or on the control node: update kiwi-server on this controller "
                    "(kiwi update kiwi-server) and run the command again. If nothing newer exists, it is a typing error"
                    % VERSION)
    if errs and strict:
        if porcelain:
            print(json.dumps({"ok": False, "errors": errs}, indent=2))
        else:
            for e in errs:
                print("error: %s" % e, file=sys.stderr)
        sys.exit(EXIT_INVALID)
    return errs


def cmd_init(args):
    """A new fleet: asked step by step in a terminal, from answers the app collected, or the
    commented example (--example)."""
    if args.questions:
        found = setupmod.detect()
        print(json.dumps({"found": found, "steps": setupmod.questions(found),
                          "suggestions": {"masters": setupmod.MASTERS, "nodes": setupmod.NODES,
                                          "addresses": found["addresses"]}}, indent=2))
        return
    if args.provider_login:     # for the app: sign in through the browser; the page to open is printed
        providers.get(args.provider).login(args.provider_login, lambda url: print(url, flush=True), args.api)
        return
    if args.provider_servers:   # for the app: the servers of the account that signed in
        print(json.dumps(providers.get(args.provider).servers(args.provider_servers, args.api)))
        return
    if args.check:              # for the app: what is wrong with these answers, by question
        print(json.dumps(setupmod.check(json.load(sys.stdin if args.check == "-" else open(args.check)))))
        return
    asking = not (args.answers or args.example or args.domain)
    # a wizard's network lives in ~/kiwi unless a place is named, as the app's does
    dest = args.path or (os.path.join(os.path.expanduser("~/kiwi"), "fleet.yaml") if asking else "fleet.yaml")
    if os.path.exists(dest):
        raise util.Worded("%s exists — not overwriting it%s" % (dest, "" if args.path else
                          ": name another file, kiwi-server init ~/kiwi-2/fleet.yaml"),
                          "a network is there already — not overwriting it: choose another folder")
    if asking and not sys.stdin.isatty():
        raise KiwiError("the first-run setup needs a terminal, and this is none. Run kiwi-server init in a terminal, give the "
                        "answers as a file (init --answers FILE, see init --questions), or take the commented example "
                        "(init --example)")
    if args.answers or asking:
        if args.answers:
            answers = json.load(sys.stdin if args.answers == "-" else open(args.answers))
        else:
            print("A new network in %s. Enter takes what is in brackets." % shown_path(os.path.abspath(dest)))
            def lookup(provider, show):
                who = providers.get(provider)
                token = os.path.join(os.environ.get("XDG_RUNTIME_DIR") or "/dev/shm", "kiwi-%s-%d.token" % (who.id, os.getpid()))
                who.login(token, lambda url: show("   Open this page and log in to %s:\n     %s\n"
                                                  "   Waiting until you have done that…" % (who.name, url)), args.api)
                return who.servers(token, args.api), token
            try:
                answers = setupmod.ask(everything=args.all, lookup=lookup)
            except (EOFError, KeyboardInterrupt):
                raise KiwiError("stopped. Nothing was written; kiwi-server init starts again")
        fleet_dir = os.path.dirname(os.path.abspath(dest))
        os.makedirs(fleet_dir, mode=0o700, exist_ok=True)
        data, made = setupmod.make(answers, fleet_dir)
        token = answers.get("provider_token")
        if token and os.path.isfile(token):     # the login made while asking belongs to this network now
            keep = os.path.join(fleet_dir, providers.get(answers["master_where"]).token_file())
            os.makedirs(os.path.dirname(keep), mode=0o700, exist_ok=True)
            util.write_bytes(keep, util.read_bytes(token), 0o600)
            os.remove(token)
        setupmod.write(dest, data)
        setupmod.trust(dest)
        util.say("wrote %s%s" % (dest, "".join(", %s" % os.path.relpath(p, fleet_dir) for p in made)))
        if not args.no_store and answers.get("store", True):
            st = store.Store.for_fleet(dest)
            recovery, saved = st.init(combined=answers.get("store_keys", setupmod.store_keys_default()) == "combined")
            util.say("the secret store is made (%s) and open while you work" % store.FILE)
            if not saved:
                util.warn("no keyring took the controller key: opening the secret store will ask for the recovery key below")
            print("\nYour recovery key. Write it down now, on paper or in a password manager that runs on none of the network's machines.\n"
                  "It is shown once. If this controller is lost, it is the only way back into your secret store:\n\n  %s\n" % recovery)
            if asking:
                typed_back(recovery)
        print("\n".join(setupmod.next_steps(typed_path(dest))))
        return
    text = util.read_text(os.path.join(util.home_dir(), "examples", "fleet.yaml"))
    if args.domain:
        d = args.domain.strip().strip(".").lower()
        if not d or not all(config._LABEL.match(x) for x in d.split(".")):
            raise KiwiError("the domain must be DNS labels: home, internal, my.corp")
        adv = config.domain_advice(d)
        if adv and adv[0] == "error":
            raise KiwiError(adv[1])
        if adv:
            util.warn(adv[1])
        text = (text.replace("domain: home ", "domain: %s " % d).replace("name_constraints: [home]", "name_constraints: [%s]" % d)
                .replace(".home.conf", ".%s.conf" % d).replace("papaya.home", "papaya.%s" % d))
    util.write_text(dest, text, 0o600)
    util.say("wrote %s — edit it, then: kiwi-server validate %s" % (dest, dest))


def cmd_names(args):
    """Names for new machines: a fruit dish for a master, a fruit for anything else, free in
    the fleet when one is given. JSON, for the app."""
    taken = set()
    if args.fleet:
        import yaml
        taken = set((yaml.safe_load(util.read_text(args.fleet)) or {}).get("hosts") or {})
    print(json.dumps({"master": setupmod.free_name("master", taken), "node": setupmod.free_name("node", taken),
                      "masters": setupmod.MASTERS, "nodes": setupmod.NODES}))


def add_on_node(args):
    """`add` on a computer whose network has a control node: there, as its page's Add machine (the control node's data
    as the truth, step 2), and the copy here follows. False: no control node, this is it, or its form cannot say what
    was asked (bare, a node without --home, no apps, an operating system or a gateway it does not offer, a second
    master): here, as before, with a note why."""
    from . import addflow, controlsync
    import yaml
    d = os.path.dirname(os.path.abspath(args.fleet))
    if not to_control_node(d):
        return False
    fname = os.path.basename(args.fleet)

    def here(why):
        util.note("%s: added in this copy, not on the control node (%s brings it there)"
                  % (why, util.do("Sync now", "kiwi-server control push")))
        return False
    take_over = getattr(args, "take_over", None)
    home = getattr(args, "home", False)
    board = args.target == "armbian" or bool(args.board and not args.target)
    gateway = getattr(args, "gateway", None) or ""
    if args.role == "bare" or (args.role == "node" and not (take_over or home)):
        return False
    if args.role == "node" and args.modules is not None and not [m for m in args.modules.split(",") if m]:
        return here("no apps")              # (its form takes no app ticked as the preset's)
    if args.role == "master" and args.target:
        return here("--os %s" % args.target)            # (its form has no operating system)
    if args.role == "node" and not take_over and not board and args.target and \
            args.target not in [k for k, _t in addflow.OS_CHOICES]:
        return here("--os %s" % args.target)
    if args.role == "node" and not take_over and not board and args.accept_plain_disk:
        return here("--accept-plain-disk")              # (its install media's form has no such field)
    password = None
    if take_over:
        if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}@[0-9.]+", take_over):
            raise KiwiError("--take-over takes its login, like root@192.168.1.40")
        password = sys.stdin.readline().rstrip("\n") if args.password_stdin else None
        if not password:
            raise KiwiError("--take-over: its login's password on stdin (--password-stdin)")
    # what this copy has goes there first (as before a job): the forms below are the node's, for the data both have
    controlsync.push_api(d, fname)
    data = yaml.safe_load(util.read_text(args.fleet)) or {}
    router = setupmod.router_on_record(data)
    if args.role == "master" and not setupmod.alone(data):
        return here("the network has a master")         # (a second one: the node's form adds only the first)
    if args.role == "node" and not take_over and router and gateway:
        # its form asks for no gateway where a machine names the router: the same one is said already, another stays here
        try:
            same = ipaddress.ip_address(gateway.strip()) == ipaddress.ip_address(router)
        except ValueError:
            same = gateway.strip() == router
        if not same:
            return here("--gateway %s (the network's router is %s)" % (gateway, router))
        gateway = ""
    apps = {"modules": [m for m in args.modules.split(",") if m]} if args.modules is not None else {}
    common = {"address": args.address or "", "gateway": gateway, "name": args.name or ""}
    if args.role == "standby":
        body = {"kind": "rented", "way": "standby", "address": args.address or "", "name": args.name or ""}
    elif args.role == "master":
        body = {"kind": "rented", "way": "elsewhere", "address": args.address or "", "name": args.name or ""}
    elif take_over:
        login, address = take_over.split("@", 1)
        body = dict(common, kind="board" if args.arch == "arm64" else "home", way="debian", address=address, login=login,
                    password=password, preset=args.preset or "minimal", plain=bool(args.accept_plain_disk), **apps)
    elif board:
        body = dict(common, kind="board", way="image", board=args.board or "", preset=args.preset or "minimal",
                    plain=bool(args.accept_plain_disk), builder=getattr(args, "builder", None) or "",
                    dns=getattr(args, "dns", None) or "", **apps)
        if getattr(args, "gateway", None):          # (the board's form asks for its gateway always)
            body["gateway"] = args.gateway
    else:
        body = dict(common, kind="home", way="media", preset=args.preset or "minimal", target=args.target or "", **apps)
    body = {k: v for k, v in body.items() if v != ""}
    made = controlsync.machine_add_api(d, body)
    name = made.get("name") or made.get("machine") or body.get("name") or "it"
    jid = made.get("job")
    if take_over and jid:
        # its adoption runs there: followed here to its end, and this command ends as it did (Kiwi Server's form waits)
        util.say("%s is added on the control node, and taken over there as job %s" % (name, jid))
        state = controlsync.follow_job(d, jid)
        controlsync.pull_after(d, fname)
        if state is None:
            raise KiwiError("the control page restarted while job %s ran, and the job ended with it: %s's page shows "
                            "where it stopped" % (jid, name))
        if state != "ok":
            raise KiwiError("taking %s over failed on the control node (job %s, its log above)" % (name, jid))
        return True
    util.say("%s is added on the control node%s" % (name, "; its page shows the next step" if made.get("next") or jid is None
                                                    else ", and its job %s runs there" % jid))
    controlsync.pull_after(d, fname)
    return True


def cmd_add(args):
    """A new host in the fleet file, with At boot when it was given (--at-boot)."""
    return with_at_boot(args, _cmd_add)


def with_at_boot(args, add):
    """An Add (add, take-in) and then its At boot (docs/design/unlock.md: settable wherever a machine is added): written for the
    machine it added, here or, where the control node did the adding, as its job."""
    import yaml
    value = getattr(args, "at_boot", None)
    if not value:
        return add(args)
    before = set((yaml.safe_load(util.read_text(args.fleet)) or {}).get("hosts") or {})
    got = add(args)
    after = set((yaml.safe_load(util.read_text(args.fleet)) or {}).get("hosts") or {})
    new = sorted(after - before)
    if new:
        fleet = config.Fleet.load(args.fleet)
        set_at_boot(fleet, {}, new, value)
    elif getattr(args, "name", None):
        forward_to_control(config.Fleet.load(args.fleet), "at-boot", [args.name], "", at=value)
    return got


def _cmd_add(args):
    """A new host in the fleet file, named after a fruit (a node) or a fruit dish (a master)
    unless a name is given."""
    import yaml
    if add_on_node(args):
        return
    data = yaml.safe_load(util.read_text(args.fleet)) or {}
    taken = set(data.get("hosts") or {})
    off = setupmod.alone(data)
    if args.role == "standby":          # a second rented server, standing by for the master
        name = setupmod.add_standby(args.fleet, args.address or "", args.name or "")
        util.say("added %s as the standby master; next: kiwi-server next %s %s" % (name, os.path.basename(args.fleet), name))
        return
    take_over = getattr(args, "take_over", None)
    if args.role == "node" and (args.address or getattr(args, "gateway", None) or getattr(args, "home", False) or take_over):
        # a machine on site with its fixed address (and the router's), as the control page's Add a machine
        # and the app's add one: the first run's way (setup.add_home_machine)
        password = None
        if take_over:                   # it runs Debian already: its login's password once, then adopt
            if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}@[0-9.]+", take_over):
                raise KiwiError("--take-over takes its login, like root@192.168.1.40")
            password = sys.stdin.readline().rstrip("\n") if args.password_stdin else None
            if not password:
                raise KiwiError("--take-over: its login's password on stdin (--password-stdin)")
        name = setupmod.add_home_machine(args.fleet, args.preset or "minimal",
                                         take_over.split("@", 1)[1] if take_over else args.address or "", args.name or "",
                                         "debian" if take_over else args.target or "", args.gateway or "",
                                         modules=[m for m in args.modules.split(",") if m] if args.modules is not None else None,
                                         as_is=bool(take_over), arch=args.arch or "", board=args.board or "",
                                         accept_plain=bool(getattr(args, "accept_plain_disk", False)),
                                         builder=getattr(args, "builder", None) or "", dns=getattr(args, "dns", None) or "")
        util.say("added %s as a node to %s" % (name, args.fleet))
        if take_over:
            import io as _io
            sys.stdin = _io.StringIO(password + "\n")
            rc = main(["adopt", args.fleet, name, "--as", take_over, "--password-stdin", "--new-host-key"])
            if rc:                      # (Kiwi Server's form goes by the exit status)
                raise SystemExit(rc)
            return
        util.say("next: kiwi-server next %s %s walks it through: its VPN, its install media, its setup"
                 % (os.path.basename(args.fleet), name))
        return
    name = args.name or setupmod.free_name(args.role, taken)
    # (its one disk, as the first run writes it: without, `build`, which is the next step, makes no install media)
    disk = [] if (args.target or "") in ("armbian", "coreos-ram") else ["    disk: auto"]
    setupmod.add_host(args.fleet, name, args.role, args.preset or "", args.target or "", args.address or "", more=disk)
    util.say("added %s as a %s to %s" % (name, args.role, args.fleet))
    fname = os.path.basename(args.fleet)
    if args.role == "master" and off:   # a network without a master gets one: its machines go onto the VPN
        moved = setupmod.onto_the_vpn(args.fleet)
        util.say("%s go%s onto the VPN: build and install %s first%s, then for each: kiwi-server device add %s <machine>, "
                 "kiwi-server apply %s <machine>" % (", ".join(moved) or "no machine", "es" if len(moved) == 1 else "",
                                                       name, "" if args.address else " (set its wg_host first)", fname, fname))
    elif args.role == "master":
        util.say("next: %skiwi-server build %s %s" % ("" if args.address else "set its wg_host (the public address) in the "
                                                      "fleet file, then ", fname, name))
    elif args.role == "node" and off:
        util.say("next: give it its static IP address (network.address in the fleet file); without a master its "
                 "services answer there. Then kiwi-server build %s %s" % (fname, name))
    elif args.role == "node":
        util.say("next: once its master runs, kiwi-server device add %s %s; then kiwi-server build %s %s" % (fname, name, fname, name))
    else:
        util.say("next: kiwi-server build %s %s" % (fname, name))


def erase_question(args, fleet, roles, ms, name, say=None):
    """What a person reads before an erase (wipe.question), asked now: by the control node where there is one, which erases it
    then and reaches every machine, else from here."""
    from . import controlsync, wipe
    if not (args.master or args.ssh or args.api) and to_control_node(fleet.dir):
        if say:
            say("the control node asks %s for its disks, and the other machines for their copies" % name)
        return controlsync.erase_question(fleet.dir, name)
    return wipe.question(fleet, roles, ms, name, wipe.ask(fleet, roles, ms, name, say=say))


def say_erase_question(q):
    """The same as the page's place, as lines: each disk and what becomes of it, who counts on the machine, what is only there."""
    from . import ui as uimod
    for title, sub in uimod.disk_rows(q):
        util.say("%s: %s" % (title, sub))
    if q["can"]:            # (nothing goes: said by itself)
        return
    for x in q["others"]:
        util.warn("%s: %s" % (x["who"], x["what"]))
    for x in q["lost"]:
        util.warn("only on %s: %s (%s)" % (q["host"], x["what"], x["why"]))


def file_without(fleet, name, unlocks):
    """The fleet file as it is without this machine, checked: nothing of the network changes before this stands. What clearly goes with it
    goes along: its Tang servers out of the others' unlocking (`unlocks`, rings.without), and its line in backup.hosts."""
    import yaml
    path = fleet.path
    waits = [x.name for x in fleet.standbys(name)]
    if waits:                   # (its block has the standby's in it)
        raise KiwiError("%s has a standby master, %s, which would go with it. Remove %s first" % (name, waits[0], waits[0]))
    text = setupmod.without_host(util.read_text(path), path, name)
    for other, block in sorted(unlocks.items()):
        where = ("hosts", other, "unlock")
        new = fleettext.put(text, where, block) if block else fleettext.drop(text, where)
        if new is None:
            raise KiwiError("%s is one of the Tang servers of %s, and that could not be changed in %s as text: take it out of the unlock "
                            "block of %s by hand first" % (name, other, path, other))
        text = new
    for x in fleet.hosts.values():          # it was the warm standby of some of their apps
        ready = partstandby.kept(x)
        if x.name == name or name not in ready.values():
            continue
        rest, where = {p: m for p, m in ready.items() if m != name}, ("hosts", x.name, "keep_ready")
        new = fleettext.put(text, where, rest) if rest else fleettext.drop(text, where)
        if new is None:
            raise KiwiError("%s is the warm standby of an app of %s, and that could not be changed in %s as text: take it out of keep_ready there "
                            "first" % (name, x.name, path))
        text = new
    raw = yaml.safe_load(text) or {}
    keeps = ((raw.get("defaults") or {}).get("backup") or {}).get("hosts")
    if isinstance(keeps, list) and name in map(str, keeps):
        rest, where = [x for x in keeps if str(x) != name], ("defaults", "backup", "hosts")
        new = fleettext.put(text, where, rest) if rest else fleettext.drop(text, where)
        if new is None:
            raise KiwiError("%s is named in backup.hosts, and that could not be changed in %s as text: take it out there first" % (name, path))
        text = new
    try:
        data = yaml.safe_load(text)
        fedmod.inject(fleet.dir, data)          # (as Fleet.load reads the file)
        bad = [e for e in config.Fleet(path, data).errors if e not in fleet.errors]
    except KiwiError as e:
        bad = [str(e)]
    if bad:
        raise KiwiError("Without %s the network's settings would not be valid: %s. Change that first" % (name, bad[0].rstrip(".")))
    return text


def cmd_remove(args):
    """A machine leaves the network for good: its place on the VPN, its keys here, its block
    in the fleet file. The machine itself is not touched: wipe it, or switch it off. With --erase
    its disks lose their LUKS keys first and it powers off (wipe.py)."""
    from . import partmove, wipe
    fleet, roles, ms = load(args)
    name = args.host
    h = fleet.hosts.get(name)
    if h is None:
        raise KiwiError("no such machine: %s" % name)

    def is_master(x):
        return x.role in roles and roles[x.role].node_type == "master"
    others = [x for x in fleet.hosts.values() if x is not h]
    if not others:
        raise KiwiError("%s is the last machine of this network. A network without machines is its folder: delete %s "
                        "when you do not want it any more" % (name, shown_path(fleet.dir)))
    # (a standby master is none in use: it has the same keys and takes over from this one, and it stands in its block of the file)
    if is_master(h) and not h.standby_of and not any(is_master(x) and not x.standby_of for x in others):
        waits = [x.name for x in others if x.standby_of == name]
        raise KiwiError("%s is the master of %d other machine(s): they would lose their network. Remove them first, or "
                        "set up another master%s" % (name, len(others), ": its standby master %s can become a second master in use, or its main one"
                                                     % waits[0] if waits else ""))
    # what is refused is refused here, before a disk, a key or a secret of it changes
    from . import rings as ringsmod
    try:            # its Tang servers go with it: out of the other machines' unlocking too
        unlocks, words = ringsmod.without(fleet, h, unlock.ring_servers(fleet, lambda x: rolesmod.resolve_settings(roles[x.role], x, ms)))
    except KiwiError as e:
        unlocks, words = {}, ["whether it unlocked other machines could not be worked out: %s" % e]
    file_without(fleet, name, unlocks)
    erase, lose = getattr(args, "erase", None), []
    if erase is not None:
        if wipe.never(h) and not getattr(args, "dry_run", False):
            raise KiwiError(wipe.never(h))
        lose = [x for x in str(getattr(args, "lose", "") or "").split(",") if x]
        quiet = getattr(args, "porcelain", False) and getattr(args, "dry_run", False)       # (JSON alone)
        q = erase_question(args, fleet, roles, ms, name, None if quiet else util.say)
        if quiet:
            print(json.dumps(q))
            return
        say_erase_question(q)
        if q["can"] and not getattr(args, "dry_run", False):
            raise KiwiError(wipe.refusal(q))
        lost, seen = q["lost"], getattr(args, "seen", None) or q["seen"]
        if not getattr(args, "dry_run", False):
            wipe.same_as_shown(name, seen, q["seen"])
    if getattr(args, "dry_run", False):
        if erase is not None and q["can"]:
            util.say(wipe.refusal(q))
            return
        util.say("%s would leave the network for good: %soff the VPN, out of the fleet file. Nothing done"
                 % (name, "its disks without their LUKS keys, " if erase is not None else ""))
        return
    if erase is not None:               # (its name typed, always: --yes does not stand for it)
        if not erase and sys.stdin.isatty():
            erase = input("%s is erased for good: nothing opens its disks any more. Type its name to go ahead: " % name)
            lose = [x["what"] for x in lost]            # (it named them right above)
        if erase.strip() != name:
            raise KiwiError("not confirmed, nothing touched: --erase takes the machine's name, %s" % name)
        wipe.refuse_unnamed(name, lost, lose)
    elif not args.yes:
        if not sys.stdin.isatty():
            raise KiwiError("this takes %s out of the network for good: add --yes to go ahead" % name)
        if input("%s leaves the network for good. Type its name to go ahead: " % name).strip() != name:
            raise KiwiError("not confirmed, nothing touched")
    def files_here():           # its built files on this computer: install media, and the rendered ones in the tmpfs
        for d in {os.path.join(out_dir_for(args, fleet), name), os.path.join(media_dir_for(args, fleet), name)}:
            if os.path.isdir(d):
                shutil.rmtree(d)
    # a network with a control node: it takes the machine out, and keeps what that changes (notes on the control
    # node's data as the truth, step 2: a change goes to the node, not into a copy that is pushed later). --master,
    # --ssh and --api are this computer's ways to the master: then here, as before
    if not (args.master or args.ssh or args.api) and (
            forward_to_control(fleet, "remove-erase", [name], ",".join(lose + ["seen-" + seen]), name) if erase is not None else forward_to_control(fleet, "remove", [name], "")):
        files_here()
        return 0
    # first, while it can still be reached: cut off after this, the same command goes on with the rest
    was = wipe.record(fleet_state(fleet), h)
    rest = wipe.run(fleet, ms, h, asked=seen) if erase is not None else []
    erased = erase is not None or (was.get("step") == wipe.ERASED and not remote.answering(h))
    part = erase is None and was.get("step") == wipe.PART and not remote.answering(h)       # (its server at the provider was not)
    if (erased or part) and erase is None:
        rest = list(was.get("rest") or []) + ([wipe.PART_STAYS] if part else [])
    # (its data disks that the erase did not take: it is not called erased then, and a Delete network that goes on names them)
    after = wipe.record(fleet_state(fleet), h) if erase is not None else was
    stayed = list(after.get("kept") or []) if erased or part else []
    on_boot = boot_copy_of(fleet_state(fleet), name) if not (erased or part) else ""      # (Remove alone leaves it on its boot partition)
    # (what its erase left of the network backup on its boot partition, wipe.copy_left: its provider formats a rented one's disks)
    boot_left = str(after.get("copy") or "") if erased and not after.get("provider") else ""

    def keep(state):            # (noted before anything else of it goes: a Delete network that goes on reads it, wipe.KEPT)
        if stayed or boot_left:     # (each note its own: one written again with the same disks is a new one, netdelete._removed)
            state.setdefault(wipe.KEPT, {})[name] = dict({"at": int(time.time()), "id": os.urandom(8).hex(), "disks": stayed},
                                                         **({"copy": boot_left} if boot_left else {}))
        elif name in (state.get(wipe.KEPT) or {}):
            state[wipe.KEPT].pop(name)
            if not state[wipe.KEPT]:
                state.pop(wipe.KEPT)
    if stayed or boot_left or name in (fleet_state(fleet).get(wipe.KEPT) or {}):
        try:
            change_state(fleet, keep)
        except OSError as e:
            if stayed:
                raise KiwiError("%s: what its erase did not take could not be noted (%s). %s. It is still in the network: the same command "
                                "goes on" % (name, e, wipe.not_erased(stayed))) from None
            util.warn("what the network remembers of %s could not be %s (%s)" % (name, "noted" if boot_left else "cleared", e))
    # who still counts on it: said, not changed (their settings are the owner's)
    # (a standby master has its master's host name: what is kept under that is the master's, and stays)
    for x in others if not h.standby_of else []:
        raw = x.role_settings_raw
        if h.hostname in ((raw.get("backup-server") or {}).get("clients") or []):
            util.warn("%s still lists %s as a backup client (backup-server.clients)" % (x.name, h.hostname))
        if any(h.hostname in str(u) for u in (raw.get("backup") or {}).get("servers") or []):
            util.warn("%s still sends its backups to %s (backup.servers): its backups are on one backup server less from now on" % (x.name, name))
    for x in words:
        util.warn(x)
    if not is_master(h):
        off_every_vpn(fleet, roles, ms, h, args)
    # what this computer keeps of it
    for rel in ("secrets/ram/%s" % name,) + (tuple(vpn_confs(fleet, h)) if not h.standby_of else ()):
        p = fleet.resolve_path(rel)
        if os.path.isdir(p):
            shutil.rmtree(p)
        elif os.path.isfile(p):
            os.remove(p)
    known = fleet.resolve_path("secrets/known_hosts")
    if os.path.isfile(known):
        port, stay = remote.ssh_port(h), {a for x in others for a in remote.addresses(x)}
        for a in [a for a in remote.addresses(h) if a not in stay]:
            for n in (a, "[%s]:%d" % (a, port)):
                subprocess.run(["ssh-keygen", "-q", "-R", n, "-f", known], capture_output=True)
        if os.path.isfile(known + ".old"):
            os.remove(known + ".old")
    files_here()
    # its kept secrets (pins: values of its services' databases and accounts): set aside, not deleted.
    # A machine added later under the same name would otherwise take them over; the machine removed
    # may still run with them (it is not wiped here), so they stay in the store under removed/
    from . import rotate
    day = time.strftime("%Y-%m-%d")
    mine = rotate.set_aside(fleet, ms, h) if not h.standby_of else 0
    if mine:
        util.say("%d kept secret(s) of %s set aside in the secret store (secrets/pins.json, removed/%s/…): a machine added "
                 "later under its name does not get them" % (mine, name, day))
    # and its disk's keys, the same way (until 2.328.1 they stayed, and a new machine of that name took them)
    # (a data disk that the erase did not reach still opens with them)
    moved = luks.drop(fleet, name) if erased and not wipe.luks_stays(rest) else luks.set_aside(fleet, name, day)
    if moved:
        util.say("its LUKS passwords set aside in the secret store (secrets/luks/removed/%s/: %s): %s" % (
            day, ", ".join(moved), "a LUKS disk that was not erased may still unlock with them" if erased
            else "the disk still unlocks with them until it is wiped"))
    # its report key with it: the machine removed may still run, and a new one of its name gets another (17 Dec 2026)
    if not h.standby_of:
        fleet.name_is_free("machine", h.hostname)
    forget_tang_keys(fleet, roles, ms, name)
    store.Store.for_fleet(fleet.path).sync()                    # into secrets.age at once
    kept = [str(x) for x in (fleet.defaults.get("backup") or {}).get("hosts") or []]
    util.write_text(fleet.path, file_without(fleet, name, unlocks), 0o600)      # (as the file is now: another change since stays in it)
    # (after it is out of the file: a report of its that came in between noted it as applied again, and the next machine
    # of that name counted as set up)
    def forget(state):
        for key in ("applied", "backup_clients", "backed_up", "rendered", "rendered_system", "rendered_data", "role_failed", "renewed", "hold",
                    "hold_parts", "off", "installed_media", "lost", "seen_ok", "gone", "acted", "cases", "erase", renewmod.KEY, renewmod.FAILED):
            if isinstance(state.get(key), dict):
                state[key].pop(name, None)
        for key in ("backup_last", "standby_kept"):
            (state.get(key) or {}).pop(name, None)
        partmove.forget_moves(state, name)
        partstandby.forget_machine(state, name)
        if erased and after.get("provider"):          # (its provider formatted that disk; one its erase deleted is off the record: wipe.run)
            ((state.get("copy") or {}).get("boot") or {}).pop(name, None)
    try:
        change_state(fleet, forget)
    except OSError as e:
        util.warn("what the network remembers of %s could not be cleared (%s): status may still name it" % (name, e))
    # its SSH host keys too: the next machine may get its VPN address or its name
    others = {a for o in fleet.hosts.values() if o.name != name for a in remote.addresses(o)}
    remote.forget([a for a in remote.addresses(h) if a not in others])
    if name in kept:
        util.say("%s is out of backup.hosts: the network backup goes to %s" % (name, ", ".join(x for x in kept if x != name) or "every machine that is set up"))
    if unlocks:
        left = sorted(n for n, b in unlocks.items() if (b or {}).get("rings"))
        if left:
            util.say("%s: no longer unlocked by %s; the Tang servers that are left unlock %s" % (
                ", ".join(left), name, "it" if len(left) == 1 else "them"))
    from . import bootrelay
    for m in bootrelay.take_back(fleet, roles, ms, name):
        util.warn("%s does not answer: it takes the key of %s's unlock tunnel until its next Apply" % (m, name))
    for x in rest:
        util.warn("%s: %s" % (name, x))
    if erased and stayed:
        util.say("%s is out of %s. %s" % (name, shown_path(fleet.path), wipe.not_erased(stayed)))
    elif erased:
        util.say("%s is erased and out of %s" % (name, shown_path(fleet.path)))
    elif part:
        util.say("%s is out of %s. Delete or reinstall its server at its hosting provider%s" % (name, shown_path(fleet.path),
                                                                                              ". " + wipe.not_erased(stayed) if stayed else ""))
    else:
        util.say("%s is out of %s. The machine itself still has what it had: wipe it, or power it off" % (name, shown_path(fleet.path)))
    if on_boot:
        util.warn("%s keeps a network backup on its boot partition (%s/%s/%s), encrypted for the secret store's keys: it stays there"
                  % (name, backupmod.BOOT, backupmod.BOOT_FOLDER, on_boot))
    if is_master(h):            # (they take its key, and the other master its link, until they have their new files)
        util.say("Now apply the other machines: until then they still take %s for a master" % name)


def forget_tang_keys(fleet, roles, ms, name):
    """A machine or PC removed: its own keys gone from every Tang server (tangkeys.forget_machine); one that is away loses them
    before it makes a key for that name again."""
    from . import tangkeys
    try:
        servers = unlock.ring_servers(fleet, lambda x: rolesmod.resolve_settings(roles[x.role], x, ms) if x.role in roles else None)
        failed = tangkeys.forget_machine(fleet, servers, name)
    except (KiwiError, OSError) as e:
        util.warn("%s: its Tang keys could not be taken out now: %s" % (name, str(e).splitlines()[-1][:160]))
        return
    for (_ring, machine), why in sorted(failed.items()):
        util.warn("%s keeps the Tang keys of %s until it is reached again (%s)" % (machine, name, why))
    if not failed and any(s.name != name for _r, s in tangkeys.servers_of(servers)):
        util.say("%s: its own Tang keys are gone from every Tang server" % name)


def cmd_validate(args):
    fleet, roles, ms = load(args)
    hosts = fleet.select(args.hosts)
    errs = check(fleet, roles, ms, hosts, args.porcelain, strict=False)
    warns = list(fleet.warnings) + ["%s: %s" % (h.name, w) for h in hosts for w in h.warnings]
    # a machine that is not on the VPN yet is a step still to take, not a mistake in the file
    steps = [e for e in errs if not_enrolled(e)]
    errs = [e for e in errs if not not_enrolled(e)]
    if args.porcelain:
        print(json.dumps({"ok": not errs, "errors": errs, "warnings": warns, "steps": steps}, indent=2))
    else:
        for e in errs:
            print("error: %s" % e, file=sys.stderr)
        for w in warns:
            util.warn(w)
        for e in steps:
            util.say("still to do: %s" % e)
        if not errs:
            for channel, key, _v in literal_notify_secrets(fleet):
                util.warn("notify.%s.%s: a password written in the fleet file: kiwi-server secrets keep <network> moves it "
                          "into the secret store, unchanged" % (channel, key))
            util.say("%s: %d machine(s) valid" % (os.path.basename(fleet.path), len(hosts)))
            for h in hosts:      # settings of a part that is off: they wait, and nothing else would say they are there
                if getattr(h, "waiting", None):
                    util.say("%s: %s %s off here; %s wait until it is on again" % (
                        h.name, ", ".join(h.waiting), "is" if len(h.waiting) == 1 else "are",
                        "its settings" if len(h.waiting) == 1 else "their settings"))
            for name, x in fedmod.partners(fleet.dir).items():
                if isinstance(x["exit"], list):
                    util.say("its groups %s exit through %s, over the link; the others through its own master "
                             "(federation.yaml: exit)" % (", ".join(x["exit"]), name))
                elif x["exit"]:
                    util.say("its devices exit through %s, over the link (federation.yaml: exit)" % name)
                if x["internet"]:
                    util.say("%s may use this network as its exit (federation.yaml: internet)" % name)
    if errs:
        sys.exit(EXIT_INVALID)


def disk_opens(fleet, h):
    """How a machine's disk opens at boot (unlock._way). A CoreOS or uCore machine that was never applied has no Tang server and
    no LUKS password on record yet, while its media encrypt the disk (with the TPM until the first apply): "not installed yet"."""
    way = unlock._way(h)
    fresh = not (fleet_state(fleet).get("applied") or {}).get(h.name)
    return "not installed yet" if way == "not encrypted" and fresh and h.target in ("coreos", "ucore") and atrestmod.written(h) else way


def vpn_open(ms, host, role, page=""):
    """The ports of a node that answer on the VPN: [{app, proto, ports, source}] (kiwi-modules' vpn_open). `page`: the network's
    status page, which each machine's proxy leads to at its own name."""
    if role.node_type == "master" or not {"mesh", "vpn-client"} & set(host.modules or []):
        return []
    try:
        spec = rolesmod.stack_spec(host, role)
        if page and "reverse-proxy" in host.modules:
            spec.module_config = dict(spec.module_config, **{"reverse-proxy": dict(spec.module_config["reverse-proxy"], machine_page=page)})
        return modmod.Renderer(ms).vpn_open(spec)
    except KiwiError as e:
        util.warn("%s: what is open on the VPN: %s" % (host.name, e))
        return []


def cmd_list(args):
    from . import clientagent as clientagentmod
    fleet, roles, ms = load(args)
    out_dir = out_dir_for(args, fleet)
    rows = []
    r = Renderer(fleet, roles, out_dir, None, ms)
    domain, master_ip, mesh, _mtu = fleet_facts(fleet, roles, ms, r)
    pages = healthmod.sites_of(r.ms)       # what each site is called, from its module (and a source's modules)
    healthmod.register(pages)
    r.scan()                        # the fleet-wide facts the rows below read
    accounts_at = {}                # the sign-up page of each accounts app, by its module
    for h in fleet.hosts.values():
        for m in ("accounts", "accounts-public"):
            if m in (h.modules or []) and m not in accounts_at:
                accounts_at[m] = ((h.module_settings or {}).get(m) or {}).get("accounts_hostname") or "id." + h.hostname
        # (a site under a name of its own, id.example.org: known by the whole name, since its first word may be another app's)
        for page in list(pages.values()):
            name = ((h.module_settings or {}).get(page.get("module")) or {}).get(page["public"]) if page.get("public") else ""
            if name and page["module"] in (h.modules or []):
                pages[str(name)] = page
    healthmod.register(pages)
    from . import bootrelay as relaymod
    masters = masters_seen(fleet)   # two masters in use: each with its range (docs/design/two-masters.md)
    own_ip = {x["name"]: x["address"] for x in masters} if len(masters) > 1 else {}
    changing = mastersmod.changing(fleet)
    for h in fleet.hosts.values():
        errs = h.validate(roles)
        if not errs:
            errs = settings_errors(roles, ms, h)
        warn_control_on_one(h)          # the app shows a machine's warnings on its Settings
        warn_gateway_on_one(h)
        warn_master_at_lan(h)
        warn_provider_key_shared(h)
        o = Outputs(out_dir, h, media_dir_for(args, fleet))
        mesh_ip = (h.role_settings or {}).get("vpn_ip") or own_ip.get(h.name) or (
            master_ip if h.role in roles and roles[h.role].node_type == "master" else "")
        nxt = next_step(fleet, roles, h, errs, o)
        rows.append({"name": h.name, "hostname": h.hostname, "target": h.target, "role": h.role, "standby_of": h.standby_of or "",
                     # a board: the machine that builds its encrypted image ("": Armbian's own image, not encrypted)
                     "builder": str((h.cfg.get("armbian") or {}).get("builder") or "") if h.target == "armbian"
                     and (h.cfg.get("armbian") or {}).get("encrypt") else "",
                     # the second master in use: the first one's name, whose standby master it can become again (masters.stand_by)
                     "second_of": masters[0]["name"] if h.name in [m["name"] for m in masters[1:]] else "",
                     "going_back": h is fleet.going_back(),          # ... and it is on its way there (what it waits for: --standby --dry-run)
                     "changing": h in changing,              # a standby master that still has the keys of its time in use, until its apply
                     "site": site_of(h, written=True),       # (its settings'; where it reports from: `reported`)
                     # another site than its settings say, where it reports from, and since when: {site, since} or None
                     "reported": reported_sites(fleet).get(h.name) if site_of(h) != site_of(h, written=True) else None,
                     # a master: where its devices connect to (their Endpoint), so a device is shown at its site
                     "wg_host": str(((h.role_settings_raw or {}).get("vpn-server") or {}).get("wg_host") or "")
                     if "vpn-server" in (h.modules or []) else "",
                     "keep_ready": partstandby.kept(h),     # {part: the machine that keeps it ready}
                     "standby": partstandby.for_list(h, fleet_state(fleet)),      # ...and what is known of a start there
                     "backs_up_to": backs_up_to(h),         # the machines of this network that take its backups
                     "unbacked": unbacked(h, ms),           # what it keeps while nobody turned its backups on
                     "phase": nxt[0], "next": nxt[1], "here": starter_host(fleet) == h.name, "provider": h.provider(),
                     # (a board starts from its SD card: no install that ends, no disk to install on; F6 of backlog 539)
                     "on_done": "" if h.target == "armbian" else (h.cfg.get("install") or {}).get("on_done", "poweroff"),
                     "admin_user": h.admin["user"],
                     "applied": (fleet_state(fleet).get("applied") or {}).get(h.name),
                     "lost": h.name in (fleet_state(fleet).get("lost") or {}),      # restored: another machine takes its place
                     "modules": list(h.modules), "disk": None if h.target == "armbian" else h.cfg.get("disk"),
                     "address": h.cfg["network"].get("address") if not h.cfg["network"].get("dhcp", True) else "dhcp",
                     "wol": bool(h.cfg["network"].get("wol")),      # Wake-on-LAN on: a Wake button while it is off
                     # how its disk opens at boot (unlock._way) and whether its LUKS password can be sent over SSH: what
                     # the Reboot and Power off questions say on every surface (power.words)
                     "opens": disk_opens(fleet, h), "unlock_ssh": unlock.takes_password(h),
                     "at_boot": str((h.cfg.get("unlock") or {}).get("at_boot") or "automatic"),
                     # a LUKS password of it is in the network's secrets (yes or no, never the password): its Show button
                     "luks_kept": unlock._way(h) not in ("not encrypted", "in RAM") and bool(luks.shown_key(h)),
                     # its disk is encrypted, whatever is kept of it: a LUKS password of a person's own can be set for it, and
                     # one is waiting for the disk (yes or no, never the password)
                     "luks_disk": unlock._way(h) not in ("not encrypted", "in RAM"), "luks_waits": bool(luks.chosen(h)),
                     "over_vpn": joinmod.wanted(h),         # installed over the VPN: it comes by itself, no address to look up
                     "vpn_ip": mesh_ip,
                     # the control page's address, on the machine that runs it
                     "control_url": agentmod.url(fleet, ms) if "control" in h.modules else "",
                     # two masters in use: its address on each (the configs each master issued); none with one master
                     "places": mesh_places(fleet, h, masters, mesh_ip),
                     # the apps that keep it on the VPN client: no direct connections, one master at a time (the VPN row's ⓘ)
                     "vpn_client_for": list(getattr(h, "vpn_client_for", None) or []),
                     # what the VPN reaches on it: its apps' ports and those a person added (vpn_ports)
                     "vpn_open": [] if errs else vpn_open(ms, h, roles[h.role], r._status_page),
                     # its sites, the public names too (those are not in the network's own DNS, 2.202.0)
                     "sites": [n for n in (r._names.get(h.hostname) or []) if mesh_ip and n != h.hostname and n not in r.aliases
                               and n not in r._waits.get(h.hostname, ())],
                     # what each site is, in words: the app and the page say the same
                     "site_labels": {n: healthmod.label(n) for n in (r._names.get(h.hostname) or [])
                                     if mesh_ip and n != h.hostname and n not in r.aliases},
                     "admin_sites": sorted(r._admin.get(h.hostname) or []),
                     "logins": [] if errs else loginsmod.listed(h, roles, ms),     # without the passwords
                     "games": [] if errs else game_servers(h),      # the game page lists them
                     "offsite": None if errs else offsite_listed(h),         # its Backups tab's Offsite copy row
                     "ai": None if errs else ai_listed(h),          # its page's Model row (backlog 41)
                     "status": o.status(), "dir": o.dir, "iso": o.iso,
                     # its maintenance window as it keeps it (after its Tang servers' machines', its apps' warm standbys'
                     # and the control node's, windows.py), and why when it is not as set: the ⓘ beside it. Where it stays
                     # in a window another one needs: that warning's title and line, for its Updates row
                     "updates": h.updates(), "updates_why": windowsmod.why(windowsmod.of(h)),
                     "updates_overlap": windowsmod.of(h)["overlap"],
                     "errors": errs, "warnings": h.warnings})
    # what each machine's stop does to its parts (policy.py): the page and the app show the sentence
    from . import policy as policymod
    try:
        table = {}
        for pr in policymod.rows(fleet, roles):
            table.setdefault(pr["machine"], []).append(pr)
        for row in rows:
            mine = table.get(row["name"]) or []
            row["stops"] = policymod.summary(row["name"], mine) if mine else ""
            row["stops_line"] = policymod.summary_line(mine) if mine else ""
            row["parts_table"] = [dict(pr, sentence=policymod.sentence(pr), line=policymod.line(pr)) for pr in mine]
    except KiwiError as e:
        util.warn("the table per app: %s" % e)
    # what happens in which case, as the runbook says (runbook.py): only the cases a line covers
    from . import runbook as runbookmod
    for row in rows:
        try:
            got = runbookmod.for_machine(fleet.hosts[row["name"]])
            row["runbook"] = [{"case": c, "do": l["do"], "after": l.get("after") or 0, "sentence": runbookmod.sentence(c, l),
                               "title": runbookmod.words(c, l)[0], "line": runbookmod.words(c, l)[1]} for c, l in got.items() if l]
        except (KiwiError, KeyError):
            row["runbook"] = []
    if args.porcelain:
        admin_groups = []                   # the groups that open the admin pages, the control page among them
        groups, default_group = {}, None     # the master's client groups: where a new device may go
        exits = {}                          # two masters: the one a group's Internet goes through, where it names one
        closed = ""                         # a group that reaches nothing: a machine's one-time VPN key goes there (join.its_group)
        for h in fleet.masters() + list(fleet.hosts.values()):      # the network's first master's, with two
            if h.role in roles and roles[h.role].node_type == "master" and not groups:
                full = ((h.module_settings or {}).get("vpn-server") or {}).get("groups") or {}
                groups = {g: (v or {}).get("subnet") for g, v in full.items()}
                default_group = accessmod.suggested_group(full, os.path.join(fleet.dir, "secrets", "devices"))
                admin_groups = sorted(g for g, v in full.items() if g != accessmod.JOIN_GROUP
                                      and (v or {}).get("admin", accessmod.FLAG_DEFAULT["admin"]))
                exits = {g: str(v["exit"]) for g, v in full.items() if isinstance(v, dict) and v.get("exit")}
                closed = joinmod.closed_group(full)
        play = None             # the game page, where a control node has it: its name and who may use it
        for h in fleet.hosts.values():
            c = (h.module_settings or {}).get("control") or {}
            if "control" in (h.modules or []) and c.get("play_page") and not play:
                play = {"host": h.name, "site": c.get("play_hostname") or "play." + h.hostname, "group": c.get("play_group") or "games"}
        changed, newer, judged, asking, restored = None, None, "here", [], None
        from . import controlsync
        if not os.environ.get("KIWI_CONTROL_HOST") and controlsync.remote_of(fleet.dir):
            try:                # (a network with a control node: it applies, so it says what waits)
                got = controlsync.waiting_api(fleet.dir)
                changed, newer, judged, asking = got["changed"], got["newer_release"], "control", got["asking"]
                restored = got.get("restored")
            except KiwiError as e:
                util.warn("what waits, as the control node says: %s; as this computer judges it instead"
                          % str(e).splitlines()[-1][:160])
        if changed is None:
            changed, newer = since_apply(fleet, roles, r)
        print(json.dumps({"fleet": fleet.path, "judged": judged, "output_dir": out_dir, "domain": domain, "mesh": mesh,
                          "default_group": default_group, "admin_groups": admin_groups, "play": play, "accounts_at": accounts_at,
                          # machines with changes not applied yet (what the network says for them is another now),
                          # and the ones this release has only newer steps for (Update everything brings them)
                          "changed": changed, "newer_release": newer,
                          # the machines its control node has no report of since it started: nothing is open of them yet
                          "asking": asking,
                          # its control node was restored from a network backup, which waits to be published
                          "restored": restored,
                          # what each site is called (its module's title, or its module's own `pages:`),
                          # and the modules that sign people in with the network's accounts beyond the
                          # built-in ones (module.yaml)
                          "pages": pages,
                          # the spare control node: where its page is, and the machines that can be it (spare.py)
                          **({"spare_url": sparemod.url(fleet, ms), "spare_at": agentmod.places(sparemod.machine(fleet)) if sparemod.machine(fleet) else [],
                              "spare_choices": sparemod.candidates(fleet, roles)}
                             if sparemod.MODULE in ms.modules else {}),
                          "connectable": sorted({(m.name, m.accounts["label"]) for m in r.ms.modules.values()
                                                 if getattr(m, "accounts", None) and m.name not in CONNECTABLE}),
                          # modules beyond the built-in ones, and which source each came from
                          "module_sources": [dict(x, modules=sorted(m.name for m in r.ms.modules.values() if m.source == x["name"]))
                                             for x in fleet.module_sources],
                          # the networks linked to this one (federation.yaml): what the picture shows of them
                          "linked": linked_networks(fleet),
                          # what the network has more of than a desktop's kill switch takes (Overview says it)
                          "limits": [{k: x[k] for k in ("title", "line", "info")} for x in clientagentmod.killswitch_over(fleet)],
                          # a part kept ready goes to its standby by itself after this many minutes (0: by hand)
                          "master_ip": master_ip, "groups": groups, "exits": exits, "closed_group": closed,
                          # the masters in use, each with its range and its own address (the page and the app
                          # show them with two)
                          "masters": masters, "vpn_dns": relaymod.names_address(fleet), "hosts": rows}, indent=2))
        return
    fmt = "%-12s %-24s %-7s %-11s %-16s %s"
    print(fmt % ("NAME", "HOSTNAME", "OS", "ROLE", "ADDRESS", "OUTPUT"))
    for r in rows:
        s = r["status"]
        have = [k for k in ("script", "stack", "config", "ignition", "iso") if s.get(k)]
        state = "INVALID" if r["phase"] == "invalid" else (", ".join(have) if have else "-")
        print(fmt % (r["name"], r["hostname"], r["target"], "standby" if r["standby_of"] else r["role"], r["address"] or "", state))
        if r["standby_of"]:
            print("    %s's standby master: the same master on its own machine (docs/design/standby.md)" % r["standby_of"])
        for e in r["errors"]:
            if r["phase"] == "invalid":
                print("    error: %s" % e)
        print("    next: %s" % r["next"])


STARTS_IN = 300         # seconds a machine that was given its disk's key has to start its system


def _has_started(h, addr):
    """A machine that was just given its LUKS password starts its system: wait until that answers, so that its set-up
    follows in the same run. (A person had to press Set up again, at a card that still showed the first step: the
    first-use walk, 15 Dec 2026.)"""
    util.say("%s has its LUKS password and starts; its set-up follows by itself" % h.name)
    end = time.monotonic() + STARTS_IN
    while time.monotonic() < end:
        time.sleep(5)
        if remote.speaks_ssh(addr, remote.ssh_port(h)) or remote.speaks_ssh(addr, 22):
            return True
    return False


def cmd_next(args):
    """The next step of building the network, done: the master first, then one machine after the
    other. Run it again until it says that everything runs. The app's Getting started list
    is the same steps as buttons."""
    if not args.host and (getattr(args, "at", None) or getattr(args, "set_up", False)):
        raise KiwiError("--address and --set-up are about one machine: kiwi-server next NETWORK MACHINE …")
    fleet, roles, ms = load(args)
    out_dir = out_dir_for(args, fleet)
    path = args.fleet

    def is_master(h):
        return h.role in roles and roles[h.role].node_type == "master"
    todo = []
    for h in sorted(fleet.hosts.values(), key=lambda x: 0 if is_master(x) else 1):
        errs = h.validate(roles) or settings_errors(roles, ms, h)
        o = Outputs(out_dir, h, media_dir_for(args, fleet))
        phase, text = next_step(fleet, roles, h, errs, o)
        if phase != "applied":
            todo.append((h, phase, text, errs, o))
    masters_pending = [t[0].name for t in todo if is_master(t[0]) and not t[0].standby_of]   # (a standby waits for nobody)
    if args.host:               # this one, whatever is on record: it was installed anew
        if args.host not in fleet.hosts:
            raise KiwiError("no such machine: %s" % args.host)
        again = fleet.hosts[args.host]
        todo = [t for t in todo if t[0] is again] or [
            (again, "install", "", [], Outputs(out_dir, again, media_dir_for(args, fleet)))]
    dry = getattr(args, "dry_run", False)       # only say: the step, and nothing of it done
    if not todo:
        changed = changed_since_apply(fleet, roles, Renderer(fleet, roles, out_dir, None, ms))
        if changed:
            util.say("%s ha%s changes not applied yet" % (", ".join(changed), "s" if len(changed) == 1 else "ve"))
            if not dry and (args.yes or not sys.stdin.isatty() or not input(
                    "Apply them now? [Enter to go on, n to stop]: ").strip().lower().startswith("n")):
                rc = main(["apply", path] + changed)
                if rc:
                    raise SystemExit(rc)
        for server, new in sorted(backup_untold(fleet).items()):
            util.say("%s does not take the backups of %s yet" % (server, ", ".join(new)))
            if not dry and (args.yes or not sys.stdin.isatty() or not input(
                    "Tell it now? [Enter to go on, n to stop]: ").strip().lower().startswith("n")):
                rc = main(["apply", path, server])
                if rc:
                    raise SystemExit(rc)
        if dry and (changed or backup_untold(fleet)):
            util.say("nothing done: without --dry-run it is applied")
            return
        util.say("every machine is set up. How they are: kiwi-server status %s" % typed_path(path))
        util.say("a device on the VPN: kiwi-server device add %s phone (it shows a QR code for the Kiwi app)" % typed_path(path))
        return
    h, phase, text, errs, o = todo[0]
    util.say("%s (%d of %d machines still to set up)" % (h.name, len(todo), len(fleet.hosts)))
    if dry:
        util.say("its next step: %s. Nothing done" % text if text else
                 "%s is set up. Named, it is set up again, as after a new install. Nothing done" % h.name)
        return

    def go(what):
        if args.yes or not sys.stdin.isatty():
            return True
        return not input("%s [Enter to go on, n to stop]: " % what).strip().lower().startswith("n")

    def run(*argv):
        rc = main(list(argv))
        if rc:
            raise SystemExit(rc)
    built = False
    if phase == "invalid":
        raise KiwiError("%s: its settings are not complete yet: %s" % (h.name, [e for e in errs if not not_enrolled(e)][0]))
    if phase == "bare":
        util.say("%s has no role yet: give it one in %s (role: node, and node: { preset: cloud }), then run this again"
                 % (h.name, path))
        return
    if phase == "enroll":
        if masters_pending and not is_master(h):
            # the master hands out the places: without it the step ended in an SSH error about a
            # name nobody can resolve yet (a dry run of the first steps, 17 Nov 2026)
            raise util.Worded("%s gets its VPN from the master, and %s is not set up yet. "
                              "Set it up first: kiwi-server next %s" % (h.name, masters_pending[0], typed_path(path)),
                              "%s gets its VPN from the master, and %s is not set up yet: %s's Next step comes first"
                              % (h.name, masters_pending[0], masters_pending[0]))
        if go("Give %s its VPN (the master has to be running)?" % h.name):
            run("enroll", path, h.name)
            util.say("done. Run this again for the next step")
        return
    # --set-up: this machine's key and its set-up, and nothing that erases anything. With --yes alone
    # a rented server that does not answer at this moment is installed anew at its hoster below: right
    # for "install it", wrong for a button that says "set it up" (the app, 1 Dec 2026).
    only = bool(getattr(args, "set_up", False))
    if phase == "build":
        if only:
            phase = "install"           # its media were made elsewhere, or it runs already: only looked for
        elif go("Make the install media for %s (a file of about 1 GB; this takes a few minutes)?" % h.name):
            run("build", path, h.name)
            phase, built = "install", True
        else:
            return
    if starter_host(fleet) == h.name:
        # the machine the starter stick installed, set up by the control part that runs on it: what an
        # install would have written is put in place with the starter key, then its role, as a unit
        # of the machine itself, since the role replaces the container this runs in
        if go("%s is the machine this runs on. Set it up now (a few minutes; it downloads what it runs)?" % h.name):
            check(fleet, roles, ms, [h])
            # the masters first: they were set up before this machine had its VPN address, so their DNS servers do not
            # know its names. The page moves to one of them, and a master's agent asks for changes there too: nobody
            # on the VPN could open the page, and nothing could mend it (the first-use walk, 15 Dec 2026)
            behind = [n for n in changed_since_apply(fleet, roles, Renderer(fleet, roles, out_dir, None, ms))
                      if n != h.name and is_master(fleet.hosts[n])]
            if behind:
                util.say("%s: the master takes the names of %s first" % (", ".join(behind), h.name))
                run("apply", path, *behind)
            script, _b = Renderer(fleet, roles, out_dir, make_tc(args), ms, media_dir_for(args, fleet)).script(h)
            if h.name in (fleet_state(fleet).get("lost") or {}):    # restored: the SSH host key on record is the lost machine's
                for a in ["127.0.0.1"] + remote.addresses(h):
                    for port in {22, remote.ssh_port(h)}:
                        adoptmod.forget_host_key(remote.with_port("core@" + a, port))
            tgt = adoptmod.run_coreos(h, "core@127.0.0.1", script, key=STARTER_KEY)
            os.environ["KIWI_CONTROL_HOST"] = h.name
            run("apply", path, h.name, "--ssh", tgt)
            util.say("%s: this page moves. When the machine is set up, open %s from a device on your VPN "
                     "and log in again" % (h.name, agentmod.url(fleet, ms)))
        return
    # phase == "install": the media exist. Is the machine there already? A machine nobody has
    # met is not looked for by its name (that resolves on the VPN only): its fixed address at
    # home, or a master's address on the Internet, is where the first contact goes.
    net = h.cfg.get("network") or {}
    addr = (str(net["address"]).split("/")[0] if not net.get("dhcp", True) and net.get("address")
            else remote.public_address(h) if is_master(h) else None)
    if joinmod.joined_at(fleet, h):
        # install.over_vpn: at another site, it comes onto the VPN by itself with its media's join peer
        addr = joinmod.joined_at(fleet, h)
    given = (getattr(args, "at", None) or "").strip()
    if given:
        # a machine on site on DHCP: nobody knows its address but its owner (the app asks for it). The
        # same steps then: its disk's key first when it waits for it, the set-up when it runs.
        try:
            addr = str(ipaddress.ip_address(given))
        except ValueError:              # or its name on the local network (plum.fritz.box), as `apply --ssh` takes one
            if not re.fullmatch(r"[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?", given):
                raise KiwiError("--address takes an address like 192.168.1.50 or a name like plum.fritz.box, not %r" % given)
            addr = given
    tgt = "%s@%s" % (h.admin["user"], addr) if addr else None
    if addr and luks.at_first_boot(h) and h.cfg["unlock"].get("ssh") and remote.speaks_ssh(addr, unlock.ssh_port(h)) \
            and not remote.speaks_ssh(addr, remote.ssh_port(h)):
        # installed encrypted, its first start waits for the one-time key of its media (its initramfs
        # answers, its system not yet; that initramfs's key is on record only after the first apply)
        if go("%s waits for its LUKS password at %s. Give it the one-time LUKS password of its install media?" % (h.name, addr)):
            run("unlock", path, h.name, "--manual", *(["--address", addr] if given else []))
            if not _has_started(h, addr):
                util.say("%s starts now. Run this again in a minute to set it up" % h.name, "set-up-in-a-minute")
                return
        else:
            return
    if addr and (remote._answers(addr, 22) or remote._answers(addr, remote.ssh_port(h))):
        if go("%s answers at %s. Set it up now (a few minutes; it downloads what it runs)?" % (h.name, addr)):
            if h.target == "armbian" and luks.at_first_boot(h):
                # a board from the encrypted image built for it (targets/armbian_build.py): Armbian's own system with the
                # network's SSH key for root and no admin user yet; adopt puts those on and applies (backlog 539)
                run("adopt", path, h.name, "--as", "root@%s" % addr, "--new-host-key")
            else:
                # never set up from here: a key on record for its address is from an older install
                run("apply", path, h.name, "--ssh", tgt, "--new-host-key")
            util.say("%s is set up. Run this again for the next machine" % h.name)
        return
    where = (h.cfg.get("vps") or {}).get("provider")
    if only:
        raise util.NamedError("not-answering-yet", "%s does not answer%s yet. %s" % (
            h.name, " at %s" % addr if addr else "",
            "It may still be starting: set it up again in a minute." if where in providers.PROVIDERS else
            "Start it from its install media, wait until it is on again, then set it up."))
    if args.host and not built and not sys.stdin.isatty() and where not in providers.PROVIDERS:
        # asked for by a page or a script, with nobody to read the steps below: it is not there
        raise util.NamedError("not-answering-yet", "%s does not answer%s yet. Start it from its install media, wait "
                              "until it is on again, then set it up" % (h.name, " at %s" % addr if addr else ""))
    iso = shown_path(os.path.abspath(o.iso))
    on_done = (h.cfg.get("install") or {}).get("on_done", "poweroff")
    after = ("it turns itself off when it is done: take the media out and power it on again" if on_done == "poweroff"
             else "it reboots by itself when it is done")
    util.say("the install media for %s: %s" % (h.name, iso))
    where = (h.cfg.get("vps") or {}).get("provider")
    if where in providers.PROVIDERS:        # a hoster kiwi-server can install at by itself
        who = providers.get(where)
        by_hand = "upload the file as an ISO at %s and start the server from it, then run this again" % who.name
        if not os.path.isfile(fleet.resolve_path(who.token_file())):
            if not go("Log in to %s (it opens a page in your browser)?" % who.name):
                util.say("without it: " + by_hand)
                return
            try:
                run("vps", "login", path)
            except SystemExit:
                # the error alone left a newcomer without a way on (a dry run of the first steps, 17 Nov 2026)
                util.say("the login at %s did not work just now. Run this again in a while, or %s" % (who.name, by_hand))
                raise
        if not args.yes and not sys.stdin.isatty():     # erasing a server is never taken for granted
            raise KiwiError("installing %s erases the server at %s: run this in a terminal, or with --yes" % (h.name, who.name))
        if go("Install %s at %s now? EVERYTHING ON THAT SERVER IS ERASED." % (h.name, who.name)):
            iso_path = os.path.join(media_dir_for(args, fleet), h.name, h.name + ".iso")
            if media_used(fleet, h.name, media_of(iso_path)):
                # media install a machine once (their guard): for a second install they are made anew
                util.say("%s: its install media installed it once already: making them again" % h.name)
                run("build", path, h.name)
            run("vps", "install", path, h.name, "--yes")    # uploads, installs, takes the media out, switches it on
            util.say("%s is installed and starting. Run this again in a minute to set it up" % h.name, "set-up-in-a-minute")
        return
    elif is_master(h):
        util.say("a rented server: upload the file as an ISO at your hosting provider and start the server from it")
    else:
        sticks = stickmod.usb_sticks()
        dev = sticks[0][0] if sticks and len(sticks) == 1 else "/dev/sdX"
        util.say("write it to a USB stick (everything on the stick is erased):")
        print("    kiwi-server stick %s %s" % (shown_path(iso), dev))
        if sticks is None:
            util.say("the USB sticks could not be listed")
        elif len(sticks) == 1:
            util.say("the USB stick plugged in right now is %s (%s)" % sticks[0])
        elif sticks:
            util.say("USB drives plugged in right now: %s" % ", ".join("%s (%s)" % s for s in sticks))
        else:
            util.say("no USB stick is plugged in right now; kiwi-server stick %s names it once it is" % shown_path(iso))
        util.say("then start %s from the USB stick. EVERYTHING ON THAT MACHINE'S DISK IS ERASED." % h.name)
    util.say("the machine installs itself; %s. Then run this again" % after)
    if not tgt:
        util.say("it gets its address from your router: kiwi-server apply %s %s --ssh %s@<its address> sets it up"
                 % (path, h.name, h.admin["user"]))


def _state_dir(fleet):
    return fleet.dir


def _state_path(fleet):
    return statemod.path(_state_dir(fleet))


def state_lock(fleet):
    """One at a time, across processes, for reading, changing and writing what the fleet remembers."""
    return statemod.lock(_state_dir(fleet))


def fleet_state(fleet):
    """What the network remembers about its machines, nothing secret (fleetstate.py): when each
    was last applied. Its keeper is the control node where there is one."""
    return statemod.read(_state_dir(fleet))


def change_state(fleet, mutate):
    """Change what the network remembers: fleetstate.change."""
    return statemod.change(_state_dir(fleet), mutate)


def mark_off(fleet, name, off):
    """A machine switched off on purpose (power off), or no longer: the watchdog leaves one that is
    off alone (no switch of its parts, no restart) until it answers again."""
    def do(state):
        marks = state.setdefault("off", {})
        if off:
            marks[name] = int(time.time())
        else:
            marks.pop(name, None)
        if not marks:
            state.pop("off")
    change_state(fleet, do)


def record_backed_up(fleet, *rows):
    """A machine whose backup succeeded once (its status says when: facts.backup.last), remembered with that time
    (`backed_up`). Rebuilt, its backup app then waits for its backups when no backup server has them yet, instead of
    starting an empty history (fill_backup_history; the recovery audit, 9 Dec 2026, G2). A removed machine is forgotten."""
    now, backups = time.time(), {o["host"]: o["facts"]["backup"] for o in rows if o.get("ok") and isinstance((o.get("facts") or {}).get("backup"), dict)
                                 and o["facts"]["backup"].get("last")}
    seen = {n: int(b["last"]) for n, b in backups.items()}
    if not seen:
        return
    state = fleet_state(fleet)
    known, last = state.get("backed_up") or {}, state.get("backup_last") or {}
    new = {n: t for n, t in seen.items() if n not in known}
    # and the newest one of a machine with a warm standby: when it is gone, a person compares the copy there with it
    # (by this computer's clock, as the replica's age is counted: that machine's may be hours behind, and the newer backup passed for the
    # older one. A second more or less is the same backup)
    here = {n: int(b["last"] if b.get("age") is None else now - b["age"]) for n, b in backups.items()}
    newest = {n: t for n, t in here.items() if t > (last.get(n) or 0) + 5 and n in fleet.hosts and partstandby.kept(fleet.hosts[n])}
    if not new and not newest:
        return

    def do(state):
        for n, t in new.items():
            state.setdefault("backed_up", {}).setdefault(n, t)
        if newest:
            state.setdefault("backup_last", {}).update(newest)
    try:
        change_state(fleet, do)
    except OSError:
        pass


def fill_backup_history(host):
    """The backup app's had_backups: the network saw a backup of this machine succeed (record_backed_up)."""
    if (fleet_state(host.fleet).get("backed_up") or {}).get(host.name):
        host.module_settings["backup"]["had_backups"] = True


def record_applied(fleet, *names, only_new=False):
    """Remember that these machines have their role. `only_new`: for machines `status` found
    with a role applied, which an older release or another computer applied; their time stays."""
    def do(state):
        applied = state.setdefault("applied", {})
        for n in [n for n in names if not (only_new and n in applied)]:
            applied[n] = int(time.time())
            if not only_new:
                (state.get("hold") or {}).pop(n, None)      # applied: what it holds back is gone from it
                (state.get("lost") or {}).pop(n, None)      # (another machine came in its place: Control._lost)
                (state.get("hold_parts") or {}).pop(n, None)
    try:
        change_state(fleet, do)
    except OSError:
        if not only_new:
            raise


def record_control_url(fleet, ms, name):
    """The control page's address as its machine was applied with it (control_url_moves)."""
    c = agentmod.control_host(fleet)
    if c is not None and c.name == name:
        try:
            change_state(fleet, lambda state: namesmod.applied(state, fleet, namesmod.host_in(agentmod.url(fleet, ms))))
        except OSError:
            pass


def control_url_moves(fleet, ms, names):
    """What an apply of `names` says when the control page has another address than its machine was applied with: the machines
    report to the one before until that machine is applied (machineagent.py). "" for no change."""
    c, was = agentmod.control_host(fleet), fleet_state(fleet).get("control_url")
    now = agentmod.url(fleet, ms) if c is not None else None
    if not was or not now or was == now:
        return ""
    said = "the control page's address changes from %s to %s: the machines report to the one before until %s is applied%s" % (
        was, now, c.name, "" if c.name in names else ", which this run does not do")
    name, desks, controllers = namesmod.cut_off(fleet, namesmod.host_in(now))
    if desks or controllers:
        said += ". %s is outside the network's domain and is not served after that" % name
    if desks:
        said += ": of the desktops that know it (%s), one that is off until then needs a new enrolment code" % ", ".join(desks)
    if controllers:
        said += ": of the controllers that know it (%s), one that does not sync until then has to join again" % ", ".join(controllers)
    return said


def _modules_of(host):
    """The resolved module list, or the written one before the settings are resolved."""
    return host.modules or list(host.role_settings_raw.get("modules") or [])


def _backup_clients(host):
    if "backup-server" not in _modules_of(host) and "backup-server" not in host.role_settings_raw:
        return []
    return backup_clients_of(host)


def fill_backup_clients(host):
    """A backup server's clients as backup_clients_of says them, each with its password hash (client_hashes, as the
    module generates them from the seed: backup/server_password) unless the fleet file writes the hashes. The hashes
    were made from the written list alone before (the lab, 9 Dec 2026: a machine that backs up to a server that does
    not list it was named but had no password there, 401 at every backup, the 23 Nov fix half done)."""
    from kiwimodules.resolver import _htpasswd_sha
    bs = host.module_settings["backup-server"]
    bs["clients"] = backup_clients_of(host)
    if not (host.role_settings_raw.get("backup-server") or {}).get("client_hashes"):
        bs["client_hashes"] = {h: _htpasswd_sha(host.secrets.derive_secret(h, "backup", "server_password")) for h in bs["clients"]}


def backup_clients_of(host):
    """Whose backups this server takes: its clients list, and every machine whose backup.servers
    names it (rockpi backed up to lychee, which did not list it: 401 every night, 23 Nov 2026), itself too: a
    machine alone, whose backup server keeps an offsite copy (the first-use walk, 15 Dec 2026)."""
    raw = host.role_settings_raw.get("backup-server") or {}
    url = "https://" + str(raw.get("backup_domain") or "backup." + host.hostname)
    out = set(str(c) for c in raw.get("clients") or [])
    for x in host.fleet.hosts.values():
        if "backup" not in _modules_of(x):
            continue
        b = x.role_settings_raw.get("backup") or {}         # (server and servers both, as the machine's backup script has them)
        servers = [str(s).rstrip("/") for s in ([b["server"]] if b.get("server") else []) + list(b.get("servers") or [])]
        if url in servers:
            out.add(x.hostname)
    return sorted(out)


def unbacked(host, ms):
    """The apps of a machine that keep data while it has no backup app; [] once it has one, or somebody said that it needs
    none (its setting `quiet`: no-backup)."""
    if host.standby_of or "backup" in (host.modules or []) or "no-backup" in (host.cfg.get("quiet") or []):
        return []
    return [m for m in host.modules or [] if recoverymod.keeps_data(ms.get(m))]


def backs_up_to(host):
    """The network's machines this one's backup.servers name."""
    if "backup" not in _modules_of(host):
        return []
    raw = host.role_settings_raw.get("backup") or {}
    urls = [str(s).rstrip("/") for s in raw.get("servers") or ([raw["server"]] if raw.get("server") else [])]
    at = {"https://" + str((x.role_settings_raw.get("backup-server") or {}).get("backup_domain") or "backup." + x.hostname): x.name
          for x in host.fleet.hosts.values() if x.role == "node"}
    return [at[u] for u in urls if u in at]


def record_backup_clients(fleet, host):
    """Remember whose backups this server was told to take when it got its role."""
    if "backup-server" not in host.role_settings_raw:
        return
    change_state(fleet, lambda state: state.setdefault("backup_clients", {}).__setitem__(host.name, _backup_clients(host)))


def backup_untold(fleet):
    """Backup servers whose list of clients grew since they got their role: {server: [new
    clients]}. Until the server is applied again it refuses the new machine's backups."""
    told, out = fleet_state(fleet).get("backup_clients") or {}, {}
    for h in fleet.hosts.values():
        new = [c for c in _backup_clients(h) if c not in told.get(h.name, [c])]
        if new:
            out[h.name] = new
    return out


_VERSION_LINES = re.compile(r"^(# kiwi-server )\S+( — role script)|^(KS_VERSION=).*$", re.M)


def _fingerprint(script):
    """What a machine gets, without the version of kiwi-server that made it: a release that
    changes nothing on a machine does not make it one with changes (the owner, 18 Nov 2026: every
    release sent every machine its role again). "v2:" marks this kind."""
    text = rolesmod.without_peers(script.decode(errors="replace") if isinstance(script, bytes) else script)
    return "v2:" + hashlib.sha256(_VERSION_LINES.sub(lambda m: (m.group(1) or "") + (m.group(2) or "") + (m.group(3) or ""),
                                                     text).encode()).hexdigest()


def _data_print(script):
    """What the network says for a machine in its role script, without what kiwi-server brings itself
    (roles.data_print_of: taken from the parts of the render, never from the text). A script this run
    did not render counts whole, without its version."""
    got = rolesmod.data_print_of(script)
    if got:
        return got
    text = rolesmod.without_peers(script.decode(errors="replace") if isinstance(script, bytes) else script)
    return "d1:" + hashlib.sha256(_VERSION_LINES.sub(lambda m: (m.group(1) or "") + (m.group(2) or "") + (m.group(3) or ""),
                                                     text).encode()).hexdigest()


def _data_note(script):
    """The data print as the network remembers it after an apply: with the start of the script's own
    fingerprint, so that it counts only beside the fingerprint it was taken with (an older release that
    applies notes the one and not the other)."""
    return "%s/%s" % (_data_print(script), _fingerprint(script)[3:19])


def _told_data(told, note):
    """The data print of a note (_data_note) taken with this fingerprint, else ""."""
    data, _sl, of = str(note or "").partition("/")
    return data if of and str(told or "").startswith("v2:") and told[3:19] == of else ""


def _same_as_told(script, told):
    """The fingerprint told after the last apply, and the one of this script: the same? One told
    before "v2:" holds the version that made it: the script with that version in its place."""
    if told.startswith("v2:"):
        return _fingerprint(script) == told
    text = script.decode(errors="replace") if isinstance(script, bytes) else script
    m = re.search(r"^KS_VERSION='?([^'\n]*)'?$", text, re.M)
    now = m.group(1) if m else ""
    major, minor = (now.split(".") + ["0", "0"])[:2]
    if not (major.isdigit() and minor.isdigit()):
        return False
    for v in ("%s.%d.%d" % (major, n, p) for n in range(int(minor), max(-1, int(minor) - 40), -1) for p in range(4)):
        if hashlib.sha256(text.replace(now, v).encode()).hexdigest() == told:
            return True
    return False


# the lines of a role script that only the stack's own steps act on (kiwi-stack --stack-only): its
# files, its quadlets, the fleet's names in /etc/hosts, how its Pi-hole answers the network's names (zone.view), whom it
# asks for them (zone.asks: ks_stack_hosts sets the resolver up). Every other line is the machine's own.
_STACK_LINES = re.compile(r"^(KS_FILES\[stack/|KS_FILES\[quadlet/|KS_STACK_HOSTS=|KS_STACK_NAMES_VIEW=|KS_STACK_NAMES_ASK=).*$\n?",
                          re.M)
# and the lines of its maintenance window, its OS updates and its security baseline: their own small steps after every
# apply (roles.window_lines, os_updates_lines, baseline_lines), so a window moved after its Tang servers' machines'
# (windows.py), updates switched on or off, or `firewall: false`, runs those steps, not the whole role
_WINDOW_LINES = re.compile(r"^(KS_UPDATES_[A-Z]+=|KS_WINDOW_(?:FILES|HOW|APT)\[|KS_WINDOW_(?:TIMER|ON|UPDATES|ORDER)=|KS_BASELINE_[A-Z]+=).*$\n?",
                           re.M)


def _system_print(script):
    """The fingerprint of a role script without the lines only the stack's steps act on, nor its maintenance
    window's: the same as at the last apply, a change is the stack's alone (or its window's), and the stack's steps
    (with the window's after them) are all it takes."""
    text = script.decode(errors="replace") if isinstance(script, bytes) else script
    return _fingerprint(_WINDOW_LINES.sub("", _STACK_LINES.sub("", text)))


def stack_only(fleet, name, script):
    """Does an apply of `name` with `script` take only the stack's steps? Its last apply's script
    differed from this one in the stack's lines alone. KIWI_FULL_APPLY=1: never."""
    if os.environ.get("KIWI_FULL_APPLY") == "1":
        return False
    st = fleet_state(fleet)
    told, system = (st.get("rendered") or {}).get(name), (st.get("rendered_system") or {}).get(name)
    # ("failed": its last apply stopped half-way, Control._note_role_failed: the whole role again)
    return bool(told and system) and told != "failed" and system == _system_print(script) and not _same_as_told(script, told)


def record_rendered(fleet, name, script):
    """What a machine got with its last apply, as a fingerprint of its role script (the same
    settings render the same script, byte for byte), of the script without the stack's lines, and
    of what the network says in it (_data_print)."""
    def note(state):
        state.setdefault("rendered", {})[name] = _fingerprint(script)
        state.setdefault("rendered_system", {})[name] = _system_print(script)
        state.setdefault("rendered_data", {})[name] = _data_note(script)
    try:
        change_state(fleet, note)
    except OSError:
        pass


RENDERED_NOTES = ("applied", "rendered", "rendered_system", "rendered_data", "role_failed", "renewed", "control_url", "control_names", "desktop_at", "controller_at", renewmod.KEY, renewmod.FAILED)     # notes of applies and renders: no input of one


def inputs_key(fleet, ms, hosts=True):
    """One fingerprint of everything a role script is rendered from: this release, the fleet's files,
    what the fleet remembers (without when and what was applied), the secrets by name, size and
    time, the roles and the modules. The same key: every machine's script is the same as before."""
    d = hashlib.sha256()

    def put(*parts):
        d.update(("\x00".join(str(x) for x in parts) + "\n").encode())

    def tree(label, root):
        for at, dirs, files in os.walk(root):
            dirs.sort()
            for f in sorted(files):
                try:
                    st = os.stat(os.path.join(at, f))
                except OSError:
                    continue
                put(label, os.path.relpath(os.path.join(at, f), root), st.st_size, st.st_mtime_ns)
    put("release", VERSION, os.environ.get("KIWI_CONTROL_HOST", ""), os.environ.get("KIWI_STARTER", ""))
    folder = os.path.dirname(os.path.abspath(fleet.path))
    for f in sorted(os.listdir(folder)):
        if f.endswith((".yaml", ".yml")):
            if not hosts and f == os.path.basename(fleet.path):
                # without the machines: each machine's fingerprint holds them (host_print)
                put("file", f, json.dumps({k: v for k, v in (fleet.raw or {}).items() if k != "hosts"}, sort_keys=True, default=str))
                continue
            with open(os.path.join(folder, f), "rb") as fh:
                put("file", f, hashlib.sha256(fh.read()).hexdigest())
    page = namesmod.host_in(agentmod.url(fleet, ms)) if agentmod.control_host(fleet) is not None else ""
    if page and namesmod.former(fleet, page):       # (from the notes left out below: names the control page is still served at)
        put("former names", *namesmod.former(fleet, page))
    put("state", json.dumps({k: v for k, v in fleet_state(fleet).items() if k not in RENDERED_NOTES}, sort_keys=True))
    tree("secrets", os.environ.get("KIWI_SECRETS_DIR") or fleet.resolve_path("secrets"))
    tree("roles", rolesmod.roles_dir())
    for name, path in sorted({(m.name, m.dir) for m in ms.modules.values()}):
        tree("module " + name, path)
    return d.hexdigest()


KEPT_FOR = 3600     # seconds: rendering also renews what is about to run out (certificates), which no key shows


def _judged_path(r):
    return os.path.join(r.out_dir, ".rendered-prints.json")


def _roster(fleet, roles, r):
    """Every machine prepared (its settings resolved), and a fingerprint of what all fingerprints
    hold of each: everything but its parts' own data (reach.shared_view)."""
    views = []
    for h in sorted(fleet.hosts.values(), key=lambda x: x.name):
        if h.role in roles:
            try:
                r.prepare(h)
            except KiwiError:
                pass
        views.append(reachmod.shared_view(h, r.ms.modules))
    return hashlib.sha256(json.dumps(views, sort_keys=True, default=_plain).encode()).hexdigest()


def host_print(pre, name, shared, reads):
    """A machine's fingerprint (docs/design/scale.md): what is the same for all (`shared`: the
    release, roles, modules, defaults, secrets, the fleet-wide look, every machine's shared view),
    all of its own parts, and the parts of other machines its last render read (`reads`). `pre`:
    {machine: {part: its data}}, taken right after the settings were resolved and before any
    render (a render adds certificates to a machine's files)."""
    d = hashlib.sha256()
    d.update(shared.encode())
    d.update(json.dumps(pre.get(name), sort_keys=True).encode())
    for owner, part in sorted(reads):
        theirs = pre.get(owner)
        got = "gone" if theirs is None else theirs if part == "*" else theirs.get(part)
        d.update(json.dumps([owner, part, got], sort_keys=True).encode())
    return d.hexdigest()


# where a machine's fingerprint holds what it reads of the network's names (Renderer.names_print): no part has the name
NAMES_READ = "~names"


def _inputs_now(fleet, roles, r):
    """(shared, pre) for the fingerprints (host_print), from the fleet as it is loaded, never from
    one rendered already: a render changes what it is given in place (a resolved value, a
    certificate). `pre` as text at once, before anything else can change it; with what each machine
    reads of the network's names (NAMES_READ). None when the file was saved since `fleet` was read: what `fleet` gives
    must not be kept as what the file gives now (since_apply)."""
    clean = config.Fleet.load(fleet.path)
    if getattr(fleet, "text_sum", clean.text_sum) != clean.text_sum:
        return None
    namesmod.assign(clean, r.ms)
    rc = Renderer(clean, roles, r.out_dir, None, r.ms)
    rc.scan()
    shared = "%s:%s:%s:%s" % (inputs_key(clean, r.ms, hosts=False), rc.scan_print(names=False), _roster(clean, roles, rc),
                              json.dumps([bool(getattr(r, "updating", False)), sorted(getattr(r, "also_moving", None) or ())]))
    pre = {h.name: {p: json.dumps(v, sort_keys=True, default=_plain) for p, v in reachmod.part_data(h, "*").items()}
           for h in clean.hosts.values()}
    with reachmod.unwatched():
        for h in clean.hosts.values():
            pre[h.name][NAMES_READ] = json.dumps(rc.names_print(h), sort_keys=True, default=_plain)
    return shared, pre


_NAMES_USED = re.compile(r"\b(?:dns_records|lan_addresses|moving_names|mesh_only)\b(?!\s*:)")


def names_readers(ms, ordered):
    """The parts among `ordered` whose files read the network's names (dns_records, lan_addresses, moving_names,
    mesh_only in a template or their module.yaml): today the dns part, which lists them, and the vpn-server part, which
    names the machines' addresses by them. A machine with one reads them all (Renderer.names_print). By a look at the
    files, kept per module set: a new part that reads them counts without a list to keep."""
    seen = getattr(ms, "_names_readers", None)
    if seen is None:
        seen = {}
        try:
            ms._names_readers = seen
        except AttributeError:
            pass
    out = []
    for m in ordered:
        if m not in seen:
            hit = False
            d = getattr(ms.modules.get(m), "dir", None) if m in ms.modules else None
            for root, _dirs, files in os.walk(d) if d and os.path.isdir(d) else ():
                for f in files:
                    if f == "module.yaml" or f.endswith(".j2"):
                        try:
                            hit = hit or bool(_NAMES_USED.search(util.read_text(os.path.join(root, f))))
                        except (OSError, UnicodeDecodeError):
                            hit = True
            seen[m] = hit or d is None
        if seen[m]:
            out.append(m)
    return out


def refuse_names_left_out(fleet, r, hosts):
    """A machine the name scan cannot read is left out of every other machine's names. One that was
    applied runs, with names: an apply of the others now would take its sites off the network. Until
    2.325.0 that went on with a warning only: a setting saved by a newer release, and `apply --changed`
    of an older one would have applied the name servers without that machine (found 28 Nov 2026)."""
    r.scan()
    st = fleet_state(fleet)
    ran = set(st.get("applied") or {}) | set(st.get("rendered") or {})
    applying = {h.name for h in hosts}
    gone = {n: e for n, e in r.skipped.items() if n in ran and n not in applying}
    if not gone:
        return
    many = len(gone) > 1
    why = "; ".join("%s: %s" % (n, e.splitlines()[0][:200]) for n, e in sorted(gone.items()))
    newer = any(k in e for e in gone.values() for k in NOT_KNOWN_HERE)
    cure = ("This is kiwi-server %s, and what it does not know usually comes from a newer release that saved this network: "
            "update kiwi-server on this controller (kiwi update kiwi-server) and apply again" % VERSION if newer
            else "Correct %s first" % ("them" if many else "it"))
    raise KiwiError("the settings of %s cannot be read here (%s). %s, and an apply now would leave %s names out of the other "
                    "machines: %s services would be gone from the network. Nothing was applied. %s"
                    % (", ".join(sorted(gone)), why, "They run" if many else "It runs", "their" if many else "its",
                       "their" if many else "its", cure))


def changed_since_apply(fleet, roles, r, skip=()):
    """Machines whose role script is another now than the one their last apply sent, in what the
    network says for them: a setting of theirs changed, or one elsewhere that reaches them (a new name
    the DNS machines must know, a public name the master hands on, a new client of a backup server).
    A newer release alone is not such a change (since_apply). A machine this computer never applied
    is not judged."""
    return since_apply(fleet, roles, r, skip)[0]


def since_apply(fleet, roles, r, skip=()):
    """(changed, newer) since each machine's last apply. `changed`: what the network says for it is
    another now (changed_since_apply). `newer`: only kiwi-server's own part is another (its library,
    kiwi-stack, the role's steps, the control page's image of this release): this release has newer
    steps for it, which an apply brings and Update everything brings to every machine. Both were one
    list until 8 Dec 2026, and every release listed every machine as having changes not applied yet
    (the owner: "IS THERE STH TO APPLY?"). A machine last applied by an older release has no
    fingerprint of its data: any difference counts as a change until its next apply.

    A machine is rendered again only when what its script is made from changed (the owner, 20 Nov
    2026: "why all machines, and not just what changed?!"): its fingerprint (host_print) holds what
    is the same for all, its own settings, and what its last render read of the other machines'
    parts (reach.py). Kept beside the output for an hour at most (rendering also renews what runs
    out). A render that changed what scripts are made from (a new certificate) has every machine
    judged once more. KIWI_RENDER_ALWAYS=1 renders every time, as before."""
    st = fleet_state(fleet)
    told, told_data = st.get("rendered") or {}, st.get("rendered_data") or {}
    always = os.environ.get("KIWI_RENDER_ALWAYS") == "1"
    state = None
    if not always:
        try:
            state = _inputs_now(fleet, roles, r)
        except (KiwiError, OSError, ValueError, TypeError) as e:
            util.warn("the fingerprints of the machines: %s; every machine is rendered" % str(e).splitlines()[-1][:120])
            always = True
    memo = {}
    if not always:
        try:
            got = json.loads(util.read_text(_judged_path(r)))
            memo = (got.get("hosts") or {}) if got.get("v") == 3 else {}
        except (OSError, ValueError, AttributeError):
            memo = {}

    def verdict(name, same, data):
        """None: as applied; "newer": kiwi-server's own part only; "changed"."""
        if same:
            return None
        was = _told_data(told[name], told_data.get(name))
        return "newer" if was and was == data else "changed"

    def judge(state, memo):
        out, newer, kept, dirty = [], [], {}, False
        shared, pre = state if state else (None, {})
        for h in fleet.hosts.values():
            if h.name in skip or h.name not in told or h.role not in roles or h.validate(roles):
                continue
            m = memo.get(h.name) or {}
            reads = {tuple(x) for x in m.get("reads") or []}
            if (shared and told[h.name].startswith("v2:") and m.get("print") and m.get("data")
                    and 0 <= time.time() - (m.get("time") or 0) < KEPT_FOR       # each rendered within the hour
                    and m.get("key") == host_print(pre, h.name, shared, reads)):
                kept[h.name] = m
                said = verdict(h.name, m["print"] == told[h.name], m["data"])
            else:
                try:
                    script, _b = r.script(h)
                except KiwiError:
                    continue
                reads = r.reads.get(h.name) or set()
                kept[h.name], dirty = {"print": _fingerprint(script), "data": _data_print(script), "reads": sorted(reads),
                                       "time": int(time.time()), "key": host_print(pre, h.name, shared, reads) if shared else ""}, True
                said = verdict(h.name, _same_as_told(script, told[h.name]), kept[h.name]["data"])
            if said == "changed":
                out.append(h.name)
            elif said == "newer":
                newer.append(h.name)
        return out, newer, kept, dirty

    out, newer, kept, dirty = judge(state, memo)
    if dirty and state:
        try:
            after = _inputs_now(fleet, roles, r)
        except (KiwiError, OSError, ValueError, TypeError):
            after = None
        if after != state:          # a render changed what the scripts are made from: once more, on that
            out, newer, kept, dirty = judge(after, kept) if after else (out, newer, {}, False)
            state = after
        if state and kept:
            try:
                os.makedirs(r.out_dir, exist_ok=True)
                util.write_text(_judged_path(r), json.dumps({"v": 3, "hosts": kept}, sort_keys=True), 0o600)
            except OSError:
                pass
    # a warm standby that could not be told that the app went elsewhere: only an apply over SSH takes its copying away, and the pieces
    # that its agent brings do not (partstandby.STALE)
    out += [n for n in st.get(partstandby.STALE) or {} if n in fleet.hosts and n not in out and n not in skip]
    return out, [n for n in newer if n not in out]


shown_path, typed_path = util.shown_path, util.typed_path     # what most of kiwi-server calls them by


STARTER_KEY = "/starter/id_ed25519"


def starter_host(fleet):
    """On a machine the starter stick installed, as long as it is not a node yet: the name of the
    fleet's machine that is this one (the one with the control part). None everywhere else."""
    if os.environ.get("KIWI_STARTER") != "1" or not os.path.isfile(STARTER_KEY):
        return None
    return next((h.name for h in fleet.hosts.values() if "control" in (h.modules or [])), None)


def not_installed(fleet, status=None):
    """The machines of a network that were never set up: no apply on record, and no answer in the last status check
    (`status --porcelain`), where there is one. Nothing is wrong with them, and nothing is known of them."""
    done = set(fleet_state(fleet).get("applied") or {})
    done |= {o.get("host") for o in (status or {}).get("hosts") or [] if isinstance(o, dict) and (o.get("ok") or o.get("locked"))}
    return sorted(n for n in fleet.hosts if n not in done)


def next_step(fleet, roles, host, errors, out):
    """(phase, what to do next) for a machine, from what this computer knows: the fleet file
    and the output. `status` knows whether it runs; the app combines the two."""
    fname = typed_path(fleet.path)
    real = [e for e in errors if not not_enrolled(e)]
    if real and all("does not answer" in e for e in real):      # a provider that is away: nothing in the file is wrong
        return "invalid", "try again in a while: %s" % real[0]
    if real:
        return "invalid", "fix the fleet file: %s" % real[0]
    # what the page and the apps show of it names their buttons, never a command to type (codes, not commands; F5 of
    # backlog 539: a board's page said "kiwi-server device add fleet.yaml NAME")
    if errors:
        masters = [h.name for h in fleet.hosts.values() if h.role in roles and roles[h.role].node_type == "master" and not h.standby_of]
        return "enroll", "once %s runs: %s" % (" or ".join(masters) or "its master", util.do(
            "Connect to VPN", "kiwi-server device add %s %s" % (fname, host.name)))
    if (fleet_state(fleet).get("applied") or {}).get(host.name):
        return "applied", util.do("Its page says how it is", "kiwi-server status %s %s says how it is" % (fname, host.name))
    if host.role == "bare":
        return "bare", util.do("Give it a role in its settings, or make its install media",
                               "give it a role in the fleet file, or install it bare: kiwi-server build %s %s" % (fname, host.name))
    if starter_host(fleet) == host.name:
        return "install", util.do("It is the machine this runs on: Set up", "it is the machine this runs on: kiwi-server next %s %s "
                                  "sets it up" % (fname, host.name))
    board = host.target == "armbian"
    if not out.status()["iso"]:
        if (host.cfg.get("vps") or {}).get("server") or host.role in roles and roles[host.role].node_type == "master":
            return "build", util.do("Make install media, then Install or start it from them", "kiwi-server build %s %s, then "
                                    "kiwi-server vps install (netcup) or boot the ISO" % (fname, host.name))
        return "build", util.do("Build its disk image, then write it to its SD card" if board else
                                "Make install media, write them to a USB stick and start it from it",
                                "kiwi-server build %s %s, write the %s and boot it" % (
                                    fname, host.name, "disk image to its SD card" if board else "ISO to a USB stick"))
    return "install", util.do("Write its disk image to its SD card and start it, then Set up" if board else
                              "Start it from its install media, then Set up",
                              "install it from %s, then kiwi-server apply %s %s" % (shown_path(os.path.abspath(out.iso)), fname, host.name))


def cmd_show(args):
    fleet, roles, ms = load(args)
    h = fleet.select([args.host])[0]
    errs = h.validate(roles)
    role_settings, module_settings = {}, {}
    if h.role in roles:
        try:
            rolesmod.resolve_settings(roles[h.role], h, ms)
            errs += [p for p in [tls_problem(h)] if p]
            role_settings = dict(h.role_settings)
            for s in roles[h.role].settings:
                if s.type == "secret":
                    role_settings[s.key] = mask(role_settings.get(s.key))
            for m, vals in h.module_settings.items():
                vals = dict(vals)
                for s in ms.get(m).settings:
                    if s.type == "secret":
                        vals[s.key] = mask(vals.get(s.key))
                module_settings[m] = vals
        except KiwiError as e:
            errs.append(str(e))
    cfg = json.loads(json.dumps(h.cfg))
    cfg["admin"]["password"] = mask(cfg["admin"].get("password"))
    cfg["admin"]["password_hash"] = mask(cfg["admin"].get("password_hash"))
    cfg["debian"]["passphrase"] = mask(cfg["debian"].get("passphrase"))
    for r in roles:
        cfg.pop(r, None)
    cfg["updates"] = h.updates()        # its maintenance window as it keeps it (windows.py)
    data = {"name": h.name, "hostname": h.hostname, "target": h.target, "role": h.role,
            "modules": list(h.modules), "config": cfg, "role_settings": role_settings,
            "module_settings": module_settings, "errors": errs, "warnings": h.warnings,
            "maintenance_window": {"window": windowsmod.words(h.updates()), "why": windowsmod.why(windowsmod.of(h)),
                                   "overlap": windowsmod.of(h)["overlap"]}}
    if args.porcelain:
        print(json.dumps(data, indent=2))
    else:
        import yaml
        print(yaml.safe_dump(data, sort_keys=False, default_flow_style=False))


def ssh_config_text(fleet):
    """An ssh config for the fleet's machines, as kiwi-server itself reaches them: the admin user,
    the port, the fleet's own key and its own list of host keys (a machine met only by kiwi-server
    is known there, not in ~/.ssh/known_hosts). A `Host` per machine by its name, and one per
    address it has besides: NAME-lan (a fixed address at home), NAME-vpn (on the mesh), NAME-public
    (a master's address on the Internet), for when names do not resolve. A master's own name leads
    to its address on the Internet too."""
    known = os.path.join(fleet.dir, "secrets", "known_hosts")       # through the fleet's folder: the same path after every unlock
    keys = []
    for a in [fleet.defaults.get("admin") or {}] + [h.admin for h in fleet.hosts.values()]:
        for k in a.get("ssh_keys") or []:
            k = str(k)
            if not config.is_ssh_key(k) and k.endswith(".pub") and os.path.isfile(fleet.resolve_path(k[:-4])):
                path = os.path.join(fleet.dir, k[:-4]) if not os.path.isabs(k) else k[:-4]
                if path not in keys:
                    keys.append(path)
    out = ["# kiwi-server ssh-config %s" % fleet.path,
           "# The machines of this network. Made by kiwi-server: run it again after machines or addresses change.",
           "# The SSH key and the host keys live in the network's secret store: this works while it is open."]
    for name in sorted(fleet.hosts):
        h = fleet.hosts[name]
        net = h.cfg.get("network") or {}
        more = []
        if not net.get("dhcp", True) and net.get("address"):
            more.append(("lan", str(net["address"]).split("/", 1)[0]))
        vpn = (h.role_settings or {}).get("vpn_ip") or remote._mesh_address(h)
        if vpn:
            more.append(("vpn", str(vpn)))
        public = remote.public_address(h)
        if public:
            more.append(("public", str(public)))
        # a master's own name leads to its VPN server's address, where no sshd answers: here its name
        # leads to its address on the Internet, as kiwi-server itself reaches it
        # (a standby has its master's name: only its own one here, and its own address, or none)
        names = [name] if h.standby_of else [name, h.hostname]
        first = public or (more[0][1] if more else "") if h.standby_of else public or h.hostname
        if not first:
            out += ["", "# %s: a standby master without an address of its own (its `endpoint`)" % name]
            continue
        out += ["", "Host %s" % " ".join(names), "    HostName %s" % first]
        for kind, address in more:
            out += ["Host %s-%s" % (name, kind), "    HostName %s" % address]
        out += ["Host %s" % " ".join(names + ["%s-%s" % (name, kind) for kind, _a in more]),
                "    User %s" % h.admin["user"], "    Port %d" % remote.ssh_port(h)]
        out += ["    IdentityFile %s" % k for k in keys]
        if keys:
            out.append("    IdentitiesOnly yes")
        out += ["    UserKnownHostsFile %s" % known, "    StrictHostKeyChecking yes"]
    return "\n".join(out) + "\n"


def cmd_ssh_config(args):
    """`ssh-config FLEET [--write]`: ssh's own configuration for the fleet's machines, printed, or
    written to ~/.ssh/config.d/kiwi-<fleet folder>.conf (ssh reads it once ~/.ssh/config has
    `Include config.d/*`; that file is never touched here)."""
    fleet, _roles, _ms = load(args)
    text = ssh_config_text(fleet)
    if not args.write:
        sys.stdout.write(text)
        return
    folder = os.path.join(os.path.expanduser("~"), ".ssh", "config.d")
    os.makedirs(folder, mode=0o700, exist_ok=True)
    path = os.path.join(folder, "kiwi-%s.conf" % re.sub(r"[^A-Za-z0-9_.-]", "-", os.path.basename(fleet.dir) or "fleet"))
    util.write_text(path, text, 0o600)
    util.say("written: %s (%s)" % (typed_path(path), util.count(len(fleet.hosts), "machine")))
    main_config = os.path.join(os.path.expanduser("~"), ".ssh", "config")
    try:
        included = any(re.match(r"\s*Include\s+(~/\.ssh/)?config\.d/", ln, re.I) for ln in open(main_config, encoding="utf-8"))
    except OSError:
        included = False
    if not included:
        util.say("ssh reads it once the first line of %s is: Include config.d/*" % typed_path(main_config))
    util.say("then: ssh %s" % sorted(fleet.hosts)[0])


def cmd_ssh(args):
    """`ssh FLEET MACHINE [COMMAND …]`: a shell on a machine, or one command there, as kiwi-server reaches it: the network's
    SSH host keys and SSH key, and the certificate that names this controller and who is logged in at it. So the
    control node's audit log says who logged in (sshlogins.py), which plain `ssh` with the network's key does not."""
    fleet, _roles, _ms = load(args)
    h = fleet.select([args.host])[0]
    argv = ["ssh"] + remote.ssh_opts() + [remote.reach(h)] + list(args.command)
    try:
        os.execvp("ssh", argv)
    except FileNotFoundError:
        raise KiwiError("ssh is not installed")


def cmd_logins(args):
    """What a person types to get into each service: the address, the user name and the
    password, from the fleet on this computer. The passwords are this command's output."""
    fleet, roles, ms = load(args)
    rows = []
    for h in fleet.select(args.hosts):
        errs = h.validate(roles) or settings_errors(roles, ms, h)
        if errs and args.hosts:
            raise KiwiError(errs[0])
        row = {"name": h.name, "hostname": h.hostname, "logins": []}
        if errs:                # one of many: the others are still listed
            row["error"] = errs[0]
            util.warn("left out: %s" % errs[0])
        else:
            row["logins"] = loginsmod.for_host(h, roles[h.role], ms)
        rows.append(row)
    if args.porcelain:
        print(json.dumps({"hosts": rows}, indent=2))
        return
    said = loginsmod.text(rows)
    if said:
        print(said)
    else:
        util.say("nothing to log in to: %s" % ("these machines run" if len(rows) != 1 else "%s runs" % rows[0]["name"])
                 + " no service with a login")


def cmd_roles(args):
    roles = rolesmod.discover()
    ms = modset_for(args)
    if args.porcelain:
        # base: the fields every machine has, which no role publishes (form.py); a tuple is a list here
        print(json.dumps({"roles": [r.as_dict(ms) for r in roles.values()],
                          "modules": [m.as_dict() for m in ms.modules.values()],
                          "base": formmod.BASE_GROUPS}, indent=2))
        return
    for r in roles.values():
        flag = "" if r.status == "stable" else "  [%s]" % r.status
        print("%-12s %s%s" % (r.name, r.title, flag))
        print("             %s" % r.description)
        print("             OS: %s" % ", ".join(r.targets))
        if r.stack and r.modules:
            print("             modules: %s" % ", ".join(ms.resolve(r.modules)))
        for pname, pr in r.presets.items():
            print("             preset %-9s %s" % (pname + ":", ", ".join(ms.resolve(pr["modules"]))))
        if args.verbose:
            for s in r.settings:
                req = " (required)" if s.required else ""
                print("               %-24s %-7s default=%r%s" % (s.key, s.type, s.default, req))
            names = list(r.modules)
            for pr in r.presets.values():
                names += [m for m in pr["modules"] if m not in names]
            for m in (ms.resolve(names) if r.stack else []):
                preset = r.module_defaults.get(m) or {}
                for s in ms.get(m).settings:
                    req = " (required)" if s.required else ""
                    # the role's preset (module_defaults) wins over the module's own default
                    print("               %-24s %-7s default=%r%s" % (m + "." + s.key, s.type, preset.get(s.key, s.default), req))


def cmd_modules(args):
    ms = modset_for(args)
    if args.porcelain:
        print(json.dumps({"modules": [m.as_dict() for m in ms.modules.values()]}, indent=2))
        return
    for m in ms.modules.values():
        print("%-14s %-12s %-12s %s%s" % (m.name, m.category, "/".join(m.node_types), m.description,
                                         "  (from the module source %s)" % m.source if getattr(m, "source", None) else ""))
        if m.requires:
            print("               requires: %s" % ", ".join(m.requires))
        if args.verbose:
            for s in m.settings:
                req = " (required)" if s.required else ""
                print("               %-24s %-7s default=%r%s" % (s.key, s.type, s.default, req))


def sources_on_node(fleet, op, url="", name="", ref=""):
    """A module source added, moved on or removed on the control node (POST /api/modules, as its Module sources area),
    when the network has one and this is not it: fetched and checked there, the copy here follows (step 2 of the
    control node's data as the truth). False: here (no control node, or this is it)."""
    from . import controlsync
    if not to_control_node(fleet.dir):
        return False

    def said(text):
        for i, line in enumerate(x for x in text.splitlines() if x.strip()):
            util.say(("on the control node: " if i == 0 else "") + line)
    controlsync.on_node(fleet.dir, os.path.basename(fleet.path), lambda: controlsync.sources_api(
        fleet.dir, {"op": op, "url": url, "name": name or "", "ref": ref or ""}), said)
    return True


def cmd_sources(args):
    """Module sources (sources.py): list them, add one by its link (pinned to the commit it is now),
    move one's pin to what it is now, remove one, or make a new one's folder to start from."""
    import yaml
    what, rest = args.what, list(args.arg or [])
    if args.fleet == "new" and not os.path.isfile("new"):      # `sources new FOLDER`: no fleet to it
        what, rest, args.fleet = "new", ([args.what] if args.what and args.what != "list" else []) + rest, None
    if what not in ("list", "add", "update", "remove", "new"):
        raise KiwiError("sources: list, add, update, remove or new, not %r" % what)
    if what == "new":
        if not rest:
            raise KiwiError("sources new FOLDER: where the new module source goes")
        made = sourcesmod.scaffold(rest[0], name=args.name or "hello")
        util.say("a module source in %s, with the module %s to start from: put it in a git repository, push it, "
                 "then: kiwi-server sources NETWORK add <its https link>" % (made, args.name or "hello"))
        return
    if not args.fleet:
        raise KiwiError("sources %s needs the fleet file: kiwi-server sources NETWORK %s" % (what, what))
    fleet = config.Fleet.load(args.fleet)
    listed = sourcesmod.raw(fleet)
    names = [str(x.get("name")) for x in listed if isinstance(x, dict)]
    if what == "list":
        rows = []
        for x in fleet.module_sources:
            row = dict(x)
            try:
                folder = sourcesmod.fetch(x)
                row["modules"] = sorted(n for n in os.listdir(folder) if os.path.isfile(os.path.join(folder, n, "module.yaml")))
            except KiwiError as e:
                row["modules"], row["error"] = [], str(e)
            if args.check and x.get("url"):         # its newest version tag, asked of the repository
                try:
                    got = sourcesmod.latest(x["url"])
                    row["newest"] = {"tag": got[0], "commit": got[1]} if got else {"tag": "", "commit": ""}
                except KiwiError as e:
                    row["newest"] = {"error": str(e)}
            rows.append(row)
        if args.porcelain:
            print(json.dumps({"sources": rows}, indent=2))
            return
        if not listed:
            util.say("no module sources: only the built-in modules (kiwi-server sources %s add <link>)" % typed_path(args.fleet))
        for x in rows:
            print("%-12s %s" % (x["name"], x.get("path") or "%s @ %s%s" % (x["url"], x.get("tag") + " " if x.get("tag") else "", x["commit"][:12])))
            print("%-12s %s" % ("", x.get("error") or "modules: " + ", ".join(x["modules"])))
            new = x.get("newest")
            if new and new.get("error"):
                print("%-12s newest version: could not ask (%s)" % ("", new["error"]))
            elif new and new.get("tag") and new["commit"] != x.get("commit"):
                print("%-12s newest version: %s (kiwi-server sources %s update %s)" % ("", new["tag"], typed_path(args.fleet), x["name"]))
            elif new:
                print("%-12s the newest version" % "")
        return
    if what == "add":
        if not rest and not args.path:
            raise KiwiError("sources NETWORK add LINK [--ref TAG] [--name NAME], or add --path FOLDER --name NAME")
        # a repository goes to the control node; a folder or a file:// link is of this computer alone: here
        if not args.path and rest[0].startswith("https://") and sources_on_node(fleet, "add", rest[0].rstrip("/"), args.name, args.ref):
            return
        if args.path:
            name = args.name or os.path.basename(os.path.abspath(os.path.expanduser(args.path))).lower()
            entry = {"name": name, "path": args.path}
        else:
            url = rest[0].rstrip("/")
            name = args.name or re.sub(r"\.git$", "", url.rsplit("/", 1)[-1]).lower()
            commit, tag = sourcesmod.pin(url, args.ref)
            entry = dict({"name": name, "url": url, "commit": commit}, **({"tag": tag} if tag else {}))
        if name in names:
            raise KiwiError("there is a module source called %s already: --name another, or sources %s update %s"
                            % (name, args.fleet, name))
        found, errs = sourcesmod.check([entry])
        if errs:
            raise KiwiError(errs[0])
        folder = sourcesmod.fetch(found[0])
        ms = modmod.discover(extra=sourcesmod.folders(fleet) + [(name, folder)])     # clashes are said now, not later
        mods = sorted(m.name for m in ms.modules.values() if m.source == name)
        sourcesmod.write(args.fleet, listed + [entry])
        util.say("module source %s: %s. Its templates and scripts run as root on the machines that use its modules"
                 % (name, ", ".join(mods)))
        if entry.get("url"):
            util.say("pinned to %scommit %s: nothing of it changes until kiwi-server sources %s update %s"
                     % ("%s, " % entry["tag"] if entry.get("tag") else "", entry["commit"][:12], args.fleet, name))
        else:
            util.say("a folder on this controller: the other controllers and the control node do not have it")
        return
    if what in ("update", "remove"):
        here = next((x for x in listed if isinstance(x, dict) and rest and x.get("name") == rest[0]), {})
        if rest and str(here.get("url") or "https://").startswith("https://") and not here.get("path") \
                and sources_on_node(fleet, what, name=rest[0], ref=args.ref if what == "update" else ""):
            return
        if not rest or rest[0] not in names:
            raise KiwiError("which module source: %s" % (", ".join(names) or "there are none"))
        name = rest[0]
        entry = next(x for x in listed if x.get("name") == name)
        if what == "remove":
            roles = rolesmod.discover()
            ms = modset(fleet)
            theirs = {m.name for m in ms.modules.values() if m.source == name}
            users = sorted("%s (%s)" % (h.name, ", ".join(sorted(theirs & set(h.modules))))
                           for h in fleet.hosts.values() if h.role in roles and theirs & set(h.modules))
            if users:
                raise KiwiError("its modules are in use: %s. Take them off those machines first" % "; ".join(users))
            sourcesmod.write(args.fleet, [x for x in listed if x.get("name") != name])
            util.say("module source %s removed" % name)
            return
        if not entry.get("url"):
            raise KiwiError("%s is a folder on this controller: it is always as it is now" % name)
        new, tag = sourcesmod.pin(entry["url"], args.ref)
        if new == entry["commit"]:
            if tag and entry.get("tag") != tag:         # the same commit, now known by its version
                sourcesmod.write(args.fleet, [dict(x, tag=tag) if x.get("name") == name else x for x in listed])
            util.say("%s is at %s already" % (name, tag or new[:12]), "source-unchanged")
            return
        moved = dict({k: v for k, v in entry.items() if k != "tag"}, commit=new, **({"tag": tag} if tag else {}))
        folder = sourcesmod.fetch(moved)
        old_folder = sourcesmod.fetch(entry)

        def versions(d):
            out = {}
            for n in sorted(os.listdir(d)):
                if os.path.isfile(os.path.join(d, n, "module.yaml")):
                    meta = yaml.safe_load(util.read_text(os.path.join(d, n, "module.yaml"))) or {}
                    out[n] = str((meta.get("module") or {}).get("version") or "?")
            return out
        before, after = versions(old_folder), versions(folder)
        for n in sorted(set(before) | set(after)):
            if before.get(n) != after.get(n):
                util.say("  %s: %s -> %s" % (n, before.get(n, "none"), after.get(n, "gone")))
        sourcesmod.write(args.fleet, [moved if x.get("name") == name else x for x in listed])
        util.say("%s now at %s. Apply the machines that use its modules to bring the change (kiwi-server apply %s --changed)"
                 % (name, "%s (%s)" % (tag, new[:12]) if tag else new[:12], args.fleet))
        return
    raise KiwiError("sources: list, add, update, remove or new")


def cmd_targets(args):
    if args.porcelain:
        print(json.dumps({"targets": TARGETS}, indent=2))
        return
    for k, v in TARGETS.items():
        print("%-11s %s" % (k, v))


def run_role(flags=""):
    """The role script of an apply, run on the machine, and gone when it ends, however it ends; `$rc` is
    what it came to, and the last command says the same. The script holds the machine's secrets. A run
    that failed used to leave it there for the next boot's try; an apply does not need that, the next one
    sends it anew (the gates, 7 December 2026). Install media keep theirs: it is their only copy."""
    # one at a time with the machine agent's own runs (APPLY_LOCK; recovery audit, 9 Dec 2026: an apply over SSH and
    # the agent's first pieces both applied a rebuilt machine, and a restart of one cut off the other's restore)
    # Only the file it was sent goes: another apply of the machine that waits for the lock has put its own there since (the
    # spare lab, 25 Dec 2026: the control node before still applied itself, its end took the next apply's script, which ended
    # with 127). remote.put moves each one into its place: a new one is another inode
    lock = agentmod.APPLY_LOCK
    return ("sent=$(stat -c %%i /var/lib/kiwi-server/role.sh 2>/dev/null); "
            "if command -v flock >/dev/null 2>&1; then flock -w 900 -E 75 %s bash /var/lib/kiwi-server/role.sh --force%s; "
            "else bash /var/lib/kiwi-server/role.sh --force%s; fi; rc=$?; "
            "[ \"$rc\" = 75 ] && echo 'kiwi-server: the machine agent applied something for 15 minutes: try again' >&2; "
            "[ \"$(stat -c %%i /var/lib/kiwi-server/role.sh 2>/dev/null)\" != \"$sent\" ] || rm -f /var/lib/kiwi-server/role.sh; "
            "[ \"$rc\" = 0 ]" % (lock, flags, flags))


def host_cert_files(fleet, h, out):
    """Its SSH host certificate and the network's user CA, for a machine's pieces (docs/design/engine.md, "The steps
    that needed SSH"): signed for the host key its last report said (KIWI_AGENT_REPORTS, the control node's), kept in
    `out` so that the pieces stay the same. {} without an SSH CA or without a report that says one."""
    reports = os.environ.get("KIWI_AGENT_REPORTS") or ""
    if not reports or not sshca.exists(fleet):
        return {}
    try:
        key = sshca.reported_key(util.read_text(os.path.join(reports, h.name + ".txt")))
    except OSError:
        return {}
    if not key:
        return {}
    cert = sshca.host_cert(fleet, h, key, os.path.join(out, "ssh-certs.json"))
    return {sshca.PIECE_CERT: (cert.encode(), 0o644), sshca.PIECE_USER_CA: ((sshca.public(fleet) + "\n").encode(), 0o644)}


RING_TREE = "kiwi/unlock/tree.json"


def ring_tree_files(fleet, roles, ms, h):
    """The Tang servers its disk opens with, for its pieces (docs/design/engine.md, "Tang servers"): how many must answer, each
    Tang URL and the machine's own key there (its advertisement, tangkeys.ADVS, as the binding of an apply made it), and its
    emergency key where more than one is required. Its machine agent binds the disk to them by itself when its disk is bound
    otherwise. {} where it does not: no Tang servers, a forwarded one or the controller's, or a Tang server that has not given
    it its key yet (the binding at its first apply, or Control.bind_tick, does that)."""
    from . import tangkeys
    if not os.environ.get("KIWI_AGENT_REPORTS") or not unlock.wanted(h) or unlock._forwarded_rings(h):
        return {}
    try:
        servers = unlock.ring_servers(fleet, lambda x: rolesmod.resolve_settings(roles[x.role], x, ms))
    except KiwiError:
        return {}
    known, cfg = tangkeys._known(fleet), h.cfg["unlock"]

    def pins(key):
        out = []
        for ring in cfg["rings"]:
            server, port = servers[ring]                    # (KeyError: no machine runs it)
            adv = (known.get("%s/%s" % (server.name, ring)) or {}).get(key)
            if isinstance(server, unlock.OperatorRing) or server is h or not adv:
                raise KeyError(ring)
            out.append({"url": unlock.url(h, ring, server, port), "adv": adv})
        return out
    try:
        tree = unlock.tree_of(pins(h.name), int(cfg.get("threshold") or 1), pins(h.name + ".now") if unlock.emergency(h) else None)
    except (KeyError, KiwiError, ValueError, TypeError):
        return {}
    return {RING_TREE: ((json.dumps(tree, separators=(",", ":"), sort_keys=True) + "\n").encode(), 0o644)}


def cmd_pieces(args):
    """What each machine should run, written as the two pieces it fetches itself (pieces.py), where the
    control node serves them from. One line per machine: its name and the two checksums. Beside them the
    network's zone, which the machines that answer for names fetch (zone.py)."""
    from . import machineagent, zone as zonemod
    fleet, roles, ms = load(args)
    hosts = fleet.select(args.hosts)
    r = Renderer(fleet, roles, out_dir_for(args, fleet), make_tc(args), ms, media_dir_for(args, fleet))
    zonemod.keep(fleet, roles, ms, args.out, r)
    from . import rotate as rotatemod
    failed = []
    for h in hosts:
        try:
            errs = check(fleet, roles, ms, [h], strict=False)
            if any(NOT_ENROLLED in e for e in errs):    # no place on the VPN yet: nothing to fetch yet, and nothing wrong
                continue
            if errs:
                raise KiwiError("; ".join(errs[:3]))
            made = r.pieces(h, extra=dict(host_cert_files(fleet, h, args.out), **ring_tree_files(fleet, roles, ms, h)))
            if made is None:        # a bare machine: nothing to fetch
                continue
            own = hashlib.sha256(json.dumps(h.overrides, sort_keys=True, default=str).encode()).hexdigest()
            rotatemod.note_given(fleet, ms, [h])        # (before the machine has them)
            sums = piecesmod.keep(args.out, h.name, made, machineagent.key(fleet, h), VERSION, time.time(),
                                  own=own, window=piecesmod.window_of(h.updates()), record=args.record)
            print("%s %s %s" % (h.name, sums["plain"], sums["secret"]))
        except KiwiError as e:
            if NOT_ENROLLED in str(e):      # no place on the VPN yet: nothing to fetch yet, and nothing wrong
                continue
            failed.append(h.name)
            util.error(e, h.name + ": ")
    if failed:
        raise KiwiError("no bundle for: %s" % ", ".join(failed))


def make_bare(fleet, hosts, note):
    """Media without the stack: the role script carries the base system only
    (hostname, network, the admin user, the update policy) and the machine
    comes up as `bare`; its role and every secret of its stack arrive
    afterwards with `apply` over SSH, which checks the role's settings then.
    So a node's WireGuard config may still be missing here (enroll comes
    after the master exists): only the base system is validated."""
    for h in hosts:
        if h.role != "bare":
            note("%s: bare media — afterwards: kiwi-server apply %s %s --ssh %s@<address>"
                 % (h.name, typed_path(fleet.path), h.name, h.admin["user"]))
        h.role, h.role_settings_raw, h.role_settings = "bare", {}, {}


def warn_offline(hosts, what):
    """Said where the media are made: an offline ISO or script is the whole role."""
    for h in hosts:
        if h.role != "bare":
            util.warn("%s: this %s holds the %s role's secrets in the clear, and whoever has it has them: "
                      "keep it off a hosting provider's storage and delete it once the machine is installed"
                      % (h.name, what, h.role))


def cmd_script(args):
    masked = getattr(args, "masked", False)
    if (getattr(args, "compose", False) or getattr(args, "stdin", False)) and not masked:
        raise KiwiError("--compose and --stdin go with --masked: the Compose file as it is lies in the output folder after render")
    if masked:          # the whole role with every secret as •••• and its setting's name (the control page's Inspect)
        from . import masking
        with masking.private_copy(args.fleet) as made:      # (changes nothing: what it makes goes with the copy)
            sys.stdout.write(_masked_script(args, made))
        return
    fleet, roles, ms = load(args)
    h = fleet.select([args.host])[0]
    if not args.offline:
        make_bare(fleet, [h], lambda m: print(":: %s" % m, file=sys.stderr))   # stdout is the script
    check(fleet, roles, ms, [h])
    if args.offline:
        atrestmod.check(h)      # the whole role: not for a machine written without an encrypted disk (atrest.py)
    tc = make_tc(args)
    util.QUIET = True   # stdout is the script; the CA / certificate notes would end up inside it
    script, _bundle = Renderer(fleet, roles, out_dir_for(args, fleet), tc, ms, media_dir_for(args, fleet)).script(h)
    if args.offline:
        warn_offline([h], "script")
    sys.stdout.write(script)


def _masked_script(args, made):
    """What Inspect shows (`script --masked`), rendered in a copy of secrets/ (masking.private_copy): the role script, its
    Compose file (--compose: masked as data, then written), or what comes on stdin as JSON with every string masked
    (--stdin: a machine's status, said by the machine). Each with this machine's secrets as masking.known has them."""
    import yaml
    from . import masking
    fleet, roles, ms = load(args)
    h = fleet.select([args.host])[0]
    script = bundle = None
    try:
        check(fleet, roles, ms, [h])
        util.QUIET = True   # stdout is what is shown; the CA / certificate notes would end up inside it
        script, bundle = Renderer(fleet, roles, out_dir_for(args, fleet), make_tc(args), ms, media_dir_for(args, fleet)).script(h)
    except KiwiError:
        if not args.stdin:
            raise           # (a status is masked with what its settings say without a render too)
    secrets = masking._ordered(masking.known(fleet, h, ms))
    if args.stdin:
        return json.dumps(masking.mask_data(json.loads(sys.stdin.read() or "null"), secrets), ensure_ascii=False)
    if args.compose:
        if bundle is None or getattr(bundle, "compose", None) is None:
            raise KiwiError("%s runs no apps: it has no Compose file" % h.name)
        text = bundle.files["docker-compose.yml"][0]
        text = text.decode("utf-8", "replace") if isinstance(text, bytes) else text
        head = "".join(line for line in text.splitlines(True)[:5] if line.startswith("#"))
        body = yaml.safe_dump(masking.mask_data(bundle.compose, secrets), sort_keys=False, default_flow_style=False,
                              width=1000, allow_unicode=True)
        return masking.made_note(made()) + masking.mask(head + body, secrets)
    return masking.made_note(made()) + masking.script(script, secrets)


def vps_server(client, fleet, name, override):
    """A server named directly, or the one a fleet host says it is."""
    h = fleet.hosts.get(name)
    if override or h is None:
        return client.find(override or name)
    return client.find((h.cfg.get("vps") or {}).get("server") or remote.public_address(h) or h.name)


COREOS_LUKS_MIB = 3500


def _iso_key(host):
    """A name of its own for every upload: netcup booted the previous ISO of the same name."""
    return "kiwi-%s-%d.iso" % (host.name, time.time())


def vps_boot_ram(args, fleet, client, server, h):
    base = os.path.join(media_dir_for(args, fleet), h.name, h.name)
    media = thin.find(base + ".iso")
    if not media:
        raise util.Worded("no RAM image for %s yet: kiwi-server build %s %s" % (h.name, typed_path(fleet.path), h.name),
                          "%s has no RAM image yet: Make its install media first" % h.name)
    label = server.get("nickname") or server.get("name")
    if vps_only_say(args, label):
        return
    if not args.yes:
        if not sys.stdin.isatty():
            raise KiwiError("this reboots %s from the RAM image: add --yes to go ahead" % label)
        if input("%s boots the RAM image from now on (its disk is left as it is). Type its name to go ahead: "
                 % label).strip() != label:
            raise KiwiError("not confirmed, nothing touched")
    with renewmod.alone(fleet, h.name) as free:
        if not free:
            raise KiwiError("%s gets a new OS image already: try again when that is done" % h.name)
        key, rec = _iso_key(h), renewmod.record(fleet_state(fleet), h.name)
        netcup.boot_live(client, server, media, key, lambda m: util.say("%s: %s" % (h.name, m)))
        if rec:             # an update of its image broke off before: this start takes its place, and what it left goes
            _renewal(fleet, h, client).clean([rec.get("new"), rec.get("old")], force=True)
    util.say("%s: next: kiwi-server ram-watch %s applies its role once it answers" % (h.name, typed_path(fleet.path)))


def _renewal(fleet, h, client, role=lambda: None, well=lambda: [], ready=lambda: None):
    """The change of a master's OS image (renew.py), with the network's memory and the machine's own state."""
    def keep():
        tgt = remote.reach(h)
        if backupmod.carries_wireguard(h):
            backupmod.keep_wireguard(h, tgt)
        ram_t.keep(h, tgt)
        ram_t.kept_now(fleet, h.name)
    return renewmod.Renewal(fleet, h, client, lambda: fleet_state(fleet), lambda fn: change_state(fleet, fn), role, well, keep, ready)


def _image_store(fleet, h):
    """The client of the provider that holds a RAM master's image. KiwiError with what is missing."""
    token = fleet.resolve_path("secrets/netcup.token")
    if h.provider() not in ("", "netcup"):
        raise KiwiError("kiwi-server cannot reach %s: make its install media again and start it from them" % h.provider())
    if not os.path.isfile(token):
        raise util.Worded("no API token of its hosting provider is here: kiwi-server vps login %s, or make its install media again and "
                          "start it from them" % typed_path(fleet.path),
                          "no API token of its hosting provider is here (Settings), or make its install media again and start it from them")
    return netcup.Netcup(token, os.environ.get("KIWI_NETCUP_API") or netcup.BASE)


def _others_carry(h, in_use, state):
    """For a master in use, right before it goes down: NotNow when the other one does not carry the network now."""
    gone = carefulmod.other_masters_gone(h, in_use, state, lambda m: carefulmod.look(m, remote.run, remote.reach))
    if gone:
        raise renewmod.NotNow("%s is the only master left (%s)" % (h.name, ", ".join("%s %s" % x for x in sorted(gone.items()))))


def _drop_made(media_dir, name):
    """The install media a change of its OS image made (`.renewal` says so beside them): they go with it, also when the run
    that made them was ended. Media somebody else made stay."""
    base = os.path.join(media_dir, name, name + ".iso")
    if os.path.isfile(base + ".renewal"):
        thin.drop(base)
        for end in (".bare", ".renewal"):       # (.bare says that those media carry no role: found by the drill)
            with contextlib.suppress(OSError):
                os.remove(base + end)


@contextlib.contextmanager
def _media_in_ram(fleet):
    """An image is made here that nobody asked for, with the machine's SSH host key in it: on a controller with an open
    secret store too it stays in RAM, only what differs from the stock image (thin.py), as on a control node."""
    st = store.Store.for_fleet(fleet.path)
    if thin.wanted() or not (st.exists() and st.is_open()):
        yield
        return
    os.environ["KIWI_MEDIA_DIR"] = os.path.join(st.runtime(), "media")
    try:
        yield
    finally:
        os.environ.pop("KIWI_MEDIA_DIR", None)


def finish_image(args, fleet, h, role, well, ready=lambda: None, whole=True):
    """Go on with a change of its OS image that a process before this one began: to its end (`whole`), or one step (the
    look every minute). (how it ended, why): "" while it is under way, or "done", "back", "over" (the machine was never
    touched)."""
    rec = renewmod.record(fleet_state(fleet), h.name)
    if not renewmod.ours(rec, renewmod.me(fleet)):
        raise renewmod.NotNow("another controller changes the OS image of %s now" % h.name)
    with renewmod.alone(fleet, h.name) as free:
        if not free:
            raise renewmod.NotNow("the OS image of %s is being changed already" % h.name)
        with contextlib.suppress(OSError):
            with _media_in_ram(fleet):
                _drop_made(media_dir_for(args, fleet), h.name)
        renewal = _renewal(fleet, h, _image_store(fleet, h), role, well, ready)
        if whole and rec.get("until") and os.environ.get("KIWI_CONTROL_OWN") != "1":
            renewal.note(until=0)           # (begun by the control node in a window, and a person wants it now)
        if whole:
            try:
                return renewal.through() or "over", renewal.why
            except renewmod.Stuck as e:         # (its own update is what may mend it: its role, a newer image)
                if not renewal.settle_for():
                    raise
                util.warn(str(e))
                return renewal.outcome, renewal.why
        return ((renewal.outcome or "over") if renewal.step() else ""), renewal.why


def renew_image(args, fleet, roles, ms, r, h, role, well, ready):
    controller = not thin.wanted()
    with _media_in_ram(fleet):
        return _renew_image(args, fleet, roles, ms, r, h, role, well, ready, controller)


def _renew_image(args, fleet, roles, ms, r, h, role, well, ready, controller):
    """Update network, a master in RAM: a newer OS image than the one it runs from is made here, goes to its provider, and
    the master starts from it (renew.py). True when it did; False when it runs the newest, or an image that did not
    work there is not tried again unasked. NotNow: nothing was taken down. KiwiError: it is back on the one before."""
    try:
        had = _renewal(fleet, h, None).look()[0]
        stream, newest = str(h.cfg["coreos"]["stream"]), ""
        newest = osimagemod.latest(stream)
        if not newest:                      # (nobody answered here: what the machine heard itself, at most a day ago)
            newest = remote.run(remote.reach(h), "head -n 1 %s 2>/dev/null || true" % osimagemod.NEWER).decode(errors="replace").strip()
        if not osimagemod.newer(newest, had):
            return False
        until = renewmod.held(fleet_state(fleet), h.name, newest)
        if until and os.environ.get("KIWI_CONTROL_OWN") == "1":
            util.say("%s: OS image %s did not work there before: not tried again unasked until %s. Update on its page tries it now"
                     % (h.name, newest, util.at(until, "%Y-%m-%d")))
            return False
        client = _image_store(fleet, h)
        server = vps_server(client, fleet, h.name, None)
        if netcup.untouchable(server):
            raise KiwiError("its server is listed in KIWI_NEVER: nothing is changed there")
        media_dir, cache = media_dir_for(args, fleet), cache_dir_for(args)
    except KiwiError as e:
        raise renewmod.NotNow("its OS image stays as it is: %s" % str(e).splitlines()[-1])
    with renewmod.alone(fleet, h.name) as free:
        if not free:
            raise renewmod.NotNow("its OS image is being changed already")
        base = os.path.join(media_dir, h.name, h.name + ".iso")
        _drop_made(media_dir, h.name)
        kept = thin.find(base)              # install media somebody made: made anew, and they stay
        renewal = _renewal(fleet, h, client, role, well, ready)
        its, r.media_dir = r.media_dir, media_dir
        try:
            if not controller:
                renewmod.tidy(cache, media_dir)
            renewmod.room(cache, media_dir, newest)
            isomod.room_for(media_dir, h.name, isomod.THIN_ROOM if thin.wanted() else isomod.MEDIA_ROOM)
            isomod.LAN_CACHE = lan_cache(fleet, roles, ms, cache)
            version = renewmod.stock_version(isomod.fcos_base_iso(r.tc, stream, cache))
            if not osimagemod.newer(version, had):
                return False
            if not kept:
                util.write_text(base + ".renewal", "made for a change of its OS image\n", 0o600)
            renewal.begin(server["id"], thin.find(r.build(h, cache).iso), _iso_key(h), version, had)
        except (KiwiError, OSError) as e:
            raise renewmod.NotNow("its OS image stays as it is: %s" % (str(e).splitlines() or ["?"])[-1])
        finally:
            r.media_dir = its
            _drop_made(media_dir, h.name)
            if not controller:
                renewmod.tidy(cache, media_dir)
        if renewal.through() == "back":
            if not renewal.started:
                raise KiwiError("%s is on the OS image before (%s): %s could not be started there (%s)."
                                % (h.name, had, version, renewal.why))
            raise KiwiError("%s is back from its reboot, and on the OS image before (%s): %s did not work there (%s)."
                            % (h.name, had, version, renewal.why))
    util.say("%s: back from its reboot, on OS image %s (before: %s), its services and containers well%s"
             % (h.name, version, had, ", except what was not before: %s" % ", ".join(renewal.left) if renewal.left else ""))
    return True


def media_of(iso_path):
    """The id of built install media (iso.media_id, written beside the ISO), or "" for media of an older build."""
    try:
        return util.read_text(iso_path + ".id").strip()
    except OSError:
        return ""


def media_used(fleet, name, mid):
    """These media installed this machine already (vps install keeps that): their guard would not install it again."""
    return bool(mid) and (fleet_state(fleet).get("installed_media") or {}).get(name) == mid


def vps_install(args, fleet, client, server):
    h = fleet.hosts.get(args.target)
    if h is None:
        raise KiwiError("vps install needs a machine of the network; %s is not one" % args.target)
    memory = (server.get("serverLiveInfo") or {}).get("maxServerMemoryInMiB") or 0
    if h.target != "debian" and unlock.wanted(h) and memory and memory < COREOS_LUKS_MIB:
        raise KiwiError("%s has %d MiB of memory, and encrypting a CoreOS root copies the whole root into memory at the first boot: "
                        "it runs out and stops in emergency mode, with nothing to see from here. Give it about 4 GiB, or target: debian"
                        % (h.name, memory))
    if h.target == "coreos-ram":
        return vps_boot_ram(args, fleet, client, server, h)
    disks = client.disks(server["id"])
    want = netcup.device_for(disks[0]) if disks else None
    if want and h.cfg.get("disk") not in (want, "auto"):
        raise KiwiError("%s: disk: says %s, but the server's disk is %s (%s): set disk: %s and build again"
                        % (h.name, h.cfg.get("disk"), want, disks[0].get("storageDriver"), want))
    base = os.path.join(media_dir_for(args, fleet), h.name, h.name)
    media = thin.find(base + ".iso")
    if not media:
        raise util.Worded("no ISO for %s yet: kiwi-server build %s %s" % (h.name, typed_path(fleet.path), h.name),
                          "%s has no ISO yet: Make its install media first" % h.name)
    if not os.path.isfile(base + ".iso.bare"):
        raise util.Worded("%s.iso carries the role's secrets and this would put it on a hosting provider's storage: "
                          "kiwi-server build %s %s, without --self-contained" % (h.name, typed_path(fleet.path), h.name),
                          "%s's ISO carries the role's secrets, and this would put them on the hosting provider's storage: "
                          "Make its install media again, without the role in them" % h.name)
    label = server.get("nickname") or server.get("name")
    if vps_only_say(args, label):
        return
    if not args.yes:
        if not sys.stdin.isatty():
            raise KiwiError("this wipes %s: add --yes to go ahead" % label)
        if input("This wipes the disk of %s. Type its name to go ahead: " % label).strip() != label:
            raise KiwiError("not confirmed, nothing touched")
    # install media do not install a machine twice (their guard, iso.py): the ISO that installed this
    # server would start, find its own mark and switch the server off, and the old system would come
    # up as if it were new. So the same ISO is not sent a second time: it is built again first.
    mid = media_of(base + ".iso")
    if media_used(fleet, h.name, mid):
        raise util.Worded("%s.iso installed %s already, and install media do not install a machine a second time. "
                          "Build it again, then install: kiwi-server build %s %s" % (h.name, h.name, typed_path(fleet.path), h.name),
                          "%s's install media installed it already, and install media do not install a machine a second "
                          "time: Make its install media again, then install" % h.name)
    netcup.install(client, server, media, _iso_key(h), lambda m: util.say("%s: %s" % (h.name, m)))
    if mid:
        change_state(fleet, lambda state: state.setdefault("installed_media", {}).__setitem__(h.name, mid))
    addresses = [a["ip"] for a in server.get("ipv4Addresses") or []]
    known = fleet.resolve_path("secrets/known_hosts")
    if os.path.isfile(known):                          # the reinstall made new host keys, and this is why
        for a in addresses + [h.hostname]:
            subprocess.run(["ssh-keygen", "-q", "-R", a, "-f", known], capture_output=True)
    if luks.uses_one_time_key(h):
        if h.cfg["unlock"].get("ssh"):
            util.say("%s: the disk waits for its LUKS password: kiwi-server unlock %s %s --manual" % (h.name, typed_path(fleet.path), h.name))
        else:
            util.say("%s: at the console, the disk asks for the LUKS password in %s" % (h.name, luks.once_file(h)))
    util.say("%s: next: kiwi-server apply %s %s --ssh %s@%s"
             % (h.name, typed_path(fleet.path), h.name, h.admin["user"], addresses[0] if addresses else "<address>"))


def print_probe(p):
    print("%s (id %s)%s" % (p["name"], p["id"], "  %s" % p["nickname"] if p["nickname"] else ""))
    print("  state:      %s, %s, %s CPUs, %s MiB" % (p["state"], p["architecture"], p["cpus"], p["memory_mib"]))
    print("  addresses:  %s" % (", ".join(p["addresses"]) or "-"))
    print("  boot:       %s%s, ISO attached: %s, rescue: %s"
          % (" ".join(p["bootorder"] or []) or "-", " (UEFI)" if p["uefi"] else "", p["iso"] or "no", "on" if p["rescue"] else "off"))
    for d in p["disks"]:
        print("  disk:       %s, %s MiB, %s  ->  disk: %s" % (d["name"], d["mib"], d["driver"], d["device"] or "(unknown driver)"))


# what each of them means for the server, as --dry-run says it
VPS_MEANS = {"install": "its disk is wiped and the machine's ISO installed", "restart": "it is powered off and on",
             "snapshot": "a server snapshot is taken while it runs", "snapshots": "a server snapshot is removed",
             "revert": "its disk goes back to a server snapshot; what it wrote since is gone",
             "rescue": "it is rebooted, into netcup's rescue system or back into its own"}


def vps_only_say(args, label):
    """With --dry-run: what the action would do to the server, said, and True (the caller returns). Called where the
    action would begin to change something, after all it checks: a dry run refuses what the command refuses."""
    if not getattr(args, "dry_run", False):
        return False
    util.say("%s: vps %s would be done there (%s). Nothing done" % (label, args.action, VPS_MEANS[args.action]))
    return True


def cmd_vps(args):
    fleet, _roles, _ms = load(args, need_roles=False)
    if fleet.errors:
        raise KiwiError(fleet.errors[0])
    client = netcup.Netcup(fleet.resolve_path("secrets/netcup.token"), args.api or netcup.BASE)
    if args.action == "login" and getattr(args, "dry_run", False):
        util.say("vps login would open netcup's login page and keep its token. Nothing done")
    elif args.action == "login":
        def show(url):
            util.tell("sign-in-page")       # the app opens the link on the line after it
            print("Open this page and log in to netcup:\n  %s" % url, flush=True)
        client.login(show)
        util.say("logged in; the token is in %s and lasts while it is used once in 30 days" % client.token_path)
    elif args.action == "list":
        rows = client.servers()
        if args.porcelain:
            print(json.dumps(rows, indent=2))
        for s in [] if args.porcelain else rows:
            print("%-10s %-22s %-30s %s" % (s["id"], s.get("name") or "-", s.get("hostname") or "-", s.get("nickname") or "-"))
    else:
        if not args.target:
            raise KiwiError("which server? kiwi-server vps %s <network> <machine or server>" % args.action)
        server = vps_server(client, fleet, args.target, args.server)
        label = server.get("nickname") or server.get("name")
        if args.action not in ("probe", "snapshots") and netcup.untouchable(server):
            raise KiwiError("%s is listed in KIWI_NEVER: nothing is changed there" % label)
        if args.action == "snapshots":
            vps_snapshots(args, client, server, label)
        elif args.action == "snapshot":
            dry = getattr(args, "dry_run", False)       # (netcup is asked whether it can, as for the real one)
            vps_snapshot(client, server, label, args.name, "kiwi-server %s, by hand" % VERSION, check_only=dry)
            vps_only_say(args, label)
        elif args.action == "revert":
            vps_revert(args, client, server, label)
        elif args.action == "rescue":
            vps_rescue(args, fleet, client, server, label)
        elif args.action == "install":
            vps_install(args, fleet, client, server)
        elif args.action == "restart":          # a power cycle: nothing on the server is touched
            label = server.get("nickname") or server.get("name")
            if vps_only_say(args, label):
                return
            if client.state(server["id"]) != "SHUTOFF":
                util.say("%s: powering off" % label)
                client.power(server["id"], False)
            util.say("%s: powering on" % label)
            client.power(server["id"], True)
        elif args.porcelain:
            print(json.dumps(netcup.probe(client, server), indent=2))
        else:
            print_probe(netcup.probe(client, server))


def snapshot_name(when=None):
    """kiwi-YYYYmmdd-HHMM: sorts by time, and says who made it."""
    return time.strftime("kiwi-%Y%m%d-%H%M", time.gmtime(when or time.time()))


def vps_snapshot(client, server, label, name=None, why="", check_only=False):
    """A snapshot of the server at netcup, while it runs when netcup allows that; otherwise
    nothing is done and the reason is said (an offline one would switch the server off).
    `check_only`: netcup is asked whether it can, and none is taken (a dry run)."""
    sid, name = server["id"], name or snapshot_name()
    problems = client.snapshot_problems(sid, True)
    if problems:
        raise KiwiError("%s: no server snapshot while it runs: %s" % (label, "; ".join(problems)))
    if check_only:
        return name
    util.say("%s: taking the server snapshot %s (it keeps running)" % (label, name))
    t0 = time.time()
    client.snapshot(sid, name, why, online=True)
    util.say("%s: server snapshot %s taken in %d s" % (label, name, time.time() - t0))
    return name


def vps_snapshots(args, client, server, label):
    sid = server["id"]
    if args.delete:
        if netcup.untouchable(server):
            raise KiwiError("%s is listed in KIWI_NEVER: nothing is changed there" % label)
        if vps_only_say(args, label):
            return
        client.delete_snapshot(sid, args.delete)
        util.say("%s: server snapshot %s removed" % (label, args.delete))
        return
    rows = client.snapshots(sid)
    if args.porcelain:
        print(json.dumps(rows, indent=2))
        return
    if not rows:
        print("%s has no server snapshots at netcup" % label)
    for r in rows:
        print("%-22s %-20s %-7s %s" % (r.get("name"), timeline.said_at(r.get("creationTime")),
                                       "online" if r.get("online") else "offline", r.get("description") or ""))


def vps_rescue(args, fleet, client, server, label):
    """`vps rescue FLEET HOST on|off`: netcup's rescue system instead of the machine's own at its
    next start, for a machine that no longer starts. Its root password goes into the fleet's
    secrets (secrets/rescue/<server>.password), not onto the screen."""
    what = (args.name or "").lower()
    if what not in ("on", "off"):
        raise KiwiError("kiwi-server vps rescue <network> <machine> --name on|off")
    if vps_only_say(args, label):
        return
    sid = server["id"]
    address = next((a["ip"] for a in server.get("ipv4Addresses") or []), "<its address>")
    # under the machine's name where it is one of the network's (its page shows it from there), else the server's
    path = fleet.resolve_path("secrets/rescue/%s.password" % re.sub(r"[^A-Za-z0-9_.-]", "-", str(
        args.target if args.target in fleet.hosts else label)))
    if what == "on":
        if not args.yes:
            raise KiwiError("this reboots %s into netcup's rescue system: its services are away until it is off again. Add --yes" % label)
        # netcup starts the rescue system only for a server that is off (it says so with a 400)
        util.say("%s: powering it off, then on into the rescue system" % label)
        if client.state(sid) != "SHUTOFF":
            client.power(sid, False)
        client.rescue_on(sid)
        client.power(sid, True)
        password = (client.rescue(sid) or {}).get("password") or ""
        if password:
            os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
            util.write_text(path, password + "\n", 0o600)
        if util.from_an_app():
            util.say("%s: in the rescue system in a minute or two: root@%s, its root password %s. The disk is untouched. "
                     "Afterwards: Leave, on its Server snapshots" % (label, address, "under Show there" if password else "in netcup's panel"))
        else:
            util.say("%s: in the rescue system in a minute or two: ssh root@%s (a host key of its own: ssh asks once); "
                     "its root password is in %s. The disk is untouched; an encrypted one unlocks with "
                     "cryptsetup open and its LUKS password in secrets/luks/. Afterwards: kiwi-server vps rescue %s %s --name off"
                     % (label, address, typed_path(path) if password else "netcup's panel", typed_path(fleet.path), args.target))
        return
    util.say("%s: powering it off, then on into its own system" % label)
    if client.state(sid) != "SHUTOFF":
        client.power(sid, False)
    client.rescue_off(sid)
    client.power(sid, True)
    if os.path.isfile(path):
        os.remove(path)
    util.say("%s: its own system starts; an encrypted disk unlocks by its Tang servers as after any reboot" % label)


def vps_revert(args, client, server, label):
    """The server's disk back to a snapshot: what it wrote since is gone."""
    name = args.name
    if not name:
        raise KiwiError("which server snapshot? kiwi-server vps revert <network> <machine> --name NAME (kiwi-server vps snapshots)")
    if name not in [r.get("name") for r in client.snapshots(server["id"])]:
        raise util.Worded("%s has no server snapshot %s (kiwi-server vps snapshots)" % (label, name),
                          "%s has no server snapshot %s (its Server snapshots lists them)" % (label, name))
    if vps_only_say(args, label):
        return
    if not args.yes:
        if not sys.stdin.isatty():
            raise KiwiError("this puts %s's disk back to %s, and what it wrote since is gone: add --yes" % (label, name))
        if input("%s's disk goes back to %s; what it wrote since is gone. Type its name to go ahead: " % (label, name)).strip() != label:
            raise KiwiError("not confirmed, nothing touched")
    util.say("%s: back to %s" % (label, name))
    client.revert(server["id"], name)
    util.say("%s: its disk is as it was at %s; it starts as it was then" % (label, name))


def cmd_recover(args):
    """One look at the machines that are gone, and what the policy allows done about it
    (watchdog.py). The control node runs this after every look at the machines."""
    import contextlib
    import io
    from . import watchdog
    fleet, roles, ms = load(args)
    state = fleet_state(fleet)
    looked = json.loads(json.dumps(state))
    applied = state.get("applied") or {}
    kinds = {h.name: ("master" if h.role in roles and roles[h.role].node_type == "master" and not h.standby_of else "node")
             for h in fleet.hosts.values() if h.name in applied}
    if args.status:
        with open(args.status) as fh:
            seen = json.load(fh)
    else:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            main(["status", args.fleet, "--porcelain"])
        seen = json.loads(buf.getvalue() or "{}")
    # asleep by its window: not gone (nothing restarts it, nothing switches away from it)
    said = {h["host"]: bool(h.get("ok")) or h.get("state") == "asleep" for h in seen.get("hosts") or []}
    waits = {h["host"]: bool(h.get("locked")) for h in seen.get("hosts") or []}      # there, its disk locked: not gone
    tunneled = {h["host"]: h["through"] for h in seen.get("hosts") or [] if h.get("through")}

    def open_it(name):
        h = fleet.hosts[name]
        if name in tunneled:
            # seen only through a master's tunnel: its boot system's key and its tunnel key lie on its unencrypted boot
            # partition, so whoever has its disk can be there. A person unlocks it, never the watchdog (backlog 209 review)
            raise KiwiError("it waits at %s, through a master: Unlock disk opens it" % tunneled[name])
        if args.dry_run:
            return
        if unlock._forwarded_rings(h):      # its Tang server comes to it through a tunnel this node opens (openers): its key decides
            try:
                unlock.open_disk(h, unlock.ring_servers(fleet, lambda x: rolesmod.resolve_settings(roles[x.role], x, ms)), tunnels=False)
                return
            except KiwiError as e:
                if isinstance(e, unlock.NotKnown) or not unlock.password_over_ssh(h) or fallback_refused(h, state, time.time()):
                    raise KiwiError("forwarding its Tang server did not unlock it (%s)" % str(e).splitlines()[-1][:160])
            unlock.type_key(h, tunnels=False)
            return
        why = fallback_refused(h, state, time.time())
        if why:
            raise (watchdog.Later if why.endswith(FIRST_MINUTE) else KiwiError)(why)
        # (one with Tang servers: only to the addresses on this node's LAN that fallback_refused found, never another of its)
        unlock.type_key(h, tunnels=False, ways=unlock.lan_ways(h, agentmod.control_host(h.fleet)) if (h.cfg.get("unlock") or {}).get("rings") else None)

    def where(name):
        h = fleet.hosts[name]
        if not os.path.isfile(fleet.resolve_path("secrets/netcup.token")):
            return None             # nobody signed in to the provider from here
        return (h.cfg.get("vps") or {}).get("server") or remote.public_address(h)

    def restart(name):
        if args.dry_run:
            return
        rc = main(["vps", "restart", args.fleet, name] + (["--api", args.api] if args.api else []))
        if rc:
            raise KiwiError("the hosting provider did not do it")
    from . import ddns
    master = next((h for h in fleet.hosts.values() if kinds.get(h.name) == "master"), None)
    wg_host = (master.role_settings_raw.get("vpn-server") or {}).get("wg_host") if master else ""

    def point(address):
        if args.dry_run:
            return ""
        return ddns.point(fleet, wg_host, address)
    can_point = bool(master and fleet.standbys(master.name) and ddns.is_name(wg_host) and ddns.template(fleet))
    last = {}
    if args.reports and os.path.isdir(args.reports):       # when each machine's agent last reported (the control node's)
        for f in os.listdir(args.reports):
            if f.endswith(".txt"):
                last[f[:-4]] = os.path.getmtime(os.path.join(args.reports, f))

    def sees(standby, machine):
        """Whether `standby` reaches `machine` itself: at its address at home or on the VPN, by ping
        or at its SSH port."""
        h = fleet.hosts[machine]
        # its address at home, and its name (the standby's hosts file has the network's names)
        addrs = [a for a in (str((h.cfg.get("network") or {}).get("address") or "").split("/")[0], h.hostname) if a]
        if not addrs:
            raise KiwiError("%s has no address to try" % machine)
        script = ("for a in %s; do ping -c 2 -W 2 \"$a\" >/dev/null 2>&1 && { echo kiwi-sees; exit 0; }; "
                  "timeout 3 bash -c 'exec 3<>\"/dev/tcp/$1/%d\"' _ \"$a\" 2>/dev/null && { echo kiwi-sees; exit 0; }; done; echo kiwi-not"
                  % (" ".join(shlex.quote(a) for a in addrs), int((h.cfg.get("admin") or {}).get("ssh_port")
                                                                     or (fleet.defaults.get("admin") or {}).get("ssh_port") or 22)))
        out = remote.run(remote.reach(fleet.hosts[standby], None), script).decode(errors="replace")
        return "kiwi-sees" in out
    words = {}                  # the machines' last reports: why each went down (machineagent.py)
    if args.reports and os.path.isdir(args.reports):
        for f in os.listdir(args.reports):
            if f.endswith(".last"):
                try:
                    words[f[:-5]] = json.loads(util.read_text(os.path.join(args.reports, f)))
                except (OSError, ValueError):
                    pass
    def reached(name):
        """Whether the machine that keeps a copy of its part ready still reaches it: then only the way
        from here is cut, and nothing is done to it."""
        notes = []
        for a, _p, sb in partstandby.links(fleet):
            if a == name and said.get(sb):
                if sees(sb, name):
                    return True, "%s, its warm standby, reaches it" % sb
                notes.append("%s, its warm standby, does not reach it" % sb)
        return (False, "; ".join(notes)) if notes else None
    def provider(name):
        """What the machine's provider says of it (RUNNING, SHUTOFF), or None."""
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            if main(["vps", "probe", args.fleet, name, "--porcelain"] + (["--api", args.api] if args.api else [])):
                return None
        try:
            return json.loads(buf.getvalue() or "{}").get("state")
        except ValueError:
            return None
    events = watchdog.step(fleet, kinds, said, state, time.time(), restart, where, waits, open_it,
                           point if can_point else None, last=last, words=words,
                           site={n: site_of(fleet.hosts[n]) for n in kinds}, reached=reached,
                           provider=provider if not args.dry_run else None)
    if not args.dry_run:
        steps = statemod.diff(looked, state)     # only what this look changed: a change meanwhile stays
        try:
            if steps:
                change_state(fleet, lambda now: statemod.apply(now, steps))
        except OSError:
            pass
    if args.porcelain:
        print(json.dumps({"events": events}))
        return
    for e in events:
        (util.warn if e["kind"] in ("tell", "held", "locked") else util.say)(e["text"])
    if not events:
        util.say("every machine that is set up is reachable")


ACKS = "acks.json"      # beside the look's state: {key: {by, at}} (health.update)
OPENED = "opened.json"  # there too: {machine: who opened its disk at its last start} (Control.opened)


def cmd_notify(args):
    """After a look at the machines: every service asked for a page, what is wrong kept with
    its time (health.py), and a message sent about what has been wrong for a while or is fine
    again (notify.py). The control node runs this after every look. --test sends one message."""
    import contextlib
    import io
    from . import health, notify
    fleet, _roles, _ms = load(args)
    roles, ms = _roles, _ms
    cfg = notify_config(fleet)
    network = str(fleet.defaults.get("domain") or "")
    if args.test:
        ways = notify.channels(cfg)
        if not ways:
            raise KiwiError("nowhere to send notifications yet: Notifications in Network settings (mail, ntfy or a webhook; defaults.notify)")
        failed = 0
        for name, ok, why in notify.send(cfg, "Kiwi %s: a test" % network, "This is a test notification from your network. "
                                         "Notifications like it come when something is wrong, and when it is fine again.", "info", network):
            (util.say if ok else util.warn)("%s: %s" % (name, "sent" if ok else "not sent: " + why))
            failed += not ok
        if failed:
            raise KiwiError("%d of %d did not go out" % (failed, len(ways)))
        return

    def asked(*argv):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            main(list(argv))
        return json.loads(buf.getvalue() or "{}")
    if args.status:
        with open(args.status) as fh:
            seen = json.load(fh)
    else:
        seen = asked("status", args.fleet, "--porcelain")
    rows = {h["name"]: h for h in asked("list", args.fleet, "--porcelain").get("hosts") or []}
    said = {h["host"]: h for h in seen.get("hosts") or []}
    # how much each machine's parts are needed (policy.py): one the network needs is told after two minutes,
    # one whose parts can all wait is not told at all (its page says it)
    def need_of(n):
        needs = {pr.get("need") for pr in (rows.get(n) or {}).get("parts_table") or []}
        return "must" if "must" in needs else "wait" if needs == {"wait"} else "normal"
    machines = [{"name": n, "ok": bool((said.get(n) or {}).get("ok")), "problems": (said.get(n) or {}).get("problems") or [],
                 "need": need_of(n)}
                for n, h in rows.items() if h.get("phase") == "applied" and n in said]
    up = {m["name"] for m in machines if m["ok"]}
    sites = [(s, n, s in (h.get("admin_sites") or [])) for n, h in rows.items() if n in up for s in h.get("sites") or []]
    # a public name is asked the way a stranger reaches it: at the master's public address, where
    # a node's public names come in too. The network's own DNS would lead straight to the node
    ending = "." + network
    master = next((h for h in fleet.hosts.values() if h.role == "master"), None)
    door = str(((master.cfg.get("master") or {}).get("vpn-server") or {}).get("wg_host") or "") if master else ""
    outside = {s for s, _n, _a in sites if not s.endswith(ending)}
    took = {}
    answers = health.probe([s for s, _n, _a in sites], took=took, **({"at": {s: door for s in outside}} if door and outside else {}))
    services = [{"site": s, "host": n, "admin": a, "ok": answers[s][0], "public": s in outside, "ms": took.get(s)} for s, n, a in sites]
    if services and not any(x["ok"] for x in services):
        # not one answers: this computer is not on the network (its names do not open from here),
        # so nothing is known about the services, and nothing is said about them
        services = None
    happened = []
    if args.events and os.path.isfile(args.events):
        with open(args.events) as fh:
            happened = json.load(fh)
    path = args.state or fleet.resolve_path(".kiwi-health.json")
    try:
        state = json.loads(util.read_text(path))
    except (OSError, ValueError):
        state = {}
    u = fleet.defaults.get("updates") or {}
    state["window"] = "%s %s" % (", ".join(str(d) for d in u.get("days") or []), u.get("time") or "") if u.get("enabled") else ""
    # what the start pages show while the fleet is locked: the hidden services anyone may open
    # (a named person's stays a secret), and where people get an account
    try:
        state["onion"] = {site: a for _h, _s, a, c, site in _hidden(fleet, roles, ms) if not c}
    except KiwiError:
        pass
    state["join"] = ""          # (the public accounts' sign-up page where there is one: this page's readers may be outside the VPN)
    for h in fleet.hosts.values():
        try:
            if h.role in roles and not h.validate(roles):
                rolesmod.resolve_settings(roles[h.role], h, ms)
                for kind in ("accounts", "accounts-public"):
                    acc = h.module_settings.get(kind) if kind in (h.modules or []) else None
                    if acc is not None and acc.get("signup", True) and (kind != "accounts" or not state["join"]):
                        state["join"] = "https://%s/join" % (acc.get("accounts_hostname") or "id." + h.hostname)
        except KiwiError:
            continue
    after = cfg.get("after")
    # who said "I have it" to an emergency (the page, the app, the link in the message): a file of its own
    # beside the state, so this look, which writes the state, never writes over one
    try:
        acks = json.loads(util.read_text(os.path.join(os.path.dirname(path), ACKS)))
    except (OSError, ValueError):
        acks = {}
    try:            # who opened each machine's disk at its last start: the control node's, beside it too (Control.opened)
        opened = json.loads(util.read_text(os.path.join(os.path.dirname(path), OPENED)))
    except (OSError, ValueError):
        opened = {}
    events = health.update(state, machines, services, happened, time.time(), after=60 * (10 if after is None else int(after)),
                           acks=acks if isinstance(acks, dict) else {}, opened=opened if isinstance(opened, dict) else {})
    # the restarts nobody planned, waiting or back, as one event (the control node's --restarts: those that came back)
    restarted = []
    if getattr(args, "restarts", None) and os.path.isfile(args.restarts):
        with contextlib.suppress(OSError, ValueError):
            restarted = [r for r in json.loads(util.read_text(args.restarts)) if isinstance(r, dict)]
    reports = os.environ.get("KIWI_AGENT_REPORTS") or ""
    last = {}
    for n in rows:
        with contextlib.suppress(OSError):
            last[n] = os.path.getmtime(os.path.join(reports, n + ".txt")) if reports else 0
    events = health.restarts(state, events, restarted, {n: t for n, t in last.items() if t})
    sent = []
    if events and not args.no_send:
        title, text, level = health.message(events, network, agentmod.url(fleet, ms) or "")
        go = next((e["go"] for e in events if e.get("go")), "")
        sent = notify.send(cfg, title, text, level, network, click=(agentmod.url(fleet, ms) or "").rstrip("/") + go if go else "")
    if cfg.get("heartbeat") and machines and not args.no_send:
        notify.heartbeat(cfg["heartbeat"])
    util.write_text(path, json.dumps(state, indent=1, sort_keys=True) + "\n", 0o644)
    if args.porcelain:
        print(json.dumps({"events": events, "sent": [{"channel": c, "ok": ok, "why": why} for c, ok, why in sent],
                          "services": None if services is None else len(services),
                          "down": [x["site"] for x in services or [] if not x["ok"]]}))
        return
    if services is None:
        util.warn("no service answers from here: this controller is not on the VPN, so the services were not judged")
    for x in services or []:
        if not x["ok"]:
            util.warn("%s is unreachable (%s): %s" % (health.label(x["site"]), x["site"], answers[x["site"]][1]))
    for e in events:
        (util.say if e["kind"] == "fine" else util.warn)(e["text"])
    for c, ok, why in sent:
        (util.say if ok else util.warn)("%s: %s" % (c, "told" if ok else "not told: " + why))
    if not events:
        util.say("nothing new to tell (%d machines, %s services asked)" % (len(machines), "no" if services is None else len(services)))


def cmd_mtu(args):
    """How big a packet really gets through one tunnel, and what to set."""
    fleet, roles, ms = load(args)
    # --write on a computer whose network has a control node: measured and written there (its "mtu-write" job), so the
    # change is the node's and not a copy's (the control node's data as the truth, step 2). --master and --ssh are
    # this computer's choices: then here, as before
    if getattr(args, "write", False) and not args.master and not args.ssh and \
            forward_to_control(fleet, "mtu-write", [args.target], ""):
        return 0
    _domain, master_ip, _mesh, master_mtu = fleet_facts(fleet, roles, ms)
    masters = [h for h in fleet.hosts.values() if h.role in roles and roles[h.role].node_type == "master" and not h.standby_of]
    if args.master:
        masters = [h for h in masters if h.name == args.master]
    if not masters:
        raise KiwiError("no master in the network" if not args.master else "%s is not a master of the network" % args.master)
    master = masters[0]
    host = fleet.hosts.get(args.target)
    if host is not None:
        if host.role not in roles or roles[host.role].node_type != "node":
            raise KiwiError("%s is not a node: this measures the tunnel of a node or a device" % host.name)
        rolesmod.resolve_settings(roles[host.role], host, ms)
        tgt, addr, cap = remote.reach(host, args.ssh), master_ip, int(host.role_settings.get("wg_mtu") or 1376)
        container = "%s-vpn-client" % modmod.PREFIX["node"]
    else:
        addr = args.target
        conf = fleet.resolve_path("secrets/devices/%s.conf" % args.target)
        if os.path.isfile(conf):
            m = re.search(r"^\s*Address\s*=\s*([0-9.]+)", util.read_text(conf), re.M)
            if not m:
                raise KiwiError("%s has no Address line" % conf)
            addr = m.group(1)
        elif not re.fullmatch(r"[0-9.]+", args.target):
            raise KiwiError("%s is neither a machine of the network, a device in secrets/devices/, nor a VPN address" % args.target)
        tgt, cap = remote.reach(master, args.ssh), int(master_mtu or 1376)
        container = "%s-vpn-server" % modmod.PREFIX["master"]
    util.say("%s: measuring through the tunnel to %s (MTU %d)" % (args.target, addr, cap))
    largest, tried = mtu.search(lambda size: mtu.send(tgt, container, addr, size), cap, util.say)
    # a node: the path outside the tunnel too, to the master's public address. Inside, nothing larger than
    # the tunnel's MTU can be tried; outside says whether a larger one would fit
    outside = could = None
    if host is not None and largest is not None and largest + mtu.STEP > cap:
        rolesmod.resolve_settings(roles[master.role], master, ms)
        wg_host = str((master.module_settings.get("vpn-server") or {}).get("wg_host") or "")
        if wg_host:
            outside = mtu.path(tgt, wg_host, ipv6=":" in wg_host)
            could = mtu.best(outside, ipv6=":" in wg_host) if outside else None
    if args.porcelain:
        print(json.dumps({"target": args.target, "largest": largest, "wg_mtu": cap, "tried": tried, "path": outside,
                          "could": could}, indent=2))
        return
    if largest is None:
        raise KiwiError("%s: even 1280 bytes do not get through whole: this path needs a check by hand" % args.target)
    if largest + mtu.STEP > cap:
        util.say("%s: %d fits, the tunnel's MTU is right for this path" % (args.target, cap))
        if outside:
            util.say("%s: outside the tunnel its path to the master takes %d bytes, so the tunnel could be %d%s"
                     % (args.target, outside, could, "" if could > cap else ": what it is" if could == cap else
                        ": less than set, though the tunnel's own packets got through (the master's side may differ)"))
            if could > cap:
                util.say("  a larger MTU on the master reaches every node: measure each of them first; the gain is "
                         "%d bytes a packet (%.1f %%)" % (could - cap, 100.0 * (could - cap) / cap))
        return
    if host is None:
        util.say("%s: use %d: set MTU = %d in this device's WireGuard config; nothing else has to change" % (args.target, largest, largest))
        return
    util.say("%s: use %d: this node's path is permanent, so wg_mtu has to be %d on it and on the master" % (args.target, largest, largest))
    text = util.read_text(fleet.path)
    new = mtu.set_wg_mtu(mtu.set_wg_mtu(text, host.name, host.role, largest) or "", master.name, master.role, largest)
    if not args.write or not new:
        util.say("  in %s, under %s's %s: and %s's %s:, wg_mtu: %d%s"
                 % (os.path.basename(fleet.path), host.name, host.role, master.name, master.role, largest,
                    "" if args.write else util.do(" (Write it on this page)", " (or run this again with --write)")))
        if args.write:
            raise KiwiError("%s is not laid out so that one line can change: set it by hand" % fleet.path)
        return
    util.write_text(fleet.path, new, 0o600)
    util.say("  wrote wg_mtu: %d for %s and %s; next: %s"
             % (largest, host.name, master.name, util.do("Apply both", "kiwi-server apply %s %s %s"
                                                       % (typed_path(fleet.path), master.name, host.name))))


def admin_password_into_store(path, st):
    """The admin user's password out of the fleet file: its hash stays there (what the machines
    need), the readable password goes into the secret store (what a person needs at a screen;
    `kiwi-server logins` shows it). Only with the store open: a password written to the disk in
    the clear is what this ends."""
    import secrets as pysecrets
    import yaml
    if not st.is_open():
        raise util.Worded("the secret store is %s: kiwi-server secrets %s %s first" % (
            "closed" if st.exists() else "not set up", "open" if st.exists() else "init", path),
            util.STORE_CLOSED if st.exists() else util.NO_STORE)
    text = util.read_text(path)
    data = yaml.safe_load(text) or {}
    found = []                  # (where: "" for the defaults, else the host's name, password)
    if str(((data.get("defaults") or {}).get("admin") or {}).get("password") or ""):
        found.append(("", str(data["defaults"]["admin"]["password"])))
    for name, h in (data.get("hosts") or {}).items():
        if isinstance(h, dict) and str((h.get("admin") or {}).get("password") or ""):
            found.append((name, str(h["admin"]["password"])))
    if not found:
        util.say("no admin password is written in %s: nothing to move" % os.path.basename(path))
        return
    lines = text.split("\n")
    for where, pw in found:
        # the line itself: "password: …" right under an "admin:" of the defaults or of that host
        hit = None
        for i, line in enumerate(lines):
            m = re.match(r"^(\s+)password:\s*(.*?)\s*$", line)
            if not m or yaml.safe_load(m.group(2) or "''") != pw and str(yaml.safe_load(m.group(2) or "''")) != pw:
                continue
            up = next((lines[j] for j in range(i - 1, -1, -1) if lines[j].strip() and
                       len(lines[j]) - len(lines[j].lstrip()) < len(m.group(1))), "")
            if up.strip() == "admin:":
                hit = (i, m.group(1))
                break
        if hit is None:
            raise KiwiError("the admin password of %s is not written on a line of its own under admin:: move it by hand"
                            % (where or "the defaults"))
        salt = pysecrets.token_hex(8)
        lines[hit[0]] = "%spassword_hash: '%s'" % (hit[1], util.sha512_crypt(pw, salt))
        dest = os.path.join(os.path.dirname(os.path.abspath(path)), "secrets",
                            "admin.%s.password" % where if where else "admin.password")
        util.write_text(dest, pw + "\n", 0o600)
        util.say("%s: the password is in the secret store (%s), the fleet file keeps its hash" % (
            where or "every machine", os.path.join("secrets", os.path.basename(dest))))
    util.write_text(path, "\n".join(lines), 0o600)
    util.say("next: kiwi-server apply %s --changed (the same password, a new hash on the machines); "
             "kiwi-server logins shows it" % os.path.basename(path))


NOTIFY_SECRETS = (("mail", "password"), ("ntfy", "token"))


def notify_config(fleet):
    """The defaults' notify settings, a password or token kept in the secret store (`secrets keep`,
    pins notify/mail/password, notify/ntfy/token) filled in where the fleet file leaves it out."""
    cfg = json.loads(json.dumps(fleet.defaults.get("notify") or {}))
    pins = fleet.pins()
    for channel, key in NOTIFY_SECRETS:
        kept = pins.get("notify/%s/%s" % (channel, key))
        if kept and isinstance(cfg.get(channel), dict) and not cfg[channel].get(key):
            cfg[channel][key] = kept
    return cfg


def literal_notify_secrets(fleet):
    """[(channel, key, value)] written in the fleet file's notify settings."""
    n = fleet.defaults.get("notify") or {}
    return [(c, k, str(n[c][k])) for c, k in NOTIFY_SECRETS if isinstance(n.get(c), dict) and n[c].get(k) not in (None, "")]


def literal_module_secrets(fleet, ms):
    """[(host, module, key, value, written_in)] for every password written in the fleet file for a
    module: written_in is the host's name, or None for the defaults (every machine of that role)."""
    out = []
    for h in fleet.hosts.values():
        if h.standby_of:        # its master's settings, under the same host name: the master's pins are its own
            continue
        for where, block in ((h.name, (h.overrides or {}).get(h.role)), (None, (fleet.defaults or {}).get(h.role))):
            for m, given in (block or {}).items():
                mod = ms.get(m) if isinstance(given, dict) else None
                if not mod:
                    continue
                for st in mod.settings:
                    if st.type == "secret" and given.get(st.key) not in (None, ""):
                        out.append((h, m, st.key, str(given[st.key]), where))
    return out


def secrets_keep(path, st, here=False):
    """Every module password written in the fleet file, into the secret store (its pins,
    hostname/module/key, which the renderer reads before it generates one) and out of the file:
    the same value on every machine, and no password left in the file. Only with the store open.
    With a control node it is done there (POST /api/secrets/keep), the copy here follows; `here`: on the node itself.
    Returns what moved: ["MACHINE: module.key" | "every machine: notify.channel.key"]."""
    from . import form as formmod
    fleet_dir = os.path.dirname(os.path.abspath(path))
    if not here and to_control_node(fleet_dir):
        from . import controlsync

        def said(moved):
            for m in moved:
                util.say("%s is in the secret store on the control node now, out of its fleet data" % m, "kept-in-store")
            if not moved:
                util.say("no module password is written for a machine there: nothing to move")
        return controlsync.on_node(fleet_dir, os.path.basename(path), lambda: controlsync.secrets_keep_api(fleet_dir), said)
    if not st.is_open():
        raise util.Worded("the secret store is %s: kiwi-server secrets %s %s first" % (
            "closed" if st.exists() else "not set up", "open" if st.exists() else "init", path),
            util.STORE_CLOSED if st.exists() else util.NO_STORE)
    fleet = config.Fleet.load(path)
    found = literal_module_secrets(fleet, modset(fleet))
    mine = [x for x in found if x[4] is not None]
    shared = sorted({"%s.%s" % (m, k) for _h, m, k, _v, w in found if w is None})
    if shared:
        util.warn("written in Network settings (defaults): %s. Not moved: give each machine its own, or leave "
                  "it out to have one generated (that changes the password)" % ", ".join(shared))
    notes = literal_notify_secrets(fleet)
    if not mine and not notes:
        util.say("no module password is written for a machine in %s: nothing to move" % os.path.basename(path))
        return []
    pins = {}
    text = util.read_text(os.path.realpath(path))
    doc = formmod.Doc.parse(text)
    for h, m, key, value, _w in mine:
        pins["%s/%s/%s" % (h.hostname, m, key)] = value
        doc.set(h.name, (h.role, m, key), None)
    for channel, key, value in notes:       # the messages' mail password, ntfy's token
        pins["notify/%s/%s" % (channel, key)] = value
        doc.set(None, ("notify", channel, key), None)
    fleet.change_pins(lambda now: now.update(pins))
    st.sync()                   # in secrets.age before the file loses them
    util.write_text(os.path.realpath(path), doc.dump(), 0o600)
    for h, m, key, _v, _w in mine:
        util.say("%s: %s.%s is in the secret store now (secrets/pins.json), out of the fleet file" % (h.name, m, key),
                 "kept-in-store")
    for channel, key, _v in notes:
        util.say("every machine: notify.%s.%s is in the secret store now (secrets/pins.json), out of the fleet file"
                 % (channel, key), "kept-in-store")
    util.say("the same passwords as before: kiwi-server secrets show %s MACHINE SETTING prints one; an apply changes "
             "nothing on the machines" % os.path.basename(path))
    return ["%s: %s.%s" % (h.name, m, key) for h, m, key, _v, _w in mine] + \
        ["every machine: notify.%s.%s" % (channel, key) for channel, key, _v in notes]


def secrets_forget(path, st, host, setting):
    """A password kept in the secret store (`secrets keep`, the page's or the app's field) taken out
    again: the machine gets a generated one with its next apply, or the one written in the fleet
    file. HOST "defaults" with notify.mail.password or notify.ntfy.token. With a control node it is forgotten there
    (POST /api/settings, the setting cleared as its page clears it), and the copy here follows (engine step 4)."""
    fleet = config.Fleet.load(path)
    parts = str(setting or "").split(".")
    if host == "defaults":
        if len(parts) != 3 or parts[0] != "notify" or tuple(parts[1:]) not in NOTIFY_SECRETS:
            raise KiwiError("Network settings (defaults): notify.mail.password or notify.ntfy.token")
        key, field = "notify/%s/%s" % (parts[1], parts[2]), setting
    else:
        h = fleet.hosts.get(host or "")
        if h is None:
            raise KiwiError("no such machine: %s" % host)
        if len(parts) != 2:
            raise KiwiError("a module's setting, like vpn-server.wg_password")
        key, field = "%s/%s/%s" % (h.hostname, parts[0], parts[1]), "%s.%s" % (h.role, setting)
    if to_control_node(fleet.dir):
        from . import controlsync
        body = {"host": "" if host == "defaults" else host, "values": {}, "clear": [field]}

        def said(got):
            if got["saved"]:
                util.say("%s %s: out of the secret store on the control node; with the next apply the machine gets the one "
                         "written for it, or a generated one" % (host, setting))
        got = controlsync.on_node(fleet.dir, os.path.basename(fleet.path), lambda: controlsync.settings_api(fleet.dir, [body]), said)
        if got["error"]:
            raise KiwiError(got["error"])
        if not got["saved"]:
            raise KiwiError("%s %s is not kept in the secret store" % (host, setting))
        return
    if not st.is_open():
        raise util.Worded("the secret store is %s: kiwi-server secrets %s %s first" % (
            "closed" if st.exists() else "not set up", "open" if st.exists() else "init", path),
            util.STORE_CLOSED if st.exists() else util.NO_STORE)
    if key not in fleet.pins():
        raise KiwiError("%s %s is not kept in the secret store" % (host, setting))
    fleet.change_pins(lambda pins: pins.pop(key, None))
    util.say("%s %s: out of the secret store; with the next apply the machine gets the one written in the fleet "
             "file, or a generated one" % (host, setting))


def typed_back(secret):
    """The end of a recovery key just shown, asked until it is right: nobody finds out on the day it is needed that it was
    never kept (backlog 224)."""
    while input("Its last 8 characters: ").strip().upper() != secret[-8:].upper():
        print("Those are not its last 8 characters. Compare what you wrote down.")


def keeper(out):
    """How a new recovery key is kept before it is used: written to a new file of the person's (never
    printed then), or shown here and its last 8 characters typed back. keep(secret) -> kept."""
    if out and os.path.exists(out):
        raise KiwiError("%s is there already: give a new file" % out)
    if not out and not sys.stdin.isatty():
        raise KiwiError("without a terminal the new key goes to a file: --out FILE")

    def keep(secret):
        if out:
            fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(secret + "\n")
                f.flush()
                os.fsync(f.fileno())
            util.say("the new recovery key is in %s (only you can read it): copy it somewhere safe, away "
                     "from this controller" % out)
            return True
        print("\nYour new recovery key. Write it down or put it in a password manager now:\n\n  %s\n" % secret)
        typed = input("Type its last 8 characters to show it is kept (anything else: nothing changes): ")
        print("\033[2J\033[H", end="")         # off the screen again
        return typed.strip().upper() == secret[-8:].upper()
    return keep


def this_way(st, fleet_dir, key=None):
    """The way into the store this computer's key is (its name in secrets.recipients), or None: the
    name the control node knows it by, else the way whose public key its key has (`key`, or its
    keyring's). Never the recovery key's or the network password's."""
    from . import controlsync
    names = [n for n, _k in st.ways()]
    r = controlsync.remote_of(fleet_dir)
    if r and r.get("name") in names:
        return r["name"]
    if not key:
        key = store.keyring_get(st.store_id())
        if store.is_wrapped(key):           # its password once per unlock: the open store keeps it unwrapped
            try:
                key = util.read_text(store._cached_key(st.store_id())).strip()
            except OSError:
                return None
    if not key:
        return None
    try:
        mine = store.public_of(key)
    except KiwiError:
        return None
    return next((n for n, k in st.ways() if k == mine and n not in store.OWN_WAYS), None)


def keys_plan(path, st, key=None, ask_node=False):
    """What a move to combined keys would do (`secrets move-pq … --porcelain`, the app reads it).
    `ask_node`: a computer joined to a control node asks it which files from before a move it keeps."""
    from . import controlsync
    fleet_dir = os.path.dirname(os.path.abspath(path))
    names = [n for n, _k in st.ways()]
    joined = bool(controlsync.remote_of(fleet_dir))
    this = this_way(st, fleet_dir, key)
    plan = {"keys": "combined" if st.pq() else "classic", "can": True, "why": "",
            "through": "control node" if joined else "here", "this": this,
            "join_again": [n for n in names if n not in store.OWN_WAYS + (this,)],
            "control_password": "control" in names or joined,
            "key_password": store.is_wrapped(store.keyring_get(st.store_id())),
            "sync": None if joined else "folder" if controlsync.folder_of(fleet_dir) else
            "control node" if "control" in names and os.path.isfile(os.path.join(fleet_dir, controlsync.STAMP)) else None,
            "pending": bool(joined and controlsync.move_pending(fleet_dir)), "old": st.old_files(), "old_there": None}
    if plan["pending"]:
        plan.update(can=False, why="a rekey asked of the control node waits for its answer")
    elif st.pq():
        plan.update(can=False, why="this secret store's keys are hybrid already")
    elif not store.pq_possible():
        plan.update(can=False, why=store.too_old_to_move())
    if ask_node and joined and not plan["pending"]:
        try:
            plan["old_there"] = controlsync.store_api(fleet_dir).get("old") or []
        except KiwiError:
            pass                                    # not known now: the app offers nothing for it
    return plan


def control_password_right(st, fleet_dir, password):
    """Whether a password makes the control node's key this store lists (with the salt it was made with)."""
    try:
        salt = util.read_text(os.path.join(fleet_dir, "control", "salt")).strip()
    except OSError:
        raise KiwiError("the secret store has a key for the network password, and its salt (control/salt) is not "
                        "here: nothing changed")
    return store.public_of(store.password_identity((password or "").strip(), salt)) == dict(st.ways()).get("control")


def ssh_node(args):
    """(fleet, the control node, how to reach it over SSH): for a fleet that syncs with it that way."""
    from . import controlsync
    fleet, roles, ms = load(args)
    for x in fleet.hosts.values():
        if x.role in roles:
            rolesmod.resolve_settings(roles[x.role], x, ms)
    h = controlsync.control_host(fleet, None)
    return fleet, h, remote.reach(h, None)


def sync_before_move(args, path, st, plan, key):
    """A move here starts from the newest copy: what the synced folder or the control node (over
    SSH) holds and this copy does not is taken first, else nothing changes."""
    from . import controlsync
    fleet_dir, fleet_name = os.path.dirname(os.path.abspath(path)), os.path.basename(path)
    try:
        if plan["sync"] == "folder":
            controlsync.pull_dir(fleet_dir, fleet_name, controlsync.folder_of(fleet_dir), key=key)
        elif plan["sync"] == "control node":
            fleet, host, tgt = ssh_node(args)
            controlsync.pull(fleet, host, tgt, identity=key)
    except KiwiError as e:
        raise KiwiError("what is newer %s could not be taken first, so nothing changed (%s). Sync, then rekey"
                        % ("in the synced folder" if plan["sync"] == "folder" else "on the control node", e))


def push_after_move(args, path, st, plan):
    """The last step of a move here: the synced copy (the folder, the control node over SSH) gets it, and
    only then the key of before goes (the push does that). A push that fails keeps it, and says so."""
    from . import controlsync
    fleet_dir, fleet_name = os.path.dirname(os.path.abspath(path)), os.path.basename(path)
    folder = plan["sync"] == "folder"
    try:
        if folder:
            controlsync.push_dir(fleet_dir, fleet_name, controlsync.folder_of(fleet_dir))
        else:
            fleet, host, tgt = ssh_node(args)
            controlsync.push(fleet, host, tgt, identity=store.keyring_key(st.store_id()))
    except (KiwiError, OSError) as e:      # (a full folder, one that is read-only: the move is done all the same)
        util.say("the rekey is done here, but %s still has the network data with the classic keys (%s). This controller keeps its "
                 "controller key of before until the next sync takes the new keys there" % (
                      "the synced folder" if folder else "the control node", e))
        return False
    if folder:
        util.say("the synced folder has the new keys now; the other controllers join again through it")
    else:
        util.say("the control node has the new keys now. Its secret store closes, and opens again when you log in on its page, with "
                 "the same password")
    return True


def move_here(path, st, control_pw, key_pw, recovery, old_key, key_file=None, keep_before=False):
    """The move on this computer: its own key, the network password's and the recovery key's anew.
    `old_key`: the key this computer opened the store with; `key_file`: where it came from when this
    computer keeps its key in a file, not a keyring (the new key goes there)."""
    import secrets as pysecrets
    from . import controlsync, merge
    fleet_dir = os.path.dirname(os.path.abspath(path))
    sid = st.store_id()
    held = store.keyring_get(sid)
    this = this_way(st, fleet_dir, old_key) if old_key else None
    stay, writes, keyring, keyfile, secret = {}, {}, None, None, None
    if this:
        secret = store.keygen(True)[0]
        stay[this] = secret
        if held:                                      # its keyring keeps it, with its password when it had one
            keyring = store.wrap(secret, key_pw) if store.is_wrapped(held) else secret
        elif key_file:                                # its file keeps it: that key's line, in the file's own mode
            keyfile = (key_file, secret, old_key)
        else:
            stay.pop(this)                            # kept nowhere: it joins again, as the others do
    if "control" in dict(st.ways()):
        if not control_password_right(st, fleet_dir, control_pw):
            raise KiwiError("that is not the network password: nothing changed")
        salt = pysecrets.token_hex(16)
        stay["control"] = store.password_identity(control_pw.strip(), salt, pq=True)
        writes[os.path.join(fleet_dir, "control", "salt")] = (salt + "\n").encode()
    also = {}
    for base in (os.path.join(fleet_dir, x) for x in (merge.BASE, merge.FOLDER_BASE, controlsync.FOLDER_CAME)):     # the syncs' notes, for the store's keys too
        if old_key and os.path.isfile(base):
            try:
                also[base] = store.decrypt_file(old_key, base)
            except KiwiError:
                pass                                   # one this key does not open: no use to anyone here
    got = st.move_pq(stay, recovery=recovery, also=also, writes=writes, keyring=keyring, keyfile=keyfile,
                     keep_before=keep_before)
    if secret and store.is_wrapped(held):
        store.remember_key(sid, secret)               # the open store's copy of this computer's key: the new one
    return got


def secrets_move_pq(args, st):
    """The store from classic keys to combined ones (classic and post-quantum together): a choice.
    For the app: --key-stdin --password-stdin, and on stdin the recovery key it showed, then the control
    node's password (when the store has one), then this computer's key's password (when it has one).
    A move asked of the control node whose answer did not come: run again, it asks for the answer."""
    from . import controlsync
    path = args.fleet
    fleet_dir = os.path.dirname(os.path.abspath(path))
    joined = bool(controlsync.remote_of(fleet_dir))
    sid = st.store_id()
    held = store.keyring_get(sid)
    if args.delete_old:
        gone = st.delete_old()
        if joined:          # the store as it was is on the control node: deleted there
            if store.is_wrapped(held) and args.password_stdin:
                store.Store.password_given = sys.stdin.readline().rstrip("\n")
            gone += ["%s on the control node" % n for n in controlsync.delete_old_api(fleet_dir)]
        util.say("the secret store as it was before the rekey is deleted (%s)" % ", ".join(gone) if gone else
                 "there is no secret store from before a rekey here or on the control node" if joined else
                 "there is no secret store from before a rekey beside this one")
        return
    if args.make:                       # a new combined key on stdout for the app to show; nothing changes yet
        if not store.pq_possible():
            raise store.AgeTooOld(store.too_old_to_move())
        print(store.keygen(True)[0])
        return
    # a computer whose key is in a file keeps its way: the plan names it with that key
    plan = keys_plan(path, st, key=st.identity(args.identity) if args.identity else None, ask_node=bool(args.porcelain))
    here = plan["through"] == "here"
    if args.porcelain:
        if plan["can"] and here and not st.is_open():
            plan.update(can=False, why="the secret store is closed: open it first")
        print(json.dumps(plan))
        return
    lines = sys.stdin.read().splitlines() if (args.key_stdin or args.password_stdin) else []
    if plan["pending"]:                 # asked before, its answer not come: asked for now, nothing else
        pw = (lines.pop(0) if lines else "") if args.password_stdin else None
        if store.is_wrapped(held) and pw is None:
            if not sys.stdin.isatty():
                raise KiwiError("give this controller's password on stdin (--password-stdin), or run this in a terminal")
            pw = getpass.getpass("This controller's password for its controller key: ")
        before = store.keyring_get(sid + store.BEFORE)
        plain = (lambda v: store.unwrap(v, pw) if store.is_wrapped(v) else v)
        got = controlsync.settle_move(fleet_dir, os.path.basename(path), key=plain(held) if held else None,
                                      old=plain(before) if before else None)
        if not got["moved"]:
            raise KiwiError(got["error"])
        if got["dropped"]:
            util.say("these can no longer open the secret store and join again with a controller invite: %s" % ", ".join(got["dropped"]))
        util.say("the control node rekeyed the secret store: its keys are hybrid now (classical and post-quantum combined), "
                 "and this controller keeps its controller key, a new one")
        return
    if not plan["can"]:
        raise KiwiError(plan["why"])
    recovery = (lines.pop(0) if lines else "").strip() if args.key_stdin else None
    given = {}
    if args.password_stdin:
        for what in ("control_password", "key_password"):
            if plan[what]:
                given[what] = lines.pop(0) if lines else ""

    def ask(what, prompt):
        if what in given:
            return given[what]
        if not sys.stdin.isatty():
            raise KiwiError("give the passwords on stdin (--password-stdin), or run this in a terminal")
        return getpass.getpass(prompt)
    key_pw = None
    if plan["key_password"]:
        key_pw = ask("key_password", "This controller's password for its controller key: ")
        store.unwrap(held, key_pw)                      # right, before anything else
        store.Store.password_given = key_pw
    old_key = (store.unwrap(held, key_pw) if store.is_wrapped(held) else held) if held else None
    key_file = None
    if here:
        if not old_key and (args.identity or not st.is_open()):
            old_key = st.identity(args.identity)        # a file named, or the recovery key typed
            key_file = args.identity
        if not st.is_open():
            st.unlock(old_key)
            if store.is_wrapped(held):
                store.remember_key(sid, old_key)
        plan = keys_plan(path, st, old_key)
    if recovery is None:
        print("The secret store's keys are classic. Rekeyed, each of its keys becomes a hybrid key (classical and "
              "post-quantum combined):\n  - a new recovery key to keep offline; the old one opens only network backups made before\n"
              "  - %s\n%s" % (
                  "these join again as controller: %s" % ", ".join(plan["join_again"]) if plan["join_again"]
                  else "no other controller has to join again",
                  "  - the secret store as it is stays beside it until you delete it (--delete-old)\n" if here else ""))
    control_pw = ask("control_password", "Network password: ") if plan["control_password"] else None
    if here and plan["control_password"] and not control_password_right(st, fleet_dir, control_pw):
        raise KiwiError("that is not the network password: nothing changed")
    if recovery is None:
        recovery = store.keygen(True)[0]
        if not keeper(getattr(args, "out", None))(recovery):
            raise KiwiError("nothing changed: the secret store keeps its classic keys")
    if not (store.is_identity(recovery) and store.is_pq(recovery)):
        raise KiwiError("that is not a hybrid recovery key (AGE-SECRET-KEY-PQ-1…): nothing changed")
    if not here:
        got = controlsync.move_api(fleet_dir, os.path.basename(path), control_pw, recovery, key_pw)
    else:
        sync_before_move(args, path, st, plan, old_key)
        got = move_here(path, st, control_pw, key_pw, recovery, old_key, key_file, keep_before=bool(plan["sync"]))
        if got["old"]:
            util.say("the secret store as it was stays beside it until you delete it: %s" % ", ".join(got["old"]))
        if key_file and plan["this"]:
            util.say("this controller's new controller key is added to %s; its old one stays there too: remove that line by hand once "
                     "nothing else needs it" % key_file)
        if plan["sync"]:
            push_after_move(args, path, st, plan)
        elif plan["control_password"]:
            util.say("the control node gets the new keys with the next push. Its secret store closes then, and opens again when you "
                     "log in on its page, with the same password")
    if got["dropped"]:
        util.say("these can no longer open the secret store and join again with a controller invite: %s" % ", ".join(got["dropped"]))
    util.say("the secret store's keys are hybrid now (classical and post-quantum combined): the new recovery key opens it, "
             "the old one only the network backups made before")


def has_control_node(path):
    """Whether this network has a control node: this copy belongs to one, is one's, or a machine has the module. A network file
    that cannot be read is no answer: yes."""
    from . import controlsync
    if os.environ.get("KIWI_CONTROL_HOST") or controlsync.remote_of(os.path.dirname(os.path.abspath(path))):
        return True
    try:
        # (as written: h.modules is empty until the settings are resolved)
        return any("control" in [str(m) for m in (h.role_settings_raw or {}).get("modules") or []]
                   for h in config.Fleet.load(path).hosts.values())
    except (KiwiError, OSError):
        return True


def secrets_store(args):
    from . import controlsync
    if args.action == "autolock":     # this computer's, for every network on it
        screen = {"on": True, "off": False}.get(args.screen) if args.screen else None
        if args.screen and screen is None:
            raise KiwiError("--screen on or off")
        now = store.set_autolock(idle=args.idle, screen=screen) if (args.idle or args.screen) else store.autolock()
        if screen is not None:
            store.screen_watcher(screen)
        idle = str(now["idle"])
        print("this controller closes the secret stores %s, %s" % (
            "never when unused" if re.fullmatch(r"0+[smhd]?", idle) else "after %s unused" % idle,
            "and with the screen" if now["screen"] else "not with the screen"))
        return
    if args.action == "screen-watch":
        store.watch_screen()
        return
    st = store.Store.for_fleet(args.fleet)
    if args.action == "admin-password":
        return admin_password_into_store(args.fleet, st)
    if args.action == "keep":
        return secrets_keep(args.fleet, st)
    if args.action == "forget":
        return secrets_forget(args.fleet, st, args.host, args.setting)
    if args.action == "init":
        # (hybrid unless asked for classic, where age makes them: the owner, 12 Dec 2026)
        recovery, saved = st.init(combined=bool(getattr(args, "combined_keys", False))
                                  or (not getattr(args, "classic_keys", False) and store.pq_possible()))
        util.say("secrets/ is now %s, and open in memory" % store.FILE)
        if not saved:
            util.warn("no keyring took the controller key: opening will ask for the recovery key below")
        print("\nYour recovery key. Save it somewhere safe now, on paper or in a password manager.\n"
              "It is shown once, and without it a lost keyring means lost secrets:\n\n  %s\n" % recovery)
    elif not st.exists():
        if args.action == "status":
            if args.porcelain:
                print(json.dumps({"store": False, "open": True, "locks_at": None, "opens_with": []}))
                return
            print("no secret store: secrets/ is plain files (kiwi-server secrets init %s)" % typed_path(args.fleet))
            return
        raise util.Worded("this network has no secret store: kiwi-server secrets init %s" % typed_path(args.fleet), util.NO_STORE)
    elif args.action == "move-pq":
        return secrets_move_pq(args, st)
    elif args.action == "unlock":
        if args.password_stdin:
            store.Store.password_given = sys.stdin.readline().rstrip("\n")
        if controlsync.move_pending(st.dir) and not args.identity:
            # a move asked of the control node whose answer did not come: with this computer's password
            # known now, the node is asked; still not known, the store as it is opens with the key of before
            try:
                controlsync.settle_move(st.dir, os.path.basename(args.fleet), wait=0)
            except KiwiError as e:
                util.warn(str(e))
        if not st.is_open() and controlsync.move_pending(st.dir) and not args.identity:
            before = store.keyring_get(st.store_id() + store.BEFORE)
            key = store.unwrap(before, st.password()) if store.is_wrapped(before) else before
            st.unlock(key)
            if store.is_wrapped(before):
                store.remember_key(st.store_id(), key)      # the key of before: the store here is still the classic one
        if not st.is_open():
            key = st.identity(args.identity)
            st.unlock(key)
            if not args.identity and store.is_wrapped(store.keyring_get(st.store_id())):
                store.remember_key(st.store_id(), key)      # its password once per unlock: gone when it locks
        auto = store.autolock()
        after = getattr(args, "for") or str(auto["idle"])      # unused that long: locked again
        timed = store.schedule_lock(st, args.fleet, after)
        if auto["screen"]:
            store.screen_watcher(True)      # and with the screen
        util.say("the secret store is open%s%s" % (" until it is unused for %s" % after if timed else "",
                                                    ", and closes with the screen" if auto["screen"] else ""))
    elif args.action == "lock":
        st.lock()
        util.say("the secret store is closed")
    elif args.action == "recovery":
        # a new recovery key, when the old one is lost. It replaces the old one only once it is
        # kept: typed back here, or written to a file of the person's (never printed then)
        if args.make:                   # a new key on stdout for the app to show; nothing changes yet
            print(store.keygen(st.pq())[0])          # of the store's kind
            return
        if controlsync.remote_of(st.dir):       # (joined to a control node: made and kept here, put in place there)
            lines = sys.stdin.read().splitlines() if args.key_stdin else []
            kept = keeper(getattr(args, "out", None)) if not args.key_stdin else None
            pw = (lines + ["", ""])[1] if args.key_stdin else getpass.getpass("Network password: ")
            secret = lines[0].strip() if lines else store.keygen(st.pq())[0]
            if not store.is_identity(secret) or store.is_pq(secret) != st.pq():
                raise KiwiError("that is not a recovery key of this secret store's kind")
            if kept and not kept(secret):
                raise KiwiError("nothing changed: the old recovery key is still the one")
            controlsync.recovery_api(st.dir, os.path.basename(args.fleet), pw, secret, key=st.identity(args.identity) if args.identity else None)
            util.say("the secret store opens with the new recovery key, and network backups are signed with it from now on; "
                     "the old one opens only the network backups made before today")
            return
        if not st.is_open():
            st.unlock(st.identity(args.identity))
        controlsync.seals(st.dir, os.path.basename(args.fleet))
        if args.key_stdin:              # the one the app showed and saw typed back
            st.new_recovery(secret=sys.stdin.readline().strip())
        else:
            st.new_recovery(keeper(getattr(args, "out", None)))
        util.say("the secret store opens with the new recovery key, and network backups are signed with it from now on; "
                 "the old one opens only the network backups made before today")
        # the control node opens with the old one until it has the store: at once, not with the next change of a setting
        controlsync.seal(st.dir, os.path.basename(args.fleet), st)
        try:
            share(args.fleet, "push")
        except KiwiError as e:
            raise util.NamedError("recovery-not-sent", "keep both recovery keys: the new one opens the secret store of this controller, "
                                  "and the control node still opens with the old one, until a sync with it has gone through (%s)" % e)
    elif args.action == "password":
        # optional: this computer's key in the keyring only together with a password
        sid = st.store_id()
        held = store.keyring_get(sid)
        if not held:
            raise util.Worded("this controller has no controller key for this secret store in its keyring (kiwi-server secrets join)",
                              "this controller has no controller key for this secret store in its keyring")
        lines = sys.stdin.read().splitlines() if args.password_stdin else None
        ask = (lambda prompt: lines.pop(0) if lines else "") if lines is not None else getpass.getpass
        if not sys.stdin.isatty() and lines is None:
            raise KiwiError("give the passwords on stdin (--password-stdin), or run this in a terminal")
        key = store.unwrap(held, ask("Its password now: ")) if store.is_wrapped(held) else held
        if args.off:
            if not store.keyring_put(sid, key):
                raise KiwiError("the keyring did not take the key")
            util.say("this controller opens the secret store with its keyring alone again")
            return
        new = ask("New password (8 characters or more): ")
        if ask("The same again: ") != new:
            raise KiwiError("the two were not the same: nothing changed")
        wrapped = store.wrap(key, new)
        if store.unwrap(wrapped, new) != key or not store.keyring_put(sid, wrapped):
            raise KiwiError("the keyring did not take it: nothing changed")
        if st.is_open():
            store.remember_key(sid, key)
        util.say("this controller's controller key opens the secret store only with its password from now on: it is asked once "
                 "per opening (Kiwi Server asks too). Forgotten: the recovery key opens it, or remove this controller and join again")
    elif args.action == "copy-key":
        # once, for a store made before 2.170.0: the key its copies are signed with, from the recovery key
        if not args.identity:
            raise KiwiError("give the recovery key: kiwi-server secrets copy-key %s --identity RECOVERY-KEY-FILE" % typed_path(args.fleet))
        identity = st.identity(args.identity)
        if store.public_of(identity) != store.recovery_public(util.read_text(st.recipients)):
            raise KiwiError("that is not this secret store's recovery key: the key that signs network backups comes from the recovery key only")
        if not st.is_open():
            st.unlock(identity)
        store.Store._write_copy_keys(os.path.join(st.runtime(), "secrets"), store.copy_key_from(identity), store.public_of(identity))
        st.sync()
        util.say("network backups are signed from now on; a restore checks them with the recovery key")
    elif args.action == "join":
        public = st.join()
        util.say("this controller has a controller key for the secret store now, in its keyring; on a controller that can open it run:")
        print("\n  kiwi-server secrets add %s %s %s\n" % (typed_path(args.fleet), args.host or "<name of this controller>", public))
        util.say("then bring the fleet file's folder here again (its secrets.age changes) and kiwi-server secrets open %s" % typed_path(args.fleet))
    elif args.action == "add":
        if not (args.host and args.setting):
            raise KiwiError("kiwi-server secrets add <network> <name> <age1… key from `kiwi-server secrets join` on that controller>")
        st.add(args.host, args.setting)
        util.say("%s can open the secret store now: bring it the fleet file's folder with the new %s" % (args.host, store.FILE))
    elif args.action == "remove":
        if not args.host:
            raise KiwiError("kiwi-server secrets remove <network> <name>   (kiwi-server secrets status names them)")
        if args.host == "recovery":
            raise util.Worded("the recovery key cannot be removed: make a new one, which replaces it (kiwi-server secrets recovery %s)"
                              % typed_path(args.fleet), "the recovery key cannot be removed: make a new one, which replaces it")
        if args.host == store.EMERGENCY:
            raise util.Worded("the emergency key is not removed here: new parts replace it (kiwi-server secrets emergency %s)"
                              % typed_path(args.fleet), "the emergency key is not removed here: new parts replace it")
        if args.host == "control" and has_control_node(args.fleet):
            raise util.Worded("that is the network password's key, which opens the control node: a new password replaces it "
                              "(control page, Controllers; forgotten: kiwi-server control new-password %s)" % typed_path(args.fleet),
                              "that is the network password's key, which opens the control node: a new password replaces it "
                              "(control page, Controllers)")
        st.remove(args.host)
        if st.is_open():        # its phone's SSH key: the masters' login for Allow once goes now, the boot systems' with each apply
            from . import bootallow
            f = config.Fleet.load(args.fleet)
            if unlock.set_controller_key(f, args.host, None):
                _done, left = bootallow.follow(f)
                st.sync()
                if left:
                    util.warn("%s could not take %s's phone out of the login for Allow once: when it answers again, run kiwi-server unlock %s --allow-logins"
                              % (", ".join(sorted(left)), args.host, typed_path(args.fleet)))
        util.say("%s can no longer open %s as it is now. A copy it kept still opens with its controller key: if that "
                 "controller is lost, treat the network's secrets as known" % (args.host, store.FILE))
        if controlsync.folder_too(st.dir):
            util.say(controlsync.folder_too(st.dir))
    else:
        names = [n for n, _k in st.ways()]
        if args.porcelain:
            print(json.dumps({"store": True, "open": st.is_open(), "locks_at": st.locks_at(), "opens_with": names,
                              "keys": store.kind(st.pq()),
                              "password": store.is_wrapped(store.keyring_get(st.store_id())), "autolock": store.autolock(),
                              "old": st.old_files(), "joined": bool(controlsync.remote_of(st.dir)),
                              "move_pending": bool(controlsync.move_pending(st.dir))}))
            return
        print("%s; opens with: %s; %s keys" % ("open" if st.is_open() else "closed", ", ".join(names), store.kind(st.pq())))


def cmd_secrets(args):
    """The secrets a host's role resolved to, generated or written down, read
    from the fleet on this machine: nothing is asked of the host."""
    if args.action != "show":
        return secrets_store(args)
    if not args.host:
        raise KiwiError("which machine? kiwi-server secrets show <network> <machine> [setting]")
    fleet, roles, ms = load(args)
    h = fleet.select([args.host])[0]
    util.QUIET = True           # stdout is the value
    check(fleet, roles, ms, [h])
    if h.role not in roles:
        raise KiwiError("%s: role %s is unknown" % (h.name, h.role))
    rolesmod.resolve_settings(roles[h.role], h, ms)
    found = {}
    for m, vals in h.module_settings.items():
        for s in ms.get(m).settings:
            if s.type == "secret" and vals.get(s.key):
                found["%s.%s" % (m, s.key)] = str(vals[s.key])
    if not args.setting:
        for name in sorted(found):
            print(name)
        return
    matches = [n for n in found if args.setting in (n, n.split(".", 1)[1])]
    if len(matches) != 1:
        raise KiwiError("%s: %s names %s" % (
            h.name, args.setting, "several secrets: %s" % ", ".join(sorted(matches)) if matches else "no secret of this machine"))
    print(found[matches[0]])


# on the machine, after an apply: the containers whose image is newer than the one they run
UPDATE_IMAGES = "if [ -x /usr/local/bin/kiwi-stack ]; then /usr/local/bin/kiwi-stack update; fi"
# how an apply ends that did all it had to and found a container not up, or an image it could not pull (lib.sh's
# ks_not_up). An update goes on then: a newer image may be what that container needs. Until 15 December 2026 one such
# container kept every new image away from its machine, the control node's own among them, for as long as it stayed down
NOT_UP = 76
# The control node updating its own machine: the page it runs on is in this update. Its unit names an exact release
# (Renderer.bundle), so the role itself brings a newer one and restarts the page onto it; the update after it brings
# that release built anew (the weekly build). kiwi-own-guard looks after the page:
#   - Before the role, and again before the update, what the page runs is noted on the disk (OWN_NOTE: its container,
#     its image, the name its unit starts, the shape of the folder that image reads, the shape the folder has, the
#     folder). In the shell of kiwi-self-apply alone a power cut between the role and the look left the new page with nothing that went back.
#   - The page that runs another image after it and does not answer /healthz gets the one before back. Five minutes
#     from its restart, not from the end of the update's backup; one that never stays up, five minutes from the look.
#   - Going back: the units of the control page and the public page name the image they named before again (from a
#     newer release: the unit says what runs, and the machine's own weekly update finds nothing newer under that
#     name), that name points at the image before (the same release built anew took the name), and both start.
#     The image before gone from the machine: from a newer release the units are put back all the same (their start
#     pulls it); under the same name there is nothing to go back to. Nothing else is put back.
#   - Never to a release that cannot read the folder: when the newer release has raised the folder's shape (shape.py)
#     above what the image before reads, the page stays on the newer one, and the Audit log says why once it answers. An
#     image before that could not be asked (its container starting, podman failing) ran on the folder as it was: it
#     goes back while the folder still has that shape, not once the newer release has raised it.
#   - kiwi-own-guard.timer runs it every few minutes while a note is there (after a power cut too: it is on the
#     disk), but not while kiwi-self-apply runs, which looks itself. A note older than an hour, written since the
#     machine started, is none of a job that still runs: dropped with a line in the log, never acted on. One from
#     before the start is what the note is on the disk for, however long the machine was off or its disk waited for
#     its password: looked at.
# The name is read from the unit: a container keeps the name it was made with when an apply only gave its unit another
# name of the same image (kiwi-stack restarts nothing then).
OWN_NOTE = "/var/lib/kiwi-server/own-update"
OWN_GUARD_PATH = "/usr/local/sbin/kiwi-own-guard"
# the shape the folder carries, as shape.parse reads it (0: none, or no number)
OWN_SHAPE = r"""folder_shape() { # FOLDER
    local has=''
    { read -r has _ < "$1/control/""" + shapemod.MARK + r""""; } 2>/dev/null || true
    case $has in ''|*[!0-9]*|??????????*) has=0 ;; esac
    echo "$has"
}"""
OWN_GUARD = r"""#!/bin/bash
# kiwi-own-guard (kiwi-server): the control node updated its own machine; the page that does not answer on another image
# gets the one before back. `now`: kiwi-self-apply looks itself. Else kiwi-own-guard.timer, while a note is there.
note=${KIWI_OWN_NOTE:-""" + OWN_NOTE + r"""}
[ -s "$note" ] || exit 0
""" + OWN_SHAPE + r"""
drop() { rm -f "$note"; systemctl stop kiwi-own-guard.timer 2>/dev/null; exit 0; }
say() { # WHAT LINE     (WHAT: shape.GUARD)
    logger -t kiwi-self-apply "$2"
    [ -z "$folder" ] || printf '%s %s\n' "$1" "$2" > "$folder/control/""" + shapemod.SAID + r"""" 2>/dev/null
}
c='' old='' was='' reads='' had='' folder=''
read -r c old was reads had folder < "$note" || true
[ -n "$c" ] && [ -n "$old" ] || drop
[ "$was" != - ] || was=''
if [ "${1:-}" != now ]; then
    if systemctl is-active -q kiwi-self-apply.service 2>/dev/null; then exit 0; fi
    age=$(( $(date +%s) - $(stat -c %Y "$note" 2>/dev/null || echo 0) ))
    up=$(cut -d. -f1 "${KIWI_UPTIME:-/proc/uptime}" 2>/dev/null)
    if [ "$age" -ge "${KIWI_GUARD_NOTE_AGE:-3600}" ] && [ "$age" -lt "${up:-0}" ]; then
        logger -t kiwi-self-apply "a note of the control node's own update from $(date -r "$note" '+%F %R' 2>/dev/null) was left behind: dropped, nothing is put back for it"
        drop
    fi
fi
units=${KIWI_QUADLET_DIR:-/etc/containers/systemd}
limit=${KIWI_GUARD_LIMIT:-300} step=${KIWI_GUARD_STEP:-10} began=$(date +%s)
while :; do
    now=$(podman inspect -f '{{.Image}}' "$c" 2>/dev/null || true)
    # the image it had: nothing came, or it went back already (kiwi-stack's update does that for it too)
    if [ "$now" = "$old" ]; then drop; fi
    if [ -n "$now" ] && podman exec "$c" python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8740/healthz', timeout=5)" >/dev/null 2>&1; then drop; fi
    started=$(podman inspect -f '{{.State.StartedAt.Unix}}' "$c" 2>/dev/null || true)
    case $started in ''|*[!0-9]*) started=$began ;; esac
    t=$(date +%s)
    if [ $((t - started)) -ge "$limit" ] || [ $((t - began)) -ge "$limit" ]; then break; fi
    sleep "$step"
done
name=$(sed -n 's/^Image=//p' "$units/$c.container" 2>/dev/null | head -n 1)
[ -n "$name" ] || name=$(podman inspect -f '{{.ImageName}}' "$c" 2>/dev/null)
# a release that cannot read what the newer one wrote into the folder is never started on it
has=$(folder_shape "$folder")
if [ "$reads" = - ]; then       # it could not be asked before the update: it ran on the folder as it was then
    if [ "$has" -gt "${had:-0}" ]; then
        say unread "the control page does not answer on its new image ($name), and the one before is not started: the newer release changed the control node's folder (shape $has, it was ${had:-0}), and the one before could not be asked whether it reads that"
        drop
    fi
elif [ "$has" -gt "${reads:-0}" ]; then
    say unread "the control page does not answer on its new image ($name), and the one before is not started: it cannot read what the newer release wrote into the control node's folder (shape $has, it reads ${reads:-0})"
    drop
fi
back=''
if [ -n "$was" ] && [ -n "$name" ] && [ "$was" != "$name" ]; then back=1; fi
if ! podman image exists "$old" 2>/dev/null && [ -z "$back" ]; then
    say gone "the control page does not answer on its new image ($name), and the one before is gone from this machine: nothing to go back to"
    drop
fi
if [ -n "$back" ]; then         # a newer release: the units name the release before again
    for u in "$units/$c.container" "$units/$c-public.container"; do
        [ -f "$u" ] && [ "$(sed -n 's/^Image=//p' "$u" | head -n 1)" = "$name" ] || continue
        (umask 077; sed "s|^Image=.*|Image=$was|" "$u" > "$u.kiwi-new$$") && [ -s "$u.kiwi-new$$" ] && { sync "$u.kiwi-new$$" 2>/dev/null || sync; } && mv -f "$u.kiwi-new$$" "$u"
        rm -f "$u.kiwi-new$$"       # (its own name: the timer's run and the update's may do this at the same moment)
    done
    systemctl daemon-reload
    name=$was
fi
# (the image before gone, from a newer release: its start pulls the name)
if podman image exists "$old" 2>/dev/null; then podman tag "$old" "$name"; fi
if systemctl restart "$c.service"; then
    if [ -f "$units/$c-public.container" ]; then systemctl try-restart "$c-public.service" 2>/dev/null; fi
    say back "the new control image did not answer in five minutes: the one before runs again ($name)"
fi
drop
"""
OWN_GUARD_SERVICE = ("[Unit]\nDescription=kiwi-server: the control node's own update, looked at\n"
                     "After=network-online.target kiwi-stack.service\n\n[Service]\nType=oneshot\nExecStart=%s\n" % OWN_GUARD_PATH)
# (only while a note is there: started with it, stopped by the guard; at a start of the machine by its condition)
OWN_GUARD_TIMER = ("[Unit]\nDescription=kiwi-server: the control node's own update, looked at while its note is there\n"
                   "ConditionPathExists=%s\n\n[Timer]\nOnActiveSec=2min\nOnUnitActiveSec=3min\nAccuracySec=10s\n\n"
                   "[Install]\nWantedBy=timers.target\n" % OWN_NOTE)
# asked of the image the page runs: a release from before the mark has no shape.py, and says 0
OWN_READS = """try:
    from kiwiserver import shape
    print(shape.SHAPE)
except ImportError:
    print(0)"""
# before the role: the guard on the machine, and what the page runs noted (own_note: again before the update)
OWN_NOTED = unitshmod.PRELUDE + r"""
kiwi_put """ + OWN_GUARD_PATH + r""" <<'KIWI_EOF'
""" + OWN_GUARD + r"""KIWI_EOF
chmod 0755 """ + OWN_GUARD_PATH + r"""
kiwi_unit kiwi-own-guard.service <<'KIWI_EOF'
""" + OWN_GUARD_SERVICE + r"""KIWI_EOF
kiwi_unit kiwi-own-guard.timer <<'KIWI_EOF'
""" + OWN_GUARD_TIMER + r"""KIWI_EOF
kiwi_reload
kiwi_enable kiwi-own-guard.timer
""" + OWN_SHAPE + r"""
own_note() {
    local c old was reads had folder note=${KIWI_OWN_NOTE:-""" + OWN_NOTE + r"""}
    c=$(podman ps -a --format '{{.Names}}' 2>/dev/null | grep -- '-control$' | head -n 1)
    [ -n "$c" ] || return 0
    old=$(podman inspect -f '{{.Image}}' "$c" 2>/dev/null) || return 0
    [ -n "$old" ] || return 0
    was=$(sed -n 's/^Image=//p' "${KIWI_QUADLET_DIR:-/etc/containers/systemd}/$c.container" 2>/dev/null | head -n 1)
    # the shape of the folder this image reads (shape.py; a release from before the mark: 0; no answer: -)
    reads=$(podman exec "$c" python3 -c '""" + OWN_READS + r"""' 2>/dev/null | tr -dc 0-9)
    folder=$(podman inspect -f '{{range .Mounts}}{{if eq .Destination "/fleet"}}{{.Source}}{{end}}{{end}}' "$c" 2>/dev/null)
    had=$(folder_shape "$folder")       # and the shape the folder has now
    mkdir -p "$(dirname "$note")" && printf '%s %s %s %s %s %s\n' "$c" "$old" "${was:--}" "${reads:--}" "$had" "$folder" | kiwi_put "$note"
    systemctl restart kiwi-own-guard.timer 2>/dev/null || true
}
own_note"""
OWN_LOOK = "{ [ ! -x %s ] || %s now; }" % (OWN_GUARD_PATH, OWN_GUARD_PATH)
UPDATE_OWN_GUARDED = "own_note\n%s\n%s" % (UPDATE_IMAGES, OWN_LOOK)


def fleet_identities(fleet):
    """The private keys the fleet itself holds for its machines: every
    admin.ssh_keys entry that is a path to a .pub with the private key next
    to it (secrets/admin_ed25519.pub -> secrets/admin_ed25519)."""
    out = []
    blocks = [fleet.defaults.get("admin") or {}] + [h.admin for h in fleet.hosts.values()]
    for a in blocks:
        for k in a.get("ssh_keys") or []:
            k = str(k)
            if config.is_ssh_key(k) or not k.endswith(".pub"):
                continue
            priv = fleet.resolve_path(k[:-4])
            if os.path.isfile(priv) and priv not in out:
                out.append(priv)
                if os.path.isfile(priv + ".old"):       # a rotation under way: some machines know only this one
                    out.append(priv + ".old")
    return out


def fleet_facts(fleet, roles, ms, r=None):
    """(domain, master's mesh address, mesh subnet, the master's wg_mtu or None):
    what a router needs to know."""
    r = r or Renderer(fleet, roles, out_dir_for(argparse.Namespace(output_dir=None), fleet), None, ms)
    r.scan()
    mesh, wg_mtu = "10.8.0.0/16", None
    for h in fleet.hosts.values():
        if h.role in roles and roles[h.role].node_type == "master" and h.role_settings.get("mesh_subnet"):
            mesh = h.role_settings["mesh_subnet"]
            wg_mtu = h.role_settings.get("wg_mtu") or None
            break
    return str(fleet.defaults.get("domain") or ""), r._master_ip, mesh, wg_mtu


def cmd_openwrt(args):
    # the router's password before anything else runs: the enrolment below read the same stdin, and ssh,
    # finding none, asked the desktop's own password dialog (2 Dec 2026)
    password = None
    if getattr(args, "password_stdin", False):
        password = sys.stdin.readline().rstrip("\n")
        if not password:
            raise KiwiError("--password-stdin: no password on stdin")
    fleet, roles, ms = load(args)
    domain, master_ip, mesh, wg_mtu = fleet_facts(fleet, roles, ms)
    if not master_ip and not args.via:
        util.warn("no master with a VPN address in the network — the DNS forward is left out")
    wg = via = None
    if args.wireguard:
        wg = routermod.parse_wireguard(util.read_text(fleet.resolve_path(args.wireguard)))
    if args.via:
        via = args.via
        if via in fleet.hosts:   # a gateway node: its static LAN address
            addr = fleet.hosts[via].cfg["network"].get("address")
            if fleet.hosts[via].cfg["network"].get("dhcp", True) or not addr:
                raise KiwiError("%s has no static IP address (network.dhcp: false + address:) — give the address instead" % via)
            via = str(addr).split("/", 1)[0]
    if getattr(args, "router", None) and wg is None and via is None:     # its place on the VPN first, once
        conf = "secrets/devices/%s.conf" % args.router
        if not os.path.isfile(fleet.resolve_path(conf)):
            masters = [h for h in fleet.hosts.values() if h.role == "master" and not h.standby_of]
            groups = {}
            if masters:
                rolesmod.resolve_settings(roles[masters[0].role], masters[0], ms)
                groups = (masters[0].module_settings.get("vpn-server") or {}).get("groups") or {}
            rc = main(["enroll", args.fleet, args.router] + (["--group", "routers"] if "routers" in groups else []))
            if rc:
                raise SystemExit(rc)
        wg = routermod.parse_wireguard(util.read_text(fleet.resolve_path(conf)))
    if wg is None and via is None:
        raise KiwiError("give --wireguard <WireGuard config from the master> or --via <gateway node or its static IP address>")
    master = next((h.name for h in fleet.hosts.values()
                   if h.role in roles and roles[h.role].node_type == "master" and not h.standby_of), "")
    script = routermod.openwrt_script(domain, master_ip, mesh, wg=wg, via=via, full=args.full, name=args.name, wg_mtu=wg_mtu,
                                      master_name=master)
    if not getattr(args, "apply", None):
        sys.stdout.write(script)
        return
    # run on the router itself (Add a machine, A router): its root login, its password given once
    if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}@[0-9.]+", args.apply):
        raise KiwiError("--apply takes the router's login, like root@192.168.1.1")
    import tempfile
    with tempfile.TemporaryDirectory(prefix="kiwi-router-", dir=remote.ram_folder()) as tmp:
        env = remote.askpass_env(password, tmp) if password else remote.no_desktop_askpass()
        opts = ["-o", "ConnectTimeout=15", "-o", "StrictHostKeyChecking=accept-new", "-o", "IdentitiesOnly=yes"] + remote.jump_opts()
        if remote.KNOWN_HOSTS:
            opts += ["-o", "UserKnownHostsFile=%s" % remote.KNOWN_HOSTS]
        util.say("the router at %s: its script runs there" % args.apply.split("@", 1)[1])
        r = subprocess.run(["ssh"] + opts + [args.apply, "echo KIWI-ON-THE-ROUTER; cat > /tmp/kiwi.sh && sh /tmp/kiwi.sh; "
                                                         "rc=$?; rm -f /tmp/kiwi.sh; exit $rc"],
                           input=script.encode(), env=env, stdout=subprocess.PIPE)
    out = r.stdout.decode(errors="replace")
    sys.stdout.write(out.replace("KIWI-ON-THE-ROUTER\n", ""))
    reached = "KIWI-ON-THE-ROUTER" in out
    # 255 after the script started: its network came back anew under the session, as the script ends; before
    # it, the login failed (its password), and nothing was done there
    if not reached:
        raise KiwiError("the router at %s did not let us in (its root password?): nothing was changed there"
                        % args.apply.split("@", 1)[1])
    if r.returncode not in (0, 255):
        raise KiwiError("the script on the router exited with %d" % r.returncode)
    util.say("the router is on your VPN: its LAN reaches the network")


# ---- managing machines that run ----------------------------------------------------

def cmd_plan(args):
    """What `apply` would change on each running machine: files, units, and which containers
    restart. Read-only; run it before an update."""
    fleet, roles, ms = load(args)
    hosts = fleet.select(args.hosts)
    check(fleet, roles, ms, hosts)
    r = Renderer(fleet, roles, out_dir_for(args, fleet), make_tc(args), ms, media_dir_for(args, fleet))
    report = []
    for h in hosts:
        _script, b = r.script(h)
        if b is None:
            report.append({"host": h.name, "stack": False})
            continue
        want = planmod.wanted(h, b)
        try:
            version, have, before = planmod.machine(remote.reach(h, args.ssh), sorted(want))
        except KiwiError as e:
            report.append({"host": h.name, "error": str(e)})
            continue
        report.append(dict(planmod.compare(b, want, have, before, planmod.live(h, b)), host=h.name, release=version))
    if args.porcelain:
        print(json.dumps({"release": VERSION, "hosts": report}, indent=1))
        return
    for x in report:
        if "error" in x:
            print("%s: not reached: %s" % (x["host"], x["error"]))
            continue
        if not x.get("stack", True):
            print("%s: no Compose project" % x["host"])
            continue
        head = "%s (%s): " % (x["host"], VERSION if x["release"] == VERSION else "%s -> %s" % (x["release"] or "?", VERSION))
        if not x["changed"] and not x["removed_services"]:
            print(head + "nothing changes")
            continue
        bits = ["%d file%s" % (len(x["changed"]), "" if len(x["changed"]) == 1 else "s")]
        for key, word in (("restart", "restarts"), ("new_services", "new"), ("removed_services", "goes")):
            if x[key]:
                bits.append("%s %s" % (word, " ".join(x[key])))
        if x.get("names"):
            bits.append("%s new names as %s" % (util.count(len(x["names"]), "container takes", "containers take"),
                                                "it runs" if len(x["names"]) == 1 else "they run"))
        if not x["restart"] and x["quadlets"]:
            bits.append("nothing restarts")
        print(head + "; ".join(bits))
        for c in x["changed"]:
            print("   %s%s%s" % (c["path"], " (new)" if c["new"] else "", " (read again while running)" if c.get("live") else ""))


CHECK_SCRIPT = carefulmod.RUNTIME + r"""
p=$("$rt" ps --format '{{.Names}}' | grep -E '^k[mn]-pihole$' | head -1)
[ -n "$p" ] || { echo "skip no Pi-hole runs"; exit 0; }
for n in $NAMES; do
    code=$("$rt" exec "$p" curl -sk -o /dev/null -w '%{http_code}' --max-time 8 "https://$n/" 2>/dev/null)
    echo "https $n ${code:-000}"
done
for n in $LOOKUP; do
    a=$("$rt" exec "$p" dig +short +time=3 +tries=1 "$n" @127.0.0.1 2>/dev/null | grep -E '^[0-9.]+$' | tail -1)
    echo "dns $n ${a:-none}"
done
v=$("$rt" ps --format '{{.Names}}' | grep -E '^k[mn]-vpn-client$' | head -1)
if [ -n "$v" ]; then
    ip=$("$rt" exec "$v" wget -qO- -T 10 https://api.ipify.org 2>/dev/null)
    echo "exit $v ${ip:-none}"
fi
"""


def public_names(r, domain):
    """Every public name of the fleet's sites: not under its own domain, not a VPN alias."""
    return sorted({n for found in r._names.values() for n in found
                   if not n.endswith("." + domain) and n not in r.aliases and "." in n and "*" not in n})


def public_answer(name, port=443, timeout=15):
    """What a public name answers here over HTTPS, its certificate checked as a browser does: the
    status code, or what went wrong (no name, the certificate, no answer)."""
    import http.client
    import socket
    import ssl
    try:
        socket.getaddrinfo(name, port)
    except OSError:
        return "no-name"
    conn = http.client.HTTPSConnection(name, port, timeout=timeout, context=ssl.create_default_context())
    try:
        conn.request("GET", "/", headers={"User-Agent": "kiwi-server check"})
        return str(conn.getresponse().status)
    except ssl.SSLCertVerificationError as e:
        return "certificate:" + str(getattr(e, "verify_message", "") or "not valid").replace(" ", "-")
    except (OSError, http.client.HTTPException):
        return "no-answer"
    finally:
        conn.close()


def cmd_check(args):
    """After an update: from each master's Pi-hole container (the fleet's own resolver), every
    name of the fleet over HTTPS, a fleet name and one outside in DNS, and where its exit
    leaves; then from here every public name as a stranger reaches it, its certificate checked.
    Read-only; says what fails."""
    fleet, roles, ms = load(args)
    r = Renderer(fleet, roles, out_dir_for(args, fleet), make_tc(args), ms, media_dir_for(args, fleet))
    records = r.dns_records()
    names = sorted({n for _ip, n in records if n.count(".") >= 2})        # services: <service>.<host>.<domain>
    hosts = sorted({n for _ip, n in records if n.count(".") == 1})
    failed, checked = [], 0
    # a machine outside the mesh (`vpn: false`): the master cannot reach its sites, and "000" for
    # them said nothing about the machine. They are asked on the machine itself, where its names
    # lead to its own reverse proxy (as a careful apply asks them)
    apart = []
    if has_master(fleet, roles):
        for h in fleet.hosts.values():
            if (h.role_settings_raw or {}).get("vpn") is False and h.role in roles and roles[h.role].node_type != "master":
                mine = [n for n in names if n.endswith("." + h.hostname)]
                names = [n for n in names if n not in mine]
                if mine and (not args.hosts or h.name in args.hosts):
                    apart.append((h, mine))
    masters = [h for h in fleet.select(args.hosts) if h.role in roles and roles[h.role].node_type == "master"]
    if not masters and not has_master(fleet, roles):
        # a network without a master (docs/design/no-master.md): asked from the machines that answer for the names
        for h in fleet.select(args.hosts):
            if h.role in roles and not h.validate(roles):
                rolesmod.resolve_settings(roles[h.role], h, ms)
                if "dns" in h.modules:
                    masters.append(h)
        if not masters:
            raise KiwiError("this network has no master, and none of these machines answers for the names (dns): "
                            "the name check asks from one that does")
    if not masters:
        raise KiwiError("no master among these machines: the name check asks from the master")
    for h in masters:
        rolesmod.resolve_settings(roles[h.role], h, ms)
        lookup = " ".join(hosts[:1] + ["quad9.net"])
        script = "NAMES=%s\nLOOKUP=%s\n%s" % (shlex.quote(" ".join(names)), shlex.quote(lookup), CHECK_SCRIPT)
        try:
            out = remote.run(remote.reach(h, args.ssh), script).decode(errors="replace")
        except KiwiError as e:
            print("%s: not reached: %s" % (h.name, e))
            failed.append(h.name)
            continue
        for line in out.splitlines():
            kind, _sp, rest = line.partition(" ")
            name, _sp, value = rest.rpartition(" ")
            if kind == "skip":                      # (nothing was asked: "all 0 checks pass" until 23 Dec 2026)
                print("FAILED %-7s %s: the names were not asked" % (h.name, rest))
                checked += 1
                failed.append("%s: %s" % (h.name, rest))
                continue
            if kind == "https":
                ok = value[:1] in "234"            # a redirect, a login or a refusal: nginx and the service answered
            elif kind in ("dns", "exit"):
                ok = value != "none"
            else:
                continue
            print("%s %-7s %-5s %s %s" % ("ok    " if ok else "FAILED", h.name, kind, name, value))
            checked += 1
            if not ok:
                failed.append("%s %s" % (kind, name))
    for h, mine in apart:
        said = carefulmod.answers(h, remote.reach(h, args.ssh), mine, run=remote.run, wait=0)
        away = [b for b in said if b.startswith(h.name + " (")]      # the machine itself did not answer
        if away:
            print("%s: not reached: %s" % (h.name, away[0][len(h.name) + 2:-1]))
            failed.append(h.name)
            continue
        bad = dict(b.rsplit(":", 1) for b in said if ":" in b)
        for name in mine:
            ok = name not in bad and h.name not in bad
            print("%s %-7s %-5s %s %s" % ("ok    " if ok else "FAILED", h.name, "https", name, "answers" if ok else bad.get(name, "000")))
            checked += 1
            if not ok:
                failed.append("https %s" % name)
    # the public names, asked the way a stranger asks them: from here, through the Internet's DNS, and
    # with the Internet's certificates (a public name is never one of the network's own, 2.202.0)
    domain = next((h.domain for h in fleet.hosts.values() if h.domain), "home")
    for name in public_names(r, domain) if not getattr(args, "no_public", False) else []:
        value = public_answer(name)
        ok = value[:1] in "234"
        print("%s %-7s %-5s %s %s" % ("ok    " if ok else "FAILED", "here", "https", name, value))
        checked += 1
        if not ok:
            failed.append("https %s" % name)
    if failed:
        raise KiwiError("%d of %d checks failed: %s" % (len(failed), checked + sum(1 for f in failed if " " not in f),
                                                      ", ".join(failed[:8]) + (" …" if len(failed) > 8 else "")))
    util.say("all %s pass" % util.count(checked, "check"))


# The control node's own machine applies itself as a unit of its own, which outlives the connection
# and the restart of the container that asked. %s: the command, quoted. While that unit runs, a
# second start says so and starts nothing.
SELF_APPLY = ("if systemctl is-active -q kiwi-self-apply.service 2>/dev/null; then echo 'kiwi-self-apply: running'; exit 0; fi; "
              "systemctl reset-failed kiwi-self-apply 2>/dev/null; systemd-run --collect --unit=kiwi-self-apply bash -c %s")


def self_apply(update=False, role=None, address=None):
    """What the control node's own machine runs to apply itself (SELF_APPLY). At its end, however it
    ended, its agent reports at once, as after any other apply (machineagent.after_apply): the page
    showed the report from before it, restarts that no longer waited among it (9 Dec 2026, the lab)."""
    body = "{ " + (role or run_role()) + "; }; role=$?; [ $role = 0 ] || role=${rc:-$role}"
    if update:      # (what the page runs, noted before the role, which brings a newer release itself; looked at after
        # it however it ended, and once more after the update)
        body = (OWN_NOTED + "\n" + body + "; " + OWN_LOOK
                + "; if [ $role = 0 ] || [ $role = %d ]; then { %s\n}; fi" % (NOT_UP, UPDATE_OWN_GUARDED))
    body += "; [ $role != 0 ] || { [ ! -x %s ] || %s; role=$?; }" % (startermod.DONE, startermod.DONE)
    if address:             # its fixed address at home, last (address.settle does it for every other machine): a machine that
        ip, gateway, dns = address                  # came in a lost one's place had the one its router gave it (16 Dec 2026)
        body += "; [ $role != 0 ] || ip -o -4 addr show scope global | grep -qF ' %s/' || /usr/local/bin/kiwi-stack address %s || true" % (
            ip.split("/")[0], " ".join(shlex.quote(x) for x in [ip, gateway] + dns))
    return SELF_APPLY % shlex.quote("%s; systemctl start --no-block %s.service 2>/dev/null; exit $role"
                                    % (body, agentmod.UNIT))


def own_keys_again(args, fleet, hosts, roles, ms):
    """Before the roles are made: a machine whose WireGuard key was made on it and that was installed anew gets one made here."""
    from . import machinekey, rotate
    rotate.resolve(fleet, roles, ms)        # (the masters' too, which this apply may leave out: what VPN server they have)
    st = store.Store.for_fleet(fleet.path)

    def reach(x):
        return remote.reach(x, args.ssh if x in hosts else None)
    for h, m in machinekey.lost(fleet, hosts, reach):
        try:
            machinekey.again(fleet, h, m, keep=lambda: st.exists() and st.sync(), reach=reach)
        except KiwiError as e:
            util.warn("%s: %s" % (h.name, e))


def newer_secrets(args, fleet, hosts):
    """Before the roles are made, after a rotation of the service secrets: a machine that has not taken it yet may have newer ones
    than the network had before (restored from an older backup, seedline.py). They are taken in, or its apply is refused."""
    old = {k.split("/")[2] for k in fleet.pins() if k.startswith(".old-key/machine/")}
    st = store.Store.for_fleet(fleet.path)
    for h in [h for h in hosts if h.hostname in old]:
        try:
            seedlinemod.take(fleet, h, remote.reach(h, args.ssh), keep=lambda: st.exists() and st.sync())
        except (KiwiError, seedlinemod.Older):
            pass                    # not reachable, or older still: its apply says so


def own_keys_heard(args, fleet, names):
    """The applied machines whose master heard their next WireGuard key: the one before goes."""
    from . import machinekey
    st = store.Store.for_fleet(fleet.path)
    machinekey.heard(fleet, names, keep=lambda: st.exists() and st.sync())


def cmd_apply_or_preview(args):
    """`apply`, or with --dry-run the preview of the same machines (--changed too): nothing is sent to a machine. The
    command's own: what applies as a step of something else (adopt, a RAM master's watch, update) calls cmd_apply."""
    if not getattr(args, "dry_run", False):
        return cmd_apply(args)
    if getattr(args, "changed", False):
        fleet, roles, ms = load(args)
        found = changed_since_apply(fleet, roles, Renderer(fleet, roles, out_dir_for(args, fleet), None, ms))
        if not found and not args.hosts:
            util.say("every machine has what its settings say")
            return
        args.hosts = sorted(set(args.hosts or []) | set(found))
    if not args.hosts:
        raise KiwiError("which machine? kiwi-server apply <network> <machine...>")
    return cmd_plan(args)


def refuse_older_page(h, tgt):
    """An apply brings the control page of a release onto the control node's machine. Its folder may be one that a newer
    kiwi-server changed (shape.py): a page that cannot read it is never started there. Asked of the machine first,
    before the apply changes anything on it. An image whose tag is no release's (the part's setting) is a person's."""
    if "control" not in (h.modules or []):
        return
    from . import controlsync
    said = remote.run(tgt, "cat %s 2>/dev/null || true" % shlex.quote("%s/control/%s" % (controlsync.remote_dir(h), shapemod.MARK)))
    has, wrote = shapemod.parse((said or b"").decode(errors="replace"))
    release = str((h.module_settings.get("control") or {}).get("image") or "").rpartition(":")[2]
    if has <= shapemod.SHAPE or not selfupdatemod.version(release) \
            or (wrote and selfupdatemod.version(release) >= selfupdatemod.version(wrote)):
        return
    needs = "kiwi-server %s or later" % wrote if wrote else "a newer kiwi-server"
    raise KiwiError("%s: the control node's folder was written by %s, in a form that kiwi-server %s does not read (shape %d, "
                    "it reads %d). This apply needs %s: %s" % (
                        h.name, "kiwi-server " + wrote if wrote else "a newer kiwi-server", release, has, shapemod.SHAPE, needs,
                        "Update network brings it" if os.environ.get("KIWI_CONTROL_HOST") else "update kiwi-server here first"))


def refuse_older_copy(fleet, h, tgt):
    """Before an apply changes anything on a machine: its own record of its apps with a warm standby (partstandby.RECORDS). One that
    was started here, or went from here to its standby, and this copy of the network does not know it: applied, an old copy on
    another computer stopped the app where it runs and started it with old data, or a second time (a review, 25 Dec 2026)."""
    said = remote.run(tgt, partstandby.RECORDS % {"dir": partstandby.DIR})
    unknown, over = partstandby.outdated(h, fleet_state(fleet), (said or b"").decode(errors="replace"))
    if unknown:
        part, runs_on, at = unknown[0]
        why = "%s: %s runs on %s since %s, and this copy of the network does not know it: it is an older one, and nothing was changed" % (
            h.name, part, runs_on, partstandby.clock_words(at))
        joined, on_control = to_control_node(fleet.dir), os.environ.get("KIWI_CONTROL_HOST")
        raise util.Worded("%s. %s" % (why, "Take the newer one first: kiwi-server control pull %s" % typed_path(fleet.path) if joined and not on_control else
                                      "Apply from the copy that it was switched over with; if that is lost: kiwi-server switchover %s %s --gone --yes"
                                      % (typed_path(fleet.path), part)),
                          "%s. %s" % (why, "Sync now takes the newer one" if joined and not on_control else
                                      "Restore the newest network backup" if on_control else "Apply from the controller that switched it over"))
    if over:
        remote.run(tgt, partstandby.CLEAR % {"dir": partstandby.DIR, "unit": partstandby.UNIT, "over": " ".join(over)})


def cmd_apply(args):
    """Re-render a host and run the role script on it: settings changed, a
    certificate renewed, a module added — without a reinstall."""
    fleet, roles, ms = load(args)
    if getattr(args, "changed", False):         # every machine whose role script is another now
        found = changed_since_apply(fleet, roles, Renderer(fleet, roles, out_dir_for(args, fleet), None, ms))
        if not found and not args.hosts:
            util.say("every machine has what its settings say")
            return
        args.hosts = sorted(set(args.hosts or []) | set(found))
    hosts = fleet.select(args.hosts)
    if not hosts:
        raise KiwiError("which machine? kiwi-server apply <network> <machine...>")
    if args.hosts and not args.ssh:     # a master's standbys come with it: the same master on their machines
        hosts += [s for h in list(hosts) for s in fleet.standbys(h.name) if s not in hosts]
    if args.ssh and len(hosts) != 1:
        raise KiwiError("--ssh goes with exactly one machine")
    if not args.no_run and len(hosts) == len(fleet.hosts):
        over = namesmod.settle(fleet)
        if over:            # (rendered without them: the names are in the settings as they are loaded)
            util.say("no desktop or controller uses %s any more: the control page is no longer served there" % ", ".join(over))
            args.hosts = [h.name for h in hosts]
            fleet, roles, ms = load(args)
            hosts = fleet.select(args.hosts)
    for a, part, m in partstandby.older(fleet, fleet_state(fleet)):
        if {a, m} & {h.name for h in hosts}:        # (it would stop the part where it runs, and start it with old data)
            raise KiwiError("%s was started on %s instead of %s, and this copy of the network does not know it yet: %s"
                            % (part, m, a, "it goes on in a few minutes" if os.environ.get("KIWI_CONTROL_HOST") else
                               "kiwi-server control pull %s" % typed_path(fleet.path) if to_control_node(fleet.dir) else
                               "kiwi-server switchover %s %s --gone --yes goes on with it" % (typed_path(fleet.path), part)))
    check(fleet, roles, ms, hosts)
    if not args.no_run:
        own_keys_again(args, fleet, hosts, roles, ms)
    newer_secrets(args, fleet, hosts)
    r = Renderer(fleet, roles, out_dir_for(args, fleet), make_tc(args), ms, media_dir_for(args, fleet))
    refuse_names_left_out(fleet, r, hosts)
    failed = []
    update = getattr(args, "update", False)
    r.updating = bool(update)       # (the control node updating its own machine takes the newest control image)
    # every role script first, one after the other (the renderer is not shared between threads), and the
    # rings once: then the machines themselves, several at once
    servers = None
    if any(unlock.wanted(h) for h in hosts):
        servers = unlock.ring_servers(fleet, lambda x: rolesmod.resolve_settings(roles[x.role], x, ms))
        r.scan()            # rings at another site: unlock.via through the master's relay, before binding
    scripts, views = {}, {}
    for h in hosts:
        try:
            scripts[h.name], b = r.script(h)
            views[h.name] = getattr(b, "names_view", "") if b is not None else ""
        except KiwiError as e:
            failed.append(h.name)
            util.error(e, h.name + ": ")
    from . import rotate as rotatemod
    rotatemod.note_given(fleet, ms, [h for h in hosts if h.name in scripts])       # (before a machine has them)
    # a server whose Pi-hole answers from the zone gets it with its role (zone.PUT): a RAM master after a boot has none
    from . import zone as zonemod
    names = None
    if any(views.values()) and not args.no_run:
        try:
            names = zonemod.served(fleet, roles, ms, r)
        except (KiwiError, OSError, ValueError) as e:     # (their agents fetch it; their Pi-holes answer what they had)
            util.warn("the network's names (its zone) were not made: %s" % e)
    book = threading.Lock()         # the fleet's own files: one machine's bookkeeping at a time

    def one(h, prefix):
        from . import rings as ringsmod
        if getattr(args, "new_host_key", False) and args.ssh:
            adoptmod.forget_host_key(args.ssh)      # installed anew: the key it showed before is not its key
        tgt = remote.reach(h, args.ssh)
        from . import connect as connectmod
        if not args.ssh and tgt == remote.target(h) and not connectmod.resolves(h.hostname, 5):
            # nothing of it on record and its name resolves on the VPN only: a machine met for the first time
            net = h.cfg.get("network") or {}
            addr = str(net["address"]).split("/")[0] if not net.get("dhcp", True) and net.get("address") else ""
            raise util.Worded("%s: its name %s resolves on the VPN only, and no other address of it is on record here. The "
                              "first time: kiwi-server next %s %s finds it%s; or give its address: --ssh %s@%s"
                              % (h.name, h.hostname, shown_path(args.fleet), h.name, " at " + addr if addr else "",
                                 h.admin["user"], addr or "<address>"),
                              "%s: its name %s resolves on the VPN only, and no other address of it is on record here: give "
                              "it one with Apply over IP address" % (h.name, h.hostname))
        try:
            if not args.no_run and h.target == "ucore":
                coreos_t.wait_for_ucore(h.name, tgt)    # a fresh one restarts twice by itself first
            refuse_older_page(h, tgt)       # before anything changes there
            seedlinemod.refuse(fleet, h, tgt)
            refuse_older_copy(fleet, h, tgt)        # (the last of the refusals: it also ends a record on the machine that is over)
            if not args.no_run:
                st = store.Store.for_fleet(args.fleet)
                # before the role script: its secrets must not land on a disk the old key opens
                luks.swap(h, tgt, keep=lambda: st.exists() and st.sync())
                if h.target == "armbian" and h.cfg["armbian"].get("encrypt"):
                    unlock.grow(h, tgt)     # before the role: its images do not fit the image's 2 GB root
            script = scripts[h.name]
            if not args.no_run and backupmod.carries_wireguard(h) and backupmod.put_back_wireguard(h, tgt):
                util.say("%s: its WireGuard identity is back from the network data" % h.name)
            if not args.no_run and h.target == "coreos-ram" and ram_t.put_back(h, tgt):
                util.say("%s: its certificates are back from the network data" % h.name)
            atrestmod.check(h, tgt)     # no secret onto a disk that is not encrypted (docs/security.md, Encrypted disks)
            if not args.no_run and unlock.put_data_keys(h, tgt):    # (on stdin, onto its encrypted system disk: never in the script)
                util.say("%s: the key of its data disk is on its system disk" % h.name)
            if names and views.get(h.name):
                try:
                    remote.run(tgt, zonemod.PUT, names)
                except KiwiError as e:      # its agent fetches it; until then its Pi-hole answers the names it had
                    util.warn("%s: the network's names did not reach it with its role (%s)" % (h.name, str(e).splitlines()[-1][:100]))
            util.say("%s: sending the role script to %s" % (h.name, tgt))
            remote.put(tgt, script.encode(), "/var/lib/kiwi-server/role.sh", "0700")
            if args.no_run:
                util.say("%s: in place at /var/lib/kiwi-server/role.sh — run it with: sudo bash /var/lib/kiwi-server/role.sh --force" % h.name)
                return
            def follow_ups(tgt):
                """What an apply does after the role script, over SSH, that the pieces do not carry yet (a backup
                server's WireGuard copy, Wake-on-LAN, a Tang server's stopped rings, the openers, the agent, the runbook, a
                warm standby's link, permissions). The control node's own machine runs it before it applies itself
                detached (the lab, 9 Dec 2026: a warm standby on it was never linked, the steps came after a return)."""
                if backupmod.carries_wireguard(h):
                    backupmod.keep_wireguard(h, tgt)
                    one_time_places(fleet, h, tgt)
                    vpn_off_waiting(fleet, h, tgt)
                wakemod.after_apply(h, tgt)     # its card's MAC for `wake`, and Wake-on-LAN on or off (network.wol)
                if "tang" in (h.modules or []):
                    ringsmod.after_apply(h, tgt, fleet, servers)    # its Tang servers' keys for each machine, and whom they answer for
                try:                            # its History: who applied what (kiwi-server history)
                    remote.run(tgt, "logger -t kiwi-role %s" % shlex.quote("applied: kiwi-server %s, from %s" % (
                        VERSION, os.environ.get("KIWI_ACTOR") or socket.gethostname())))
                except KiwiError:
                    pass
                asleepmod.after_apply(h, tgt)   # asleep by day, awake for the night's backups (asleep), or always awake
                if servers:     # (also one that uses no Tang server itself: the first machine on site runs one and has none, and
                    #             its network's master stayed locked while the control node was away; the lab, 16 Dec 2026)
                    from . import opener as openermod
                    openermod.after_apply(h, tgt, servers)      # opens the way for a machine away from home (openers)
                if h.role == "master":      # the boot systems' unlock tunnels end here (backlog 209, 18 Dec 2026)
                    from . import bootrelay
                    bootrelay.after_apply(h, tgt)
                agentmod.after_apply(fleet, h, tgt, ms)     # reports to the control node every minute (the agent)
                # what it does itself, as the admins wrote it (runbook.py); the fleet remembers who has lines
                from . import runbook as runbookmod
                had_book = h.name in (fleet_state(fleet).get("runbook_hosts") or [])
                booked = runbookmod.after_apply(fleet, h, tgt, r.script, had_book)
                if booked is not None and bool(booked) != had_book:
                    def book_note(state, name=h.name, on=bool(booked)):
                        hosts = set(state.get("runbook_hosts") or [])
                        (hosts.add if on else hosts.discard)(name)
                        state["runbook_hosts"] = sorted(hosts)
                    with book:
                        change_state(fleet, book_note)
                # a standby for a part: this machine gives or fetches its data. Also when it no longer does:
                # a fetcher left behind would fetch the old machine's stale copy over a part that now runs
                # here (found by the standby drill, 20 Nov 2026). The fleet remembers who has a link.
                had = h.name in (fleet_state(fleet).get("standby_links") or [])
                if had or any(h.name in (a, m) for a, _p, m in partstandby.links(fleet)):
                    gated = partstandby.after_apply(fleet, h, tgt, roles, ms, r.script)
                    has = any(h.name in (a, m) for a, _p, m in partstandby.links(fleet))

                    def gate_note(state, name=h.name, gated=gated):
                        # which of its apps wait after a boot, and the ones that went to their standby: it has its role without them
                        (state.get(partstandby.LEFT) or {}).pop(name, None)
                        if gated is not None:
                            partstandby.told(state, name)
                        if gated:
                            state.setdefault(partstandby.GATED, {})[name] = gated
                        else:
                            (state.get(partstandby.GATED) or {}).pop(name, None)
                        for machine, part, _rec in partstandby.takes(state):
                            if machine == name and gated is not None and part not in partmove._listed(h):
                                partstandby.mark(state, machine, part, "settled")
                    from . import partmove
                    with book:
                        change_state(fleet, gate_note)
                    if has != had:
                        def link(state, has=has, name=h.name):
                            names = set(state.get("standby_links") or [])
                            (names.add if has else names.discard)(name)
                            state["standby_links"] = sorted(names)
                        with book:
                            change_state(fleet, link)
                # permissions (lease.py): this machine holds them for its parts with a standby, or gives them
                # as a standby or a witness. Also when it no longer does: the fleet remembers who has them.
                from . import lease as leasemod
                had_lease = h.name in (fleet_state(fleet).get("lease_hosts") or [])
                if had_lease or any(h.name in (m, s, w) for (m, _p), (s, w) in leasemod.links(fleet, roles).items()):
                    held = leasemod.after_apply(fleet, h, tgt, roles, r.script, False)
                    if held is not None:
                        def lease_note(state, name=h.name, held=held):
                            involved = any(name in (m, s, w) for (m, _p), (s, w) in leasemod.links(fleet, roles).items())
                            hosts = set(state.get("lease_hosts") or [])
                            (hosts.add if involved else hosts.discard)(name)
                            state["lease_hosts"] = sorted(hosts)
                            leases = state.setdefault("leases", {})
                            if held:
                                leases[name] = held
                            else:
                                leases.pop(name, None)
                        with book:
                            change_state(fleet, lease_note)
                if h.target == "coreos-ram":    # RAM forgets: the fleet keeps what the next boot needs
                    ram_t.keep(h, tgt)
                    ram_t.kept_now(fleet, h.name)
            if os.environ.get("KIWI_CONTROL_HOST") == h.name:
                # its disk first (over SSH, nothing restarts): the starter's TPM gives way to the rings or the console key
                if unlock.wanted(h):
                    try:
                        unlock.bind(h, tgt, servers)
                    except KiwiError as e:
                        # a machine that serves one of its rings is away: as for any other machine, the disk keeps
                        # what it opens with until an apply after they answer (22 Nov 2026: a switch's apply of the
                        # control node's own machine failed while the machine it switched away from was gone)
                        util.warn("%s: its disk has no Clevis binding to its Tang servers yet: %s. It unlocks as before until an apply "
                                  "after they answer" % (h.name, e))
                        data_disk_keys(h, tgt, away=True)
                        if h.target in ("coreos", "ucore"):
                            unlock.drop_standin(h, tgt)
                        renew_boot_ssh(h, tgt, servers)
                elif h.target in ("coreos", "ucore"):
                    unlock.drop_standin(h, tgt)
                if not unlock.wanted(h) and (h.target in ("debian", "coreos", "ucore")
                                             or (h.target == "armbian" and h.cfg["armbian"].get("encrypt"))):
                    unlock.unbind_rings(h, tgt)     # as any other machine's: Tang servers taken out of the fleet go from its disk
                data_disk_keys(h, tgt)
                if unlock.ssh_only(h):      # its LUKS password over SSH at boot: the one machine on site most of all
                    try:
                        unlock.boot_ssh(h, tgt)
                    except KiwiError as e:
                        util.warn("%s: its boot system's SSH key is not on record: %s" % (h.name, str(e).splitlines()[-1][:160]))
                elif not unlock.wanted(h):      # Boot SSH off: out of its boot system (with Tang servers: unlock.bind)
                    unlock.boot_ssh_off(h, tgt)
                follow_ups(tgt)     # before it applies itself: this process may not outlive that
                save_store(args)    # the disk's key sealed now: the role below restarts this container
                # the control node applies itself: the role may restart the container this runs in,
                # so it runs as a unit of its own on the machine and outlives the connection
                # a machine the starter stick installed takes away what the starter needed, when the role is in
                # asked a second time while it still applies itself (a second "Set up"): that is no error,
                # the first one goes on (20 Nov 2026: "Unit kiwi-self-apply.service was already loaded")
                at_home = addressmod.wanted(h)
                out = remote.run(tgt, self_apply(update, address=at_home if at_home and at_home[1] else None)).decode(errors="replace")
                if "kiwi-self-apply: running" in out:
                    util.say("%s: it is applying itself already: nothing started a second time%s"
                             % (h.name, util.do("", "; on the machine: journalctl -u kiwi-self-apply -f")))
                    return
                util.say("%s: applying itself, detached (this page may drop for a moment)%s"
                         % (h.name, util.do("", "; on the machine: journalctl -u kiwi-self-apply -f")))
                # what it was sent, noted now: the apply goes on without this process, and a machine whose
                # role was sent counts as having it (22 Nov 2026: the control node's machine stayed
                # "changes not applied yet" after every switch)
                with book:
                    record_applied(fleet, h.name)
                    record_backup_clients(fleet, h)
                    record_rendered(fleet, h.name, script)
                    record_control_url(fleet, ms, h.name)
                return
            # only the stack changed since its last apply (a part's settings, the network's names): only
            # the stack's steps run there, its files and a restart of what changed (the owner, 22 Nov
            # 2026: "we don't need to update the whole machine")
            only = not update and stack_only(fleet, h.name, script)
            util.say("%s: applying%s (the output below is the machine's)" % (h.name, ": only its stack changed" if only else ""))
            times = "KS_TIMES=1 " if os.environ.get("KIWI_APPLY_TIMES") == "1" else ""     # each step of the role with its time
            # a unit of its own there: an apply may restart the VPN its own connection runs through
            def anew():
                return remote.reach(h, args.ssh)
            rc, tgt = remote.run_apart(tgt, times + run_role(" --stack-only" if only else "") + "; exit $rc", prefix=prefix, again=anew)
            if rc == NOT_UP and update:
                util.say("%s: newer container images into use: one may be what the container that is not up needs" % h.name)
                _rc, tgt = remote.run_apart(tgt, UPDATE_IMAGES, prefix=prefix, again=anew)
            if rc != 0:
                raise KiwiError("the role script exited with %d — %s"
                                % (rc, util.do("kiwi-role's log on its page says why", "journalctl -u kiwi-role on the machine")))
            if update:      # an apply fetches newer images; this brings them into use (only what changed restarts)
                util.say("%s: newer container images into use" % h.name)
                got, tgt = remote.run_apart(tgt, UPDATE_IMAGES, prefix=prefix, again=anew)
                if got != 0:
                    util.warn("%s: the container images were not updated — %s"
                              % (h.name, util.do("Update on its page tries again", "sudo kiwi-stack update on the machine")))
            if unlock.wanted(h):
                try:
                    unlock.bind(h, tgt, servers)
                except KiwiError as e:
                    tang_away(h, tgt, servers, e)
            elif h.target in ("coreos", "ucore"):      # the starter's TPM, on a machine with no rings: the console key instead
                unlock.drop_standin(h, tgt)
            elif h.target == "debian" and luks.uses_one_time_key(h):    # encrypted, no ring: its key only
                remote.run(tgt, unlock.INSTALL_KEY_ONLY)
            if unlock.ssh_only(h):          # no ring: its boot system's key on record at every apply too
                try:
                    unlock.boot_ssh(h, tgt)
                except KiwiError as e:
                    util.warn("%s: its boot system's SSH key is not on record: %s" % (h.name, str(e).splitlines()[-1][:160]))
            elif not unlock.wanted(h):      # Boot SSH off: out of its boot system (with Tang servers: unlock.bind)
                unlock.boot_ssh_off(h, tgt)
            if not unlock.wanted(h) and (h.target in ("debian", "coreos", "ucore")
                                         or (h.target == "armbian" and h.cfg["armbian"].get("encrypt"))):
                unlock.unbind_rings(h, tgt)     # rings taken out of the fleet: their bindings go too
                if b"removed" in remote.run(tgt, unlock.REMOVE_LEASH):     # (and a leash with them: it had nothing to watch)
                    util.say("%s: the leash is off" % h.name)
            data_disk_keys(h, tgt)
            follow_ups(tgt)
            tgt = sshport.ensure(h, tgt)     # admin.ssh_port: moved without locking anyone out
            with book:
                sca = sshca.exists(fleet)
            if sca:
                sshca.install(fleet, h, tgt)
                util.say("%s: its host certificate is signed, its sshd takes the network's user certificates" % h.name)
            tgt = addressmod.settle(h, tgt)     # last: the connection goes away with the old address
            with book:
                record_applied(fleet, h.name)
                record_backup_clients(fleet, h)
                if not args.no_run:
                    record_rendered(fleet, h.name, script)
                    record_control_url(fleet, ms, h.name)
            # the very last step: it may switch off the tunnel this session runs over
            if joinmod.joined_at(fleet, h):  # its first apply came over its one-time way onto the VPN
                try:
                    _drop_join(fleet, roles, ms, h, tgt)
                except KiwiError as e:
                    util.warn("%s: its one-time VPN key was not taken off the VPN: %s" % (h.name, e))
            util.say("%s: applied" % h.name)
        except KiwiError as e:
            with book:
                failed.append(h.name)
            util.error(e, h.name + ": ")

    moves = control_url_moves(fleet, ms, scripts) if not args.no_run else ""
    if moves:
        util.say(moves)
    away, alone, behind = [], [], []

    def first_not_well(h):
        """{its first master: why} for a standby master that still runs with the keys of its time in use (masters.changing) and would give
        them up now, while that one does not carry the network. Asked for by itself it is applied all the same: a person's word."""
        if args.ssh or args.no_run or len(hosts) == 1 or h not in mastersmod.changing(fleet):
            return {}
        why = "is not well" if h.standby_of in failed + away else carefulmod.look(
            fleet.hosts[h.standby_of], remote.run, remote.reach, carefulmod.WAIT if h.standby_of in [x.name for x in hosts] else 0)
        return {h.standby_of: why} if why else {}
    if getattr(args, "careful", False) and not args.ssh and not args.no_run:
        # one machine after the other, the least important first, each asked before the next; the first
        # that fails stops it (careful.py)
        todo = carefulmod.order(fleet, roles, [h for h in hosts if h.name in scripts], r, me=os.environ.get("KIWI_CONTROL_HOST"))
        util.say("one after the other, each asked before the next: %s" % ", ".join(h.name for h in todo))
        # two masters in use: one after the other, the second only when the first is back, never both away (careful.py)
        in_use = fleet.masters() if len(fleet.masters()) > 1 else []
        state = {}                      # a master in use this apply took or found away: why it is not well, "" when it is
        # a master asked for by itself is applied while the other one is away (docs/design/two-masters.md): that is a
        # person's word, never the control node's own job for a master whose update waited (KIWI_CONTROL_OWN, control._run)
        alone_asked = len(todo) == 1 and os.environ.get("KIWI_CONTROL_OWN") != "1"

        def others_carry(h):
            if not alone_asked:         # (one that was well is asked again: an upload lies between, up to an hour)
                _others_carry(h, in_use, {n: why for n, why in state.items() if why})
        for i, h in enumerate(todo):
            left = ", ".join(x.name for x in todo[i + 1:]) or "none"
            mine = h.name in [m.name for m in in_use]

            def send(h=h):              # its role once more, after a start from another OS image
                one(h, "")
                if h.name in failed:
                    failed.remove(h.name)
                    raise KiwiError("its role failed")
            if h.target == "coreos-ram" and getattr(args, "reboot", False) and renewmod.record(fleet_state(fleet), h.name):
                # a change of its OS image that broke off: first to its end, whatever state the machine is in
                try:
                    ended, why = finish_image(args, fleet, h, send, lambda h=h: carefulmod.unwell(h, remote.reach(h), []), lambda h=h: others_carry(h))
                except renewmod.NotNow as e:
                    behind.append(h.name)
                    util.warn("%s: skipped: %s" % (h.name, e))
                    if mine:
                        state[h.name] = "is not back"
                    continue
                if ended == "back":
                    raise KiwiError("%s is back from its reboot, and on the OS image before: the newer one did not work there (%s). "
                                    "Stopped here. Not touched: %s" % (h.name, why, left))
            try:                        # a machine that does not answer is left out: nothing changes there
                remote.run(remote.reach(h), "true")
            except KiwiError as e:
                if mine:
                    state[h.name] = "is unreachable"
                if asleepmod.now_asleep(h) or h.cfg.get("on_demand"):
                    # off as it should be (its sleep window, or it runs on demand): no failure of the update (research,
                    # 13 Dec 2026: one such machine made every update end "failed"); the control node brings it its
                    # update when it is back
                    util.say("%s is asleep: skipped, nothing changed there (it gets its update when it is back)" % h.name)
                    continue
                away.append(h.name)
                util.warn("%s is unreachable: skipped, nothing changed there (%s)" % (h.name, str(e).splitlines()[-1][:120]))
                continue
            # the other master is away or not well: this one carries everyone and is left alone, unless asked for by itself
            if mine:                    # (and the other one's own maintenance window waits from here on: turns.py)
                carefulmod.claim(h, remote.run, remote.reach)
            gone = carefulmod.other_masters_gone(h, in_use, state, lambda m: carefulmod.look(m, remote.run, remote.reach)) \
                if mine and not alone_asked else first_not_well(h)
            if gone:
                alone.append(h.name)
                util.warn("%s is the only master left: skipped, nothing changed there (%s; it gets its update when %s back and well)"
                          % (h.name, ", ".join("%s %s" % (n, why) for n, why in sorted(gone.items())),
                             " and ".join(sorted(gone)) + (" is" if len(gone) == 1 else " are")))
                if mine:
                    carefulmod.unclaim(h, remote.run, remote.reach)
                continue
            before, began = (carefulmod.heard(h, remote.reach(h)), time.time()) if mine else (None, 0)
            asked, master = carefulmod.to_ask(r, roles, h)        # (a standby master: its containers only)
            own, silent = asked, []
            if master:
                # the sites that do not answer through it before its apply (a machine that is off) do
                # not stop the apply after it: asked once now, without waiting (28 Nov 2026, lemonaide off)
                every = carefulmod.names_through(r, fleet, h)
                silent = carefulmod.silent(h, remote.reach(h), every)
            one(h, "")
            if h.name in failed:
                raise KiwiError("%s failed: stopped here. Not touched: %s" % (h.name, left))
            if h.name == os.environ.get("KIWI_CONTROL_HOST"):
                # the control node's own machine applies itself, detached, and restarts the page this job runs in: asked
                # now, its services are the ones from before, and a reboot from here would cut its own apply and image
                # update (research, 13 Dec 2026). A reboot its OS update needs comes in its own maintenance window
                util.say("%s: it has no service to ask now: it applies itself and restarts the control page; a reboot its OS "
                         "update needs comes in its maintenance window" % h.name)
                continue
            bad = carefulmod.answers(h, remote.reach(h), asked)
            through = ""
            if not bad and master:
                # its VPN server may have restarted: the network's sites answer through it again first
                asked = [n for n in every if n not in silent]
                gone = carefulmod.answers(h, remote.reach(h), asked, script=carefulmod.MESH_SCRIPT) if asked else []
                if carefulmod.NO_DNS in gone:
                    raise KiwiError("%s is applied, and its Pi-hole does not run: the network's services cannot be asked through "
                                    "it. Stopped here. Not touched: %s" % (h.name, left))
                if gone:
                    raise KiwiError("%s is applied, and from it these services of the network do not answer: %s. Stopped "
                                    "here. Not touched: %s" % (h.name, ", ".join(gone), left))
                if asked:
                    through = "; the network's %s through it%s" % (
                        util.count(len(asked), "service answers", "services answer"),
                        " (not %s, silent before its apply too)" % ", ".join(silent) if silent else "")
                elif every:
                    through = "; none of the network's services answered through it before its apply: not asked"
            if bad:
                sick = [b.rsplit(":", 1)[0] for b in bad if b.endswith(":unhealthy")]
                sites = [b for b in bad if not b.endswith(":unhealthy")]
                what = ([("of its services these do not answer: %s" % ", ".join(sites))] if sites else []) \
                    + ([("%s unhealthy" % util.count(len(sick), "container reports", "containers report") + ": " + ", ".join(sick))] if sick else [])
                raise KiwiError("%s is applied, and %s. Stopped here. Not touched: %s" % (h.name, "; ".join(what), left))
            util.say("%s: %s, no container reports unhealthy%s" % (h.name, "its %s" % util.count(len(asked), "service answers", "services answer")
                                                            if asked else "it has no service to ask", through))
            if getattr(args, "reboot", False) and h.target == "coreos-ram":
                # nothing is ever staged on a system in RAM: a newer image, and a start from it (renew.py)
                looks = []                  # what is not well there, look by look: the first one is from before the new image

                def well(h=h, own=own, looks=looks):
                    looks.append(carefulmod.unwell(h, remote.reach(h), own))
                    return looks[-1]
                try:
                    if renew_image(args, fleet, roles, ms, r, h, send, well, lambda h=h: others_carry(h)):
                        began = time.time()
                        bad = [x for x in carefulmod.unwell(h, remote.reach(h), own, [n for n in every if n not in silent] if master else [])
                               if carefulmod.which(x) not in [carefulmod.which(b) for b in looks[0]]]
                        if bad:
                            raise KiwiError("%s is back from its reboot, and not well: %s. Stopped here. Not touched: %s"
                                            % (h.name, ", ".join(bad), left))
                except renewmod.NotNow as e:
                    behind.append(h.name)
                    util.warn("%s: %s" % (h.name, e))
                except KiwiError as e:
                    raise e if "Not touched: " in str(e) else KiwiError("%s. Stopped here. Not touched: %s" % (str(e).rstrip("."), left))
            elif getattr(args, "reboot", False):
                # its system's update waits for a restart: now, and the next machine waits until it is back with
                # its disk open, its rings answering and its sites and services well (careful.py)
                needs, boot = carefulmod.needs_restart(h, remote.reach(h))
                itself = needs and self_unlock_for_update(h)
                opened = needs and planned_open(fleet, roles, ms, h)     # Planned restarts: its Tang servers answer for it first
                why = carefulmod.kept_from_restart(h, remote.reach(h), opened=opened) if needs else ""
                if why:
                    if itself:
                        self_unlock_over(h)
                    if opened:
                        planned_over(fleet, roles, ms, h)
                    util.say("%s: its OS update waits for a reboot, but %s: not rebooted (Restart on its page when it can "
                             "be unlocked)" % (h.name, why))
                elif needs:
                    util.say("%s: its OS update waits for a reboot: rebooting it" % h.name)
                    try:
                        carefulmod.restart_and_wait(h, lambda: remote.reach(h), boot)
                    except KiwiError:
                        if itself:              # (it runs on, or it is away: then the next start ends it)
                            self_unlock_over(h)
                        raise
                    if opened:                  # it runs again: its planned minutes are over now
                        planned_over(fleet, roles, ms, h)
                    ports = carefulmod.ring_ports(h)
                    bad = carefulmod.unwell(h, remote.reach(h), own, [n for n in every if n not in silent] if master else [])
                    if bad:
                        raise KiwiError("%s is back from its reboot, and not well: %s. Stopped here. Not touched: %s"
                                        % (h.name, ", ".join(bad), left))
                    util.say("%s: back from its reboot, its disk unlocked%s, its services and containers well" % (
                        h.name, ", its %s" % util.count(len(ports), "Tang server answers", "Tang servers answer") if ports else ""))
            if mine:
                # before the other master's turn: its VPN server and its Pi-hole are back, it no longer says that it
                # stops (kiwi-stack's ks_leave), its peers shook hands with it again, and it reported to the control node
                state[h.name] = "is not back"       # (until it is: whatever ends this, the other one is left alone)
                bad = carefulmod.master_back(h, remote.reach(h), before)
                if not bad and not carefulmod.reported_since(os.environ.get("KIWI_AGENT_REPORTS"), h.name, began):
                    bad = ["it has not reported to the control node since"]
                if bad:
                    raise KiwiError("%s is applied, and %s. Stopped here. Not touched: %s" % (h.name, "; ".join(bad), left))
                state[h.name] = ""
                carefulmod.unclaim(h, remote.run, remote.reach)     # (one that is not back keeps it: the other one stays up)
                util.say("%s: its VPN server and its Pi-hole are back%s" % (
                    h.name, ", %s shook hands with it" % util.count(len(before[1]), "peer", "peers") if before[1] else ""))
        hosts_waves = []
    else:
        hosts_waves = apply_waves(fleet, roles, [h for h in hosts if h.name in scripts])
    for wave in hosts_waves:
        if len(wave) == 1 or args.ssh:
            for h in wave:
                gone = carries_alone(h.name, [m.name for m in fleet.masters()], failed + away)
                if gone:                        # never both down
                    failed.append(h.name)
                    util.error("not applied: %s is not well, and %s carries the network alone. Apply %s by itself to do it all the same"
                               % (" and ".join(gone), h.name, h.name), h.name + ": ")
                    continue
                gone = first_not_well(h)
                if gone:
                    failed.append(h.name)
                    util.error("not applied: %s, and %s keeps its own VPN server keys until it is well. Apply %s by itself to do it all the same"
                               % (" ".join(next(iter(gone.items()))), h.name, h.name), h.name + ": ")
                    continue
                # two masters in use, and the other one's turn comes after this one's: it waits until this one is back (careful.py)
                pair = [m.name for m in fleet.masters()] if len(fleet.masters()) > 1 and not args.ssh and not args.no_run else []
                later = [x.name for w in hosts_waves[hosts_waves.index(wave) + 1:] for x in w if x.name in pair] if h.name in pair else []
                before = ("", [])
                if later:
                    with contextlib.suppress(KiwiError):        # (one that is unreachable: its apply says so)
                        before = carefulmod.heard(h, remote.reach(h))
                one(h, "")
                bad = carefulmod.master_back(h, remote.reach(h), before) if later and h.name not in failed else []
                if bad:
                    failed.append(h.name)
                    util.error("applied, and %s" % "; ".join(bad), h.name + ": ")
            continue
        util.say("at once: %s" % ", ".join(h.name for h in wave))
        with concurrent.futures.ThreadPoolExecutor(max_workers=at_once(len(wave), getattr(args, "at_once", None))) as pool:
            list(pool.map(lambda h: one(h, h.name), wave))
    if not args.no_run:
        own_keys_heard(args, fleet, [h.name for h in hosts if h.name not in failed])
        mastersmod.applied(fleet, [h.name for h in hosts if h.name not in failed + away + alone])
        accounts_again(args, fleet, roles, ms, {h.name for h in hosts if h.name not in failed + away + alone})
    for server, new in sorted(backup_untold(fleet).items()):
        util.warn("%s does not take the backups of %s yet: %s"
                  % (server, ", ".join(new), util.do("Apply on its page", "kiwi-server apply %s %s" % (shown_path(fleet.path), server))))
    others = changed_since_apply(fleet, roles, r, skip={h.name for h in hosts})
    if others:          # what this change reaches beyond the machines just applied
        util.warn("%s ha%s changes not applied yet: %s"
                  % (", ".join(others), "s" if len(others) == 1 else "ve",
                     util.do("Apply on Overview", "kiwi-server apply %s --changed" % shown_path(fleet.path))))
    if failed:
        raise KiwiError("failed: %s" % ", ".join(failed))
    if away or alone or behind:
        raise KiwiError("; ".join(([("were unreachable and skipped: %s" % ", ".join(away))] if away else [])
                                  + ([("left alone as the only master: %s" % ", ".join(alone))] if alone else [])
                                  + ([("not on the newest OS image: %s" % ", ".join(behind))] if behind else [])))


def self_unlock_for_update(h, run=remote.run, reach=remote.reach):
    """Self-unlock for updates, right before the restart an update needs: is it on? Not: said, and it is the update as without it."""
    if not selfunlock.updates(h) or unlock._way(h) in ("not encrypted", "in RAM"):
        return False
    try:
        selfunlock.turn_on(h, reach(h), why=selfunlock.UPDATE, run=run)
    except KiwiError as e:
        util.say(str(e).splitlines()[-1])
        return False
    util.say("%s: Self-unlock is on for its reboot" % h.name)
    return True


def self_unlock_over(h, run=remote.run, reach=remote.reach):
    """Self-unlock for an update that does not restart the machine after all: taken back, a person's own left on."""
    try:
        selfunlock.turn_off(h, reach(h), selfunlock.UPDATE, run=run)
    except KiwiError as e:
        util.warn(str(e).splitlines()[-1])


def renew_boot_ssh(h, tgt, servers):
    """SSH in its boot system brought up to date though not all of its Tang servers answer: that is when Unlock disk is
    needed, and a boot system from an older release may not take the LUKS password (the owner's lemonaide, 24 Dec 2026: an
    update left it as it was, and after the restart only its keyboard opened the disk)."""
    if not h.cfg["unlock"].get("ssh"):
        unlock.boot_ssh_off(h, tgt)         # (off: out of its boot system, backlog 535)
        return
    try:
        if not unlock.debian_like(h):       # CoreOS brings up no network there unless its boot is told to
            remote.run(tgt, unlock.BOOT_NETWORK_COREOS, ("\n".join(unlock.boot_network_kargs(h)) + "\n").encode())
        unlock._initramfs_ssh(h, tgt, servers)
    except KiwiError as e:
        util.warn("%s: its Boot SSH was not updated (%s): after a restart Unlock disk may not open it, its LUKS password at its "
                  "console does" % (h.name, str(e).splitlines()[-1][:160]))


def tang_away(h, tgt, servers, e):
    """An apply whose Clevis binding was not made or checked, as not every Tang server of the machine answered (`e`)."""
    # its rings are not there yet (the machine that serves them comes later): the disk
    # keeps the key for its screen until an apply after they answer
    try:
        bound = unlock.rings_bound(h, tgt)
    except KiwiError:
        bound = []
    if bound:
        # bound before, and a ring is only away now (22 Nov 2026: lychee off, and lime and papaya
        # were put to "its key only" for good): the binding stays as it is
        util.warn("%s: not all of its Tang servers answered (%s): its disk's Clevis binding stays as it was; the next "
                  "apply checks it again" % (h.name, str(e).splitlines()[-1][:120]))
    else:
        util.warn("%s: its disk has no Clevis binding to its Tang servers yet: %s. It unlocks with its LUKS password until an apply "
                  "after they answer" % (h.name, e))
    if not bound and h.target in ("coreos", "ucore"):
        unlock.drop_standin(h, tgt)
    elif not bound:
        remote.run(tgt, unlock.INSTALL_KEY_ONLY)
    data_disk_keys(h, tgt, away=True)
    renew_boot_ssh(h, tgt, servers)


def at_once(n, asked=None):
    """How many machines are worked on at the same time: all of them (the owner, 20 Nov 2026: "why
    not n+1"). The work is done on the machines; this computer waits for them. `--at-once N` or
    KIWI_AT_ONCE=N says fewer, for a small control node or a thin uplink."""
    try:
        limit = int(asked or os.environ.get("KIWI_AT_ONCE") or 0)
    except ValueError:
        limit = 0
    return max(1, min(n, limit) if limit > 0 else n)


def carries_alone(name, masters, broken):
    """The masters in use that this apply found away or left not well, when `name` is a master in use too: it carries everyone
    now, and an apply may restart it. Nothing for any other machine."""
    return [n for n in masters if n in broken and n != name] if name in masters else []


def apply_waves(fleet, roles, hosts):
    """The machines to apply in turns: the masters (and their standbys) one after the other; then the
    machines that answer for names or open disks (dns, tang), at once; then all the rest at once; the
    control node that runs this last, as its apply restarts what runs it."""
    me = os.environ.get("KIWI_CONTROL_HOST")
    masters = [h for h in hosts if h.standby_of or (h.role in roles and roles[h.role].node_type == "master")]
    rest = [h for h in hosts if h not in masters and h.name != me]
    first = [h for h in rest if {"dns", "tang"} & set(h.modules or [])]
    others = [h for h in rest if h not in first]
    waves = [[h] for h in masters] + [first, others, [h for h in hosts if h.name == me]]
    return [w for w in waves if w]


def cmd_adopt(args):
    """A machine that already runs Debian (a board's own image) becomes the host, then applies."""
    fleet, roles, ms = load(args)
    hosts = fleet.select([args.host])
    if len(hosts) != 1:
        raise KiwiError("which machine? kiwi-server adopt <network> <machine> --as user@address")
    password = None
    if getattr(args, "password_stdin", False):      # its login's password, given once (Add a machine), never kept
        password = sys.stdin.readline().rstrip("\n")
        if not password:
            raise KiwiError("--password-stdin: no password on stdin")
    h = hosts[0]
    if fleet.masters() and any(waits_for_master(roles[h.role], h) or e == to_enroll(h) for e in settings_errors(roles, ms, h)):
        # a network with a master: its place on the VPN first, or its first apply has no VPN to set up; before the
        # check, which stopped at the place not there yet (the lab, 2 Dec 2026)
        util.say("%s: its VPN first" % h.name)
        rc = main(["enroll", args.fleet, h.name])
        if rc:
            raise SystemExit(rc)
        fleet, roles, ms = load(args)
        hosts = fleet.select([args.host])
    check(fleet, roles, ms, hosts)      # the fleet's mistakes before the board is touched
    if hosts[0].target == "coreos":     # a machine that runs CoreOS already (the starter stick's)
        script, _b = Renderer(fleet, roles, out_dir_for(args, fleet), make_tc(args), ms, media_dir_for(args, fleet)).script(hosts[0])
        tgt = adoptmod.run_coreos(hosts[0], getattr(args, "as"), script, key=args.key)
    else:
        tgt = adoptmod.run(hosts[0], getattr(args, "as"), new_host_key=args.new_host_key, password=password)
    util.say("%s: adopted; now its role" % hosts[0].name)
    args.hosts, args.ssh, args.no_run = [hosts[0].name], tgt, False
    cmd_apply(args)
    if hosts[0].target == "coreos":     # a starter's machine: what the starter needed goes now
        mode = "" if "control" in hosts[0].modules else " joined"
        remote.run(tgt, "sudo sh -c '[ ! -x %s ] || %s%s'" % (startermod.DONE, startermod.DONE, mode))
        util.say("%s: the starter stick's page and SSH key are gone; it is a node of the network" % hosts[0].name)


def cmd_take_in(args):
    return with_at_boot(args, _cmd_take_in)


def _cmd_take_in(args):
    """A machine started from the starter stick, waiting on the local network, taken into this
    network from here, as the control page's "Take in a machine" does:
    the code from its screen, the network's key told to it, the machine added to the fleet file with
    its address, then adopted and set up (`adopt`)."""
    from . import control as controlmod, setup as setupmod
    fleet_path = os.path.realpath(args.fleet)
    fleet_dir = os.path.dirname(fleet_path)
    fleet, _roles, _ms = load(args)
    domain = str(fleet.defaults.get("domain") or "")
    # what adding it would refuse (its name, its address, a router's address nobody knows), said before
    # the machine is told anything: one that was taken in and then refused waits until it is restarted
    modules = [m for m in (args.modules or "").split(",") if m] if getattr(args, "modules", None) is not None else None
    setupmod.add_home_machine(fleet_path, args.preset, (args.address or "").strip(), args.name or "", target="coreos",
                              gateway=args.gateway or "", dry=True, modules=modules)
    address, name = controlmod.starter_handshake(fleet_path, fleet_dir, args.address, args.code, args.preset, args.name or "", domain)
    name = setupmod.add_home_machine(fleet_path, args.preset, address, name, target="coreos", gateway=args.gateway or "",
                                     modules=modules)
    util.say("%s: adopted at %s; now it is set up" % (name, address))
    args.host, args.new_host_key = name, False
    setattr(args, "as", "core@%s" % address)
    args.key = os.path.join(fleet_dir, "secrets", "admin_ed25519")
    cmd_adopt(args)


def activity_lines(out):
    """The control node's Activity ({jobs, entries}) as lines for the terminal: its tasks, then its log."""
    def when(j):                        # a task's start is a number of seconds (a crash until 2.268.0); its id says the day
        t = j.get("started")
        if isinstance(t, (int, float)) and not isinstance(t, bool) and t:
            return util.at(t, "%Y-%m-%d %H:%M")
        return timeline.said_at(t or j.get("id"))[:16]
    lines = ["Jobs"]
    for j in out.get("jobs") or []:
        lines.append("  %-16s %-8s %s %s  (%s)" % (when(j), j.get("state") or "", j.get("action") or "",
                                                  " ".join(j.get("hosts") or []), j.get("user") or ""))
    lines.append("Audit log")
    for e in out.get("entries") or []:
        lines.append("  %-16s %s %s  (%s%s)" % (timeline.said_at(e.get("time")), e.get("what") or "",
                                               " ".join(e.get("hosts") or []),
                                               "%s (%s)" % (e["person"], e.get("user")) if e.get("person") else e.get("user") or "",
                                               ", " + e["address"] if e.get("address") else ""))
    return lines


def offboard_lines(got):
    """What offboarding a person would do (Offboarding.view), a line each: what the control page's place says."""
    from . import ui as uimod
    out = ["%-28s %-10s %s" % ("account", "ends", "disabled" + (", no admin any more" if got.get("admin") else ""))]
    out += ["%-28s %-10s %s" % ("controller:" + c["name"], "ends", "removed") for c in got.get("controllers") or []]
    out += ["%-28s %-10s %s" % ("device:" + d, "ends", "removed") for d in got.get("devices") or []]
    if not got.get("controllers"):
        out.append("%-28s %-10s %s" % ("controllers", "none", uimod.OFFBOARD_NONE))
    out += ["%-28s %-10s %s" % ("controller:" + c, "stays", "without a person") for c in got.get("unset") or []]
    out += ["%-28s %-10s %s" % ("controller:" + c["name"], "stays", uimod.offboard_named(c)) for c in got.get("named") or []]
    if got.get("last_admin"):
        out.insert(0, "%-28s %-10s %s" % ("account", "last admin", uimod.OFFBOARD_LAST))
    out += ["%-28s %-10s %s" % (s["key"], "rotate" if s["on"] else "stays", s["why"]) for s in got.get("steps") or []]
    out += ["%-28s %-10s %s: %s" % (h["key"], "by hand", h["title"], h["why"]) for h in got.get("hand") or []]
    return out


def control_spare(args, fleet_dir, key):
    """control spare NETWORK [MACHINE|off]: on the control node where there is one, else in the network file here."""
    from . import controlsync, partmove
    want = None if args.link is None else "" if args.link in ("off", "none") else args.link
    if args.gone:
        if not to_control_node(fleet_dir):
            raise KiwiError("this network has no control node to ask")
        util.say("automatic jobs start on the control node" if controlsync.gone_api(fleet_dir, key) else "the control node acts already")
        return
    if to_control_node(fleet_dir):
        try:
            got = controlsync.spare_api(fleet_dir, want, key)
        except KiwiError as e:
            fleet, _roles, ms = load(args)
            h, url = sparemod.machine(fleet), sparemod.url(fleet, ms)
            if want is None and h is not None and util.named(e, "not-in-charge", "is the control node now"):
                # it was replaced, and the one that did it does not answer here: a person who has looked may say that it is off
                got = {"machine": h.name, "url": url, "choices": [], "level": "warn", "words": "", "holds": str(e)}
            elif want is None and h is not None and util.named(e, "control-node-silent", "does not answer"):
                # the control node is silent: its spare says how old its copy is, and can take over
                at = controlsync.spare_says(controlsync.spare_way(fleet_dir, url, agentmod.places(h))).get("copy_at")
                got = {"machine": h.name, "url": url, "silent": True, "ready": bool(at), "choices": [], "level": "warn",
                       "words": "the control node does not answer. This spare %s" % (
                           "last heard from it %s" % sparemod.heard(at) if at else "has no usable copy of the network data")}
            else:
                raise
    else:
        fleet, roles, ms = load(args)
        for h in fleet.hosts.values():
            settings_errors(roles, ms, h)       # (what is wrong with another setting is not this command's: the modules are known)
        may, now = sparemod.candidates(fleet, roles), sparemod.machine(fleet)
        if want is not None:
            if want and want not in may:
                raise KiwiError("%s cannot be the spare control node: %s" % (want, "it can be %s" % ", ".join(may) if may else
                                                                             "that takes a second node with containers"))
            if want != (now.name if now else ""):
                if want and sparemod.MODULE not in ms.modules:
                    raise KiwiError("these modules have no control-spare")
                data = sparemod.chosen(fleet.raw, fleet, want)
                namesmod.assign(config.Fleet(fleet.path, copy.deepcopy(data)), ms)       # (refuses what does not go)
                partmove.write_fleet(fleet, data)
        got = {"machine": want if want is not None else now.name if now else "", "choices": may}
    if args.porcelain:
        print(json.dumps(got))
        return
    if not got.get("machine"):
        util.say("no spare control node%s" % (": it can be %s" % ", ".join(got["choices"]) if got.get("choices") else ""))
    else:
        util.say("%s is the spare control node%s" % (got["machine"], ": " + got["words"] if got.get("words") else ""))


def control_former(args, fleet_dir, key):
    """control former NETWORK [--remove NAME [--yes]]: the names the control page is still served at for desktops and controllers
    that know no other. One that is still used ends only after a yes, as on the page."""
    from . import controlsync
    if not to_control_node(fleet_dir):
        raise KiwiError("this network has no control node to ask")
    rows = controlsync.former_api(fleet_dir, None, key)
    if args.remove:
        desks, controllers = next(((x["desktops"], x["controllers"]) for x in rows if x["name"] == args.remove), ([], []))
        if (desks or controllers) and not args.yes:
            uses = "%s still use%s %s: once it ends, %s" % (
                ", ".join(desks + controllers), "" if len(desks + controllers) > 1 else "s", args.remove,
                " and ".join(["each desktop needs a new enrolment code"] * bool(desks) + ["each controller joins again"] * bool(controllers)))
            if not sys.stdin.isatty():
                raise KiwiError("%s. End it anyway: --yes" % uses)
            if input("%s. End it? [y/N] " % uses).strip().lower() not in ("y", "yes"):
                raise KiwiError("not confirmed, nothing changed")
        rows = controlsync.former_api(fleet_dir, args.remove, key)
    if args.porcelain:
        print(json.dumps({"former": rows}))
        return
    if args.remove:
        util.say("%s is not served any more with the control node's next apply" % args.remove)
    for x in rows:
        util.say("%s: %s" % (x["name"], "still used by " + ", ".join(x["desktops"] + x["controllers"])
                             if x["desktops"] or x["controllers"] else "not used any more"))
    if not rows and not args.remove:
        util.say("the control page has no former name")


def control_publish(args, fleet_dir, key):
    """control publish NETWORK [--remove NAME,NAME] [--yes]: the network that was restored on the control node from a network
    backup reaches the machines, as Publish network on its page does."""
    from . import controlsync
    if not to_control_node(fleet_dir):
        raise KiwiError("this network has no control node to ask")
    waits = controlsync.restored_api(fleet_dir, key)
    if args.porcelain and not args.yes:
        print(json.dumps({"restored": waits}))
        return
    if not waits:
        util.say("nothing waits: the control node was not restored from a network backup, or that network is published")
        return
    who = waits.get("controllers") or []
    util.say("the control node was restored from a network backup%s. The machines keep what they run until it is published"
             % (" of %s" % util.at(waits["made"], "%d %b %Y %H:%M") if waits.get("made") else ""))
    if who:
        util.say("these controllers open the secret store again: %s" % ", ".join(who))
    if not args.yes:
        util.say("publish it: kiwi-server control publish %s --yes%s" % (
            typed_path(args.fleet), " (--remove NAME,NAME: who was removed since that network backup)" if who else ""))
        return
    gone = [n.strip() for n in (args.remove or "").split(",") if n.strip()]
    controlsync.restored_api(fleet_dir, key, True, gone)
    util.say("%sthe restored network goes to the machines now" % ("removed: %s; " % ", ".join(gone) if gone else ""))


def control_take_over(args, fleet_dir, key):
    """control take-over NETWORK [--force]: asks the spare control node, with the network password. Works while the
    control node does not answer: the spare's address comes from the network data here."""
    from . import controlsync
    fleet, _roles, ms = load(args)
    h = sparemod.machine(fleet)
    if h is None:
        raise util.Worded("this network has no spare control node: kiwi-server control spare %s MACHINE" % typed_path(args.fleet),
                          "this network has no spare control node: choose one under Controllers")
    password = getpass.getpass("network password: ") if sys.stdin.isatty() else sys.stdin.readline().rstrip("\n")
    api = controlsync.spare_way(fleet_dir, sparemod.url(fleet, ms), agentmod.places(h))
    controlsync.take_over(api, password, args.force)
    was = None
    while True:
        got = controlsync.spare_says(api)
        if got.get("error"):
            raise KiwiError(got["error"] + (": --force takes over without its newest changes" if got.get("busy") else ""))
        if not got.get("taking"):
            break
        if got.get("step") and got["step"] != was:
            was = got["step"]
            util.say(was)
        time.sleep(1)
    # its page starts anew: it is the control node when it says so itself, and no silence counts as that
    from . import charge as chargemod
    until = time.monotonic() + 180
    while True:
        # (at its own addresses first: the control page's name leads to the one before until the masters have the new names, and
        # that one answers too, as the spare)
        said = chargemod.ask([u for u in (agentmod.url(fleet, ms), sparemod.url(fleet, ms)) if u], agentmod.places(h) + [None],
                             os.path.join(fleet_dir, controlsync.CA))
        if said and said["role"] == chargemod.ACTING and said["name"] == h.name:
            break
        if time.monotonic() > until:
            raise KiwiError("%s does not say that it is the control node: look at its page, %s" % (h.name, sparemod.url(fleet, ms)))
        time.sleep(2)
    util.say("%s is the control node now. Its page: %s" % (h.name, said.get("url") or agentmod.url(fleet, ms)))


def control_new_password(fleet_dir, key):
    """control new-password NETWORK: the network password is forgotten. The recovery key and the new password, asked for, or
    a line each on stdin (Kiwi Server): the control node checks the one and takes the other (POST /api/recover), with its
    secret store open or closed. A push does not change that password (Control._push_checked)."""
    from . import controlsync
    if sys.stdin.isatty():
        recovery, new, again = [getpass.getpass(q) for q in ("recovery key: ", "new network password (12 or more): ", "the same again: ")]
    else:
        recovery, new = [sys.stdin.readline().rstrip("\n") for _ in range(2)]
        again = new
    if new.strip() != again.strip():
        raise KiwiError("the two new passwords are not the same")
    api, _key = controlsync.api_for(fleet_dir, key, timeout=120)
    status, out = api.call("POST", "/api/recover", {"recovery": recovery, "new": new})
    if status != 200:
        raise KiwiError((out or {}).get("error") or "the control node refused (%d)" % status)
    util.say("the new network password is set: log in on the control page with it")


def control_credential_reset(args, fleet_dir, key):
    """control credential-reset NETWORK [ask|confirm|stop|finish]: the network password and the recovery key are both lost
    (credreset.py). Without a word: how it stands. confirm, stop [BY@AT]: that request only, as it was shown (Kiwi Server);
    without it, confirm says who asked and asks back. finish: the new recovery key is made and kept here, then the new
    password; on stdin (Kiwi Server) a line each."""
    from . import controlsync, ui
    what = args.link or ""
    if what not in ("", "ask", "confirm", "stop", "finish"):
        raise KiwiError("ask, confirm, stop or finish")
    api, key = controlsync.api_for(fleet_dir, key, timeout=120)
    if what in ("confirm", "stop"):
        by, _at, at = (getattr(args, "more", None) or [""])[0].rpartition("@")
        if not by:
            r = controlsync.reset_api(api)
            if r["state"] == "none":
                raise KiwiError("no credential reset is under way")
            by, at = r["by"], r["at"]
            asked = "%s%s asked for a credential reset on %s" % (by, " (%s)" % r["person"] if r.get("person") else "",
                                                                  util.at(at, "%d %b %H:%M"))
            if what == "confirm":
                if not sys.stdin.isatty():
                    raise KiwiError("%s: confirm it with %s@%d" % (asked, by, at))
                if input("%s, and sets a new network password and recovery key at once with your yes. Confirm? [y/N] " % asked
                         ).strip().lower() not in ("y", "yes"):
                    raise KiwiError("nothing was confirmed")
        elif not at.isdigit():
            raise KiwiError("a request is NAME@TIME, as `control credential-reset --porcelain` gives them (by, at)")
        r = controlsync.reset_api(api, what, {"by": by, "at": int(at)})
    elif what != "finish":
        r = controlsync.reset_api(api, what, key=key if what == "ask" else None)
    if what != "finish":
        if args.porcelain:
            print(json.dumps(r))
            return
        said = {"none": "no credential reset is under way", "ready": "%s can finish the credential reset now" % r.get("by"),
                "waiting": "%s asked for a credential reset: %s left. Any controller can stop it" % (r.get("by"), ui.short(r.get("left") or 0))}
        util.say({"ask": "asked: every controller and admin is told. ", "stop": "stopped: "}.get(what, "") + said[r["state"]])
        return
    r = controlsync.reset_api(api)
    if "finish" not in r["can"]:
        raise KiwiError("the credential reset cannot be finished here now: %s" % (
            "none is under way" if r["state"] == "none" else "%s asked for it" % r["by"] if not r.get("mine") else "%s left" % ui.short(r["left"])))
    st = store.Store(fleet_dir)
    if sys.stdin.isatty():
        secret = store.keygen(st.pq())[0]
        new, again = [getpass.getpass(q) for q in ("new network password (12 or more): ", "the same again: ")]
        if new.strip() != again.strip():
            raise KiwiError("the two new passwords are not the same")
        if not keeper(None)(secret):
            raise KiwiError("nothing changed: the new recovery key was not typed back")
    else:
        secret, new = [sys.stdin.readline().strip() for _ in range(2)]
    if not store.is_identity(secret) or store.is_pq(secret) != st.pq():
        raise KiwiError("that is not a recovery key of this secret store's kind")
    controlsync.reset_finish(fleet_dir, os.path.basename(args.fleet), api, key, new, secret, r["at"])
    util.say("the new network password and the new recovery key are in place, and every login of the control page ended")


def control_charge(args, fleet_dir):
    """control charge NETWORK register|look|hand|undo|finish|swap|forget: the steps of a takeover that reach a machine, or
    the fleet file. JSON for the process that asked."""
    from . import charge as chargemod, controlsync, partmove, takeover
    fleet, roles, ms = load(args)
    for h in fleet.hosts.values():
        settings_errors(roles, ms, h)
    old, op = agentmod.control_host(fleet), args.link
    masters = [h for h in fleet.hosts.values() if h.role in roles and roles[h.role].node_type == "master"]

    def told(number, name):
        ways = {}
        for h in masters:
            try:
                ways[h.name] = remote.reach(h, args.ssh)
            except (KiwiError, OSError):
                pass
        return chargemod.register(remote.run, ways, number, name)
    if op == "register":
        return {"all": [h.name for h in masters], "said": told(args.number or 0, args.name)}
    if op == "swap":
        if args.name not in fleet.hosts:
            raise KiwiError("%s is no machine of this network" % args.name)
        me = fleet.hosts[args.name]
        if old is not None and old.name == me.name:
            return {"changed": False}
        data = sparemod.swapped(fleet.raw, fleet, old.name if old else "", me.name)
        namesmod.assign(config.Fleet(fleet.path, copy.deepcopy(data)), ms)
        accounts = os.path.join(fleet_dir, "secrets", "accounts")
        for part in ("control", "control-page"):        # its page's clients at the network's accounts: the name is the same
            src, dst = (os.path.join(accounts, "%s-%s.json" % (n, part)) for n in (old.name if old else "", me.name))
            # (one there from an earlier turn is old: the client may have a new secret since)
            if os.path.isfile(src) and not (os.path.isfile(dst) and util.read_text(dst) == util.read_text(src)):
                util.write_text(dst, util.read_text(src), 0o600)
        partmove.write_fleet(fleet, data)
        return {"changed": True, "before": old.name if old else ""}
    if op == "forget":
        h = fleet.hosts.get(args.name)
        if h is None:
            return {"state": "gone"}
        return {"state": remote.run(remote.reach(h, args.ssh), sparemod.FORGET % {"dir": shlex.quote(controlsync.remote_dir(h))},
                                    None, timeout=60).decode().strip() or "?"}
    me = os.environ.get("KIWI_CONTROL_HOST") or args.name or ""
    if old is None or old.name == me:
        return {"state": "none", "old": "", "numbers": []}
    if op == "hand":
        out = {"old": old.name, "at": agentmod.places(old), "numbers": [],
               "urls": [u for u in (sparemod.url(fleet, ms), agentmod.url(fleet, ms)) if u]}
        try:
            here = fleet.hosts.get(me)
            out.update(takeover.hand(old, remote.reach(old, args.ssh), args.dir, args.force, remote.run,
                                     takeover.asked_at(out["urls"], agentmod.seen_from(old, here) if here else [])))
        except (KiwiError, OSError) as e:
            out.update(state="silent", why=(str(e).splitlines() or ["?"])[-1][:200])
        out["numbers"] = [k[0] for k in told(chargemod.LOOK, "look").values() if k]
        return out
    script = takeover.UNDO if op == "undo" else takeover.FINISH if op == "finish" else None
    if script is None:
        raise KiwiError("control charge NETWORK register|hand|undo|finish|swap|forget")
    named = {"dir": shlex.quote(controlsync.remote_dir(old))}
    if op == "finish":
        named["charge"] = shlex.quote(json.dumps({"role": chargemod.SPARE, "number": args.number, "name": args.name}, sort_keys=True))
    return {"state": remote.run(remote.reach(old, args.ssh), script % named, None, timeout=120).decode().strip()}


def asks_to_join(fleet, r):
    """A request to join through the synced folder, as a line."""
    return "%s (the computer %s) asks to join as controller. Its key's fingerprint: %s. When that computer shows the same: kiwi-server control accept %s %s" % (
        r["name"], r["host"], r["fingerprint"], fleet, r["name"])


def accepted_key(found, name, fingerprint=None):
    """The fingerprint of the key a person lets in: the one they give, else asked at the terminal."""
    r = next((r for r in found if r["name"] == name), None)
    if fingerprint or not r:                # (none asks: answer says so)
        return fingerprint
    if not sys.stdin.isatty():
        raise KiwiError("the key of %s has the fingerprint %s. When that computer shows the same: add --fingerprint %s" % (name, r["fingerprint"], r["fingerprint"]))
    if input("The key of %s has the fingerprint %s. Does that computer show the same? [y/N] " % (name, r["fingerprint"])).strip().lower() not in ("y", "yes"):
        raise KiwiError("nothing was accepted")
    return r["fingerprint"]


def cmd_control(args):
    """The fleet to the control node or back; or this computer asks to become a controller."""
    from . import controlsync
    if getattr(args, "dry_run", False) and (args.action != "offboard" or args.mark):
        raise KiwiError("--dry-run is for control offboard, without --mark: nothing is done")
    fleet_path = os.path.abspath(args.fleet)
    fleet_dir, fleet_name = os.path.dirname(fleet_path), os.path.basename(fleet_path)
    key = None
    if args.identity and args.action != "join":
        st_here = store.Store.for_fleet(fleet_path)
        key = store.key_in_file(args.identity, st_here.pq() if st_here.exists() else None)
    me = args.name or socket.gethostname().split(".")[0].lower()
    folder = args.dir or (None if args.ssh else controlsync.folder_of(fleet_dir))
    if args.action == "join" and args.dir:      # through a synced folder: ask, then (once accepted) fetch
        if controlsync.folder_of(fleet_dir):
            if args.identity and os.path.isfile(args.identity):
                key = store.Store.for_fleet(args.fleet).identity(args.identity)
            try:
                n = controlsync.pull_dir(fleet_dir, fleet_name, args.dir, args.force, key)
            except util.NamedError as e:
                if e.name != "join-not-accepted":
                    raise
                me, public, new = controlsync.ask_again(fleet_dir, args.dir, args.name, key)
                if not new:
                    if args.porcelain:
                        print(json.dumps({"state": "asks", "name": me, "fingerprint": store.fingerprint(public)}))
                    raise
            else:
                if args.porcelain:
                    print(json.dumps({"state": "joined"}))
                util.say("accepted: the network data is in %s (%d files) and stays in sync with kiwi-server control pull / push"
                         % (fleet_dir, n or 0))
                return
        else:
            public = controlsync.request_join(fleet_dir, args.dir, me, args.identity)
        if args.porcelain:
            print(json.dumps({"state": "asks", "name": me, "fingerprint": store.fingerprint(public)}))
        util.say("%s asks to join as controller %s. On a controller of the network, accept it when it shows the fingerprint %s too (Kiwi Server "
                 "shows the request, or: kiwi-server control accept <network> %s). Then run this command again here."
                 % (socket.gethostname(), me, store.fingerprint(public), me))
        return
    if args.action == "settings":   # Kiwi Server's Save: what a person changed, as the page's Settings sends it
        control_settings(args, fleet_dir, fleet_name, key)
        return
    if args.action == "diff":       # this copy against the other side's, before saying which counts
        st = store.Store.for_fleet(fleet_path)
        k = key or store.keyring_key(st.store_id())
        if args.unsent:                 # a control node that was replaced, and what it never sent (takeover.keep_unsent)
            fleet, roles, ms = load(args)
            h = sparemod.machine(fleet)
            if h is None:
                raise KiwiError("this network has no spare control node")
            settings_errors(roles, ms, h)
            tgt, there = remote.reach(h, args.ssh), controlsync.remote_dir(h) + "/unsent"
            newest = remote.run(tgt, "ls -1 %s 2>/dev/null | sort -n | tail -n 1" % shlex.quote(there)).decode().strip()
            if not re.fullmatch(r"\d+-[0-9a-f]+", newest):
                raise KiwiError("%s keeps no changes that were never sent" % h.name)
            got, back = controlsync._fetch(tgt, there + "/" + newest), False
        elif args.ssh or not (controlsync.remote_of(fleet_dir) or folder):
            fleet, roles, ms = load(args)
            for x in fleet.hosts.values():
                if x.role in roles:
                    rolesmod.resolve_settings(roles[x.role], x, ms)
            h = controlsync.control_host(fleet, args.to)
            got, back = controlsync.other_copy(fleet_dir, host=h, tgt=remote.reach(h, args.ssh))
        else:
            got, back = controlsync.other_copy(fleet_dir, key=k)
        from_folder = not (args.unsent or args.ssh or controlsync.remote_of(fleet_dir)) and folder
        rows = controlsync.compare(fleet_dir, fleet_name, got, k, controlsync.FOLDER_STAMP if from_folder else controlsync.STAMP, back)
        if args.porcelain:
            print(json.dumps({"differences": rows}, indent=2))
            return
        if not rows:
            util.say("the network data here and there is the same")
        words = {"here": "changed on this controller", "there": "changed there", "both": "changed on both sides",
                 "unknown": "differs"}
        for r in rows:
            print("%s: %s%s" % (r["path"].replace("secrets/", "secret "), words[r["who"]],
                                "" if r["state"] == "changed" else " (%s)" % r["state"]))
            for line in r["lines"]:
                print("    " + line)
        return
    if args.action in ("requests", "accept", "deny"):
        if not folder:
            raise util.Worded("this network keeps no synced folder: kiwi-server control push <network> --dir FOLDER first",
                              "this network keeps no synced folder yet")
        if args.action == "requests":
            found = controlsync.requests(folder)
            if args.porcelain:
                print(json.dumps({"folder": folder, "requests": found}))
            else:
                for r in found:
                    print(asks_to_join(args.fleet, r))
                if not found:
                    util.say("nobody asks to join as controller")
            return
        if not args.link:
            raise KiwiError("which controller? kiwi-server control %s <network> <name>" % args.action)
        controlsync.answer(fleet_dir, fleet_name, folder, args.link, args.action == "accept",
                           accepted_key(controlsync.requests(folder), args.link, args.fingerprint) if args.action == "accept" else None)
        util.say("%s can open the network data now; it fetches it with its next sync" % args.link if args.action == "accept"
                 else "%s was denied" % args.link)
        return
    # (a fleet that keeps a synced folder reaches its first control node too: --ssh says where it is.
    # Until 2 Dec 2026 a push went to the folder whatever was said)
    if args.action in ("push", "pull") and folder and (args.dir or not controlsync.remote_of(fleet_dir)) \
            and not (args.ssh or getattr(args, "to", None)):
        if args.action == "push":
            n = controlsync.push_dir(fleet_dir, fleet_name, folder, args.force, keep=getattr(args, "keep", None))
            util.say("the folder %s holds this network data now (%d files, encrypted)" % (folder, n))
            waiting = controlsync.requests(folder)
            for r in waiting:
                util.say(asks_to_join(args.fleet, r))
        else:
            n = controlsync.pull_dir(fleet_dir, fleet_name, folder, args.force, key, keep=getattr(args, "keep", None))
            util.say("nothing new there: the network data here is newer, kiwi-server control push %s sends it" % fleet_name if n is None else "%d files from %s: the network data here is the folder's now" % (n, folder) if n else "in sync with %s" % folder)
        return
    if args.action == "former":         # the control page's former names (names.former): listed; --remove NAME ends one
        control_former(args, fleet_dir, key)
        return
    if args.action == "publish":        # a network restored on the control node from a network backup: shown; --yes publishes it
        control_publish(args, fleet_dir, key)
        return
    if args.action == "spare":          # the spare control node (spare.py): which machine, how old its data is; MACHINE or off
        control_spare(args, fleet_dir, key)
        return
    if args.action == "take-over":      # a person: the spare becomes the control node (takeover.py)
        control_take_over(args, fleet_dir, key)
        return
    if args.action == "new-password":   # the network password is forgotten: a new one, with the recovery key
        control_new_password(fleet_dir, key)
        return
    if args.action == "credential-reset":       # both lost: a controller asks for new ones
        control_credential_reset(args, fleet_dir, key)
        return
    if args.action == "charge":         # who is the control node (charge.py, takeover.py): run by the control node and its spare
        print(json.dumps(control_charge(args, fleet_dir)))
        return
    if args.action == "spare-send":     # the control node's own, every minute (Control.spare_tick)
        fleet, roles, ms = load(args)
        h = sparemod.machine(fleet)
        if h is None:
            print(json.dumps({"machine": ""}))
            return
        settings_errors(roles, ms, h)
        try:
            did = sparemod.send(h, remote.reach(h, args.ssh), args.dir, agentmod.url(fleet, ms) or "", agentmod.control_host(fleet).name,
                                now=int(args.at) if args.at else None, number=args.number or 0, page=sparemod.url(fleet, ms),
                                mark=shapemod.mark(os.path.join(fleet_dir, "control")))
            print(json.dumps({"machine": h.name, "did": did}))
        except (KiwiError, OSError) as e:
            print(json.dumps({"machine": h.name, "why": (str(e).strip().splitlines() or ["it does not answer"])[-1][:200]}))
        return
    if args.action == "invites":        # the invites that are out on the control node; --withdraw ID voids one
        out = controlsync.invites_api(fleet_dir, args.withdraw, key)
        if args.porcelain:
            print(json.dumps({"invites": out}))
            return
        for i in out:
            print("%s  %-24s made by %-12s until %s" % (i["id"], i.get("for") or "a controller", i.get("by") or "?",
                                                        util.at(i["expires"])))
        if not out:
            util.say("no controller invite is out")
        return
    if args.action == "admins":         # Controllers' Admins on the control node; --emergency on|off: the network password's use
        got = controlsync.admins_api(fleet_dir, getattr(args, "emergency", None), key, getattr(args, "roles", None))
        if args.porcelain:
            print(json.dumps({"admins": got}))
            return
        for p in got.get("people") or []:
            print("%-20s %s" % (p["name"], ("last login " + p["last"]) if p.get("last") else "no login yet"))
        print("network password: %s" % ("emergency only" if got.get("emergency_only") else "daily login"))
        print("controller roles: %s" % ("on" if got.get("roles") else "off (every controller is an admin)"))
        return
    if args.action == "offboard":       # a person who managed the network leaves (offboard.py, on the control node)
        name, body = (args.link or "").strip().lower(), {}
        if not name:                    # who is being offboarded
            got = controlsync.offboard_api(fleet_dir, "", None, key)
            if args.porcelain:
                print(json.dumps(got))
                return
            for r in got.get("open") or []:
                print("%-20s %s" % (r["name"], " ".join("%s=%s" % (s["key"], s["state"]) for s in r["steps"])))
            if not got.get("open"):
                util.say("nobody is being offboarded: kiwi-server control offboard NETWORK ACCOUNT lists what it would do")
            return
        if args.mark:
            what, _is, what_key = args.mark.partition("=")
            body = {"what": what, "key": what_key}
        got = controlsync.offboard_api(fleet_dir, name, body, key)
        if args.yes and not args.mark and not got.get("record"):
            chosen = [k for k in args.only.split(",") if k] if args.only is not None else [s["key"] for s in got.get("steps") or [] if s["on"]]
            got = controlsync.offboard_api(fleet_dir, name, {"rotate": chosen}, key)
            for s in [s for s in (got.get("record") or {}).get("steps") or [] if s["key"] in ((got.get("record") or {}).get("also") or [])]:
                if not args.porcelain:      # (what the control node added to what was asked for, and why)
                    util.say("%s rotated too: %s" % (s["title"], s.get("why") or ""))
        if args.porcelain:
            print(json.dumps(got))
            return
        if got.get("ended"):
            util.say("%s is offboarded" % name)
            return
        rec = got.get("record")
        if rec:
            for s in rec["steps"]:
                print("%-28s %-10s %s" % (s["key"], s["state"], s.get("error") or s.get("why") or ""))
            for h in rec["hand"]:
                print("%-28s %-10s %s: %s" % (h["key"], "done" if h["done"] else "by hand", h["title"], h["why"]))
            return
        print("\n".join(offboard_lines(got)))
        util.say("nothing is done yet: --yes does it")
        return
    if args.action == "scim":           # the SCIM token for Entra ID and Okta (scim.py): its state, new (shown once), withdraw
        if args.link not in (None, "new", "withdraw"):
            raise KiwiError("control scim NETWORK [new|withdraw]")
        got = controlsync.scim_api(fleet_dir, args.link, key)
        if args.porcelain:
            print(json.dumps(got))
            return
        if got.get("token"):
            util.say("a new SCIM token, shown once (the one before no longer works): in Entra ID or Okta the Secret Token, "
                     "with the tenant URL %s" % got.get("url"))
            print(got["token"])
            return
        made = got.get("made")
        util.say("tenant URL %s; %s" % (got.get("url"), "SCIM token made %s by %s" % (
            util.at(made["made"], "%Y-%m-%d %H:%M"), made["by"]) if made else "no SCIM token"))
        return
    if args.action == "controllers":    # the controllers the control node knows; --remove NAME removes one there
        person = None
        if args.person is not None:     # --person NAME=ACCOUNT, NAME=shared, NAME=nobody
            name, _is, whose = args.person.partition("=")
            person = (name.strip().lower(), {"shared": "*", "nobody": "-"}.get(whose.strip().lower(), whose.strip().lower()))
        admin_here = None
        if args.admin_here is not None:     # --admin-here NAME=on|off: a shared controller's switch
            name, _is, on = args.admin_here.partition("=")
            if on.strip().lower() not in ("on", "off"):
                raise KiwiError("control controllers NETWORK --admin-here NAME=on|off")
            admin_here = (name.strip().lower(), on.strip().lower() == "on")
        out = controlsync.controllers_api(fleet_dir, args.remove, key, person, admin_here)
        if args.porcelain:
            print(json.dumps({"controllers": out}))
            return
        if args.remove:
            util.say("%s is removed: it gets nothing new. If it was lost or stolen, it still knows the secrets it saw: "
                     "rotate them (kiwi-server rotate)" % args.remove)
            if controlsync.folder_too(fleet_dir):
                util.say(controlsync.folder_too(fleet_dir))
        for c in out:
            print("%-20s %s%s%s%s" % (c["name"], c.get("words") or "", {"": "", "-": "", "*": ", shared"}.get(
                c.get("person") or "", ", %s's" % c.get("person")), ", admin here" if c.get("admin_here") else "",
                "  (this controller)" if c.get("me") else ""))
        return
    if args.action == "device":         # a device's tunnel, and whether its person may change it
        if not args.link or not (args.traffic or args.tunnel_choice):
            raise KiwiError("control device NETWORK NAME [--traffic everything|network] [--tunnel-choice on|off]")
        out = controlsync.device_change_api(fleet_dir, args.link.strip().lower(), key, **dict(
            {"split": args.traffic == "network"} if args.traffic else {}, **({"tunnel_choice": args.tunnel_choice == "on"} if args.tunnel_choice else {})))
        if args.porcelain:
            print(json.dumps({k: out.get(k) for k in ("name", "split")}))       # (its config holds a key: never printed here)
            return
        util.say("%s: %s tunnel%s" % (out["name"], "split" if out.get("split") else "full", "" if not args.tunnel_choice else
                                      ", the person may change it" if args.tunnel_choice == "on" else ", only an admin changes it"))
        return
    if args.action == "add":            # Add a phone or computer, made by the control node (addone.py)
        kind, name = args.link, (args.more or [""])[0]
        if kind not in ("phone", "vpn", "desktop", "managed") or not name:
            raise KiwiError("control add NETWORK phone|vpn|desktop|managed NAME [--group G] [--manage] [--traffic network] [--tunnel-choice on]")
        out = controlsync.add_api(fleet_dir, kind, name, args.group or "", args.manage, args.traffic, key,
                                  tunnel_choice=args.tunnel_choice == "on" if args.tunnel_choice else None)
        if args.porcelain:
            print(json.dumps(out))
            return
        if out.get("link"):
            util.say("%s: in the Kiwi app on the phone, Join as controller, and scan this. It works once, for fifteen minutes" % out["name"])
            print(out["link"])
        elif out.get("config"):
            util.say("%s: its WireGuard config (its private key inside: keep it to yourself)" % out["name"])
            print(out["config"])
        if out.get("join_code"):
            util.say("%s: its enrolment code, for Kiwi Agent on it" % out["name"])
            print(out["join_code"])
        if out.get("invite"):
            util.say("%s: its controller invite, for Kiwi Server on it (Join as controller). It works once, for fifteen minutes" % out["name"])
            print(out["invite"])
        return
    if args.action == "invite":
        from . import qr
        link = controlsync.invite_api(fleet_dir, key)
        if args.porcelain:
            try:
                picture = qr.svg(link)
            except KiwiError:
                picture = ""
            print(json.dumps({"link": link, "qr": picture}))
            return
        util.say("a controller invite for one more controller: there, in Kiwi Server, Join as controller, and paste this link "
                 "(or: kiwi-server control join <new folder>/fleet.yaml). It works once, for fifteen minutes")
        print(link)
        if sys.stdout.isatty():
            try:
                print(qr.text_blocks(link))
            except KiwiError:
                pass
        return
    if args.action == "join":
        link = args.link or (getpass.getpass("controller invite (the control page: Controllers, Add controller): ")
                             if sys.stdin.isatty() else sys.stdin.readline().strip())
        name = controlsync.join(fleet_dir, link, me, args.address, args.identity)
        util.say("joined as controller %s: the network data is in %s and stays in sync with kiwi-server control pull / push"
                 % (name, fleet_dir))
        return
    if args.action == "ring":           # for the control node itself: where its unlock ring is, and what it offers
        fleet, roles, ms = load(args)
        for x in fleet.hosts.values():
            if x.role in roles:
                rolesmod.resolve_settings(roles[x.role], x, ms)
        h = controlsync.control_host(fleet, args.to)
        rings = unlock.control_rings(h)
        if not rings:
            print(json.dumps({}))
            return
        servers = unlock.ring_servers(fleet, lambda x: None)
        found, missed = [], []
        for ring in rings:
            if ring not in servers or isinstance(servers[ring][0], unlock.OperatorRing):
                raise KiwiError("%s: unlock.control names the Tang server %s, which no machine of the network serves" % (h.name, ring))
            server, port = servers[ring]
            if server is h:
                raise KiwiError("%s cannot unlock itself: the Tang server %s is its own. Name a Tang server on another machine" % (h.name, ring))
            try:
                where = unlock.url(h, ring, server, port)
            except KiwiError:            # not on one LAN: over the mesh (the tang module forwards its rings there)
                mesh_ip = (server.role_settings or {}).get("vpn_ip")
                if not mesh_ip:
                    raise
                where = "http://%s:%d" % (mesh_ip, port)
            try:
                adv = json.loads(unlock.advertisement(server, ring))
            except KiwiError as e:       # one ring away now: the others still open it, and the next login tries again
                missed.append("%s (%s)" % (ring, str(e)[:120]))
                continue
            found.append({"ring": ring, "server": server.name, "url": where, "adv": adv})
        t = int((h.cfg.get("unlock") or {}).get("control_threshold") or 1)
        if not found:
            raise KiwiError("%s: none of its Tang servers answered: %s" % (h.name, "; ".join(missed)))
        if len(found) < t:
            raise KiwiError("%s: %d of its Tang servers must answer together (Required responses, unlock.control_threshold), %d did: %s"
                            % (h.name, t, len(found), "; ".join(missed)))
        for m in missed:
            util.warn("the Tang server %s did not answer: the control node unlocks by the others" % m)
        # one ring: as before (clevis tang); several: clevis sss, t of them together (1: any one)
        print(json.dumps(dict(found[0], rings=found, threshold=1) if len(found) == 1 else {"rings": found, "threshold": t}))
        return
    if args.action == "run":            # an action as a job on the control node: this copy goes there first
        if not args.link:
            from .control import ACTIONS
            raise KiwiError("which action? kiwi-server control run <network> apply <machine…> (as the control page's buttons: %s)"
                            % ", ".join(sorted(ACTIONS)))
        if not controlsync.run_api(fleet_dir, fleet_name, args.link, args.more or [], key,
                                   module=getattr(args, "part", None) or "", at=getattr(args, "at", None) or ""):
            sys.exit(1)
        return
    if args.action == "ack":            # "I have it", for an emergency the control node told (its key)
        if not args.link:
            raise KiwiError("which incident? kiwi-server control ack %s KEY (the control page and Kiwi Server show them)" % typed_path(args.fleet))
        controlsync.ack_api(fleet_dir, args.link, key)
        util.say("acknowledged: the control node sends no more notifications about it")
        return
    if args.action == "watch":          # the control node's changes, a line each, as they come: for the app
        for kind, what in controlsync.watch_api(fleet_dir, key):
            print(kind, what if kind == "change" else json.dumps(what), flush=True)
        sys.exit(1)                     # the stream ended: whoever reads it opens it again
    if args.action in ("order", "orders"):     # an order for a machine's agent (machineagent.py), through the control node
        if args.action == "orders":
            if args.porcelain:          # (Kiwi Server's desktop page: its Jobs, as the control page reads them)
                print(json.dumps(list(controlsync.orders_api(fleet_dir, args.link, key))))
                return
            for o in controlsync.orders_api(fleet_dir, args.link, key):
                print("%s  %-9s %-8s %-7s %-14s %s" % (util.at(o.get("at") or 0, "%d %b %H:%M"), o.get("host"),
                                                       o.get("state"), o.get("what"), o.get("target"), o.get("said") or ""))
            return
        what = (args.more or [""])[0]
        if not args.link or not what:
            raise KiwiError("kiwi-server control order NETWORK MACHINE restart|start|stop CONTAINER, or MACHINE update|held|again; for a desktop update, profile, restart or enforce")
        o = controlsync.order_api(fleet_dir, args.link, what, (args.more + [""])[1], key)
        util.say("%s's machine agent takes it with its next report, within a minute (job %s)" % (args.link, o["id"]))
        for _ in range(36):                 # its report comes every minute; what came of it, the one after
            time.sleep(5)
            got = next((x for x in controlsync.orders_api(fleet_dir, args.link, key) if x.get("id") == o["id"]), None)
            if got and got.get("state") in ("ok", "failed", "gone"):
                said = {"ok": "done", "failed": "failed (exit %s)" % got.get("rc"), "gone": "not taken"}[got["state"]]
                util.say("%s: %s %s: %s%s" % (args.link, what, o["target"], said, (" — " + got["said"]) if got.get("said") else ""))
                if got["state"] != "ok":
                    sys.exit(1)
                return
        util.warn("no answer from %s's machine agent in three minutes: kiwi-server control orders %s %s says what comes of it"
                  % (args.link, fleet_name, args.link))
        sys.exit(1)
    if args.action == "activity":       # the control page's Activity: tasks, and who did what
        out = controlsync.activity_api(fleet_dir, key)
        if args.porcelain:
            print(json.dumps(out))
            return
        for line in activity_lines(out):
            print(line)
        return
    if controlsync.remote_of(fleet_dir) and not args.ssh and not getattr(args, "by_ssh", False):    # joined: its API
        if args.action == "push":
            try:
                n = controlsync.push_api(fleet_dir, fleet_name, args.force, key, keep=getattr(args, "keep", None))
            except KiwiError as e:
                if util.named(e, "unknown-controller", "does not know a controller"):
                    # a node whose copy is damaged (or was installed anew) knows no computer any more
                    raise util.NamedError("unknown-controller", "%s. If its network data is damaged or it was installed anew, this "
                                          "controller's network data goes there over SSH: kiwi-server control push %s --by-ssh "
                                          "--force" % (e, fleet_name),
                                          page="%s. If its network data is damaged or it was installed anew, this controller's "
                                               "network data can go there over SSH, in its place" % util.in_words(e))
                raise
            util.say("the control node holds this network data now (%d files)" % n)
            old = controlsync.older_node(fleet_dir, VERSION, key)
            if old:
                util.warn("the control node runs %s, this controller %s. It does not know what came since, and its page may "
                          "call a machine's settings wrong. Update it: kiwi-server apply %s <its machine> --update"
                          % (old, VERSION, fleet_name))
        else:
            n = controlsync.pull_api(fleet_dir, fleet_name, args.force, key, keep=getattr(args, "keep", None))
            util.say("nothing new there: the network data here is newer, kiwi-server control push %s sends it" % fleet_name if n is None else "%d files from the control node: the network data here is its now" % n if n else "in sync with the control node")
        return
    fleet, roles, ms = load(args)                               # the first controller: over SSH
    for x in fleet.hosts.values():          # a host's modules are known once its role is resolved
        if x.role in roles:
            rolesmod.resolve_settings(roles[x.role], x, ms)
    h = controlsync.control_host(fleet, args.to)
    tgt = remote.reach(h, args.ssh)
    if args.action == "push":
        n = controlsync.push(fleet, h, tgt, args.force, identity=key, keep=getattr(args, "keep", None))
        controlsync.remember(fleet_dir, agentmod.url(fleet, ms), key)
        util.say("%s holds the network data now (%d files): %s" % (h.name, n, agentmod.url(fleet, ms)))
    else:
        n = controlsync.pull(fleet, h, tgt, args.force, key, keep=getattr(args, "keep", None))
        util.say("nothing new there: the network data here is newer, kiwi-server control push %s sends it" % fleet_name if n is None else "%d files from %s: the network data here is the control node's now" % (n, h.name))


def control_settings(args, fleet_dir, fleet_name, key=None):
    """`control settings NETWORK`: changed settings on stdin ({"changes": [{host, values, clear}]}, form.doc_changes,
    secrets among them: never on a command line; a desktop's as {desktop, settings} or {desktop, install}) to the
    control node, as its Settings saves them (the control node's
    data as the truth, authority.md §1b, step 2); then this copy follows (a pull, tried three times). A refusal is said
    with the field it is about (--porcelain: {saved, done, error, wrong, host, reached, pulled}; `done`: how many of
    the changes' bodies were saved before it) and ends with exit status 1; so does a node that cannot be asked (`reached`
    false: nothing was changed by this command). --porcelain says each body the node took as it comes, a line
    {"progress": {done, saved}} before the answer's, so that one who stops waiting knows what is there."""
    from . import controlsync
    try:
        sent = json.loads(sys.stdin.read() or "{}")
    except ValueError:
        raise KiwiError("control settings: the changes as JSON on stdin, {\"changes\": [{\"host\", \"values\", \"clear\"}]}")
    bodies = sent.get("changes") if isinstance(sent, dict) else sent
    if not isinstance(bodies, list) or not all(isinstance(b, dict) and all(isinstance(b.get(k) or {}, dict) for k in (
            "values", "settings", "install")) for b in bodies):
        raise KiwiError("control settings: the changes as JSON on stdin, {\"changes\": [{\"host\", \"values\", \"clear\"}]}")
    if not controlsync.remote_of(fleet_dir):
        raise util.NamedError("not-joined", "this network's copy belongs to no control node: its settings are saved in %s"
                              % fleet_name)
    took = {"done": 0, "saved": []}

    def progress(done, saved):
        took.update(done=done, saved=saved)
        if args.porcelain:
            print(json.dumps({"progress": {"done": done, "saved": saved}}), flush=True)
    try:
        got = dict(controlsync.settings_api(fleet_dir, bodies, key, on_saved=progress), reached=True)
    except Exception as e:  # noqa: BLE001     (after a body the node took, whatever broke: still an answer)
        if took["done"]:
            got = {"saved": took["saved"], "done": took["done"], "error": "%s: %s" % (type(e).__name__, e), "wrong": {},
                   "host": "", "reached": True}
        elif not args.porcelain or not isinstance(e, KiwiError):
            raise
        else:
            got = {"saved": [], "done": 0, "error": str(e), "wrong": {}, "host": "", "reached": False}
    # this copy follows: after a change there, or when there was none to make (it may be behind the node)
    try:
        got["pulled"] = controlsync.pull_after(fleet_dir, fleet_name, key=key, tries=3) if got.get("done") or not got["error"] \
            else False
    except Exception as e:  # noqa: BLE001     (writing the copy here broke: the node has it, the answer is still said)
        util.warn("the control node has the change; it did not come back here yet: %s" % e)
        got["pulled"] = False
    if args.porcelain:
        print(json.dumps(got))
    else:
        if got["saved"] and got["error"]:
            util.say("saved on the control node before that: %s" % ", ".join(got["saved"]))
        elif got["saved"]:
            util.say("saved on the control node: %s" % ", ".join(got["saved"]))
        elif not got["error"]:
            util.say("nothing changed: the control node has these settings already")
        for field, why in sorted(got["wrong"].items()):
            util.warn("%s%s: %s" % ("%s: " % got["host"] if got["host"] else "", field, why))
    if got["error"]:
        if args.porcelain:
            sys.exit(1)
        raise KiwiError(got["error"])


def cmd_serve_public(args):
    """The website, the status page for the Internet and the public registry, in a container of
    their own: from FOLDER (filled by the control part), with no fleet and no key."""
    if not os.path.isdir(args.folder):
        raise KiwiError("%s is not a folder: the control node fills it (KIWI_PUBLIC_DIR)" % args.folder)
    try:
        from . import web
    except ImportError as e:
        raise KiwiError("serve-public needs fastapi and uvicorn (%s): the control image has them" % e)
    util.say("public pages from %s on http://%s" % (args.folder, args.listen))
    web.serve_public(args.folder, args.listen)


def cmd_serve(args):
    """The control node's pages and API (needs fastapi, uvicorn; the control image has them)."""
    from . import charge as chargemod, control as controlmod
    if not args.set_password:
        from . import takeover
        folder = os.path.dirname(os.path.abspath(args.fleet))
        takeover.settle(folder)             # a takeover cut off: finished, or as if it had not begun
        if chargemod.read(folder)["role"] == chargemod.SPARE:       # the spare control node (spare.py): it waits
            from . import spareweb
            takeover.tidy(folder)
            util.say("the spare control node: its page on http://%s" % args.listen)
            sys.stdout.flush()
            spareweb.serve(os.path.abspath(args.fleet), args.listen)
            return
    os.environ.pop(util.NAMES_ASKED, None)      # the node reads its jobs' output as it is said; a command asks itself
    c = controlmod.Control(args.fleet, kiwi_cmd=[sys.executable, "-m", "kiwiserver"],
                           status_minutes=args.status_minutes)
    if args.set_password:
        import getpass
        pw = getpass.getpass("network password: ") if sys.stdin.isatty() else sys.stdin.readline().rstrip("\n")
        c.set_password(pw)
        util.say("the network password opens the secret store now; kiwi-server control push %s takes it to the control node" % typed_path(args.fleet))
        return
    if c.fresh() and args.wait:
        # nothing here yet: the page asks the questions of `init`. The code proves that the
        # person at the page is the one who started this
        util.say("no network here yet: the page sets one up. Its setup code: %s" % c.setup_code())
    elif not c.ready():
        if not args.wait:
            raise util.Worded("nothing to serve yet: the network needs its secret store (kiwi-server secrets init) and "
                              "a network password (kiwi-server serve %s --set-password)" % typed_path(args.fleet),
                              "nothing to serve yet: the network needs its secret store and a network password")
        util.say("waiting for the network data: kiwi-server control push <network>, from a controller")
        sys.stdout.flush()
        while not c.ready():
            time.sleep(10)
    if not c.fresh() and c.locked():
        util.say("the secret store is closed: the first login on the page opens it")
    try:
        from . import web
    except ImportError as e:
        raise KiwiError("serve needs fastapi and uvicorn (%s): the control image has them" % e)
    tls_dir = None
    if args.https:          # a page with no proxy in front (the starter): a certificate of its own, made now
        tls_dir = os.path.join(c.run, "tls")
        _k, _c, fp = web.self_signed(tls_dir)
        util.say("serving %s on https://%s (http://%s sends the browser there). Its page's certificate: %s"
                 % (args.fleet, args.https, args.listen, fp))
    else:
        util.say("serving %s on http://%s" % (args.fleet, args.listen))
    sys.stdout.flush()      # into a container's log now: without a terminal the setup code above would wait in a buffer
    web.serve(c, args.listen, https=args.https, tls_dir=tls_dir)


ACCOUNT_PAGE_OPS = ("invite", "invites", "revoke", "requests", "accept", "deny")
ACCOUNT_OPS = ("create", "link", "list", "delete", "jabber", "desktop", "member", "members", "role",
               # (the SCIM API's, scim.py: accounts module 1.4.1)
               "update", "disable", "enable", "groups", "group")
ACCOUNT_KNOWN = ACCOUNT_PAGE_OPS + ACCOUNT_OPS + ("where", "erase", "export", "import", "connect", "access")
# what changes who may use the apps: they are told right after it (people.py)
ACCOUNT_ACCESS = ("disable", "enable", "delete", "member", "group", "role", "update")
# the ones that only read: with --dry-run they run as they are (erase: its own look), every other one only says what
# it would do; a word that is none of them is refused as without --dry-run
ACCOUNT_READS = ("list", "invites", "requests", "groups", "members", "where")
# the services that can sign people in with the network's accounts, and where Forgejo & co. come back to
CONNECTABLE = {"git": ("Forgejo", lambda s, h: s.get("git_hostname") or "git." + h.hostname, "/user/oauth2/accounts/callback"),
               "cloud": ("Nextcloud", lambda s, h: s.get("nc_hostname") or "cloud." + h.hostname, "/apps/user_oidc/code"),
               "paperless": ("Paperless", lambda s, h: s.get("paperless_domain") or "paperless." + h.hostname,
                             "/accounts/oidc/accounts/login/callback/"),
               "vault": ("Vaultwarden", lambda s, h: (s.get("vault_domain") or "").split("://")[-1].strip("/") or "vault." + h.hostname,
                         "/identity/connect/oidc-signin"),
               # Immich: its web page twice, and the page that hands the phone app its answer
               "immich": ("Immich", lambda s, h: s.get("immich_domain") or "immich." + h.hostname,
                          ("/auth/login", "/user-settings", "/api/oauth/mobile-redirect")),
               # the game page of the control node: only its group's members (play_group) get in
               "control": ("Game page", lambda s, h: s.get("play_hostname") or "play." + h.hostname, "/back"),
               # the control page itself, for the admins by their own account and its second factor (docs/design/compliance.md,
               # proposal 2; the owner, 12 Dec 2026: "all what is necessary"): the audit log names the person
               "control-page": ("Control page", lambda s, h: s.get("control_hostname") or "control." + h.hostname, "/login/back")}
# the services that send a PKCE challenge themselves: Kanidm keeps checking it for them
PKCE = {"immich", "control", "control-page"}
# the services only some groups of the accounts may use: the setting that names the group, and the default. The control
# page: every group with a role (may.py); what each may do there is its gate's (accounts module 1.6.0)
GROUPED = {"control": ("play_group", "games"), "control-page": ("", ",".join(may.GROUPS))}
# a single sign-on that is not a module of its own: the module it belongs to
SSO_MODULE = {"control-page": "control"}


# the accounts for people from outside (the module accounts-public, docs/design/two-accounts.md): what `--public` takes, and
# the services that keep its people apart from the network's own, with where those come back to
PUBLIC_OPS = ACCOUNT_PAGE_OPS + ("create", "link", "list", "delete", "disable", "enable", "connect", "access")
PUBLIC_CALLBACKS = {"git": "/user/oauth2/public-accounts/callback", "cloud": "/apps/user_oidc/code"}


def accounts_file(fleet, host, module, public=False):
    return fleet.resolve_path("secrets/accounts/%s-%s%s.json" % (host, module, "-public" if public else ""))


def cmd_accounts(args):
    """The network's accounts (the accounts module), from here: invite codes and requests (the
    sign-up page's), and the accounts themselves with the links that set their passwords. Prints
    JSON: the control page reads it."""
    fleet, roles, ms = load(args)
    found = []
    public = bool(args.public)
    if public and args.jabber:
        raise KiwiError("accounts: --public or --jabber, not both")
    module = "xmpp" if args.jabber else "accounts-public" if public else "accounts"
    for h in fleet.hosts.values():
        if h.role in roles and not h.validate(roles):
            rolesmod.resolve_settings(roles[h.role], h, ms)
            if module not in (h.modules or []) or (args.to and h.name != args.to):
                continue
            x = h.module_settings.get("xmpp") or {}
            if module != "xmpp" or x.get("invites") or x.get("requests"):
                found.append(h)
    if not found:
        raise KiwiError("no machine runs %s%s" % ("XMPP with invite codes or sign-up requests (xmpp: invites, requests)" if args.jabber
                                                  else "the public accounts app" if public else "the accounts app",
                                                  " called %s" % args.to if args.to else ""))
    if len(found) > 1:
        raise KiwiError("several machines run the %saccounts app (%s): say which with --to" % (
            "public " if public else "", ", ".join(h.name for h in found)))
    h = found[0]
    prefix = "km" if roles[h.role].node_type == "master" else "kn"
    runtime = shlex.quote(str((h.role_settings or {}).get("runtime") or "podman"))
    what, rest = args.what, [a for a in (args.arg or [])]
    if what == "group" and len(rest) > 102:         # (the rest was left out without a word)
        raise KiwiError("accounts group: %d names, at most 100 at once. Nothing was changed" % (len(rest) - 2))
    if public and what not in PUBLIC_OPS:           # (no admins, desktops, groups or directory: these accounts give no rights)
        raise KiwiError("accounts --public: %s" % ", ".join(PUBLIC_OPS))
    script = "S=$(ls /home/*/docker/kiwi/%s.sh /var/home/*/docker/kiwi/%s.sh 2>/dev/null | head -1); " % (module, module)
    if getattr(args, "dry_run", False) and what in ACCOUNT_KNOWN and what not in ACCOUNT_READS + ("erase",):
        util.say("accounts %s would be done on %s. Nothing done" % (" ".join([what] + rest), h.name))
        return
    if what in ("where", "erase") and not args.jabber:
        return accounts_erase(args, fleet, roles, h, what, rest)
    if what == "access" and not args.jabber:
        print(json.dumps(accounts_access(args, fleet, roles, h, every=not args.later)))
        return
    if what == "export" and not args.jabber:
        return accounts_export(args, fleet, roles, h, rest)
    if what == "import" and not args.jabber:
        if len(rest) != 1:
            raise KiwiError("accounts import NETWORK FILE.csv: one file")
        with open(rest[0], encoding="utf-8-sig") as f:
            people = import_rows(f.read())
        out = remote.run(remote.reach(h, args.ssh), import_script(people), timeout=60 + 5 * len(people)).decode(errors="replace")
        people = import_answer(people, out)
        for p in people:
            if "used" in p:
                p["used"] = used_before(fleet, p)
        print(json.dumps({"people": people}))
        return
    if args.jabber:
        if what not in ACCOUNT_PAGE_OPS:
            raise KiwiError("accounts --jabber: %s (the XMPP accounts themselves are in its admin page)" % ", ".join(ACCOUNT_PAGE_OPS))
        extra = ["--uses", str(args.uses), "--days", str(args.days), "--note", args.note or ""] if what == "invite" else []
        cmd = "sudo %s exec %s-xmpp-join kiwi-server signup %s --state /state" % (
            runtime, prefix, " ".join(shlex.quote(x) for x in [what] + rest[:1] + extra))
        print(remote.run(remote.reach(h, args.ssh), cmd).decode(errors="replace").strip())
        return
    if what == "connect":
        # a service signs people in with these accounts: its client in Kanidm, its secret in the store
        if not rest:
            raise KiwiError("accounts connect MACHINE [MODULE]: which machine's app (%s)" % ", ".join(CONNECTABLE))
        target = fleet.hosts.get(rest[0])
        module = rest[1] if len(rest) > 1 else "git"
        if public and module not in PUBLIC_CALLBACKS:
            raise KiwiError("accounts --public connect: %s. Other services would take a public account for the network's own of "
                            "that name" % " or ".join("%s (%s)" % (CONNECTABLE[m][0], m) for m in PUBLIC_CALLBACKS))
        declared = getattr(ms.get(module), "accounts", None) if module in ms.modules else None
        if not target or (module not in CONNECTABLE and not declared):
            raise KiwiError("accounts connect: a machine of the network and one of %s" % ", ".join(
                list(CONNECTABLE) + sorted(m.name for m in ms.modules.values() if getattr(m, "accounts", None))))
        rolesmod.resolve_settings(roles[target.role], target, ms)
        real = SSO_MODULE.get(module, module)
        if real not in target.modules:
            raise KiwiError("%s does not run %s" % (target.name, real))
        if module in CONNECTABLE:
            label, site, callbacks = CONNECTABLE[module]
            name = site(target.module_settings.get(real) or {}, target)
            callbacks = PUBLIC_CALLBACKS[module] if public else callbacks
            pkce, group = module in PKCE, None
            if module in GROUPED:
                key, default = GROUPED[module]
                group = str((target.module_settings.get(real) or {}).get(key) or default)
        else:
            # a module that says how it signs people in (module.yaml `accounts:`), built in or from a source
            import jinja2
            settings = dict(target.module_settings.get(module) or {}, hostname=target.hostname)
            name = jinja2.Environment().from_string(declared["site"]).render(**settings).strip().split("://")[-1].strip("/")
            if not re.fullmatch(r"[a-z0-9.-]+", name):
                raise KiwiError("%s: its web address for single sign-on came out as %r, no host name" % (module, name))
            label, callbacks, pkce, group = declared["label"], declared["callbacks"], declared["pkce"], declared["group"] or None
        client = "%s-%s" % (module, target.name)
        words = [client, "%s on %s" % (label, target.name), "https://" + name]
        words += ["https://" + name + c for c in ((callbacks,) if isinstance(callbacks, str) else callbacks)]
        words += ["--pkce"] if pkce else []
        if group:
            words += ["--group", group]
        cmd = script + 'sudo sh "$S" oauth %s' % " ".join(shlex.quote(x) for x in words)
        answer = json.loads(remote.run(remote.reach(h, args.ssh), cmd).decode(errors="replace").strip().splitlines()[-1])
        path = accounts_file(fleet, target.name, module, public)
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        util.write_text(path, json.dumps(answer) + "\n", 0o600)
        util.say("%s on %s logs people in with the %s accounts (single sign-on) after its next apply: kiwi-server apply %s %s"
                 % (label, target.name, "public" if public else "network's", args.fleet, target.name))
        print(json.dumps({"client": answer["client"], "issuer": answer["issuer"], "host": target.name, "module": module}))
        return
    if what in ACCOUNT_PAGE_OPS:
        extra = []
        if what == "invite":
            extra = ["--uses", str(args.uses), "--days", str(args.days), "--note", args.note or ""]
        cmd = "sudo %s exec %s-signup%s kiwi-server signup %s --state /state" % (
            runtime, prefix, "-public" if public else "", " ".join(shlex.quote(x) for x in [what] + rest[:1] + extra))
    elif what == "role":
        cmd = ""                    # (accounts_role: three groups, one after the other)
    elif what in ACCOUNT_OPS:
        name = {"link": "reset"}.get(what, what)
        words = [name] + (rest if what == "group" else rest[:3])
        if what == "create" and args.no_link:
            words += [""] * (4 - len(words)) + ["--no-link"]
        cmd = script + 'sudo sh "$S" %s' % " ".join(shlex.quote(x) for x in words)
    else:
        raise KiwiError("accounts: %s" % ", ".join(ACCOUNT_PAGE_OPS + ACCOUNT_OPS + ("where", "erase", "export", "access")))
    got = {}
    if what == "role":
        got = accounts_role(h, args.ssh, rest)
        out = json.dumps(got)
    else:
        out = remote.run(remote.reach(h, args.ssh), cmd).decode(errors="replace").strip()
    if what in ACCOUNT_ACCESS:
        from . import people as peoplemod
        off = rest[1:2] if what == "member" and rest[:1] == ["admins"] and rest[2:3] == ["off"] else \
            rest[2:] if what == "group" and rest[:2] == ["admins", "remove"] else \
            rest[:1] if got.get("was_admin") and rest[1:2] != ["admin"] else []         # (an app's own admin who was none here stays one)
        if off or what == "enable":
            change_state(fleet, lambda s: peoplemod.ask(s.setdefault(peoplemod.KINDS[public][0], {}), on=rest[:1] if what == "enable" else (), noadmin=off))
        ends = rest[:1] if what in ("disable", "delete") or what == "role" and rest[1:2] != ["admin"] else off
        if what == "role" and args.later and rest[1:2] != ["none"]:     # (the control page set it: that login goes on with the new role)
            ends = []
        if not public and ends:         # (their logins at the control page end with this, whatever the apps do)
            change_state(fleet, lambda s: peoplemod.over(s.setdefault("people", {}), ends, time.time()))
        # (who left the game page's group; "*": the group itself went)
        play = "" if public else peoplemod.play_group(fleet.hosts.values())
        left = [] if not play else rest[1:2] if what == "member" and rest[:1] == [play] and rest[2:3] == ["off"] else \
            rest[2:] if what == "group" and rest[:2] == [play, "remove"] else ["*"] if what == "group" and rest[:2] == [play, "delete"] else []
        if left:
            change_state(fleet, lambda s: peoplemod.over(s.setdefault("people", {}), left, time.time(), "play_ended"))
        if not public and (ends or left):
            state_told(fleet)
        if not args.later:
            try:                    # (done already: what an app did not take is said, and is no failure of this)
                accounts_access(args, fleet, roles, h)
            except KiwiError as e:
                util.warn("the apps do not have it yet: %s. Again: kiwi-server accounts %s%s access" % (e, args.fleet, " --public" if public else ""))
            # (else the control node goes on with who is ended as it was before, and ends an enabled person once more)
            state_told(fleet, quiet=what != "enable")
    if what == "create" and not public:         # (Nextcloud knows a public account by its id, not by its name)
        from . import ui
        made = json.loads(out.splitlines()[-1])
        made["used"] = used_before(fleet, made)
        if made["used"]:
            util.say("%s: %s" % (made["name"], ui.used_text(made["used"])))
        out = json.dumps(made)
    print(out)


def accounts_role(h, ssh, rest):
    """`accounts NETWORK role NAME admin|operator|viewer|none`: the account into that role's group (may.GROUPS), then out
    of the others. In this order: cut off in the middle it has the higher role still, and the same again ends it.
    `was_admin`: it was in `admins` before."""
    want = rest[1] if len(rest) == 2 else ""
    if want not in may.ROLES + ("none",):
        raise KiwiError("accounts NETWORK role NAME admin|operator|viewer|none")
    groups = sorted(may.GROUPS, key=lambda g: (may.GROUPS[g] != want, g))
    script = ["S=$(ls /home/*/docker/kiwi/accounts.sh /var/home/*/docker/kiwi/accounts.sh 2>/dev/null | head -1)"]
    script += ['sudo sh "$S" members admins || exit 1']
    script += ['sudo sh "$S" member %s %s %s || exit 1' % (g, shlex.quote(rest[0]), "on" if may.GROUPS[g] == want else "off") for g in groups]
    out = remote.run(remote.reach(h, ssh), "\n".join(script)).decode(errors="replace")
    has, was_admin = set(), False
    for line in out.splitlines():
        try:
            got = json.loads(line)
        except ValueError:
            continue
        if isinstance(got, dict) and got.get("member") == "on":
            has.add(got.get("group"))
        if isinstance(got, dict) and got.get("group") == "admins" and rest[0] in (got.get("members") or []):
            was_admin = True
    if has != {g for g in groups if may.GROUPS[g] == want}:
        raise KiwiError("%s is in %s now: the accounts did not take the change" % (rest[0], ", ".join(sorted(has)) or "none of the groups"))
    return {"name": rest[0], "role": want, "groups": sorted(has), "was_admin": was_admin}


def used_before(fleet, made):
    """Until which day a deleted account had this name, "": nobody, or neither Forgejo nor Immich here, which keep it for them."""
    return str(made.get("used") or "") if any({"git", "immich"} & set(x.modules or []) for x in fleet.hosts.values()) else ""


IMPORT_MOST = 150             # (one run of about 5 s each: within the control node's 15 minutes)
IMPORT_COLUMNS = {"name": ("name", "username", "user", "login", "account"),
                  "display": ("display name", "display_name", "displayname", "full name", "fullname"),
                  "groups": ("groups", "group")}
IMPORT_OWN = re.compile(r"(idm|system|domain)_")          # Kanidm's own groups: never through a file


def import_rows(text):
    """The people of a CSV file (`accounts NETWORK import FILE`): a first line naming the columns, `name`, and
    `display name` and `groups` where wanted (groups split by , ; or spaces; a file Excel saved with ; works too).
    Every line is checked before anything is made: one wrong line, nothing made."""
    import csv
    import io
    lines = text.lstrip("\ufeff").splitlines()
    head = lines[0] if lines else ""
    sep = ";" if head.count(";") > head.count(",") else "\t" if "\t" in head else ","
    rows = list(csv.reader(io.StringIO("\n".join(lines)), delimiter=sep))
    names = [c.strip().lower() for c in (rows[0] if rows else [])]
    col = {k: next((names.index(n) for n in v if n in names), None) for k, v in IMPORT_COLUMNS.items()}
    if col["name"] is None:
        raise KiwiError("Nothing imported: the first line names the columns (name, display name, groups)")
    people, bad, seen = [], [], set()
    for n, r in enumerate(rows[1:], 2):
        def cell(k):
            return r[col[k]].strip() if col[k] is not None and col[k] < len(r) else ""
        if not any(c.strip() for c in r):
            continue
        name, display = cell("name").lower(), cell("display") or cell("name").lower()
        groups = [g for g in re.split(r"[;,\s]+", cell("groups").lower()) if g]
        if not re.fullmatch(r"[a-z][a-z0-9_-]{1,31}", name):
            bad.append("line %d: name %r (2-32 lowercase letters, digits, - and _)" % (n, name))
        elif name in seen:
            bad.append("line %d: %s twice" % (n, name))
        elif len(display) > 100 or any(ord(c) < 32 for c in display):
            bad.append("line %d: display name" % n)
        else:
            wrong = [g + (" (Kanidm's own)" if IMPORT_OWN.match(g) else "") for g in groups
                     if not re.fullmatch(r"[a-z][a-z0-9_-]{1,31}", g) or IMPORT_OWN.match(g)]
            if wrong:
                bad.append("line %d: group %s" % (n, ", ".join(wrong)))
        seen.add(name)
        people.append({"name": name, "display": display, "groups": list(dict.fromkeys(groups))})
    if bad:
        raise KiwiError("Nothing imported. %s%s" % ("; ".join(bad[:8]), " and %d more" % (len(bad) - 8) if len(bad) > 8 else ""))
    if not people:
        raise KiwiError("Nothing imported: no rows under the column names")
    if len(people) > IMPORT_MOST:
        raise KiwiError("Nothing imported: %d rows, at most %d per file" % (len(people), IMPORT_MOST))
    return people


def import_script(people):
    """One run on the accounts machine for the whole file: each person made (or there already), then their groups."""
    q = shlex.quote
    out = ["S=$(ls /home/*/docker/kiwi/accounts.sh /var/home/*/docker/kiwi/accounts.sh 2>/dev/null | head -1)"]
    for p in people:
        n = p["name"]
        out.append('o=$(sh "$S" create %s %s 2>/dev/null); case $? in 0) echo "$o" ;; 3) echo %s ;; *) echo %s ;; esac' % (
            q(n), q(p["display"]), q(json.dumps({"name": n, "exists": True})), q(json.dumps({"name": n, "error": "not made"}))))
        for g in p["groups"]:
            out.append('sh "$S" member %s %s on >/dev/null 2>&1 || echo %s' % (q(g), q(n), q(json.dumps({"name": n, "group": g, "error": "not set"}))))
    return "\n".join(out) + "\n"


def import_answer(people, out):
    """Per person: made (its link, once) or there already, its groups, what failed."""
    got = {p["name"]: {"name": p["name"], "groups": p["groups"]} for p in people}
    for line in out.splitlines():
        try:
            x = json.loads(line)
        except ValueError:
            continue
        who = got.get(x.get("name")) if isinstance(x, dict) else None
        if who is None:
            continue
        if x.get("group"):
            who.setdefault("failed", []).append(x["group"])
            who["groups"] = [g for g in who["groups"] if g != x["group"]]
        elif x.get("link"):
            who["link"] = x["link"]
            if x.get("used"):
                who["used"] = x["used"]
        elif x.get("exists"):
            who["exists"] = True
        elif x.get("error"):
            who["error"] = x["error"]
    return list(got.values())


def state_told(fleet, quiet=False):
    """What was just noted, told to the control node at once: its next sync may be a while away. Without an answer it goes
    then."""
    if not statemod.kept_elsewhere(_state_dir(fleet)):
        return
    from . import controlsync
    try:
        with controlsync.one_sync(_state_dir(fleet)):
            told = controlsync.trade_state(_state_dir(fleet), controlsync.api_for(_state_dir(fleet), timeout=15)[0])
    except KiwiError:
        told = False
    if not told and not quiet:
        util.warn("the control node does not answer: it has this when it does, within ten minutes")


def accounts_access(args, fleet, roles, acc, every=False, erased=None):
    """What disabled and deleted accounts, and who left `admins`, may still do in the apps ends (people.py): said on
    stderr, returned as people.status gives it. `every`: every app is asked, not only the ones that have to be."""
    from . import people as peoplemod
    public = bool(args.public)
    hosts = [x for x in fleet.hosts.values() if x.role in roles and not x.validate(roles)]
    peoplemod.connected(fleet, hosts, public)
    if getattr(args, "dry_run", False):
        return peoplemod.status(fleet_state(fleet).get(peoplemod.KINDS[public][0]) or {}, peoplemod.apps(hosts, public))
    for x in sorted((x for x in fleet.hosts.values() if x not in hosts), key=lambda x: x.name):
        util.warn("%s: its settings have a mistake, so its apps are not asked" % x.name)
    got = peoplemod.settle(lambda f: change_state(fleet, f), lambda: fleet_state(fleet), hosts, acc, ssh=args.ssh, every=every,
                           erased=erased, public=public)
    for line in peoplemod.words(got):
        util.warn(line)
    return got


def accounts_again(args, fleet, roles, ms, up):
    """Without a control node nobody asks an app again that was not told yet whose access ended, or was told a day ago (its data
    may be an older copy since): `status` and `apply` do, once they found its machine up (`up`: names). Never an error of theirs."""
    if args.ssh or os.environ.get("KIWI_CONTROL_HOST"):
        return
    from . import people as peoplemod
    now, state = time.time(), fleet_state(fleet)
    if not any(peoplemod.owed(state.get(key) or {}, now) for key, _module, _client in peoplemod.KINDS.values()):
        return
    try:
        hosts = [x for x in fleet.hosts.values() if x.role in roles and not x.validate(roles)]
        for x in hosts:
            rolesmod.resolve_settings(roles[x.role], x, ms)
        if control_hosts(fleet):            # (it asks every five minutes)
            return
        for public, (key, module, _client) in peoplemod.KINDS.items():
            acc = [x for x in hosts if module in (x.modules or [])]
            peoplemod.connected(fleet, hosts, public)
            if len(acc) == 1 and up & peoplemod.waits(state.get(key) or {}, now, peoplemod.apps(hosts, public), acc[0].name):
                change_state(fleet, lambda s, key=key: s.setdefault(key, {}).update(tried=int(now)))
                accounts_access(argparse.Namespace(public=public, ssh=None), fleet, roles, acc[0])
    except (KiwiError, OSError) as e:
        util.warn("the apps do not have it yet: %s" % e)


def accounts_erase(args, fleet, roles, acc, what, rest):
    """accounts where NAME: where the person has data, each part asked (JSON). accounts erase NAME
    --yes: erased there and their account deleted (erase.py); --only PART@MACHINE,…: these parts,
    else the ones the list ticks by itself. Prints what was done as JSON, the parts' names only."""
    from . import erase as erasemod
    if len(rest) != 1:
        raise KiwiError("accounts %s NAME: one account's name" % what)
    name = rest[0].strip().lower()
    hosts = [x for x in fleet.hosts.values() if x.role in roles and not x.validate(roles)]
    machines = [erasemod.machine(x, modmod.PREFIX[roles[x.role].node_type], acc) for x in sorted(hosts, key=lambda x: x.name)]
    accounts = next(m for m in machines if m["name"] == acc.name)
    if what == "where":
        print(json.dumps(erasemod.where(machines, accounts, name, ssh=args.ssh)))
        return
    only = None if args.only is None else [k.strip() for k in args.only.split(",") if k.strip()]
    if getattr(args, "dry_run", False):         # only say: where the person has data
        print(json.dumps(erasemod.where(machines, accounts, name, ssh=args.ssh)))
        util.say("nothing was erased")
        return
    if not args.yes:
        print(json.dumps(erasemod.where(machines, accounts, name, ssh=args.ssh)))
        raise KiwiError("nothing was erased: that cannot be undone, so it needs --yes")
    done = erasemod.erase(machines, accounts, name, only=only, ssh=args.ssh)
    try:
        accounts_access(args, fleet, roles, acc, erased=name if not done["failed"] else None)
    except KiwiError as e:
        util.warn("the apps do not have it yet: %s" % e)
    print(json.dumps(done))
    if done["failed"]:
        raise KiwiError("not erased everywhere: %s" % ", ".join(done["failed"]))


def accounts_export(args, fleet, roles, acc, rest):
    """accounts export NAME --out FILE: what the parts keep of the person, as one AES-256 zip (export.py): their
    account, their sign-up request and, on the control node, the audit lines that name them. The password is made
    here and printed once; with --password-stdin the control node made it and gave it to who asked, and it is not
    printed. On the control node the file goes into control/exports/. Prints what was taken as JSON, by the parts'
    names only."""
    from . import erase as erasemod, export as exportmod
    if len(rest) != 1:
        raise KiwiError("accounts export NAME --out FILE: one account's name")
    name = rest[0].strip().lower()
    if not erasemod.NAME.match(name):
        raise KiwiError("an account's name is 2-32 lowercase letters, digits, - and _")
    exportmod.pyzipper_module()             # before anything is asked
    here = os.environ.get("KIWI_CONTROL_HOST") or ""
    if here:                                # the control node keeps it in its own folder, until it is downloaded
        exports = os.path.join(os.path.abspath(fleet.dir), "control", "exports")
        os.makedirs(exports, mode=0o700, exist_ok=True)
        out = os.path.abspath(args.out or os.path.join(exports, time.strftime("%Y%m%d-%H%M%S-") + os.urandom(3).hex() + ".zip"))
        if os.path.dirname(os.path.realpath(out)) != os.path.realpath(exports):
            raise KiwiError("on the control node the file goes into %s" % exports)
    elif not args.out:
        raise KiwiError("accounts export NAME --out FILE: where the file goes")
    else:
        out = os.path.abspath(args.out)
        if not os.path.isdir(os.path.dirname(out)):
            raise KiwiError("there is no folder %s" % os.path.dirname(out))
    if os.path.lexists(out):
        raise KiwiError("%s is there already: name another file" % out)
    if args.password_stdin:
        pw = sys.stdin.readline().strip()
        if not exportmod.PASSWORD.match(pw):
            raise KiwiError("--password-stdin: what came on stdin is not a password that kiwi-server makes")
    else:
        pw = exportmod.password()
    hosts = [x for x in fleet.hosts.values() if x.role in roles and not x.validate(roles)]
    machines = [erasemod.machine(x, modmod.PREFIX[roles[x.role].node_type], acc) for x in sorted(hosts, key=lambda x: x.name)]
    accounts = next(m for m in machines if m["name"] == acc.name)
    control = sorted(control_hosts(fleet))
    audit = ((here, os.path.join(fleet.dir, "control", "audit.jsonl")) if here
             else (control[0], None) if control else None)
    only = None if args.only is None else [k.strip() for k in args.only.split(",") if k.strip()]
    done = exportmod.export(machines, accounts, name, out, pw, only=only, audit=audit, ssh=args.ssh)
    if not args.password_stdin:             # the one time it is shown
        util.say("%s: the password below opens it. It is shown this once and kept nowhere: hand it over apart from the file" % out)
        done["password"] = pw
    print(json.dumps(done))
    if done["failed"]:
        raise KiwiError("not taken from every part: %s" % ", ".join(done["failed"]))


def cmd_signup(args):
    """The sign-up page of the network's accounts (the accounts module runs it), and what the
    control node asks of it: invite codes, the requests, accepting or denying one."""
    from . import signup as signupmod
    what = args.what
    # the page remembers where Kanidm is, so that the control node's calls need only the folder
    conf = os.path.join(args.state, "config.json")
    ejabberd = json.loads(args.ejabberd) if args.ejabberd else None
    ways = [w for w in (args.ways or "invites,requests").split(",") if w]
    if what == "serve":
        os.makedirs(args.state, mode=0o700, exist_ok=True)
        util.write_text(conf, json.dumps({"kanidm": args.kanidm, "token_file": args.token_file, "id_host": args.id_host,
                                          "ejabberd": ejabberd, "ways": ways, "id_onion": args.id_onion}) + "\n", 0o600)
    elif not args.kanidm and not ejabberd and os.path.isfile(conf):
        c = json.loads(util.read_text(conf))
        args.kanidm, args.token_file, args.id_host = c.get("kanidm", ""), c.get("token_file", ""), c.get("id_host", "")
        ejabberd, ways = c.get("ejabberd"), c.get("ways") or ways
        args.id_onion = args.id_onion or c.get("id_onion", "")
    s = signupmod.Signup(args.state, kanidm=args.kanidm or "", token_file=args.token_file or "", id_host=args.id_host or "",
                         ejabberd=ejabberd, invites="invites" in ways, requests="requests" in ways, captcha="captcha" in ways,
                         id_onion=args.id_onion or "", kanidm_cert=getattr(args, "kanidm_cert", "") or "",
                         name_client=os.environ.get("KIWI_NAME_CLIENT", "") if not ejabberd else "")
    if what == "serve":
        import uvicorn
        host, _, port = args.listen.rpartition(":")
        util.say("sign-up page on http://%s, accounts at https://%s" % (args.listen, args.id_host))
        sys.stdout.flush()
        terms = None
        if args.terms_file and os.path.isfile(args.terms_file):
            terms = util.read_text(args.terms_file)
        uvicorn.run(signupmod.make_app(s, brand=args.brand or "", terms=terms), host=host.strip("[]"), port=int(port),
                    log_level="warning", proxy_headers=True, forwarded_allow_ips=util.forwarded_allow())
        return
    if what == "invite":
        print(json.dumps({"code": s.invite(uses=args.uses, days=args.days, note=args.note or "")}))
    elif what == "invites":
        print(json.dumps(s.invites()))
    elif what == "revoke":
        print(json.dumps({"revoked": s.revoke(args.arg or "")}))
    elif what == "requests":
        print(json.dumps(s.requests()))
    elif what in ("accept", "deny"):
        print(json.dumps({"state": s.answer(args.arg or "", what == "accept")}))
    elif what == "link":
        print(json.dumps({"link": s.link(args.arg or "")}))
    else:
        raise KiwiError("signup: serve, invite, invites, revoke HINT, requests, accept HINT, deny HINT, link NAME")


def cmd_watch(args):
    """Home pushes: a RAM master that booted waits blank until its role comes; this sends it,
    and keeps the fleet's copies of a running one fresh."""
    if args.timer:
        return ram_t.watch_timer(os.path.abspath(args.fleet), args.timer == "on")
    while True:
        copy = _open_for_watch(args.fleet)
        try:
            if copy:
                os.environ["KIWI_SECRETS_DIR"] = copy[1]["tree"]
            _watch_once(args)
        finally:
            os.environ.pop("KIWI_SECRETS_DIR", None)
            if copy:
                copy[0].save_private(copy[1])
        if args.once:
            return
        time.sleep(args.interval)


def _open_for_watch(path):
    """A locked secret store decrypted from this computer's keyring into a copy of its own for
    one look (a timer has nobody to ask): the store's link is never touched, so the owner can
    open and lock it meanwhile. None when it is open already (then the look uses it) or there
    is none."""
    st = store.Store.for_fleet(path)
    if not st.exists() or st.is_open():
        return None
    try:
        return st, st.private_copy(st.identity())
    except KiwiError as e:
        raise util.Worded("the secret store is closed and the keyring did not open it (%s): "
                          "a RAM master that boots now stays blank until kiwi-server secrets open %s" % (e, typed_path(path)),
                          "the secret store is closed and the keyring did not open it (%s): a RAM master that boots now "
                          "stays blank until the secret store is open" % util.in_words(e))


def _watch_once(args):
    """One look at every RAM master of the fleet."""
    fleet, roles, ms = load(args)
    hosts = [h for h in fleet.select(args.hosts) if h.target == "coreos-ram"]
    if not hosts:
        raise KiwiError("no coreos-ram machine to watch in %s" % args.fleet)
    for h in hosts:
        try:
            rolesmod.resolve_settings(roles[h.role], h, ms)     # where its stack and addresses are
        except KiwiError as e:
            util.warn("%s: %s" % (h.name, e))
            continue
        # its key is the fleet's own: on record for its addresses before the first look,
        # also on a computer that never built its image
        ram_t.pin(h, ram_t.host_key(h)[1], fleet.resolve_path("secrets/known_hosts"))
        a = argparse.Namespace(**vars(args))
        a.hosts, a.no_run = [h.name], False
        rec = renewmod.record(fleet_state(fleet), h.name)
        if rec:             # a change of its OS image that broke off (this node restarted meanwhile): one step on
            in_use = fleet.masters() if len(fleet.masters()) > 1 else []
            try:
                ended, _why = finish_image(args, fleet, h, lambda a=a: cmd_apply(a), lambda h=h: carefulmod.unwell(h, remote.reach(h), []),
                                           lambda h=h: _others_carry(h, in_use, {}), whole=False)
                util.say("%s: the change of its OS image: %s" % (h.name, ended or "under way"))
            except renewmod.NotNow as e:
                util.warn("%s: the change of its OS image: %s" % (h.name, e))
                continue
            except (KiwiError, OSError) as e:       # (its provider is away, the disk here is full: a blank master gets its role all the same)
                util.warn("%s: the change of its OS image: %s" % (h.name, e))
            else:
                if rec.get("phase") != "clean":
                    continue
        tgt = remote.reach(h, args.ssh)
        st = ram_t.state(tgt)
        if st == "blank":
            util.say("%s: booted and blank, sending its role" % h.name)
            try:
                cmd_apply(a)
            except KiwiError as e:
                util.warn("%s: %s" % (h.name, e))
        elif st == "ready" and ram_t.keep_due(fleet, h.name):
            try:                    # what changed since (peers enrolled, a certificate renewed)
                if backupmod.carries_wireguard(h):
                    backupmod.keep_wireguard(h, tgt)
                ram_t.keep(h, tgt)
                ram_t.kept_now(fleet, h.name)
            except KiwiError as e:
                util.warn("%s: what the network data keeps of it is not refreshed: %s" % (h.name, e))
        elif st != "ready":
            util.say("%s: %s" % (h.name, st))


def name_under_parts(host, roles, ms, problems):
    """One name per thing (docs/design/ui.md): a container that is down or unhealthy is named under
    its part, by the module's title: "Files (Nextcloud): nextcloud-aio-apache is not running". Only
    asked when a machine has such a problem: it renders the machine's stack to know."""
    try:
        role = roles[host.role]
        rolesmod.resolve_settings(role, host, ms)
        owner = getattr(modmod.Renderer(ms).render(rolesmod.stack_spec(host, role)), "service_modules", {}) or {}
    except (KiwiError, KeyError, AttributeError, TypeError, ValueError):
        return
    for p in problems:
        if p.get("key") not in facts.CONTAINER_KEYS:
            continue
        if p.get("container"):          # what its update found: said by the part's short name already (facts.part_word)
            module = owner.get(p["container"])
            if module and module in ms.modules:
                p["part"], p["title"] = module, facts.WORDS[p["key"]][0].format(who=module)
                if module != p.get("who"):      # (a part of several containers: immich: immich-ml went back …)
                    p["text"] = "%s: %s" % (module, p["text"])
            continue
        module = owner.get(str(p.get("text") or "").split(" ", 1)[0])
        mod = ms.modules.get(module) if module else None
        if mod is not None:
            p["part"], p["title"] = module, facts.WORDS[p["key"]][0].format(who=module)
            p["text"] = "%s: %s" % (getattr(mod, "title", "") or module, p["text"])


def _first_boot_waits(h):
    """Where a machine installed encrypted waits at its first start for the one-time key of its
    media (its boot system answers, its system not yet), or None. As `next` finds it."""
    net = h.cfg.get("network") or {}
    addr = str(net["address"]).split("/")[0] if not net.get("dhcp", True) and net.get("address") else None
    try:
        if addr and luks.at_first_boot(h) and h.cfg["unlock"].get("ssh") and remote.speaks_ssh(addr, unlock.ssh_port(h)) \
                and not remote.speaks_ssh(addr, remote.ssh_port(h)):
            return addr
    except (KiwiError, OSError):
        pass
    return None


CONTROL_LOOK_AGE = 900      # seconds: the control node's word on a machine is taken while it is younger (it
                            # looks at all every 10 minutes, at a machine whose agent reported every minute)


def status_from_control(fleet, args):
    """For a program that reads all machines (the app, --porcelain): the control node's last look,
    when this computer is joined to one, instead of a login to every machine from here. The
    control node looks all the time, and the machines report to it by themselves. None when it
    cannot say, or its look is old: then the machines are asked from here, as before."""
    from . import controlsync
    if (args.hosts or args.ssh or getattr(args, "reports", None) or getattr(args, "stream", False) or getattr(args, "direct", False)
            or not args.porcelain or os.environ.get("KIWI_CONTROL_HOST") or not controlsync.remote_of(fleet.dir)):
        return None
    try:
        seen = controlsync.status_api(fleet.dir)
    except (KiwiError, OSError, ValueError) as e:
        util.warn("the control node did not say how the machines are (%s): asking them from here" % str(e)[:120])
        return None
    when = seen.get("time") if isinstance(seen.get("time"), (int, float)) else 0
    names = set(fleet.hosts)
    rows = [h for h in seen.get("hosts") or [] if h.get("host") in names]
    fresh = lambda h: time.time() - max(when, h.get("seen") if isinstance(h.get("seen"), (int, float)) else 0) <= CONTROL_LOOK_AGE  # noqa: E731
    if not rows or {h["host"] for h in rows} != names or not all(fresh(h) for h in rows):
        return None             # a machine it does not know yet, or an old word on one: asked from here
    # with the emergencies nobody has yet (Control.emergencies): the app shows them with "I have it"
    return {"hosts": rows, "from": "control", "time": when, "emergencies": seen.get("emergencies") or [],
            "unsaved": seen.get("unsaved"),             # (what waits to be saved there: Control.unsaved)
            "silent": seen.get("silent") or [],         # (the services that do not answer: Overview's Services down)
            "down": seen.get("down") or []}             # (down on purpose: restarting there, not unreachable)


CONTROL_SOON = 3        # seconds the control node gets before the machines are asked from here too


def control_soon(fleet, args, got):
    """status_from_control, or None after CONTROL_SOON: one that is off must not keep the machines' own answers back. One that
    is only slow (found at its LAN address, busy) still says it into `got`."""
    def ask():
        try:
            got.append(status_from_control(fleet, args))
        except Exception as e:      # noqa: BLE001     (the machines are asked from here then)
            util.warn("the control node did not say how the machines are (%s)" % str(e)[:120])
    t = threading.Thread(target=ask, daemon=True)
    t.start()
    t.join(CONTROL_SOON)
    return got[0] if got else None


# a machine's look ends: one that hangs (switched off under an open connection) is unreachable after
# this, and the control page's look over every machine finishes (1 Dec 2026: it stayed on "Checking")
STATUS_TIMEOUT = 90


def name_masters_away(fleet, measured, now, answers):
    """Of the masters in use a machine gets no answer from (facts' masters_away: addresses), in place: the ones that answer elsewhere
    (`answers`: a master's name -> whether it does) and have not answered it for facts.MASTER_AWAY, with their name and
    the other master's. One that is down is said once, in its own row, not in every machine's. The same of a master's
    link to the other one (masters_link), but not while the second one becomes a standby master: the first one has none then."""
    x = measured.pop("masters_link", None)
    if x and not fleet.going_back() and now - x["at"] >= facts.MASTER_AWAY and len(fleet.masters()) > 1 and x["name"] in [m.name for m in fleet.masters()] and answers(x["name"]):
        measured["masters_link"] = dict(x, named=True)
    if not measured.get("masters_away"):
        return
    names = {master_address(fleet, m): m.name for m in fleet.masters()}
    named = []
    for x in measured.pop("masters_away"):
        name = names.get(x["address"])
        other = next((n for a, n in names.items() if a != x["address"]), "")
        lan, port = lan_endpoint(fleet.hosts[name]) if name else ("", 0)
        # (a master at a LAN address is out of reach from other sites for good: said at once, without a time, so that a few
        # seconds in which it answered are no news, kiwi2 25 Dec 2026)
        if name and other and (lan or now - x["at"] >= facts.MASTER_AWAY) and answers(name):
            named.append(dict(x, name=name, other=other, **({"lan": lan, "port": port} if lan else {})))
    if named:
        measured["masters_away"] = named


def cmd_status(args):
    """What a running machine says: when its role was applied, what its stack
    is doing, and what is wrong with it. Every host at once, so one that is
    off costs the others nothing."""
    fleet, roles, ms = load(args)
    each = getattr(args, "as_they_answer", False)
    late = []           # the control node's look, when it comes while the machines are asked from here
    seen = control_soon(fleet, args, late) if each else status_from_control(fleet, args)
    if seen is not None:
        print(json.dumps(seen, indent=None if each else 2), flush=True)
        return
    hosts = fleet.select(args.hosts)
    if args.ssh and len(hosts) != 1:
        raise KiwiError("--ssh goes with exactly one machine")
    from . import lifecycle as lifecyclemod
    applied, media = fleet_state(fleet).get("applied") or {}, media_dir_for(args, fleet)
    answered = {}

    def answers(name):          # a master, asked from here, once a run: only when a machine says that it does not reach it
        if name not in answered:
            answered[name] = bool(remote.answering(fleet.hosts[name]))
        return answered[name]

    from . import bootrelay as relaymod
    dialled, dialling = {}, threading.Lock()

    def dials_from(h):          # what the masters say of a machine that does not answer (backlog 395): asked once a run
        with dialling:
            if not dialled:
                heard = {m.name: agentmod.fresh_report_at(getattr(args, "reports", None), m.name) for m in relaymod.carriers(fleet)}
                dialled.update(relaymod.ask_dials(fleet, heard=heard))
        return tuple([x for x in dialled[k] if x["machine"] == h.name] for k in ("asks", "allowed"))
    from . import wipe
    remembered = fleet_state(fleet)

    def ask(h):
        return wipe.shown(asked(h), wipe.record(remembered, h))

    asking = tang_asking(getattr(args, "reports", None)) if not args.ssh else set()

    def asked(h):
        got = agentmod.fresh_report_at(getattr(args, "reports", None), h.name) if not args.ssh else None
        # its agent's report of the last minutes is enough; without one a login, but only where it
        # answers: a machine that is off is said at once, no login waits for it (1 Dec 2026)
        found = remote.reach(h, args.ssh) if args.ssh else (remote.target(h) if got else remote.answering(h))
        tgt = found or remote.target(h)
        try:
            said, came = got if got else (None, None)
            if said is None and not found:
                raise KiwiError("%s does not answer (%s)" % (h.name, ", ".join(remote.addresses(h))))
            if said is None:            # no report of its agent from the last minutes: log in and ask
                said = remote.run(tgt, facts.SCRIPT, timeout=STATUS_TIMEOUT).decode(errors="replace")
            human, data = facts.split(said)
        except KiwiError as e:
            place = unlock.waiting_place(h)     # (first: a machine that is off on demand and was switched on waits too)
            if place is None and h.name in asking:  # its boot system asks its Tang servers in vain: it waits, whatever else is true
                place = ("its Tang servers", 0, None)
            # (it may dial its masters from an address they do not know, and then it is neither asleep nor off)
            here = place is not None or ((asleepmod.now_asleep(h) or h.cfg.get("on_demand"))
                                         and h.name in relaymod.participants(fleet) and any(dials_from(h)))
            if not here and asleepmod.now_asleep(h):       # sleeping, as it should by its window: no problem, no message
                return {"host": h.name, "target": tgt, "ok": False, "output": str(e), "state": "asleep", "locked": False,
                        "problems": [], "notes": ["suspended until %s (by its clock; Wake-on-LAN wakes it earlier)"
                                                  % asleepmod.window(h)[1]], "facts": {},
                        "details": [{"title": "Suspended", "line": "Until %s" % asleepmod.window(h)[1], "info": "Wake-on-LAN wakes it earlier."}]}
            if not here and h.cfg.get("on_demand"):        # off unless someone wants it (a workstation's AI): its normal state
                return {"host": h.name, "target": tgt, "ok": False, "output": str(e), "state": "asleep", "locked": False,
                        "problems": [], "notes": ["off: on demand"], "facts": {},
                        "details": [{"title": "Off", "line": "Runs on demand", "info": ""}]}
            at = unlock.place_text(place) if place else None
            stranger = None if at else unlock.boot_key_unknown(h)
            # (one that waits through a master too: its key may be used elsewhere at the same time)
            new, let = dials_from(h) if (place[2] if at else not stranger) and h.name in relaymod.participants(fleet) else ([], [])
            shown = e                   # a problem is read in the apps: their buttons; the terminal's lines: commands
            if at == "its Tang servers":
                e = shown = "waiting for unlock: its boot system asks its Tang servers, which may not answer for it now: Unlock disk"
            elif at:
                e = "waiting for unlock: its disk is locked, the machine waits at %s: %s" % (at, unlock.locked_advice(h, args.fleet))
                shown = "waiting for unlock at %s: %s" % (at, unlock.locked_advice(h, args.fleet, app=True))
            elif stranger:
                e = shown = "waiting for unlock at %s, with a boot key not on record" % stranger
            elif new or let:            # its boot system proved its key to a master (no address here: a status has many readers)
                key = ("new-address" if not new else "new-addresses" if any(x["copied"] for x in new)
                       else "elsewhere" if new[0]["site"] else "new-address")
                shown = {"new-addresses": "waiting for unlock, and it dials from several addresses at once: its disk may have been copied",
                         "elsewhere": "waiting for unlock, but not at its site's address"}.get(
                    key, "waiting for unlock at a new address: check it before you allow it" if new
                    else "waiting for unlock: its new address is allowed, it dials within 20 s")
                if dialled["silent"]:
                    shown += " (%s could not be asked)" % ", ".join(dialled["silent"])
                e = "%s: kiwi-server unlock %s %s --addresses" % (shown, args.fleet, h.name)
            if at or not (new or let):
                key = "locked" if at else "boot-key" if stranger else "unreachable"
            if key == "unreachable" and unlock._way(h) == "by a person" and not unlock.takes_password(h):
                # (its disk opens only at its screen: a start nobody saw ends there, as wake.cause says it)
                shown = "%s; it may wait for its LUKS password at its screen" % shown
            problems = [facts.problem("bad", ("%s" if at or stranger or new or let else "unreachable: %s") % shown, key)]
            if at and any(x["copied"] for x in new):
                problems.insert(0, facts.problem("bad", "its key is used at another address at the same time: its disk may have been copied",
                                                 "new-addresses"))
            # its story: install media newer than its last apply mean it is being installed anew, or
            # waits at its first start for its disk's key (which no host key on record can tell yet)
            st = lifecyclemod.story(h.name, applied.get(h.name), lifecyclemod.media_time(media, h.name), False,
                                    waits_at=at or _first_boot_waits(h), encrypted=unlock._way(h) != "not encrypted")
            if st:                      # (its story says why it does not answer: not "check power" beside it)
                problems = [facts.problem("warn", st["text"], "rebuilt", st["line"], title=st["title"])] + \
                    [p for p in problems if p["key"] != "unreachable"]
            return {"host": h.name, "target": tgt, "ok": False, "output": str(e), "state": "down", "locked": bool(at),
                    # waits where only a person unlocks it: through that master's tunnel (backlog 209)
                    "through": place[2] if place and place[2] else "",
                    "story": st["text"] if st else "", "stage": st["stage"] if st else "",
                    "problems": problems, "notes": [], "facts": {}}
        # a report's time is the one it came at, up to a minute ago: measured against now, every clock
        # looked a minute late ("the clock is -38 s off", the control page, 20 Nov 2026)
        measured = facts.parse(data, local_now=came)
        if measured.get("gwmac"):       # no agent here: where it stands, summed with the network's salt on this side
            from . import clientagent
            try:
                facts.place_from_raw(measured, clientagent.salt(fleet))
            except (KiwiError, OSError):
                measured.pop("gwmac", None)
        name_masters_away(fleet, measured, came or time.time(), answers)
        seedlinemod.newer(fleet, h, measured)
        gone_to = {part: rec.get("to") for name, part, rec in partstandby.takes(fleet_state(fleet)) if name == h.name and partstandby.there(rec)}
        for g in measured.get("gate") or []:        # (it went to its standby: it waits for this machine's apply, for no word)
            if g["part"] in gone_to:
                g["runs_on"] = gone_to[g["part"]]
        state, problems, notes = facts.assess(measured, quiet=h.cfg.get("quiet") or [])
        if measured.get("image"):       # it runs from RAM: whether Update brings it a newer image, or one did not work there
            if renewmod.told(measured["image"], renewmod.failed(fleet_state(fleet), h.name), problems, notes, h.cfg.get("quiet") or [],
                             renewmod.can(fleet, h)):
                state = "bad" if state == "bad" else "warn"
        if "backup-server" in (h.modules or []):
            level, text = backupmod.prune_note(fleet, h.name)
            if level:
                problems.append(facts.problem(level, text, "backup-store-full", *backupmod.prune_words(fleet, h.name), title="Prune overdue"))
                state = "bad" if "bad" in (state, level) else "warn"
            else:
                notes.append(facts.Note(text, "Prune", *backupmod.prune_words(fleet, h.name)))
        return {"host": h.name, "target": tgt, "ok": True, "output": human, "state": state,
                "problems": problems, "notes": notes, "details": facts.details(notes), "facts": measured}
    if each or getattr(args, "stream", False):  # each machine's row as one line of JSON, as it answers (the control node's look)
        up = set()
        with concurrent.futures.ThreadPoolExecutor(max_workers=at_once(len(hosts))) as pool:
            for fut in concurrent.futures.as_completed([pool.submit(ask, h) for h in hosts]):
                o = fut.result()
                up |= {o["host"]} if o["ok"] else set()
                if o["ok"] and o["facts"].get("applied"):
                    record_applied(fleet, o["host"], only_new=True)
                record_backed_up(fleet, o)
                if any(p.get("key") in facts.CONTAINER_KEYS for p in o["problems"]):
                    name_under_parts(fleet.hosts[o["host"]], roles, ms, o["problems"])
                print(json.dumps(o), flush=True)
        if late and late[0]:        # it knows more than the machines say here: its emergencies, services that do not answer
            print(json.dumps(late[0]), flush=True)
        accounts_again(args, fleet, roles, ms, up)
        return
    with concurrent.futures.ThreadPoolExecutor(max_workers=at_once(len(hosts))) as pool:
        out = list(pool.map(ask, hosts))
    record_applied(fleet, *[o["host"] for o in out if o["ok"] and o["facts"].get("applied")], only_new=True)
    record_backed_up(fleet, *out)
    for o in out:                       # one after the other: the renderer is not shared between threads
        if any(p.get("key") in facts.CONTAINER_KEYS for p in o["problems"]):
            name_under_parts(fleet.hosts[o["host"]], roles, ms, o["problems"])
    up = {o["host"] for o in out if o["ok"]}
    if args.porcelain:
        print(json.dumps({"hosts": out}, indent=2), flush=True)
        accounts_again(args, fleet, roles, ms, up)
        return
    for o in out:
        print("== %s (%s)%s" % (o["host"], o["target"], "" if o["ok"] else " — waiting for unlock" if o.get("locked") else " — unreachable"))
        print("   " + o["output"].rstrip().replace("\n", "\n   "))
        if o["ok"]:
            for p in o["problems"]:
                print("   ! %s" % p["text"])
            for n in o["notes"]:
                print("   - %s" % n)
        elif o.get("story"):
            print("   ! %s" % o["story"])
            print("     %s" % facts.HINTS["rebuilt"])
    accounts_again(args, fleet, roles, ms, up)


def mesh_settings(fleet, host, role, second=True):
    """The mesh part's settings from the fleet (docs/design/one-address.md): the network's VPN subnet, and with a second
    master in use the config it issued (secrets/<hostname>@<master>.conf: the same address), its own address in
    that subnet and its range for phones with the plain WireGuard app. What the fleet file says wins. `second` False:
    without the second master (Renderer._scan, for a machine whose place there is not given yet)."""
    raw = host.role_settings_raw or {}
    apps = raw.get("modules") if raw.get("modules") is not None else role.default_modules(raw)      # (its preset's)
    if role.node_type == "master" or raw.get("vpn") is False or "mesh" not in (apps or []):
        return
    every = fleet.masters()
    if raw.get("mesh") is not getattr(host, "mesh_put", False):    # (each call starts from the fleet file's block)
        host.mesh_written = dict(raw.get("mesh") or {})
    m = dict(host.mesh_written)
    if every:
        m.setdefault("mesh_a", fleet.mesh_default())
    if len(every) > 1 and second:
        m.setdefault("mesh_b", fleet.mesh_of(every[1]))
        m.setdefault("config_b", "secrets/%s.conf" % conf_stem(fleet, every[1], host.hostname))
        m.setdefault("master_b", master_address(fleet, every[1]))
    raw["mesh"] = host.mesh_put = m
    host.role_settings_raw = raw


def master_address(fleet, master):
    """A master's own address in the network's one VPN subnet (docs/design/one-address.md): what its block says
    (vpn-server.server_ip); else the network's (the defaults', or the subnet's first address) for the first master in
    use, and the one after it for the second. A standby master: its master's."""
    name = getattr(master, "standby_of", None) or master.name
    owner = fleet.hosts.get(name) or master
    own = (((getattr(owner, "overrides", None) or {}).get("master") or {}).get("vpn-server") or {}).get("server_ip")
    if own:
        return str(own)
    base = ((fleet.defaults.get("master") or {}).get("vpn-server") or {}).get("server_ip")
    try:
        first = ipaddress.ip_address(str(base)) if base else ipaddress.ip_network(fleet.mesh_default(), strict=False).network_address + 1
    except ValueError:
        return ""
    names = [m.name for m in fleet.masters()]
    return str(first + (names.index(name) if name in names else 0))


def master_asked(fleet, master):
    """Where a device or a desktop reaches a master through its plain WireGuard config, and asks it for names: the
    master's own VPN address for the network's first master; for a second master in use that address's place in its
    range for phones (kiwi-modules: vpn-server's phones_ip), because its peer in such a config carries that range and
    not the VPN subnet. "" while the master has no address."""
    own = master_address(fleet, master)
    return records_for_master(fleet, master, [(own, "")])[0][0] if own else ""


def lan_endpoint(master):
    """(address, UDP port) where a master's VPN server is a LAN address (vpn-server.wg_host, its standby address when a standby
    master was made a second master in use): only machines on that LAN reach it, the others through the other master and
    with it alone. ("", 0) for a name or a public address."""
    vs = (getattr(master, "module_settings", None) or {}).get("vpn-server")
    vs = vs if isinstance(vs, dict) else ((getattr(master, "role_settings_raw", None) or {}).get("vpn-server") or {})
    host = str(vs.get("wg_host") or "")
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return "", 0
    if not ip.is_private or ip.is_loopback or ip.is_link_local:
        return "", 0
    try:
        port = int(vs.get("wg_port") or 51820)
    except (TypeError, ValueError):
        port = 51820
    return host, port


def masters_seen(fleet):
    """The masters in use as the page and the app show them (docs/design/one-address.md): [{name, mesh, address, dns,
    wg_host}], the network's first master first. `address`: its own in the network's one VPN subnet (master_address);
    `mesh`: the first master's is the VPN subnet, a second one's its range for phones with the plain WireGuard app;
    `dns`: where a plain WireGuard config reaches it (master_asked)."""
    out = []
    for m in fleet.masters():
        resolved = (getattr(m, "module_settings", None) or {}).get("vpn-server")
        vs = resolved if isinstance(resolved, dict) else ((m.role_settings_raw or {}).get("vpn-server") or {})
        out.append({"name": m.name, "mesh": fleet.mesh_of(m), "address": master_address(fleet, m),
                    "dns": master_asked(fleet, m), "wg_host": str(vs.get("wg_host") or "")})
    return out


def mesh_places(fleet, host, masters, mesh_ip=""):
    """Whether a machine is on the VPN of each master in use, from the configs each issued (NAME.conf, NAME@MASTER.conf):
    [{master, address}], its one address where it is, an empty one where it has no place yet. [] with one master, for a
    master and a standby."""
    if len(masters) < 2 or host.role == "master" or host.standby_of:
        return []
    by = {m.name: m for m in fleet.masters()}
    out = []
    for i, x in enumerate(masters):
        m = by.get(x["name"])
        addr = _conf_address(fleet, conf_stem(fleet, m, host.hostname)) if m is not None else ""
        out.append({"master": x["name"], "address": addr or (mesh_ip if i == 0 else "")})
    return out


def control_on_others(fleet, hosts, asked):
    """The control node's kept names (zone.kept) at its address on each other master in use this machine asks too: with
    the first master gone its first address does not answer, and the hosts file is read before DNS (kiwi2, 18 Dec 2026:
    the control page by name did not answer while crumble-b carried the network; backlog 208). glibc gives every line
    of a name (multi on), and a client tries the next address when one does not answer. [(address, name)]."""
    from . import machineagent
    c = machineagent.control_host(fleet)
    seen = masters_seen(fleet)
    if c is None or len(seen) < 2:
        return []
    first = _conf_address(fleet, c.hostname)
    if not first:
        return []
    by = {m.name: m for m in fleet.masters()}
    out = []
    for x in seen[1:]:
        m = by.get(x["name"])
        if m is None or x["address"] not in (asked or []):
            continue
        addr = _conf_address(fleet, conf_stem(fleet, m, c.hostname))
        if addr and addr != first:
            out += [(addr, n) for a, n in hosts if a == first and (addr, n) not in hosts]
    return out


def _conf_address(fleet, stem):
    """The Address of a WireGuard config in secrets/ (without its prefix), or ""."""
    path = fleet.resolve_path("secrets/%s.conf" % stem)
    try:
        m = re.search(r"^\s*Address\s*=\s*([0-9.]+)", util.read_text(path), re.M)
    except OSError:
        return ""
    return m.group(1) if m else ""


def records_for_master(fleet, master, records):
    """The network's names at their places in a second master's range for phones (docs/design/one-address.md): what a
    phone with the plain WireGuard app is answered when it asks that master, which translates the range to the VPN
    subnet. The network's first master has none: the names as they are. A name outside the VPN subnet stays."""
    every = fleet.masters()
    if len(every) < 2 or master.standby_of or master.name == every[0].name:
        return records
    try:
        frm, to = ipaddress.ip_network(fleet.mesh_default(), strict=False), ipaddress.ip_network(fleet.mesh_of(master), strict=False)
    except ValueError:
        return records
    return [(_in_range(ip, frm, to), name) for ip, name in records]


def _in_range(value, frm, to):
    """An address, a range or a pattern like 10.8.0.x of the network `frm` at the same place in `to`."""
    v = str(value)
    tail = ""
    if v.endswith(".x"):
        v, tail = v[:-2] + ".0", ".x"
    addr, slash, bits = v.partition("/")
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return value
    if ip not in frm:
        return value
    moved = to.network_address + (int(ip) - int(frm.network_address))
    out = str(moved) + (slash + bits if slash else "")
    return out[:-2] + tail if tail else out


def master_range_settings(fleet, host):
    """A second master in use (docs/design/one-address.md). The network has one VPN subnet, and every machine and device
    its one address there on both masters: the network's VPN server settings (the peers' range, the groups, Tor's allow
    list) are the second master's as they are written. Its own: its address in that subnet (master_address), and its
    range for phones with the plain WireGuard app (vpn-server.phones_subnet: its own master.mesh_subnet), which it
    translates to the VPN subnet. Its stack's VPN subnet is the network's. What its own block says wins."""
    every = fleet.masters()
    if host.role != "master" or host.standby_of or len(every) < 2 or host.name == every[0].name:
        return
    own = ((host.overrides.get(host.role) or {}).get("vpn-server") or {})
    resolved = isinstance(getattr(host, "module_settings", None), dict) and isinstance(host.module_settings.get("vpn-server"), dict)
    s = dict(host.module_settings["vpn-server"] if resolved else ((host.role_settings_raw or {}).get("vpn-server") or {}))
    if "server_ip" not in own:
        s["server_ip"] = master_address(fleet, host)
    if "phones_subnet" not in own and fleet.mesh_of(host) != fleet.mesh_default():
        s["phones_subnet"] = fleet.mesh_of(host)
    if resolved:
        host.module_settings["vpn-server"] = s
        if isinstance(getattr(host, "role_settings", None), dict):
            host.role_settings["mesh_subnet"] = fleet.mesh_default()
    else:
        raw = host.role_settings_raw or {}
        raw["vpn-server"] = s
        host.role_settings_raw = raw


def conf_stem(fleet, master, name):
    """The name of a WireGuard config without its .conf: NAME for the network's first master, NAME@MASTER for
    every other master in use (docs/design/two-masters.md)."""
    every = fleet.masters()
    if len(every) < 2 or not every or master.name == every[0].name or getattr(master, "standby_of", None):
        return name
    return "%s@%s" % (name, master.name)


def _master_of(fleet, roles, ms, name=None):
    for h in fleet.hosts.values():
        if name and h.name != name:
            continue
        if h.role in roles and roles[h.role].node_type == "master" and (name or not h.standby_of):
            errs = h.validate(roles) or settings_errors(roles, ms, h)
            master_range_settings(fleet, h)     # a second master: its settings as its render has them
            if errs:
                raise KiwiError("%s: the master is not valid: %s" % (h.name, "; ".join(errs)))
            return h
    raise KiwiError("no master in the network%s" % (" named %s" % name if name else ""))


def one_time_places(fleet, h, tgt, now=None):
    """After the apply of a machine that carries a VPN server (a master, a standby): each phone's one-time place the
    fleet still has (NAME-join, its end in secrets/devices/NAME-join.ends) ends there by itself. Its timer is set
    again (a RAM master started anew, a standby that got the master's peers), or, its end passed, it ends now."""
    d = fleet.resolve_path("secrets/devices")
    now = time.time() if now is None else now
    for f in sorted(os.listdir(d)) if os.path.isdir(d) else []:
        if not f.endswith("-join.ends"):
            continue
        name = f[:-len(".ends")]
        try:
            ends = int(util.read_text(os.path.join(d, f)).strip())
            public = wgeasy.public_key(wgeasy.private_key(util.read_text(os.path.join(d, name + ".conf"))))
        except (OSError, ValueError, KiwiError):
            continue                    # its config is gone: nothing of it to end
        try:
            backupmod.end_key_at(h, tgt, name, public, ends, now=ends <= now)
            util.say("%s: the one-time VPN key %s %s" % (h.name, name, "ends now" if ends <= now else "ends automatically at %s"
                                                       % time.strftime("%H:%M UTC", time.gmtime(ends))))
        except KiwiError as e:
            util.warn("%s: the end of the one-time VPN key %s is not set (%s)" % (h.name, name, e))


def keep_identity(fleet, master, ssh=None, loaded=None):
    """The master's WireGuard state into the fleet's copy, and on to its standbys: a device added
    or removed there is added or removed on them too (a removed key must not keep working). Plain WireGuard
    (wgplain): the network's data is the state; its wg0.conf goes onto the master and its standbys at once.
    `loaded`: a dict that gets {master: whether its running VPN server has its peers now}."""
    if wgplain.plain(master):
        wgplain.push_all(fleet, master, ssh, loaded=loaded)
        return
    if backupmod.keep_wireguard(master, remote.reach(master, ssh)) is None and fleet.standbys(master.name):
        # (the copy here is of before: a device removed since would be given to the standbys again)
        util.warn("%s: its VPN server's state could not be read: its standbys keep the devices they have" % master.name)
        return
    for s in fleet.standbys(master.name):
        try:
            if backupmod.put_back_wireguard(s, remote.reach(s)):
                util.say("%s: the master's devices are there too now" % s.name)
        except KiwiError as e:
            util.warn("%s (standby master) not reached: it has the master's devices as of before (%s); "
                      "the next apply of %s brings them" % (s.name, e, master.name))


def vpn_confs(fleet, h):
    """The files here with a WireGuard config of this machine: one for each master in use (conf_stem), and its one-time ones."""
    stem = re.compile(r"%s(@[a-z0-9-]+)?\.conf" % re.escape(h.hostname))
    return ["%s/%s" % (d, f) for d in ("secrets", "secrets/join") if os.path.isdir(fleet.resolve_path(d))
            for f in sorted(os.listdir(fleet.resolve_path(d))) if stem.fullmatch(f)]


def off_every_vpn(fleet, roles, ms, h, args):
    """A machine off the VPN server of every master in use: out of each one's own record and out of what it runs with now, also when an
    earlier try, cut off, took it out of the record alone. A master that is not reached drops it later: with plain WireGuard the network's
    data is without it from here on, and the next update of that master carries it; with wg-easy it is noted for its next apply
    (vpn_off_waiting)."""
    names, every, late, gone = (h.hostname, joinmod.peer_name(h)), fleet.masters(), [], False
    if args.master and args.master not in [m.name for m in every]:
        util.warn("no master in use is called %s" % args.master)
    main_ = args.master or (every[0].name if every else "")
    had = bool(vpn_confs(fleet, h))
    for m in every:
        ssh, url = (args.ssh, args.api) if m.name == main_ else (None, None)
        try:
            m = _master_of(fleet, roles, ms, m.name)
        except KiwiError as e:
            util.warn(str(e))
        try:
            if wgplain.plain(m):
                peers = wgplain.Peers(fleet, m)
                there = [c for c in map(peers.client, names) if c is not None]
                note_vpn_off(fleet, m, names)       # (its next apply brings it the conf, and not wg-easy's file beside it, for a way back)
                for c in there:
                    peers.delete(c["id"])
                if there or had:
                    gone = True
                    silent = wgplain.push_all(fleet, m, ssh, off=h.hostname)
                    late += silent
                    if silent:
                        continue
                note_vpn_off(fleet, m, names, done=True)
                continue
            note_vpn_off(fleet, m, names)
            with contextlib.nullcontext(url) if url else remote.Tunnel(remote.reach(m, ssh), 51821) as at:
                there = drop_wgeasy(m, at, lambda c: c.get("name") in names)
            note_vpn_off(fleet, m, names, done=True)
            gone = gone or there
            if there and not url:
                try:
                    keep_identity(fleet, m, ssh)
                except KiwiError as e:
                    util.warn("%s: the network's record of its WireGuard state was not refreshed: %s" % (m.name, e))
        except KiwiError as e:
            late.append(m.name)
            util.warn("%s does not answer: it accepts the WireGuard key of %s until its next apply, which takes it out (%s)"
                      % (m.name, h.hostname, str(e).splitlines()[0]))
    for b in mastersmod.changing(fleet):        # a second master in use until lately: it runs with its own keys and peers yet
        if mastersmod.key_left(fleet, b.name, h.hostname):
            if not cut_left(fleet, b, h.hostname):
                late.append(b.name)
                util.warn("%s does not answer: it accepts the WireGuard key of %s until its next apply" % (b.name, h.hostname))
            mastersmod.drop_left(fleet, b.name, h.hostname)
    if gone and not late:
        util.say("%s is off the VPN: its WireGuard key no longer works" % h.name)
    return late


def drop_wgeasy(master, url, mine):
    """The peers `mine` picks off a master's wg-easy, by its API: whether there was one."""
    api = wgeasy.WgEasy(url, ((master.module_settings or {}).get("vpn-server") or {}).get("wg_password")).login()
    there = [c for c in api.clients() if mine(c)]
    for c in there:
        api.delete(c["id"])
    return bool(there)


def note_vpn_off(fleet, master, names, done=False):
    """state["vpn_off"]: {master: {name: its public key}}, the peers that are to go there and did not yet."""
    try:
        clients = (json.loads(util.read_text(wgplain.state_path(fleet, master.name))).get("clients") or {}).values()
    except (OSError, ValueError):
        clients = []
    keys = {c.get("name"): str(c.get("publicKey") or "") for c in clients if isinstance(c, dict)}

    def do(state):
        waits = state.setdefault("vpn_off", {}).setdefault(master.name, {})
        for n in names:
            if done:
                waits.pop(n, None)
            elif keys.get(n):
                waits[n] = keys[n]
        for at, k in ((state["vpn_off"], master.name), (state, "vpn_off")):
            if not at[k]:
                del at[k]
    change_state(fleet, do)


def vpn_off_waiting(fleet, h, tgt):
    """After the apply of a master: the machines that were removed while it did not answer, off it now, by their keys (a new machine of the
    same name has another one)."""
    waits = (fleet_state(fleet).get("vpn_off") or {}).get(h.name)
    if not waits:
        return
    try:
        if wgplain.plain(h):                # (it has plain WireGuard by now, with the peers of the copy from before)
            peers = wgplain.Peers(fleet, h)
            for c in [c for c in peers.clients() if c.get("publicKey") in waits.values()]:
                peers.delete(c["id"])
            if wgplain.push_all(fleet, h, tgt):
                return              # (said there; noted until it, and its standby, have it)
        else:
            with remote.Tunnel(tgt, 51821) as url:
                drop_wgeasy(h, url, lambda c: c.get("publicKey") in waits.values())
            backupmod.keep_wireguard(h, tgt)
        util.say("%s: %s off its VPN server now" % (h.name, ", ".join(sorted(waits))))
        note_vpn_off(fleet, h, list(waits), done=True)
    except KiwiError as e:
        util.warn("%s: %s still on its VPN server, its next apply tries again (%s)" % (h.name, ", ".join(sorted(waits)), str(e).splitlines()[0]))


def cmd_enroll(args):
    """A WireGuard client on the master's wg-easy, by API: a node (its config
    lands where the fleet file looks for it), a phone, a laptop, a router. --porcelain: at the end a line of JSON,
    {name, ready: {master: whether its running VPN server has the key now}} (else it has it within ten seconds, or, not
    reached, with its next update): the control node answers a phone's join with it."""
    if not getattr(args, "porcelain", False) or getattr(args, "ready", None) is not None:
        return enroll_one(args)
    args.porcelain, args.ready = False, {}
    enroll_one(args)
    if not args.remove:
        print(json.dumps({"name": args.name, "ready": args.ready}))


def enroll_one(args):
    """cmd_enroll without its --porcelain line: on every master in use, or on --master."""
    fleet, roles, ms = load(args)
    every = fleet.masters()
    own = getattr(args, "public_key", None)
    if own is not None:
        # a key made on the phone (docs/design/phone-vpn.md): its public half on every master in use, no master
        # and no config here holds its private key
        from . import clientagent
        if not wgeasy.is_public_key(own):
            raise KiwiError("--public-key is a WireGuard public key: 44 letters and digits ending in =")
        if args.remove:
            raise KiwiError("--public-key adds a device or gives it a new key; --remove takes it off")
        if args.name in fleet.hosts or args.name in clientagent.names(fleet):
            raise KiwiError("%s is a machine or a desktop of the network: its key is made where its config is used; "
                            "--public-key is for a device such as a phone" % args.name)
    if len(every) > 1 and not args.master:
        # several masters in use (docs/design/two-masters.md): a place on each, a config per master
        apis = dict(x.split("=", 1) for x in str(args.api or "").split(",") if "=" in x)    # (tests: MASTER=URL,...)
        # a device (a phone) has one interface: the same key on each master, and one config with them all. A
        # computer of the network (clients:) is not: its agent makes a connection per master from the configs
        from . import clientagent
        device = args.name not in fleet.hosts and args.name not in clientagent.names(fleet) and not args.remove
        key = None
        had = fleet.resolve_path("secrets/devices/%s.conf" % args.name)
        had = util.read_text(had) if device and os.path.isfile(had) else ""
        if args.remove:         # off every master: one that has it no longer is passed, one that does not answer said
            gone, still = [], []
            for m in every:
                one = copy.copy(args)
                one.master = m.name
                if apis:
                    one.api = apis.get(m.name)
                try:
                    enroll_one(one)
                    gone.append(m.name)
                except KiwiError as e:
                    if "there is no device called" not in str(e):
                        still.append("%s (%s)" % (m.name, e))
            if still:
                raise util.NamedError("vpn-place-kept", "%s is still on %s: kiwi-server device remove %s %s again takes it "
                                                        "off there" % (args.name, ", ".join(still), typed_path(fleet.path), args.name),
                                      page="%s is still on %s: Remove again takes it off there"
                                           % (args.name, ", ".join(map(util.without_command, still))))
            if not gone:
                raise KiwiError("there is no device called %s" % args.name)
            return
        for m in every:
            util.say("%s: on %s (%s %s)" % (args.name, m.name, "VPN subnet" if m is every[0] else "its range for phones", fleet.mesh_of(m)))
            one = copy.copy(args)
            one.master = m.name
            one.same_key = key
            one.qr = args.qr and not device
            if apis:
                one.api = apis.get(m.name)
            if m is not every[0]:       # its one address, the same on every master (docs/design/one-address.md)
                stem = args.name if args.name not in fleet.hosts else fleet.hosts[args.name].hostname
                one.address = _conf_address(fleet, stem if args.name in fleet.hosts else "devices/" + stem) or args.address
                one.group = None
            one.every_master = True
            enroll_one(one)
            if device and key is None:
                key = wgeasy.private_key(util.read_text(fleet.resolve_path("secrets/devices/%s.conf" % args.name)))
        if device:
            # the Internet through its group's exit (vpn-server.groups.NAME.exit), else the network's first master:
            # that master's peer comes first in its config
            texts = {m.name: util.read_text(fleet.resolve_path("secrets/devices/%s.conf" % conf_stem(fleet, m, args.name)))
                     for m in every}
            order = fleet.exit_order(accessmod.device_address(texts[every[0].name], fleet.mesh_of(every[0])))
            text = wgeasy.join_configs([(texts[m.name], fleet.mesh_of(m)) for m in order])
            dest = fleet.resolve_path("secrets/devices/%s.conf" % args.name)
            if had:             # (with another key of its own, what it scanned before works nowhere)
                (mastersmod.forget_exit if own else lambda f, n: mastersmod.note_exit(f, n, had))(fleet, args.name)
            util.write_text(dest, text, 0o600)
            util.say("%s: one WireGuard config with %s (the Internet, when it goes through the VPN, through %s)"
                     % (dest, " and ".join(m.name for m in order), order[0].name))
            if args.qr:
                print(qrmod.text_blocks(text))
        return
    master = _master_of(fleet, roles, ms, args.master)
    vs = master.module_settings.get("vpn-server") or {}
    name = args.name
    host = fleet.hosts.get(name)
    ready = getattr(args, "ready", None)
    if ready is not None:
        ready[master.name] = False
    if host is None and not re.fullmatch(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?", name):
        raise KiwiError("%r is neither a machine of the network nor a device name (lowercase letters, digits and dashes)" % name)
    if host is None and name.endswith("-join") and not (args.remove or args.existing or getattr(args, "ends", None)):
        raise KiwiError("a name ending in -join is a phone's one-time VPN key (docs/design/phone-vpn.md): "
                        "give the device another name")
    client_name = host.hostname if host else name
    groups = vs.get("groups") or {}
    if not args.remove:
        if args.address:
            mastersmod.refuse_address(fleet, name, args.address)
        if len(every) > 1 and not getattr(args, "every_master", False):
            # on one master alone (--master): with the address it has on the other one (docs/design/one-address.md)
            has = next((a for a in (_conf_address(fleet, ("" if host else "devices/") + conf_stem(fleet, m, client_name))
                                    for m in every if m is not master) if a), "")
            if has and (args.group or (args.address and args.address != has)):
                raise KiwiError("%s has the VPN address %s on every master: without --master it gets another one on each" % (name, has))
            args.address = has or args.address
    if args.group and args.group not in groups:
        raise KiwiError("no VPN group %r on %s (have: %s)" % (args.group, master.name, ", ".join(groups) or "none"))
    if host is None and not args.group and not args.address and not args.existing and accessmod.default_group(groups):
        # a new device: in a group without the admin pages, unless one is chosen
        args.group = accessmod.default_group(groups)
        util.say("%s: group %s (the default for a new device; --group chooses another)" % (name, args.group))
    mesh = fleet.mesh_of(master)        # what a split tunnel sends to it: a second master's is its range for phones
    wg_mtu = int(vs.get("wg_mtu") or 1420)
    if args.mtu and not 1280 <= args.mtu <= wg_mtu:     # said before the master is touched
        raise KiwiError("--mtu is between 1280 and %d, what %s's tunnel carries (wg_mtu)" % (wg_mtu, master.name))

    made, held = [], {}
    # the public key a phone made, kept beside its config: given again whenever this master lost it
    pubfile = None if host else fleet.resolve_path("secrets/devices/%s.pub" % conf_stem(fleet, master, name))

    def owned():
        """{client name: public key} of the devices on this master whose key was made on them."""
        d, out = fleet.resolve_path("secrets/devices"), {}
        for f in (os.listdir(d) if os.path.isdir(d) else []):
            n = f[:-len(".pub")]
            if f.endswith(".pub") and conf_stem(fleet, master, n.split("@")[0]) == n:
                key = util.read_text(os.path.join(d, f)).strip()
                if wgeasy.is_public_key(key):
                    out[n.split("@")[0]] = key
        return out

    def hold(api):
        """Before a change through wg-easy's API: the keys given on this master since its wg-easy last started
        (backup.give_key). wg-easy writes its state file anew from what it holds in memory, which knows nothing of
        them: they are given again right after (give_back)."""
        if "keys" in held:
            return
        if wgplain.plain(master):           # (plain WireGuard writes no key over: nothing to hold)
            held["keys"] = {}
            return
        held["names"] = {c.get("id"): c.get("name") for c in api.clients()}
        try:
            held["keys"] = backupmod.keys_pending(master, remote.reach(master, args.ssh), api.clients(), owned())
        except KiwiError as e:
            held["keys"] = {}
            util.warn("%s: its VPN server's state was not read (%s): a WireGuard key given there since the VPN server last started "
                      "may be written over by this change" % (master.name, e))

    def give_back():
        if not held.get("keys"):
            return
        names = ", ".join(sorted(str(held["names"].get(cid) or cid) for cid in held["keys"]))
        try:
            told(backupmod.give_back(master, remote.reach(master, args.ssh), held["keys"]), names)
        except KiwiError as e:
            util.warn("%s: wg-easy wrote the WireGuard keys of %s over with the ones it made, and they were not given again (%s): "
                      "kiwi-server device add %s NAME --reuse-peer gives each one back" % (master.name, names, e, typed_path(fleet.path)))

    def way():
        """The way to the master for a key given on it; None for plain WireGuard: the key is in the network's data, and
        keep_identity brings it onto the master at the end, or its next update when it is not reached now."""
        return None if wgplain.plain(master) else remote.reach(master, args.ssh)

    def told(how, who):
        """What became of a key given on this master (backup.give_key): on the running VPN server, or it was started again."""
        if how == "restarted":
            util.warn("%s: the WireGuard key of %s could not be put on its running VPN server: the VPN server was restarted, "
                      "its devices and machines were off the VPN for a few seconds" % (master.name, who))

    def peers(url):
        """The master's peers: plain WireGuard's in the network's data (wgplain), else wg-easy's API at `url`."""
        return wgplain.Peers(fleet, master) if wgplain.plain(master) else wgeasy.WgEasy(url, vs["wg_password"]).login()

    def through(fn):
        """fn(url of the master's wg-easy API): --api, or a tunnel to the master; none for plain WireGuard."""
        if args.api or wgplain.plain(master):
            return fn(args.api)
        with remote.Tunnel(remote.reach(master, args.ssh), 51821) as url:
            return fn(url)

    def enroll(url):
        api = peers(url)
        c = api.client(client_name)
        if own and any(x.get("publicKey") == own and x.get("name") != client_name for x in api.clients()):
            raise KiwiError("something else on the VPN of %s has this WireGuard key: a phone makes a key of its own" % master.name)
        if c is None:
            util.say("putting %s on the VPN of %s" % (client_name, master.name))
            hold(api)
            c = api.create(client_name)
            made.append(c["id"])
        elif not args.existing:
            raise KiwiError("%s is on the VPN of %s already — --reuse-peer fetches its WireGuard config" % (client_name, master.name))
        group = args.group
        # a master's own address is no peer's (wg-easy numbers its peers itself, from 2, which is the second master's), and
        # neither is one that another machine or device has: this master may not know of it, or no longer
        reserved = [master_address(fleet, m) for m in fleet.masters()] \
            + [a for a, who in mastersmod.addresses(fleet).items() if who != [name]]
        address = args.address
        if made and not (address or group) and c.get("address") in reserved:
            address = wgeasy.next_address(str(vs.get("wg_subnet") or "10.8.0.0/24"),
                                          [x.get("address") for x in api.clients()] + reserved)
        if address or group:
            addr = address or wgeasy.next_address(groups[group]["subnet"], [x.get("address") for x in api.clients()] + reserved,
                                                 exclude=[c.get("address")])
            if addr != c.get("address"):
                util.say("VPN address %s (group %s)" % (addr, group or "given"))
                hold(api)
                api.set_address(c["id"], addr)
        return api.configuration(c["id"])

    def drop(url):
        api = peers(url)
        c = api.client(client_name)
        if c is not None:
            hold(api)
            api.delete(c["id"])
        return c is not None

    if args.remove:                     # a lost phone: off the VPN, its config gone from the fleet
        if host:
            raise KiwiError("%s is a machine of the network, not a device: remove it from the fleet file instead" % name)
        was = through(drop)
        give_back()
        mastersmod.forget_exit(fleet, name)
        for b in mastersmod.changing(fleet):        # a second master in use until lately: it runs with its own keys and peers yet
            if mastersmod.key_left(fleet, b.name, name) and not cut_left(fleet, b, name):
                util.warn("%s did not answer: its VPN server takes %s until its next apply" % (b.name, name))
            mastersmod.drop_left(fleet, b.name, name)
        dest = fleet.resolve_path("secrets/devices/%s.conf" % conf_stem(fleet, master, name))
        had = os.path.isfile(dest)
        if was or had:                  # (before its files here go: cut off in between, the same command goes on from there)
            try:
                keep_identity(fleet, master, args.ssh)
            except KiwiError as e:
                util.warn("%s: its WireGuard state in the network data was not refreshed: %s" % (master.name, e))
        if had:
            os.remove(dest)
        if os.path.isfile(pubfile):
            os.remove(pubfile)
        if not was and not had:
            raise KiwiError("there is no device called %s" % name)
        ends = fleet.resolve_path("secrets/devices/%s.ends" % name)
        left = [f for f in os.listdir(os.path.dirname(dest)) if f == name + ".conf" or (f.startswith(name + "@") and f.endswith(".conf"))] \
            if os.path.isdir(os.path.dirname(dest)) else []
        if os.path.isfile(ends) and not left:      # off every master: its end goes too
            os.remove(ends)
        if name.endswith("-join"):      # a one-time place: the master's own timer for it goes too
            try:
                backupmod.drop_end(master, remote.reach(master, args.ssh), client_name)
            except KiwiError as e:
                util.warn("%s: its timer for %s stays; it ends a VPN key that is gone (%s)" % (master.name, name, e))
        util.say("%s is off the VPN: its WireGuard key no longer works" % name)
        return
    text = through(enroll)
    give_back()
    if ready is not None and not wgplain.plain(master):     # (wg-easy loads what its API is given at once)
        ready[master.name] = True
    if own:
        # wg-easy 7 makes a client's keys itself and has no call for a public key alone: the phone's public key
        # goes into its state file, as the second master's copy of a key does (give_key), with no private key
        # beside it; the config handed out has an empty PrivateKey line, which the phone fills in
        try:
            how = backupmod.give_key(master, way(), client_name, "", own)
            if how:
                util.say("%s: %s has the WireGuard key made on it; %s keeps no private key of it" % (master.name, name, master.name))
                told(how, name)
            util.write_text(pubfile, own + "\n", 0o600)
        except KiwiError:
            if made:                    # nothing half-made stays: a client whose private key only the master had
                try:
                    through(drop)
                    give_back()
                except KiwiError as e:
                    util.warn("%s: %s, made for it, is still on the VPN (%s): kiwi-server device remove %s %s "
                              "takes it off" % (master.name, client_name, e, typed_path(fleet.path), name))
            raise
        text = wgeasy.keyless(text)
    elif not host:
        # a device whose key was made on it keeps it there: its config fetched again comes without a private key, also
        # while wg-easy still holds the one it made itself in memory (until it starts again, see backup.give_key)
        had = fleet.resolve_path("secrets/devices/%s.conf" % conf_stem(fleet, master, name))
        if os.path.isfile(had) and wgeasy.own_key(util.read_text(had)):
            text = wgeasy.keyless(text)
            mine = owned().get(name)
            if mine:                    # and its key on this master, in case it was written over there
                try:
                    told(backupmod.give_key(master, way(), client_name, "", mine), name)
                except KiwiError as e:
                    util.warn("%s: whether it still has the WireGuard key %s made was not seen (%s)" % (master.name, name, e))
    if host and not wgeasy.private_key(text) and wgplain.plain(master):     # a key made on the machine (machinekey.py)
        had = fleet.resolve_path("secrets/%s.conf" % conf_stem(fleet, master, host.hostname))
        had = util.read_text(had) if os.path.isfile(had) else ""
        c = next(c for c in wgplain.Peers(fleet, master).state["clients"].values() if c.get("name") == host.hostname)
        text = wgeasy.with_own_key(text, c["publicKey"], c.get("preSharedKey") or "",
                                   wgeasy.private_key(had) if wgeasy.config_public(had) == c["publicKey"] else "")
    same = getattr(args, "same_key", None)
    if same and not host and wgeasy.private_key(text) != same:
        # the key it has on the network's first master (its one config reaches both)
        told(backupmod.give_key(master, way(), client_name, same, wgeasy.public_key(same)), name)
        text = wgeasy.with_key(text, same)
        util.say("%s: %s has the same WireGuard key as on the first master" % (master.name, name))
    if args.split:
        # the mesh, and the meshes of the networks linked to this one: what they open is reached
        # through the master too (federation.yaml)
        linked = [n["mesh"] for n in linked_networks(fleet) if n.get("mesh") and n["mesh"] != mesh]
        text = wgeasy.split_tunnel(text, ", ".join([mesh] + linked))
    # a device roams, a machine stays where its path was measured: the device gets the size that fits everywhere
    mtu = args.mtu or (min(wgeasy.DEVICE_MTU, wg_mtu) if not host else None)
    if mtu:
        text = wgeasy.with_mtu(text, mtu)
    if host:
        dest = fleet.resolve_path("secrets/%s.conf" % conf_stem(fleet, master, host.hostname))
    else:
        dest = fleet.resolve_path("secrets/devices/%s.conf" % conf_stem(fleet, master, name))
    util.write_text(dest, text if text.endswith("\n") else text + "\n", 0o600)
    util.say("%s" % dest)
    if args.split and not host:
        # imported as it is, its DNS line takes every name of the computer; a split tunnel wants only the network's
        domains = ["~" + d for d in [fleet.hosts[next(iter(fleet.hosts))].domain] +
                   [fedmod.seen(p)[1] for p in fedmod.partners(fleet.dir).values()] if d]
        util.say("on a computer with NetworkManager, after importing it: nmcli connection modify %s ipv4.dns-search %s "
                 "ipv4.never-default yes, so that only the network's names are asked through it (kiwi-server connect "
                 "does that for this computer by itself)" % (name, ",".join(dict.fromkeys(domains))))
    if getattr(args, "ends", None) and not host:
        # a one-time place (a phone's way in, docs/design/phone-vpn.md): the master ends it by itself at that time,
        # whoever is unlocked then. Not set, the place is not handed out: the caller takes it off again. Its end is
        # kept beside its config: an apply sets it again where it got lost (a RAM master started anew, a standby)
        util.write_text(fleet.resolve_path("secrets/devices/%s.ends" % name), "%d\n" % args.ends, 0o600)
        backupmod.end_key_at(master, remote.reach(master, args.ssh), client_name,
                             wgeasy.public_key(wgeasy.private_key(text)), args.ends)
        util.say("%s: %s ends automatically on %s at %s" % (master.name, name, master.name,
                                                        time.strftime("%H:%M UTC", time.gmtime(args.ends))))
    try:                                 # the new peer is part of what a rebuilt master needs
        keep_identity(fleet, master, args.ssh, loaded=ready)
    except KiwiError as e:
        util.warn("%s: its WireGuard state in the network data was not refreshed: %s" % (master.name, e))
    if getattr(args, "ends", None) and not host:
        for s in fleet.standbys(master.name):       # a standby master carries the master's VPN peers: it ends it too
            try:
                backupmod.end_key_at(s, remote.reach(s), client_name, wgeasy.public_key(wgeasy.private_key(text)), args.ends)
            except KiwiError as e:
                util.warn("%s (standby master): the end of %s is not set there yet; its next apply sets it (%s)" % (s.name, name, e))
    if host:
        util.say("%s has it from its next apply on (secrets/<hostname>.conf) — kiwi-server render %s" % (host.name, typed_path(fleet.path)))
    if args.qr:
        print(qrmod.text_blocks(text))


DESK_SET = ("managed", "tunnel", "tunnel_choice", "rings", "apps", "auto_connect") + formmod.DESK_INSTALL


def desk_values(pairs, password=None):
    """`desktop set`'s KEY=VALUE words as a desktop's settings ({managed, tunnel, tunnel_choice, rings, apps, auto_connect}, as PUT
    /api/desktops/NAME/settings takes them) and its install settings ({system, …, wifi}, as PUT …/install takes them).
    `managed=yes|no`; `tunnel=full|split|off`; `tunnel_choice=yes|no`; `auto_connect=yes|no`; `rings=home,away` (empty or none: no Tang server); `network=dhcp` or ADDRESS/PREFIX,GATEWAY[,DNS…];
    `wifi=NAME` with its password from `password()` (never on a command line; empty keeps the one it has), `wifi=` none;
    any other empty value puts it back to its default."""
    settings, install = {}, {}
    for pair in pairs:
        k, eq, v = str(pair).partition("=")
        k, v = k.strip().lower().replace("-", "_"), v.strip()
        if not eq or not k:
            raise KiwiError("%r: KEY=VALUE, like managed=yes (%s)" % (pair, ", ".join(DESK_SET)))
        if k not in DESK_SET:
            raise KiwiError("a desktop has no setting %s (there is: %s)" % (k, ", ".join(DESK_SET)))
        if k in settings or k in install:
            raise KiwiError("%s is given twice" % k)
        if k in ("managed", "tunnel_choice", "auto_connect"):
            if v not in ("yes", "no"):
                raise KiwiError("%s=yes or %s=no" % (k, k))
            settings[k] = v == "yes"
        elif k == "tunnel":
            settings[k] = v
        elif k in ("rings", "apps"):
            settings[k] = [r for r in re.split(r"[\s,]+", v) if r and r != "none"]
        elif k == "network" and v not in ("", "dhcp"):
            parts = [x for x in re.split(r"[\s,]+", v) if x]
            if len(parts) < 2:
                raise KiwiError("network=dhcp, or a static IP address with its default gateway and DNS servers: "
                                "network=192.168.1.40/24,192.168.1.1,192.168.1.1")
            install[k] = {"address": parts[0], "gateway": parts[1], "dns": parts[2:]}
        elif k == "wifi":
            install[k] = {"ssid": v, "password": password() if password else ""} if v else None
        else:
            install[k] = v
    return settings, install


def desk_set(args, fleet, name, have):
    """`desktop set NETWORK NAME KEY=VALUE…`: a desktop's settings and how it is installed, as its Settings on the control
    page save them. With a control node it is saved there (PUT /api/desktops/NAME/settings and /install, the node's
    checks, its audit log), the copy here follows; without one (or KIWI_NO_FORWARD) here, with the same checks."""
    import yaml
    from . import controlsync, machtable

    def password():
        if sys.stdin.isatty():
            return getpass.getpass("the Wi-Fi's password (empty: the one it has): ")
        return sys.stdin.readline().rstrip("\n")
    if not args.values:
        raise KiwiError("what? kiwi-server desktop set %s %s KEY=VALUE… (%s)" % (typed_path(args.fleet), name, ", ".join(DESK_SET)))
    settings, install = desk_values(args.values, password)
    keys = list(settings) + list(install)
    if to_control_node(fleet.dir):
        bodies = ([{"desktop": name, "settings": settings}] if settings else []) + \
                 ([{"desktop": name, "install": install}] if install else [])

        def said(got):
            if got["saved"]:
                util.say("%s: saved on the control node: %s" % (name, ", ".join(k.split(": ", 1)[-1] for k in got["saved"])))
        got = controlsync.on_node(fleet.dir, os.path.basename(fleet.path), lambda: controlsync.settings_api(fleet.dir, bodies), said)
        if got["error"]:
            for field, why in sorted((got.get("wrong") or {}).items()):
                util.warn("%s: %s: %s" % (name, field, why))
            raise KiwiError(got["error"])
        return
    path = os.path.realpath(fleet.path)
    before = util.read_text(path)
    data = yaml.safe_load(before) or {}
    block = dict(have.get(name) or {})
    if settings:
        block = machtable.desk_settings(block, network_rings=machtable.rings_of(data), managed=settings.get("managed"),
                                        tunnel=settings.get("tunnel"), choice=settings.get("tunnel_choice"), rings=settings.get("rings"), apps=settings.get("apps"),
                                        auto=settings.get("auto_connect"))
    if install:
        wifi = install.get("wifi")
        if wifi and not wifi.get("password"):       # (its name again with no password: the one it has, as on the page)
            had = (block.get("install") or {}).get("wifi") if isinstance(block.get("install"), dict) else None
            if isinstance(had, dict) and had.get("ssid") == wifi["ssid"] and had.get("password"):
                install = dict(install, wifi=dict(wifi, password=had["password"]))
        block = machtable.desk_install(block, **{k: ({} if k == "wifi" and v is None else v) for k, v in install.items()})
    text = fleettext.put(before, ["clients", name], block)
    if text is None:
        raise KiwiError("the fleet file could not be changed in place: change clients: %s by hand" % name)
    util.write_text(path, text, 0o600)
    util.say("%s: %s saved in %s" % (name, ", ".join(keys), shown_path(fleet.path)))


def cmd_client(args):
    """People's computers as clients (docs/design/clients.md): listed in the fleet file, each with an
    agent that reports to the control node."""
    import yaml
    from . import clientagent, controlsync, machtable
    if getattr(args, "values", None) and args.action != "set":
        raise KiwiError("KEY=VALUE goes with set: kiwi-server desktop set %s NAME KEY=VALUE…" % typed_path(args.fleet))
    tunnel, choice = getattr(args, "tunnel", None), getattr(args, "tunnel_choice", None)
    if (tunnel or choice) and args.action not in ("add", "set"):
        raise KiwiError("--tunnel and --tunnel-choice go with add and set")
    if args.action == "set":            # (the same as tunnel=… and tunnel_choice=…)
        args.values = list(args.values or []) + (["tunnel=" + tunnel] if tunnel else []) + \
            (["tunnel_choice=" + ("yes" if choice == "on" else "no")] if choice else [])
    fleet, roles, ms = load(args, need_roles=args.action in ("policy", "iso", "joined", "remove"))
    have = clientagent.names(fleet)
    if args.action == "policy":         # its disk's clevis policy, as its profile carries it (the control node asks)
        if args.name not in have:
            raise KiwiError("no desktop called %s" % args.name)

        def resolve(h):
            if h.role in roles:
                rolesmod.resolve_settings(roles[h.role], h, ms)
        servers = unlock.ring_servers(fleet, resolve)
        print(json.dumps(clientagent.unlock_tree(args.name, have[args.name], servers, _pc_adv(fleet)) or {}))
        return
    if args.action == "list":
        if not controlsync.remote_of(fleet.dir):
            raise util.NamedError("not-joined", "the desktops report to the control node: join it as a controller first (kiwi-server control join %s "
                                  "LINK)" % typed_path(args.fleet), page=NOT_JOINED % "the desktops report to the control node")
        rows = controlsync.clients_api(fleet.dir)
        if args.porcelain:
            print(json.dumps({"clients": rows}, indent=1))
            return
        if not rows:
            util.say("no desktops yet: kiwi-server desktop add %s NAME" % typed_path(args.fleet))
        for r in rows:
            f = r.get("facts") or {}
            seen = util.at(r["seen"], "%d %b %H:%M") if r.get("seen") else "never"
            vpn = ", ".join(v["link"] for v in f.get("vpn") or []) or "no VPN"
            print("%-16s %-6s %-13s %-28s %s%s" % (r["name"], r["state"], seen, (f.get("os") or "")[:28], vpn,
                                                  ("  on VM host %s" % r["box_of"]) if r.get("box_of") else ""))
            if clientagent.enrol_words(r):
                print("%-16s ! %s. %s" % ("", *clientagent.enrol_words(r)[::2]))
        return
    name = args.name
    if not name:
        raise KiwiError("which desktop? kiwi-server desktop %s %s NAME" % (args.action, typed_path(args.fleet)))
    if not clientagent.NAME.match(name):
        raise KiwiError("%r is not a plain name (lowercase letters, digits and dashes)" % name)
    path = os.path.realpath(fleet.path)
    if args.action == "add":
        if name in have:
            raise KiwiError("%s is a desktop already" % name)
        if name in fleet.hosts:
            raise KiwiError("%s is a machine of the network" % name)
        if choice and not args.managed:
            raise KiwiError("--tunnel-choice goes with --managed: any other desktop's person sets its tunnel")
        if tunnel and not (args.vpn or args.managed):
            raise KiwiError("--tunnel goes with --vpn")
        tunnel = tunnel or ("full" if args.managed else "split")
        # a network with a control node: it adds the desktop (its data, not this copy; as Add on the page), the copy
        # follows. What this copy has goes there first, as before a job
        if to_control_node(fleet.dir):
            def said(made):
                code = made.get("join_code") or None
                if args.porcelain:      # (Kiwi Server: the code into its dialog, not a second one asked for)
                    print(json.dumps({"name": made.get("name") or name, "join_code": code}))
                    return
                util.say("%s is a desktop of the network, added on the control node" % name)
                if code:                # shown once: also with --quiet
                    util.say("its join code for Kiwi Agent (shown once):")
                    print(code)
            controlsync.on_node(fleet.dir, os.path.basename(fleet.path), lambda: controlsync.add_api(
                fleet.dir, "managed" if args.managed else "desktop", name, group=args.group or "",
                traffic=("everything" if tunnel == "full" else "network") if args.vpn or args.managed else None,
                vpn=bool(args.vpn), tunnel_choice=choice == "on"), said)
            return
        before = util.read_text(path)
        raw = yaml.safe_load(before) or {}
        block = {"kind": "managed", "apps": list(clientagent.FIRST_APPS)} if args.managed else {}
        if args.managed:
            block = machtable.desk_settings(block, tunnel=tunnel, choice=choice == "on")
        text = fleettext.put(before, ["clients", name], block) if isinstance(raw.get("clients"), dict) else \
            fleettext.put(before, ["clients"], {name: block})
        if text is None:
            raise KiwiError("the fleet file could not be changed in place: add `clients: {%s: {}}` at its top level" % name)
        util.write_text(path, text, 0o600)
        util.say("%s is a desktop of %s" % (name, shown_path(fleet.path)))
        if args.vpn:        # its place on the VPN, as a device's: its profile carries it to the computer
            # (a managed one's config names the network's ranges in either tunnel: its block says which, and may change)
            rc = main(["enroll", args.fleet, name] + ([] if tunnel == "full" and not args.managed else ["--split"])
                      + (["--group", args.group] if args.group else []))
            if rc:
                raise SystemExit(rc)
        util.say("Next: kiwi-server control push %s brings it to the control node. Then its page there, Enrolment code…, enrols it; or, "
                 "from a controller joined to the control node, kiwi-server desktop install NETWORK %s --here, or over SSH with "
                 "--ssh USER@ADDRESS" % (typed_path(args.fleet), name))
        if args.porcelain:              # no control node: no join code yet
            print(json.dumps({"name": name, "join_code": None}))
        return
    if name not in have and to_control_node(fleet.dir) and controlsync.pull_after(fleet.dir, os.path.basename(fleet.path)):
        # one the control node enrolled since this copy's last sync: `desktop list` asks the control node and named it, and
        # `desktop set` right after said there was none (the simulated network, 26 Dec 2026, backlog 523)
        fleet, roles, ms = load(args, need_roles=args.action in ("policy", "iso", "joined", "remove"))
        have = clientagent.names(fleet)
    if name not in have:
        raise util.Worded("no desktop called %s (kiwi-server desktop list %s)" % (name, typed_path(args.fleet)),
                          "no desktop called %s" % name)
    if args.action == "set":
        return desk_set(args, fleet, name, have)
    if args.action == "iso":            # install media: Silverblue or Bluefin Classic, joining at its first start
        from . import clientiso
        import base64
        import tempfile
        # --join-stdin: the control node makes the media itself, and gives its own join command on the input
        # (control.py, desk-build): nothing to ask over the network, and the command on no command line
        given = sys.stdin.read().strip() if getattr(args, "join_stdin", False) else ""
        if not given and not controlsync.remote_of(fleet.dir):
            raise util.NamedError("not-joined", "the enrolment code comes from the control node: join it as a controller first (kiwi-server control join %s "
                                  "LINK)" % typed_path(args.fleet), page=NOT_JOINED % "the enrolment code comes from the control node")
        from . import machtable
        block = have.get(name) or {}
        # how it is installed: its settings (the desktop's page, Settings), each overridden by an option given here
        inst = machtable.install_of(block, str(fleet.defaults.get("timezone") or ""))
        system = args.system or inst["system"]
        img = clientiso.image(system, args.container)
        secret = None
        if args.passphrase_file:            # on the stick: test machines only
            secret = util.read_text(args.passphrase_file).strip("\n")
            util.warn("the LUKS password is on the install media (--luks-password-file): for a test machine, not a person's desktop")
        luks = policy = None
        if secret is None and clientagent.disk_by_network(block):
            # the network keeps its LUKS password; where the rings can be named now, the disk is bound to them at
            # the install already (phoenix)
            luks = clientagent.disk_password(fleet, name)
            clientagent.note_disk(fleet, name)
            if (block.get("unlock") or {}).get("rings"):
                def resolve(h):
                    if h.role in roles:
                        rolesmod.resolve_settings(roles[h.role], h, ms)
                try:
                    policy = clientagent.unlock_tree(name, block, unlock.ring_servers(fleet, resolve), _pc_adv(fleet))
                except (KiwiError, OSError) as e:
                    util.warn("%s: its Tang servers could not be asked now (%s): its Clevis binding is made after it enrolled" % (name, e))
        days = max(1, min(int(args.days or 14), 14))
        command = given or controlsync.client_invite_api(fleet.dir, name, hours=days * 24)
        m = re.search(r"echo\s+([A-Za-z0-9+/=]+)\s*\|\s*base64 -d.*?(https://[^\s);\"']+/api/client/join/[A-Za-z0-9_-]{16,64})", command)
        if not m:
            raise KiwiError("the control node's enrolment command is not of a kind this kiwi-server reads")
        # at a place where nothing of the network stands: a one-time way onto the VPN, to the control node only
        page, ways = urllib.parse.urlsplit(m.group(2)).hostname, agentmod.addresses(fleet)
        at, tunnel = " ".join("%s:443:%s" % (page, a) for a in ways), ""
        if inst.get("over_vpn") is True:
            master, wg_password, _mesh = _join_master(fleet, roles, ms)
            tunnel = joinmod.make_desk(fleet, master, wg_password, name, agentmod.vpn_address(agentmod.control_host(fleet)))
        ks = clientiso.kickstart(name, img, m.group(2), base64.b64decode(m.group(1)).decode(),
                                 keymap=args.keymap or inst["keymap"], timezone=args.timezone or inst["timezone"],
                                 lang=inst["lang"], passphrase=secret, managed=block.get("kind") == "managed",
                                 admin_key=util.read_text(args.admin_key) if args.admin_key else inst.get("admin_key"),
                                 disk=inst["disk"], network=inst["network"], wifi=inst.get("wifi"), luks=luks, policy=policy,
                                 at=at, tunnel=tunnel)
        out = args.output or "%s-%s.iso" % (name, system)
        work = tempfile.mkdtemp(prefix="kiwi-client-iso-", dir=util.ram_dir())     # (the Flatpak: where the computer's podman sees it)
        try:
            tc = make_tc(args)
            # Fedora's installer: the file named, or fetched here once (about 1.3 GB, into the cache)
            base = os.path.abspath(args.base) if args.base else clientiso.fedora_base_iso(tc, cache_dir_for(args))
            os.makedirs(util.parent(os.path.abspath(out)), exist_ok=True)
            clientiso.build(tc, base, os.path.abspath(out), ks, work)
            os.chmod(os.path.abspath(out), 0o600)       # it carries the join code
        finally:
            shutil.rmtree(work, ignore_errors=True)
        util.say("%s: install media for %s (%s); a USB stick from it with any image writer. It installs from the "
                 "Internet, wipes %s, %s, and enrols in the network at its first start: within %d days, once"
                 % (out, name, img, "every disk of the desktop" if inst["disk"] == "all" else inst["disk"],
                    "takes its LUKS password from the install media" if secret is not None
                    else ("its disk unlocks by its Tang servers from its first start" if policy else
                          "its disk asks for its LUKS password at its first start (its page shows it), then the "
                          "Tang servers unlock it" if (block.get("unlock") or {}).get("rings") else
                          "its disk asks for its LUKS password at every start (its page shows it): no Tang server is "
                          "chosen for it") if luks else "asks for its LUKS password", days))
        return
    if args.action == "invite":         # the one-time command for a computer without kiwi-server, from the control node
        if not controlsync.remote_of(fleet.dir):
            raise util.NamedError("not-joined", "the enrolment command comes from the control node: join it as a controller first (kiwi-server control join %s "
                                  "LINK)" % typed_path(args.fleet), page=NOT_JOINED % "the enrolment code comes from the control node")
        print(controlsync.client_invite_api(fleet.dir, name, link=args.link, code=getattr(args, "code", False)))
        # not on stdout: that is the command alone, as `$(kiwi-server client invite …)` takes it
        print(":: %s, once, within a day: it enrols it and puts kiwi-client-agent on it" % (
            "type that into Kiwi Agent on %s" % name if getattr(args, "code", False) or args.link
            else "run that on %s (sudo asks there for its password)" % name), file=sys.stderr)
        return
    if args.action == "install":
        if bool(args.here) == bool(args.ssh):
            raise KiwiError("where? --here for this computer, or --ssh USER@ADDRESS for another")
        if not controlsync.remote_of(fleet.dir):
            raise util.NamedError("not-joined", "the control node enrols the desktop: join it as a controller first (kiwi-server control join %s "
                                  "LINK)" % typed_path(args.fleet), page=NOT_JOINED % "the control node enrols the desktop")
        script = controlsync.client_script_api(fleet.dir, name).encode()       # on stdin: a one-time key is in it
        if args.here:       # sudo asks for this computer's password on the terminal (the Flatpak: pkexec, its dialog)
            r = subprocess.run(util.as_root(["sh"]), input=script)
            if r.returncode != 0:
                raise KiwiError("kiwi-client-agent was not put in place (exit %d)" % r.returncode)
        else:
            remote.run(args.ssh, "sh", script)
        util.say("%s's kiwi-client-agent reports to %s every minute; kiwi-server desktop list %s shows it"
                 % (name, agentmod.url(fleet, ms), typed_path(args.fleet)))
        return
    if args.action == "joined":         # installed over the VPN, and its own connection works: its one-time key goes (the control node asks)
        return drop_desk_join(fleet, roles, ms, name)
    if args.action == "remove":
        if args.ssh:
            remote.run(args.ssh, clientagent.REMOVE)
            util.say("%s's kiwi-client-agent is gone from %s" % (name, args.ssh))
        # a network with a control node: it takes the desktop out (its data, not this copy), and the copy follows
        if to_control_node(fleet.dir):
            controlsync.on_node(fleet.dir, os.path.basename(fleet.path), lambda: controlsync.desktop_remove_api(fleet.dir, name),
                                lambda _out: util.say("%s is unenrolled on the control node: its reports are refused from now "
                                                      "on, and its place on the VPN is gone" % name))
            return
        try:
            drop_desk_join(fleet, roles, ms, name)          # media made for it and never used: their key opens nothing any more
        except (KiwiError, OSError) as e:
            util.warn("the one-time VPN key of %s's install media is still on the VPN: %s" % (name, e))
        before = util.read_text(path)
        raw = yaml.safe_load(before) or {}
        rest = {k: v for k, v in (raw.get("clients") or {}).items() if k != name}
        text = fleettext.put(before, ["clients"], rest) if rest else fleettext.drop(before, ["clients"])
        if text is None:
            raise KiwiError("the fleet file could not be changed in place: take %s out of clients: by hand" % name)
        fleet.name_is_free("desktop", name)         # it may still run: a new one of its name gets keys of its own
        forget_tang_keys(fleet, roles, ms, name)
        store.Store.for_fleet(fleet.path).sync()
        util.write_text(path, text, 0o600)
        d = fleet.resolve_path("secrets/devices")
        if any(re.fullmatch(re.escape(name) + r"(@[a-z0-9-]+)?\.conf", f) for f in (os.listdir(d) if os.path.isdir(d) else [])):     # its places on the VPN too
            rc = main(["enroll", args.fleet, name, "--remove"])
            if rc:
                util.warn("%s is still on the VPN: kiwi-server device remove %s %s" % (name, typed_path(args.fleet), name),
                          "vpn-place-kept")
        util.say("%s is unenrolled: its reports are refused from now on%s" % (
            name, "" if args.ssh else ". On the desktop, sudo kiwi-client-agent leave takes away kiwi-client-agent and what it "
                                      "put there (the VPN connection, the CA, the Clevis binding)"))
        return
    raise KiwiError("kiwi-server desktop add|install|list|remove NETWORK [NAME]")


def cmd_qr(args):
    """A file (a device's WireGuard config) as a QR code: in the terminal, or as an image."""
    data = util.read_bytes(args.file)
    if args.png:
        sys.stdout.buffer.write(qrmod.png(data))
    elif args.svg:
        print(qrmod.svg(data))
    else:
        print(qrmod.text_blocks(data))


def connect_name(machines, wanted, hostname):
    """What this computer is called on the VPN: the name given, else its own. A computer that
    happens to be called like one of the machines gets a name of its own, the same one each
    time, so that the app needs no question for it."""
    if wanted:
        if wanted in machines:
            raise KiwiError("%s is a machine of this network already: give this computer another name with --name" % wanted)
        return wanted
    name = re.sub(r"[^a-z0-9-]+", "-", hostname.split(".")[0].lower()).strip("-") or "computer"
    if name not in machines:
        return name
    return next(n for n in ["%s-pc" % name] + ["%s-pc-%d" % (name, i) for i in range(2, 50)] if n not in machines)


def cmd_connect(args):
    """This computer becomes a device of the network: its own place on the VPN, a connection
    that carries only the network, and the network's certificates trusted in its browsers."""
    from . import connect as connectmod
    fleet, roles, ms = load(args)
    path = args.fleet
    domain = fleet.defaults.get("domain") or "home"
    name = connect_name(fleet.hosts, args.name, socket.gethostname())
    if not args.name and name != connect_name({}, None, socket.gethostname()):
        util.say("a machine of this network has this computer's name: on the VPN this computer is called %s" % name)
    if args.remove:
        if connectmod.have_networkmanager() and connectmod.down(domain):
            util.say("the connection %s is gone from this computer" % connectmod.connection_name(domain))
        rc = main(["enroll", path, name, "--remove"] + (["--ssh", args.ssh] if args.ssh else []))
        if rc:
            raise SystemExit(rc)
        return
    conf = fleet.resolve_path("secrets/devices/%s.conf" % name)
    if (os.path.isfile(conf) and not args.existing and connectmod.have_networkmanager()
            and not connectmod.exists(domain)):
        # two computers with one name would share one key, and each would cut the other off
        raise KiwiError("a device called %s is part of the network already, and this computer has no connection to it yet. "
                        "If it is this computer (it was connected before), run this again with --reuse-peer. If it is "
                        "another computer of the same name, give this one its own: --name %s-2" % (name, name))
    if not os.path.isfile(conf):
        util.say("%s gets its VPN" % name)
        group = args.group
        if not group:
            # the group the pages suggest: one that opens the control page for the network's first computer (in family the
            # maker's own computer could not open it; the lab of backlog 510), the usual one after that
            full = (_master_of(fleet, roles, ms).module_settings.get("vpn-server") or {}).get("groups") or {}
            group = accessmod.suggested_group(full, fleet.resolve_path("secrets/devices")) if full else None
        rc = main(["enroll", path, name, "--split"] + (["--group", group] if group else [])
                  + (["--ssh", args.ssh] if args.ssh else []))
        if rc:
            raise SystemExit(rc)
    tls = fleet.defaults.get("tls") or {}
    ca = os.path.join(fleet.resolve_path(tls.get("ca_dir") or "secrets/ca"), "kiwiCA.pem")
    if not connectmod.have_networkmanager():
        util.say("this computer has no NetworkManager: import %s into its WireGuard program yourself" % shown_path(conf))
    else:
        # the network's public names lead to their machines on the VPN as well (its DNS says so)
        records = Renderer(fleet, roles, out_dir_for(args, fleet), None, ms).dns_records()
        # and the linked networks' domains: their names come through the master too (2.201.0)
        linked = [fedmod.seen(p)[1] for p in fedmod.partners(fleet.dir).values() if fedmod.seen(p)[1] and fedmod.seen(p)[1] != domain]
        con = connectmod.up(conf, domain, names=[n for _ip, n in records if not n.endswith("." + domain)] + linked)
        util.say("connected: %s in this computer's network settings. It carries your network only, comes up by "
                 "itself, and names ending in .%s are asked there; everything else is as before" % (con, domain))
        master = next((h for h in fleet.hosts.values() if h.role in roles and roles[h.role].node_type == "master" and not h.standby_of), None)
        if master:
            if connectmod.resolves(master.hostname, 15):
                util.say("%s answers: this computer reaches the network" % master.hostname)
            else:
                # the connection is set up either way: it works from the moment the master answers
                util.warn("%s does not answer yet. Is the master running? This computer is connected as soon as it is: "
                          "nothing more to do here" % master.hostname)
    if os.path.isfile(ca) and not args.no_trust:
        took, why = connectmod.trust(ca, domain, make_tc(args))
        if took:
            util.say("your browsers trust the network's certificates now (%d certificate store%s). Restart a browser that is open"
                     % (len(took), "" if len(took) == 1 else "s"))
        elif why:
            util.say("your browsers were not told about the network's certificates: %s. Then run this again" % why)
        else:
            util.say("no browser of yours keeps a certificate store here yet: start it once, then run this again")
        util.say("for every program on this computer, once, as administrator:")
        print("    %s" % connectmod.system_trust_command(shown_path(ca), domain))
        _trust_partners(fleet, domain, make_tc(args))
    util.say("what is where, and the logins: kiwi-server status %s" % typed_path(path))


def _trust_partners(fleet, domain, tc):
    """The linked networks' CAs into this user's browsers too, those that can sign only their
    own names (federation.ca_offer); the others are named with why not."""
    import tempfile
    from . import connect as connectmod
    try:
        found = fedmod.partners(fleet.dir)
    except KiwiError:
        return
    for name, p in sorted(found.items()):
        try:
            ok, why = fedmod.ca_offer(p, domain, certs.ca_permitted(p["ca"]) if p.get("ca") else [])
        except KiwiError as e:
            ok, why = False, str(e)
        if not ok:
            util.say("%s's certificates are not trusted here: %s" % (name, why))
            continue
        with tempfile.TemporaryDirectory(prefix="kiwi-partner-") as tmp:
            pem = os.path.join(tmp, "ca.pem")
            util.write_text(pem, str(p["ca"]), 0o644)
            took, _why = connectmod.trust(pem, str(p.get("domain") or name), tc)
        if took:
            util.say("your browsers trust %s's certificates too (%s)" % (name, why))


def cmd_ca(args):
    fleet, _roles, _ms = load(args, need_roles=False)
    tls = fleet.defaults.get("tls") or {}
    ca_dir = fleet.resolve_path(tls.get("ca_dir") or "secrets/ca")
    key, pem = certs.ensure_ca(ca_dir, int(tls.get("days") or certs.DAYS), tls.get("name_constraints") or [], tls.get("ca_key"))
    if args.porcelain:
        print(json.dumps({"key": key, "cert": pem}))
        return
    util.say("CA certificate: %s   (import this on your devices; keep %s private)" % (pem, key))
    util.say("machines that run the reverse proxy get a *.<hostname> certificate from it at render time")


def _join_master(fleet, roles, ms):
    master = _master_of(fleet, roles, ms, None)
    vs = master.module_settings.get("vpn-server") or {}
    mesh = (master.role_settings or {}).get("mesh_subnet") or "10.8.0.0/16"
    return master, vs.get("wg_password"), mesh


def drop_desk_join(fleet, roles, ms, name):
    """A desktop's one-time VPN key off the master, and its config away; nothing where it has none."""
    host = joinmod.desk(name)
    if os.path.isfile(joinmod.path(fleet, host)):
        master, password, _mesh = _join_master(fleet, roles, ms)
        joinmod.drop(fleet, master, password, host)


def _make_join(fleet, roles, ms, h, ssh=None):
    """install.over_vpn: the one-time join peer on the master, before its media are made."""
    master, password, mesh = _join_master(fleet, roles, ms)
    joinmod.make(fleet, master, password, mesh, h, ssh=None)


def _drop_join(fleet, roles, ms, h, tgt):
    """After a first apply over the join tunnel: once the machine answers at its own mesh
    address, the tunnel goes (detached: this session may run over it) and the peer leaves the
    master. Until then both stay, so a machine whose own tunnel is not up is not cut off."""
    mesh_ip = (h.role_settings or {}).get("vpn_ip") or ""
    for _ in range(12):             # its VPN client connects within a minute of the role
        if joinmod.on_its_own(h, mesh_ip):
            break
        time.sleep(5)
    else:
        util.warn("%s: it does not answer at its own VPN address %s yet: its one-time VPN key stays until "
                  "an apply after it does" % (h.name, mesh_ip or "?"))
        return
    # its host key was met at the one-time address only: it counts for its name and its own address from now on. Without
    # that the control node found no address it trusts (kumquat, 16 Dec 2026: accounts, logins, the next apply)
    remote.same_key(h, joinmod.joined_at(fleet, h))
    remote.run(tgt, joinmod.OFF)
    master, password, _mesh = _join_master(fleet, roles, ms)
    joinmod.drop(fleet, master, password, h)


def lan_cache(fleet, roles, ms, cache_dir):
    """The LAN's cache of install images (the cache module with files), for iso.py: {name, address,
    ca} or None. The first applied machine on site with it whose LAN address is known (lan_seen); the fleet CA's
    certificate (public) copied beside the images, where the toolchain sees it. Whether this
    computer is on that LAN shows when it asks (three seconds, then the image's own server)."""
    applied = fleet_state(fleet).get("applied") or {}
    for h in sorted(fleet.hosts.values(), key=lambda x: x.name):
        raw = ((h.role_settings_raw or {}).get("cache")) if "cache" in (((h.role_settings_raw or {}).get("modules")) or []) else None
        if raw is None or (raw or {}).get("files") is False or h.name not in applied:
            continue
        at = lan_seen(h)
        if not at:
            continue
        ca = fleet.resolve_path("secrets/ca/kiwiCA.pem")
        if not os.path.isfile(ca):
            return None
        try:
            os.makedirs(cache_dir, exist_ok=True)
            copy = os.path.join(cache_dir, "kiwi-lan-ca.pem")
            util.write_text(copy, util.read_text(ca), 0o644)
        except OSError:
            return None
        return {"name": "cache." + h.hostname, "address": at, "ca": copy}
    return None


def _render_or_build(args, build):
    fleet, roles, ms = load(args)
    hosts = fleet.select(args.hosts)
    offline = getattr(args, "offline", False)
    if offline and args.bare:
        raise KiwiError("--bare and --self-contained exclude each other")
    if offline and any(h.target == "coreos-ram" for h in hosts):
        raise util.Worded("a coreos-ram image never carries the role: build it without --self-contained, then kiwi-server apply",
                          "a RAM image never carries the role: make its install media without the role in them, then Apply")
    if args.bare or (build and not offline):       # an ISO is bare unless it is asked for by name
        make_bare(fleet, hosts, util.say)
    check(fleet, roles, ms, hosts)
    if build:
        from . import machinekey, rotate
        rotate.resolve(fleet, roles, ms)
        st = store.Store.for_fleet(fleet.path)
        for h in hosts:
            machinekey.for_media(fleet, h, keep=lambda: st.exists() and st.sync())
    if build and offline:       # media with the whole role: not for a machine written without an encrypted disk (atrest.py)
        for h in hosts:
            atrestmod.check(h)
    tc = make_tc(args)
    out_dir = out_dir_for(args, fleet)
    r = Renderer(fleet, roles, out_dir, tc, ms, media_dir_for(args, fleet))
    if build:
        isomod.LAN_CACHE = lan_cache(fleet, roles, ms, cache_dir_for(args))     # install images from the LAN first
    failed = []
    for h in hosts:
        try:
            if build and joinmod.wanted(h) and not os.path.isfile(joinmod.path(fleet, h)):
                _make_join(fleet, roles, ms, h, getattr(args, "ssh", None))
            if build:
                util.say("building %s (%s, %s) -> %s" % (h.name, h.target, h.role, out_dir))
                _drop_made(media_dir_for(args, fleet), h.name)      # (these are a person's: they stay)
                o = r.build(h, cache_dir_for(args))
                util.say("%s: %s (%d MB)" % (h.name, o.iso, thin.size(thin.find(o.iso) or o.iso) >> 20))
                if luks.uses_one_time_key(h) and not (h.target == "armbian" and util.from_an_app()):   # (a board's: its build said it)
                    util.say("%s: at its first boot the disk asks for the one-time LUKS password in %s" % (h.name, luks.once_file(h)))
            else:
                o, produced = r.render(h)
                util.say("%s: %s" % (h.name, ", ".join(os.path.basename(p) for p in produced)))
            for w in h.warnings:
                util.warn("%s: %s" % (h.name, w))
        except KiwiError as e:
            failed.append(h.name)
            util.error(e)       # with its name (the app offers to build the tools for tools-missing)
    if failed:
        raise KiwiError("failed: %s" % ", ".join(failed))
    if offline:
        warn_offline(hosts, "ISO")
    if build and any(h.target not in ("coreos-ram", "armbian") for h in hosts):
        util.say("done — this install media wipes its machine's disk on boot; label it")
    elif build and any(h.target == "armbian" for h in hosts):
        util.say("done — write the image to the board's SD card or eMMC with any image writer and start it")
    elif build:
        util.say("done — boot from it every time; kiwi-server ram-watch (or apply) applies the role after every boot")
    if not getattr(args, "no_backup", False):
        auto_backup(fleet)


# ---- the fleet's own backup --------------------------------------------------------

def auto_backup(fleet):
    """After a successful render or build: the fleet directory to backup.hosts.
    A node that is down is a warning, never a failed render."""
    cfg = fleet.defaults.get("backup") or {}
    targets = [str(h) for h in (cfg.get("hosts") or [])]
    if not targets:
        return
    stored = backupmod.has_store(fleet)         # then its recovery key opens the copy: no passphrase
    if not stored and not (cfg.get("passphrase_file") or os.environ.get("KIWI_BACKUP_PASS")):
        util.warn("backup.hosts is set but backup.passphrase_file is not — no network backup was made "
                  "(kiwi-server backup asks for a backup passphrase)")
        return
    try:
        data = backupmod.create_copy(fleet) if stored else backupmod.create(fleet, backupmod.passphrase(fleet))
    except (KiwiError, OSError) as e:
        util.warn("network backup skipped: %s" % e)
        return
    for said in backupmod.shortfalls(fleet, data):
        util.warn("network backup: %s" % said)
    when = time.time()
    name = backupmod.archive_name(fleet, when)
    boot = BootCopies(fleet, data, when)
    for h in fleet.select(targets):
        try:
            backupmod.store_remote(data, backupmod.ssh_target(h), name, int(cfg.get("keep") or 10))
            util.say("network backup on %s (%s)" % (h.name, name))
            recoverymod.record_copy(fleet, [h.name], data=data)
            copy_login(fleet, h, backupmod.ssh_target(h))
        except KiwiError as e:
            util.warn("network backup to %s failed: %s" % (h.name, e))
            continue
        if stored:
            boot.put(h)
    if stored:
        for h, e in offsite_copies(fleet, data, when):
            util.warn("network backup for the offsite copy of %s failed: %s" % (h.name, e))


def offsite_copies(fleet, data, when, ssh=None):
    """The network backup for each backup server that keeps an offsite copy and is set up, whatever backup.hosts says: its
    backup-offsite.sh takes it to the offsite host, which then brings the network back with the recovery key alone (backlog 473).
    `ssh`: {machine: USER@ADDR} where it is reached otherwise (backup --ssh). Returns [(machine, KiwiError)] of those it did not reach."""
    applied = fleet_state(fleet).get("applied") or {}
    maybe = [h for h in fleet.hosts.values() if h.name in applied and not h.standby_of
             and ((h.role_settings_raw or {}).get("backup-server") or {}).get("offsite_url")]
    if not maybe:
        return []
    roles, ms = rolesmod.discover(), modset(fleet)          # (whether it runs the app, and its settings as they render)
    for h in maybe:
        if h.role in roles:
            with contextlib.suppress(KiwiError):
                rolesmod.resolve_settings(roles[h.role], h, ms)
    servers = backupmod.offsite_hosts(fleet, applied)
    if not servers:
        return []
    wrapped, name, failed = backupmod.for_offsite(fleet, data), backupmod.offsite_name(when), []
    for h in servers:
        try:
            kept = backupmod.store_offsite(wrapped, backupmod.ssh_target(h, (ssh or {}).get(h.name)), name)
            util.say("%s: the network backup goes to its offsite copy too (%s, %d kept)" % (h.name, name, len(kept)))
        except KiwiError as e:
            failed.append((h, e))
    return failed


class BootCopies:
    """The network backup on the boot partition of each machine that just got it (backup.store_boot; docs/design/
    emergency-recovery.md, piece 3). Never a failed backup: what did not work there is a warning, a machine without a boot
    partition of its own says nothing."""
    SAID = {"full": "its boot partition has too little room left for the system's updates",
            "read-only": "its boot partition could not be written",
            "busy": "another network backup was being written there",
            "changed": "it came cut short or changed",
            "too-large": "it is larger than a boot partition takes (%d MB)" % (backupmod.BOOT_MOST >> 20),
            "failed": "it could not be written there"}

    def __init__(self, fleet, data, when):
        self.fleet, self.data, self.name, self.wrapped = fleet, data, backupmod.offsite_name(when), None

    def put(self, h, ssh=None):
        try:
            if self.wrapped is None:
                self.wrapped = backupmod.for_offsite(self.fleet, self.data)
            word, kept = backupmod.store_boot(self.wrapped, backupmod.ssh_target(h, ssh), self.name)
        except (KiwiError, OSError) as e:
            why = (str(e).splitlines() or [""])[-1][:160]
            util.warn("%s: the network backup is not on its boot partition: %s%s" % (h.name, self.SAID["failed"], ": " + why if why else ""))
            return "failed"
        if word == "kept":
            util.say("%s: the network backup on its boot partition too (%s)" % (h.name, kept))
        elif word != "none":
            util.warn("%s: the network backup is not on its boot partition: %s%s" % (h.name, self.SAID[word],
                                                                                   "; it keeps the one of %s" % kept if kept else ""))
        if word in ("kept", "full", "none"):        # (what it holds now; a machine that leaves keeps it: boot_copy_of)
            self.note(h.name, kept, word == "full")
        return word

    def note(self, name, kept, full=False):
        def do(state):
            boot = state.setdefault("copy", {}).setdefault("boot", {})
            if kept or full or name in boot:        # (full: it may have had one that another controller noted)
                boot[name] = {"at": int(time.time()), "name": kept}
        try:
            change_state(self.fleet, do)
        except OSError as e:
            util.warn("which network backup %s keeps on its boot partition is not noted (%s)" % (name, e))


def boot_copy_of(state, name):
    """The network backup a machine keeps on its boot partition, by the network's record: its name (its time), or "". It
    stays there when the machine leaves the network: encrypted for the store's keys of that day, and as old as that."""
    rec = (((state or {}).get("copy") or {}).get("boot") or {}).get(name) or {}
    return (rec.get("name") or "") if isinstance(rec, dict) else ""


def copy_login(fleet, h, tgt):
    """A machine that just got a network backup lets a new machine fetch it, with the recovery key and the control page's
    password (copylogin.py). Every time, not only once: a machine installed anew or in RAM has forgotten it."""
    from . import copylogin
    public = copylogin.read(fleet.resolve_path("secrets")).get("key")
    if not public:
        return                      # (nobody has logged in to the control page since 2.370.0, or there is none)
    try:
        copylogin.install(h, tgt, public)
        change_state(fleet, lambda state: copylogin.stored(state, h.name, public))
    except KiwiError as e:
        util.warn("%s: a new machine cannot fetch the network backup from it yet: %s" % (h.name, str(e).splitlines()[-1][:160]))


def cmd_backup(args):
    fleet, _roles, _ms = load(args, need_roles=False)
    if fleet.errors:
        raise KiwiError(fleet.errors[0])
    cfg = fleet.defaults.get("backup") or {}
    hosts = fleet.select(args.hosts or [str(h) for h in (cfg.get("hosts") or [])])
    if args.hosts == [] and not cfg.get("hosts"):
        hosts = []
        if not args.local:          # nobody said where: every machine that is set up keeps a copy
            applied = fleet_state(fleet).get("applied") or {}
            hosts = [h for h in fleet.hosts.values() if h.name in applied]
            if hosts:
                util.say("no machine is named for the network backup (backup.hosts): it goes to every machine that is set up (%s)"
                         % ", ".join(h.name for h in hosts))
    if not hosts and not args.local:
        raise KiwiError("nowhere to back up to: no machine is set up yet. Name machines, set backup.hosts in the fleet file, "
                        "or give --local DIR")
    if args.ssh and len(hosts) != 1:
        raise KiwiError("--ssh goes with exactly one machine")
    if backupmod.has_store(fleet):          # the store's keys encrypt it: the recovery key opens it
        if args.passphrase_file:
            util.say("this network has a secret store: its recovery key opens the network backup, the backup passphrase is not used")
        data = backupmod.create_copy(fleet)
        n = 2 + len(backupmod.copy_files(fleet))
    else:
        pw = backupmod.passphrase(fleet, args.passphrase_file, confirm=not args.passphrase_file)
        data = backupmod.create(fleet, pw)
        n = len(backupmod.fleet_files(fleet))
    for said in backupmod.shortfalls(fleet, data):
        util.warn("network backup: %s" % said)
    when = time.time()
    name = backupmod.archive_name(fleet, when)
    if args.local:
        util.say("%s (%d files, %d KB)" % (backupmod.store_local(data, args.local, name), n, len(data) >> 10))
        recoverymod.record_copy(fleet, local=args.local, data=data)
    failed = []
    boot = BootCopies(fleet, data, when) if backupmod.has_store(fleet) else None
    for h in hosts:                         # a machine that is off does not keep the others from their copy
        try:
            kept = backupmod.store_remote(data, backupmod.ssh_target(h, args.ssh), name, int(cfg.get("keep") or 10))
            util.say("%s: %s stored in %s (%d kept)" % (h.name, name, backupmod.REMOTE_DIR, len(kept)))
            recoverymod.record_copy(fleet, [h.name], data=data)
            copy_login(fleet, h, backupmod.ssh_target(h, args.ssh))
        except KiwiError as e:
            if len(hosts) == 1:
                raise
            failed.append(h.name)
            util.warn("%s: not stored: %s" % (h.name, e))
            continue
        if boot:
            boot.put(h, args.ssh)
    if hosts and backupmod.has_store(fleet):
        for h, e in offsite_copies(fleet, data, when, {hosts[0].name: args.ssh} if args.ssh else None):
            failed.append("the offsite copy of %s" % h.name)
            util.warn("%s: not stored for its offsite copy: %s" % (h.name, e))
    if failed:
        raise KiwiError("the network backup did not reach %s" % ", ".join(failed))


def parse_snapshots(text):
    """`kiwi-stack snapshots --json`: per backup server its snapshots, newest first."""
    servers = []
    for line in text.splitlines():
        name, _tab, data = line.partition("\t")
        try:
            raw = json.loads(data) if data else None
        except ValueError:
            raw = None
        snaps = []
        for sn in raw or []:
            tags = sn.get("tags") or []
            snaps.append({"id": sn.get("short_id") or (sn.get("id") or "")[:8], "time": sn.get("time", ""),
                          "module": next((t for t in tags if t not in ("frozen", "bulk")), ""),
                          "kind": "frozen" if "frozen" in tags else "bulk" if "bulk" in tags else ""})
        snaps.sort(key=lambda x: x["time"], reverse=True)
        servers.append({"server": name, "ok": raw is not None, "snapshots": snaps})
    return servers


BACKUP_WAIT = 900       # seconds a job waits for a backup, a restore or a restore test that runs on the machine
# "runs" while one holds the lock of the machine's backup script (a restore test its timer started does not count: a backup
# or a restore stops that one)
BACKUP_RUNS = """[ ! -r /etc/kiwi-server/stack.env ] || . /etc/kiwi-server/stack.env
d=${STACK_DIR:-}/kiwi/backup; [ -e "$d/lock" ] && command -v flock >/dev/null 2>&1 || exit 0
if [ -f "$d/test-running" ] && systemctl is-active -q kn-backup-test.service 2>/dev/null; then exit 0; fi
flock %s "$d/lock" true || echo runs"""


def wait_for_backup(name, tgt):
    """A job that backs up or restores on a machine waits for the backup, the restore or the restore test that runs there,
    and says so, instead of failing at its script's lock (kiwi2, 18 Dec 2026: a move met the first backup, the nightly
    one and a restore test in a row)."""
    if remote.run(tgt, BACKUP_RUNS % "-n").strip() != b"runs":
        return
    util.say("%s: a backup or a restore is running there: waiting for it, up to %d minutes" % (name, BACKUP_WAIT // 60))
    sys.stdout.flush()
    if remote.run(tgt, BACKUP_RUNS % ("-w %d" % BACKUP_WAIT)).strip() == b"runs":
        raise KiwiError("%s: a backup or a restore still runs there after %d minutes: try again when it is done" % (name, BACKUP_WAIT // 60))


def restore_from(fleet, roles, ms, dst, src, parts, at=None, tgt=None, out_dir=None, after=None):
    """`parts` on `dst` from the copies `src` made of them (a part that moved, partmove.py): `src`'s
    way into its backups goes to `dst` on standard input for this one run and is not kept there.
    `after` (seconds, by `src`'s clock): only what was made since then, or nothing at all (a move: its last
    backup; by the clock of `dst` yesterday's could win, a review of 18 Dec 2026). Returns what the machine said."""
    from . import partmove
    Renderer(fleet, roles, out_dir or fleet.resolve_path("output"), None, ms).script(src)     # (as an apply renders it)
    if "backup" not in (src.modules or []):
        raise KiwiError("%s runs no backup app: there are no backups of it to take from" % src.name)
    env = partmove.way_in(src.module_settings.get("backup"), src)
    when = (" --after %d" % after if after else "") + (" --at %s" % shlex.quote(at) if at else "")
    script = "kiwi-stack restore --from %s%s %s" % (shlex.quote(src.hostname), when, " ".join(shlex.quote(m) for m in parts))
    tgt = tgt or remote.reach(dst, None)
    wait_for_backup(dst.name, tgt)
    # everything it says, and its exit status in the last line: when it fails, the reason is in the
    # lines before the last one (restic's own), which a plain run would drop
    out = remote.run(tgt, script + ' 2>&1; echo "kiwi-rc=$?"', env.encode()).decode(errors="replace")
    body, _sep, rc = out.rstrip("\n").rpartition("kiwi-rc=")
    if rc.strip() != "0":
        raise KiwiError("%s: the restore ended with %s:\n%s" % (dst.name, rc.strip() or "?",
                                                              "\n".join("  " + x for x in body.strip().splitlines()[-14:])))
    return body


def restorable(h, ms):
    """The parts of machine `h` its backups bring back: those with a backup block, but not one
    whose snapshots are not restored from there (vpn-server's: the fleet keeps it)."""
    out = set()
    for m in h.modules or []:
        b = getattr(ms.modules.get(m), "backup", None) or {}
        if b and not b.get("no_restore"):
            out.add(m)
    return out


def _backup_sh(h):
    return "%s/kiwi/backup.sh" % (h.role_settings.get("docker_dir") or "/home/user/docker")


def broke_off_from(h, parts, tgt):
    """{app: the host name of the machine whose backups it came from} of the apps on `h` whose restore broke off while they
    moved here (backup.sh, not-back/.APP.from; it says nothing without the mark not-back/APP)."""
    known = [m for m in parts if re.fullmatch(r"[a-z0-9-]+", m)]
    if not known:
        return {}
    said = remote.run(tgt, "cd %s/backup/not-back 2>/dev/null || exit 0; for m in %s; do [ -e \"$m\" ] && [ -s \".$m.from\" ] && echo \"$m $(head -n 1 \".$m.from\")\"; done; true" % (
        shlex.quote(os.path.dirname(_backup_sh(h))), " ".join(known))).decode(errors="replace")
    return {p[0]: p[1] for p in (x.split() for x in said.splitlines()) if len(p) == 2 and p[0] in known and p[1] != h.hostname}


def cmd_backups(args):
    """A machine's own backups: what each backup server keeps of it, a backup now, or modules
    brought back. The fleet folder's backup is `backup`."""
    fleet, roles, ms = load(args)
    h = fleet.select([args.host])[0]
    if getattr(args, "to", None):
        server = fleet.select([args.to])[0].name
        if forward_to_control(fleet, "backup-to", [h.name, server], ""):
            return
        from . import setup as setupmod
        before = util.read_text(fleet.path)
        changed = setupmod.back_up_to(fleet, h.name, server)
        if not changed:
            util.say("%s backs up to %s already" % (h.name, server))
            return
        fleet, roles, ms = load(args)
        try:
            check(fleet, roles, ms, fleet.select(changed))
        except KiwiError:
            util.write_text(fleet.path, before, 0o600)      # nothing half done
            raise
        util.say("%s backs up to %s every night from now on. Both are brought up to date" % (h.name, server))
        rc = main(["apply", args.fleet] + changed)
        if rc:
            raise SystemExit(rc)
        return
    rolesmod.resolve_settings(roles[h.role], h, ms)
    if args.from_offsite is not None:
        # a backup store installed anew: what its copy at the other place holds comes back (kiwi-modules 0.118)
        bs = h.module_settings.get("backup-server") if "backup-server" in (h.modules or []) else None
        if not bs or not bs.get("offsite_url"):
            raise KiwiError("%s keeps no offsite copy (backup-server.offsite_url)" % h.name)
        for n in args.from_offsite:
            if not re.match(r"^[A-Za-z0-9._-]+$", n):
                raise KiwiError("%r is not a machine's name (its hostname, like lime.home)" % n)
        script = "%s/kiwi/backup-offsite.sh" % (h.role_settings.get("docker_dir") or "/home/user/docker")
        util.say("%s: its repositories from the offsite copy at %s%s" % (h.name, bs["offsite_url"],
                                                                 " (%s)" % ", ".join(args.from_offsite) if args.from_offsite else ""))
        rc = remote.run_stream(remote.reach(h, args.ssh), "bash %s bring-back %s" % (
            shlex.quote(script), " ".join(shlex.quote(n) for n in args.from_offsite)))
        if rc != 0:
            raise KiwiError("%s: not everything was restored from the offsite copy (exit %d)" % (h.name, rc))
        util.say("%s: restored from the offsite copy. Each machine restores from it as before (kiwi-server backups %s MACHINE --restore)"
                 % (h.name, typed_path(fleet.path)))
        return
    if "backup" not in (h.modules or []):
        raise KiwiError("%s runs no backup app" % h.name)
    tgt = remote.reach(h, args.ssh)
    mods = " ".join(shlex.quote(m) for m in args.modules)
    if args.now or args.new:
        wait_for_backup(h.name, tgt)
        rc = remote.run_stream(tgt, "kiwi-stack backup" + (" --new" if args.new else ""))
    elif args.restore:
        parts, since = list(args.modules), set()
        went = {part: rec for machine, part, rec in partstandby.takes(fleet_state(fleet)) if machine == h.name}
        for part, rec in went.items():
            if part in parts:
                raise KiwiError("%s went to %s: what lies on %s is kept there with its next apply, and a restore would overwrite it. Restore it on %s"
                                % (part, rec.get("to"), h.name, rec.get("to")))
        if args.before and (args.at or getattr(args, "from_host", None)):
            raise KiwiError("--before goes without --time and without --from-machine")
        if args.before and not timeline._ts(args.before):
            raise KiwiError("--before: not a time: %s" % args.before)
        if getattr(args, "from_host", None) and not args.modules:
            raise KiwiError("which app? kiwi-server backups <network> %s <app> --restore --from-machine %s" % (h.name, args.from_host))
        unread = []                     # backup servers that did not answer: what only they keep is not among the snapshots
        if not args.modules:            # everything there is a snapshot of, of the parts it runs now
            found = parse_snapshots(remote.run(tgt, "kiwi-stack snapshots --json").decode(errors="replace"))
            unread = [sv["server"] for sv in found if not sv["ok"]]
            kept = {sn["module"] for sv in found for sn in sv["snapshots"] if sn["module"]}
            if not kept:
                raise KiwiError("%s: the backup servers keep nothing of it" % h.name)
            # not a part that moved to another machine (its copies from here stay in this machine's
            # history), nor one whose snapshots are not brought back (vpn-server): kiwi-stack refuses
            # the whole restore for one of those, and nothing came back
            mine = restorable(h, ms) - set(went)
            if kept - mine:
                util.say("%s: not restored: %s (no longer among its apps, or not restored from a backup)"
                         % (h.name, ", ".join(sorted(kept - mine))))
            parts = sorted(kept & mine)
            if not parts:
                raise KiwiError("%s: the backup servers keep nothing of the apps it runs now" % h.name)
        at = " --at %s" % shlex.quote(args.at) if args.at else ""
        if getattr(args, "from_host", None):        # a part that moved here: the other machine's copies of it
            out = restore_from(fleet, roles, ms, h, fleet.select([args.from_host])[0], args.modules, at=args.at, tgt=tgt)
            sys.stdout.write(out)
            return
        wait_for_backup(h.name, tgt)
        if args.before:                 # only the apps that were backed up since need the time: the others' newest is what it was
            t = timeline._ts(args.before)
            listed = parse_snapshots(remote.run(tgt, "kiwi-stack snapshots --json").decode(errors="replace"))
            snaps = [(sn["module"], timeline._ts(sn["time"]) <= t) for sv in listed for sn in sv["snapshots"]]
            since = {m for m, then in snaps if not then}
            first = [m for m in parts if m in since and (m, True) not in snaps]
            if first:                   # (their first backup came after it: nothing was there to go back to)
                util.say("%s: not restored: %s (no backup from %s or before)" % (h.name, ", ".join(first), timeline.said_at(args.before)))
                parts = [m for m in parts if m not in first]
            if not parts:
                raise KiwiError("%s: no backup from %s or before" % (h.name, timeline.said_at(args.before)))
            # one not seen at all, or any while a backup server did not answer: the time holds for it too (what that server keeps
            # may be newer); kiwi-stack asks every server again and takes nothing from after it
            seen = {m for m, _then in snaps}
            since |= {m for m in parts if m not in seen or not all(sv["ok"] for sv in listed)}
        moved = {} if args.at else broke_off_from(h, parts, tgt)
        for src in sorted(set(moved.values())):     # (it moved here and its data did not: this machine's own copy of it is the older one)
            s = next((x for x in fleet.hosts.values() if x.hostname == src), None)
            if s is None:
                raise KiwiError("the data of %s is in the backups of %s, which is not in the network any more" % (
                    ", ".join(m for m in parts if moved.get(m) == src), src))
            sys.stdout.write(restore_from(fleet, roles, ms, h, s, [m for m in parts if moved.get(m) == src], at=args.before or None, tgt=tgt))
        rc = 0
        for when, some in ((at, [m for m in parts if m not in moved and m not in since]),
                           (" --at %s" % shlex.quote(args.before or ""), [m for m in parts if m not in moved and m in since])):
            if some:
                rc = remote.run_stream(tgt, "kiwi-stack restore%s %s" % (when, " ".join(shlex.quote(m) for m in some))) or rc
        if unread and not rc:           # (what came back stays: the apps only those servers keep were not seen, and are not back)
            raise KiwiError("%s: not every app was restored: %s did not answer, and what only %s keeps is not back. Restore again "
                            "once %s answers" % (h.name, ", ".join(unread), "it" if len(unread) == 1 else "they",
                                                 "it" if len(unread) == 1 else "they"))
    elif getattr(args, "start_anyway", False):
        if len(args.modules) != 1:
            raise KiwiError("which app? kiwi-server backups <network> %s <app> --start-anyway" % h.name)
        rc = remote.run_stream(tgt, "bash %s start-anyway %s" % (shlex.quote(_backup_sh(h)), mods))
        if rc == 0:
            util.say("%s: %s was started on what is there" % (h.name, args.modules[0]))
    else:
        servers = parse_snapshots(remote.run(tgt, "kiwi-stack snapshots --json %s" % mods).decode(errors="replace"))
        if args.porcelain:
            print(json.dumps({"host": h.name, "servers": servers}, indent=1))
            return
        for sv in servers:
            print("== %s%s" % (sv["server"], "" if sv["ok"] else ": nothing found (not reached, or no repository of this machine)"))
            for sn in sv["snapshots"]:
                print("   %s  %-12s %-6s %s" % (timeline.said_at(sn["time"], "%Y-%m-%d %H:%M:%S"), sn["module"], sn["kind"], sn["id"]))
        return
    if rc != 0:
        raise util.Worded("%s: kiwi-stack exited with %d" % (h.name, rc),
                          "%s: %s (exit code %d)" % (h.name, "%s was not started" % args.modules[0] if getattr(args, "start_anyway", False) else
                                                     "the %s did not finish there" % ("backup" if args.now or args.new else "restore"), rc))


def cmd_sshca(args):
    """The fleet's SSH CA, made with the network: every apply gives the machine a host certificate and
    its sshd takes user certificates the CA signed."""
    fleet, roles, ms = load(args)
    for h in fleet.hosts.values():          # the machines' addresses, for the certificates' names
        try:
            rolesmod.resolve_settings(roles[h.role], h, ms)
        except (KiwiError, KeyError):
            pass
    sshca.need(fleet)
    if args.action == "trust":
        known = os.path.expanduser(args.known_hosts or "~/.ssh/known_hosts")
        changed = sshca.trust(fleet, known)
        util.say("%s %s: ssh to the network's machines checks their certificates" % ("written to" if changed else "already in", known))
        return
    if args.action == "sign":
        if not args.key:
            raise KiwiError("which SSH key? kiwi-server sshca %s sign ~/.ssh/id_ed25519.pub" % typed_path(args.fleet))
        key = os.path.expanduser(args.key)
        user = args.user or (fleet.defaults.get("admin") or {}).get("user") or "core"
        cert = sshca.sign(fleet, util.read_text(key), "%s (%s)" % (user, os.path.basename(key)), [user], args.days)
        out = key[:-4] + "-cert.pub" if key.endswith(".pub") else key + "-cert.pub"
        util.write_text(out, cert, 0o644)
        util.say("%s: this SSH key logs in as %s on every machine for %d days (ssh finds the certificate next to the key)" % (out, user, args.days))
        return
    print("SSH CA %s  %s" % (sshca.CA, sshca.fingerprint(fleet)))
    print("trusted for: %s" % ", ".join(sshca.patterns(fleet)))


def share(fleet_path, action, spare=None):
    """push or pull the way this fleet is shared (a control node, a synced folder). False
    when it is not shared, or this is the control node itself. `spare` (a push, a dict): the control node answers when its spare
    has it too, and why it has it not is in there (controlsync.push_api)."""
    from . import controlsync
    fleet_dir, name = os.path.dirname(os.path.abspath(fleet_path)), os.path.basename(fleet_path)
    if os.environ.get("KIWI_CONTROL_HOST"):
        return False
    if controlsync.remote_of(fleet_dir):
        if action == "push":
            controlsync.push_api(fleet_dir, name, spare=spare)
        else:
            controlsync.pull_api(fleet_dir, name)
    elif controlsync.folder_of(fleet_dir):
        folder = controlsync.folder_of(fleet_dir)
        (controlsync.push_dir if action == "push" else controlsync.pull_dir)(fleet_dir, name, folder)
    else:
        return False
    return True


SPARE_AGAIN = 600       # seconds a rotation goes on without asking a spare control node again that did not answer
_spare_off = {}         # {network file: when it did not answer}


def spread(fleet_path):
    """What a rotation made new, with the others before a machine has only that: the secret store on the disk, then the control
    node and its spare. A control node that is lost in the middle leaves a spare that still reaches every machine. A spare
    that does not answer ends nothing: it is said, and not waited for at each step. True as share()."""
    from . import machinekey
    st = store.Store.for_fleet(fleet_path)
    if st.exists():
        st.sync()
    off = _spare_off.get(fleet_path)
    if off is not None and time.monotonic() - off < SPARE_AGAIN:
        return share(fleet_path, "push")
    said = {}
    shared = share(fleet_path, "push", spare=said)
    here = os.environ.get("KIWI_CONTROL_HOST")
    why = machinekey.spare_knows() if here else said.get("why") or ""
    if why:
        _spare_off[fleet_path] = time.monotonic()
        util.warn(machinekey.SPARE_BEHIND % why)
    elif (here or said) and _spare_off.pop(fleet_path, None) is not None:      # (nothing was new: nobody was asked)
        util.say("the spare control node has the new keys and passwords")
    return shared


def shared_too(fleet_path, keep):
    """`keep` (the open secret store onto the disk), and then the control node and its spare have the step too: it makes the
    machines' files, and goes on when this computer is lost in the middle. One that does not answer ends nothing: a database may
    have its new password by now, and the machine's files have to follow."""
    def both():
        kept = keep()
        try:
            spread(fleet_path)
        except (KiwiError, OSError) as e:
            util.warn("the control node does not have this step yet: %s" % e)
        return kept
    return both


def _rotation_waits(args, fleet, what, master=None):
    """[(name, why)]: who finishing a rotation of the CA (what "ca") or of a master's WireGuard key waits for, as the
    control node knows it from its agents' reports: on the control node itself (KIWI_AGENT_REPORTS), or asked over
    its API. Without a control node there are no agents, and nobody to wait for. `--skip` leaves machines out."""
    from . import controlsync, rotate
    skip = set(args.waive or [])
    reports = os.environ.get("KIWI_AGENT_REPORTS")
    fleet_dir = os.path.dirname(os.path.abspath(args.fleet))
    if reports is not None:
        try:
            seen = json.loads(util.read_text(os.environ.get("KIWI_AGENTS_SEEN") or ""))
        except (OSError, ValueError):
            seen = []
        machines, desktops = rotate.agent_reports(fleet, reports, seen if isinstance(seen, list) else [])
        # (the apps each machine's containers are of: the pieces' sums beside the reports, in the control node's memory)
        parts = {n: (piecesmod.read_sums(os.path.join(os.path.dirname(reports), "pieces"), n) or {}).get("parts") or {}
                 for n in machines}
        got = (rotate.ca_waits(fleet, machines, desktops, parts=parts)
               + linkinfo.waits(fleet, os.path.join(os.path.dirname(reports), "links")) if what == "ca" else
               rotate.wireguard_waits(fleet, master, machines, desktops, step="finish"))
    elif controlsync.remote_of(fleet_dir):
        rot = controlsync.rotation_api(fleet_dir)
        row = (rot.get("ca") or {}) if what == "ca" else next(
            (m for m in rot.get("wireguard") or [] if m.get("name") == master), {})
        got = [(str(w.get("name")), str(w.get("why"))) for w in row.get("waits") or []]
    elif agentmod.control_host(fleet) is not None:
        raise KiwiError("only the control node knows what its machines and desktops have: finish it on its control page")
    else:
        return []
    return [(n, why) for n, why in got if n not in skip]


def _rotation_tell(fleet, title, text):
    """A step the control node took by itself, told on the network's notification channels (notify:)."""
    from . import notify
    network = str(fleet.defaults.get("domain") or "")
    if not notify.channels(notify_config(fleet)):
        util.note("nowhere to send notifications (Notifications in Network settings): only the audit log says it")
        return
    for name, ok, why in notify.send(notify_config(fleet), "Kiwi %s: %s" % (network, title), text.strip(" ."), "info", network):
        (util.say if ok else util.warn)("%s: %s" % (name, "told" if ok else "not told: " + why))


def cmd_rotate(args):
    """What a computer that managed this network could read, made new. Without an action: the
    list. `ssh`: a new admin key and SSH CA on every machine; the old ones work until the last
    machine has changed. `seed`: a new seed; each machine is applied and restarts the
    containers whose secrets follow it."""
    from . import rotate
    if args.action and share(args.fleet, "pull"):      # before anything is made: this copy is the newest
        util.say("in sync with the other controllers")
    fleet, roles, ms = load(args)
    unknown = rotate.resolve(fleet, roles, ms)
    if not args.action and getattr(args, "porcelain", False):
        # Rotate keys as JSON (Kiwi Server's dialog, kiwiserver.ui.rotate_keys): the control node's word with who each
        # step waits for, else what this network's folder says
        fleet_dir = os.path.dirname(os.path.abspath(args.fleet))
        print(json.dumps(controlsync.rotation_api(fleet_dir) if controlsync.remote_of(fleet_dir) else rotate.overview(fleet, ms, unknown)))
        return
    if not args.action:
        ways = [n for n, _k in store.Store.for_fleet(args.fleet).ways()] if store.Store.for_fleet(args.fleet).exists() else []
        for what, state, how in rotate.plan(fleet, ways, ms, unknown):
            print("%-48s %s" % (what, "  ".join(x for x in (state, how) if x)))
        return
    if args.action == "ring":
        if not args.hosts:
            raise KiwiError("which Tang server? kiwi-server rotate %s ring <name> (kiwi-server rotate %s lists them)"
                            % (args.fleet, args.fleet))
        name, only = args.hosts[0], args.hosts[1:]
        for n in list(only) + list(args.waive or []):
            if n not in fleet.hosts:
                raise KiwiError("no such machine: %s" % n)
        servers = unlock.ring_servers(fleet, lambda x: rolesmod.resolve_settings(roles[x.role], x, ms))

        names = [name]
        if name == "all":           # every ring the machines name, one after the other
            names = sorted({str(r) for h in fleet.hosts.values() for r in (h.cfg.get("unlock") or {}).get("rings") or []}
                           - {"operator"})
            if not names:
                raise KiwiError("no machine of this network is bound to a Tang server")
            if args.waive:          # leaving a machine out: only the rings still waiting for it, no new keys
                names = [r for r in names if set(args.waive) & set(rotate.ring_pending(fleet, r))]

        def rebind(h):
            # to its own new key on each Tang server (tangkeys.py; Clevis's own regen would bind to the general key), with
            # its LUKS password: no Tang server has to answer for it. Where the header has no room beside the old binding,
            # BIND_SCRIPT takes the old one out first. Bound is what its tokens say (unlock._right), never what was sent. Its
            # data disks too, to the same keys: bind raises while one is still bound to the keys before (they go next)
            unlock.bind(h, remote.reach(h), servers, force=True)
        
        left = []
        for name in names:
            left += rotate.ring(fleet, name, servers, rebind, only, args.waive or (), args.why or "")
        if spread(args.fleet):
            util.say("the other controllers and the control node have the result")
        if left:
            raise SystemExit(1)
        return
    if args.action == "tang":       # a machine's disk was copied: a new key for it alone (a stolen one: remove it, forget_tang_keys)
        if not args.hosts:
            raise util.Worded("which machine? kiwi-server rotate %s tang <machine>" % args.fleet, "which machine?")
        hosts = fleet.select(args.hosts)
        servers = unlock.ring_servers(fleet, lambda x: rolesmod.resolve_settings(roles[x.role], x, ms))
        left = []
        for h in hosts:
            try:
                rotate.machine_tang(fleet, h, servers, lambda x: unlock.bind(x, remote.reach(x), servers, force=True))
            except (KiwiError, OSError) as e:
                util.warn("%s: %s. Its key before still opens it: the same command again when it is reachable"
                          % (h.name, str(e).splitlines()[-1][:160]))
                left.append(h.name)
        if left:
            raise SystemExit(1)
        return
    if args.action == "luks":       # a machine's or a desktop's LUKS password: somebody was told it
        if not args.hosts:
            raise util.Worded("which machine? kiwi-server rotate %s luks <machine>" % args.fleet,
                              "which machine? New LUKS password is in a machine's menu")
        from . import clientagent
        desks = clientagent.names(fleet)
        names = [n for n in args.hosts if n not in fleet.hosts and n in desks]
        hosts = fleet.select([n for n in args.hosts if n not in names]) if len(names) < len(args.hosts) else []
        if args.own:            # a password of the person's own, on the input: into the store, and from there to the disk
            if len(hosts) != 1 or names:
                raise KiwiError("--own is for one machine: a LUKS password of your own is typed for each")
            if unlock._way(hosts[0]) in ("not encrypted", "in RAM"):
                raise KiwiError("%s has no encrypted disk" % hosts[0].name)
            typed = getpass.getpass("Its new LUKS password: ") if sys.stdin.isatty() else sys.stdin.readline().rstrip("\r\n")
            luks.choose(hosts[0], typed)
            st = store.Store.for_fleet(fleet.path)
            if st.exists():
                st.sync()
            luks.refuse_same(hosts[0], typed)
            if not luks.current_key(hosts[0]) or luks.at_first_boot(hosts[0]):
                spread(args.fleet)
                util.say("%s: its first apply gives its disk %s" % (hosts[0].name, "this LUKS password" if luks.chosen(hosts[0]) else "a generated LUKS password"))
                return
        if forward_to_control(fleet, "rotate-luks", [h.name for h in hosts] + names, ""):
            return
        for n in names:         # a desktop: the next one is made here, its agent gives it to its disk (agent 27)
            if not clientagent.disk_by_network(desks[n]):
                raise KiwiError("%s: its person keeps its LUKS password (install: disk_key: own)" % n)
            clientagent.disk_renew(fleet, n)
            util.say("%s: a new LUKS password; its disk takes it at its next report" % n)
        if names:
            spread(args.fleet)
        if not hosts:
            return
        ssh_configure(fleet)
        st, left, behind = store.Store.for_fleet(fleet.path), [], []
        for h in hosts:
            try:
                if unlock._way(h) in ("not encrypted", "in RAM"):
                    raise KiwiError("%s has no encrypted disk" % h.name)
                luks.renew(h, remote.reach(h), keep=shared_too(args.fleet, lambda: st.exists() and st.sync()),
                           anew=h.name in [n for n in (args.anew or "").split(",") if n])
            except KiwiError as e:
                (behind if util.named(e, "data-disk-old-password") else left).append(h.name)
                util.error(e)
        spread(args.fleet)
        # (`behind`: the system disk has the new one)
        said = [what % ", ".join(names) for names, what in (
            (left, "the LUKS password stays as it was: %s"), (behind, "the LUKS password is new, but not on a data disk: %s")) if names]
        if said:
            raise KiwiError("; ".join(said))
        return
    if args.action == "ca":         # docs/design/rotate-ca-vpn.md: a new CA beside the old one, or the end of it
        if sum(bool(x) for x in (args.finish, args.undo)) > 1:
            raise KiwiError("--finish or --undo, not both")
        waits = _rotation_waits(args, fleet, "ca") if args.finish else []
        if args.waive and not args.finish and not args.undo:        # linked networks its finish does not wait for
            rotate.ca_skip(fleet, args.waive)
        else:
            rotate.ca(fleet, key_type=args.key_type, finish=args.finish, undo=args.undo, why=args.why or "", waits=waits)
        if args.finish and args.tell:
            _rotation_tell(fleet, "the rotation of the CA is finished", (args.why or "") + ". From now on only the new CA "
                           "is trusted; a phone or computer where kiwiCA.pem was imported by hand needs the new one.")
        if spread(args.fleet):
            util.say("the other controllers and the control node have the result: the machines follow with their next pieces")
        return
    if args.action in ("wireguard", "vpn-key"):     # a master's WireGuard key: announced, switched, finished
        masters = [h.name for h in fleet.hosts.values() if "vpn-server" in (h.modules or []) and not getattr(h, "standby_of", None)]
        if not args.hosts and len(masters) == 1:
            args.hosts = masters
        if len(args.hosts) != 1:
            raise KiwiError("which master? kiwi-server rotate %s wireguard <master> (%s)" % (args.fleet, ", ".join(masters) or "none"))
        if sum(bool(x) for x in (args.switch, args.finish, args.back, args.cancel)) > 1:
            raise KiwiError("one of --switch, --finish, --back, --cancel")
        if args.switch or args.back:
            ssh_configure(fleet)
        waits = _rotation_waits(args, fleet, "wireguard", args.hosts[0]) if args.finish else []
        master = fleet.hosts.get(args.hosts[0])
        window = piecesmod.window_words(piecesmod.window_of(master.updates())) if master is not None else ""
        devices = rotate.wireguard(fleet, args.hosts[0], switch=args.switch, finish=args.finish, back=args.back,
                                   cancel=args.cancel, why=args.why or "", waits=waits, window=window)
        if args.tell and (args.switch or args.finish):
            _rotation_tell(fleet, "%s %s" % (args.hosts[0], "has its new WireGuard key" if args.switch else
                                             "finished the rotation of its WireGuard key"),
                           (args.why or "") + (". Machines and desktops follow by themselves within a few minutes" +
                                               ("; these devices need their new WireGuard config: %s" % ", ".join(devices)
                                                if devices else "") + "." if args.switch else "."))
        if spread(args.fleet):
            util.say("the other controllers and the control node have the result: the machines and desktops follow with "
                     "their next pieces and profile")
        return
    for n in list(args.hosts) + list(args.waive or []):
        if n not in fleet.hosts:
            raise KiwiError("no such machine: %s" % n)
    if args.action == "machine-key":        # docs/design/rotate-machine-keys.md: made on each machine, one master after the other
        from . import machinekey
        if not args.waive and forward_to_control(fleet, "rotate-machine-key", list(args.hosts), ""):
            return
        ssh_configure(fleet)
        st = store.Store.for_fleet(fleet.path)
        left = machinekey.rotate(fleet, lambda name: main(["apply", args.fleet, name]), args.hosts, args.waive or (),
                                 args.why or "", keep=lambda: st.exists() and st.sync())
        if spread(args.fleet):
            util.say("the other controllers and the control node have the result")
        if left:
            raise SystemExit(1)
        return
    if args.action == "seed":
        st = store.Store.for_fleet(fleet.path)

        def keep():             # on the disk at every step: a power cut never brings a value back that is no more in use
            return st.exists() and st.sync()
        asked = args.asked or rotate.seed_asked(fleet)
        seedlinemod.refuse_lost(fleet)
        if not args.again:
            rotate.seed_begin(fleet, ms, args.why or "", asked)
            keep()              # before the control node, a machine or a desktop hears of it
            if spread(args.fleet):       # the others first, as with the keys
                util.say("the other controllers and the control node know the new seed")
        keep = shared_too(args.fleet, keep)

        def apply(name):
            return main(["apply", args.fleet, name])
        def before(name):
            h = fleet.hosts[name]
            if args.again:      # the control node knows which machine this is at, or nothing is changed there
                spread(args.fleet)
            try:
                try:
                    why = seedlinemod.take(fleet, h, remote.reach(h), keep=keep)
                except seedlinemod.Older:
                    if not args.again:
                        raise               # (rotate.seed: with another new seed)
                    why = "it has newer service secrets than this network: rotate them, not only what is left (rotate seed)"
                if why:                 # its apply would refuse: nothing is changed in its databases
                    util.say("%s: %s" % (name, why))
                    return False
                rotate.in_place(fleet, h, remote.reach(h), roles, ms, keep=keep)
            except KiwiError:
                pass                    # not reachable: the apply says so

        def ask(name):
            try:
                return seedlinemod.older(fleet, fleet.hosts[name], remote.reach(fleet.hosts[name]))
            except KiwiError:
                return False
        left = rotate.seed_again(fleet, ms, apply, before, args.hosts, keep=keep) if args.again else \
            rotate.seed(fleet, ms, apply, args.hosts, args.waive or (), args.why or "", before=before, keep=keep, asked=asked, ask=ask)
        if spread(args.fleet):
            util.say("the other controllers and the control node have the result")
        if left:
            raise SystemExit(1)
        return
    rotate.begin(fleet, args.why or "")
    ssh_configure(fleet)        # the old keys too
    # the others first: a control node that knows both keys keeps reaching every machine
    # while they change (found: one that did not learned new host keys meanwhile, and its
    # copy and this one had both changed)
    if spread(args.fleet):
        util.say("the other controllers and the control node know the new SSH keys")
    left = rotate.ssh(fleet, args.hosts, args.waive or (), args.why or "")
    if spread(args.fleet):
        util.say("the other controllers and the control node have the result")
    if left:
        raise SystemExit(1)


def _access_facts(args):
    """What `access` works on: the fleet, its one master, the groups as the master has them,
    the partners, the machines a rule can name and where each device's address is."""
    fleet, roles, ms = load(args)
    r = Renderer(fleet, roles, out_dir_for(args, fleet), None, ms)
    domain, _master_ip, mesh, _mtu = fleet_facts(fleet, roles, ms, r)
    masters = [h for h in fleet.hosts.values() if h.role in roles and roles[h.role].node_type == "master" and not h.standby_of
               and "vpn-server" in (h.modules or [])]
    if not masters:
        if not has_master(fleet, roles):
            raise KiwiError("this network has no master yet, so no VPN: Access rules come with a master")
        raise KiwiError("Access rules are about the master's VPN: this network has no master with a VPN server")
    # several masters in use (docs/design/two-masters.md): the groups are the network's first master's; the others
    # have the same
    master = next((m for m in fleet.masters() if m in masters), masters[0])
    mesh = fleet.mesh_of(master)            # the network's own range, where a new group gets its place
    groups = (master.module_settings.get("vpn-server") or {}).get("groups") or {}
    found = accessmod.machines(fleet, roles, r.dns_records(), r._admin, namesmod.words(fleet, ms))
    for m in found:                 # which of its sites can be hidden services: the ones their modules mark
        try:
            m["tor"] = sorted(site_names(ms, fleet.hosts[m["name"]], roles[fleet.hosts[m["name"]].role], with_usable=True)[1])
        except KiwiError:
            m["tor"] = []
    devices = {}
    ddir = fleet.resolve_path("secrets/devices")
    for f in sorted(os.listdir(ddir)) if os.path.isdir(ddir) else []:
        # NAME@MASTER.conf: the same device's place on another master in use
        if f.endswith(".conf") and not f.startswith(".") and "@" not in f:
            a = accessmod.device_address(util.read_text(os.path.join(ddir, f)), fleet.mesh_of(master))
            if a:
                devices[f[:-5]] = a
    partners = fedmod.partners(os.path.dirname(fleet.path))
    return fleet, master, groups, partners, found, domain, mesh, devices


def _lan_groups(fleet):
    return dict(((fleet.defaults.get("lan") or {}).get("groups") or {}))


def access_on_node(fleet, name, g, was, in_use, partner=False, made=None, lan=None):
    """A group's or a linked network's new rules sent to the control node (its Access rules: POST /api/access), when
    the network has one and this is not it: the node's data changes, the copy here follows (step 2 of the control
    node's data as the truth). `g`: the whole new state, worked out here as before. `made`: a group made new (--new),
    with the switches given ({flag: True/False/None}): it is made there with what it reaches and those only, as here.
    `lan`: a LAN group, {subnet, new}: its subnet when it is made or changed (--lan; `was` its rules before). A control
    node older than this kiwi-server drops a subnet and makes no group with rules of its own: said as such, never as
    saved (review of #750). False: do it here."""
    from . import controlsync
    if not to_control_node(fleet.dir):
        return False
    c, body = {"reach": list(g.get("reach") or [])}, {}
    if lan is not None:
        flags = made if made is not None else {"admin": bool(g.get("admin", accessmod.FLAG_DEFAULT["admin"]))}
        c.update({k: v for k, v in flags.items() if v is not None})
        if lan.get("new"):
            body = {"new": name, "new_lan": lan["subnet"]}
        elif lan.get("subnet") and str(lan["subnet"]) != str((was or {}).get("subnet") or ""):
            c["subnet"] = lan["subnet"]
    elif made is not None:
        c.update({k: bool(v) for k, v in made.items() if v is not None})
        if g.get("exit"):
            c["exit"] = g["exit"]
        body = {"new": name}
    elif not partner:
        c.update({k: bool(g.get(k, accessmod.FLAG_DEFAULT[k])) for k in accessmod.FLAGS})   # (a key not written: its default)
        if g.get("exit") or ((was or {}).get("exit") and len(in_use) > 1):
            c["exit"] = g.get("exit") or in_use[0]          # (the first master named: its exit goes)
    what = "%s (%s%s)" % (name, g["subnet"], ", LAN group" if lan is not None else "") if g.get("subnet") else name

    def send():
        try:
            out = controlsync.access_api(fleet.dir, dict(body, who={name: c}))
        except KiwiError as e:
            # (an older node reads `who` before it makes the new group: it knows no such name)
            if body.get("new") and "no group or linked network called %s" % name in str(e):
                raise KiwiError(OLDER_NODE)
            raise
        if (body.get("new") or c.get("subnet")) and name not in ((out or {}).get("saved") or []):
            raise KiwiError(OLDER_NODE)         # (it dropped the subnet it does not know, and said nothing changed)
        return out
    # (this copy went there first: cmd_access, before it read the rules)
    controlsync.on_node(fleet.dir, os.path.basename(fleet.path), send,
                        lambda _out: util.say("%s may reach: %s (saved on the control node; Apply there brings it to the "
                                              "machines)" % (what, accessmod.words(c["reach"]))), push=False)
    return True


OLDER_NODE = "the control node is older than this kiwi-server: update it first (Update network)"


def cmd_access(args):
    """Who on the VPN may reach what: the VPN's groups and the linked networks, shown or
    changed (access.py). The rules reach the machines with the next apply."""
    from . import controlsync
    yes = {"yes": True, "no": False, None: None}
    flags = {k: yes[getattr(args, k)] for k in accessmod.FLAGS}
    exit_to = getattr(args, "exit", None)
    changing = args.who and (args.what or args.new or args.add or args.remove or any(v is not None for v in flags.values())
                             or exit_to is not None)
    fleet, master, groups, partners, found, domain, mesh, devices = _access_facts(args)
    if changing and to_control_node(fleet.dir):
        # the change goes to the control node, worked out from what it has: this copy goes there first, and is read
        # again (a new group, a LAN group too: made there)
        controlsync.push_api(fleet.dir, os.path.basename(fleet.path))
        fleet, master, groups, partners, found, domain, mesh, devices = _access_facts(args)
    lan = _lan_groups(fleet)
    # the masters in use, the network's first first: with two, each group's Internet goes through one of them
    in_use = [m.name for m in fleet.masters()] or [master.name]
    if not changing:
        rows = accessmod.view(groups, partners, found, domain, devices) + accessmod.lan_view(lan, found, domain)
        if args.who:
            rows = [x for x in rows if x["name"] == args.who]
            if not rows:
                raise KiwiError("no group or linked network called %s" % args.who)
        if args.porcelain:
            print(json.dumps({"master": master.name, "masters": in_use, "who": rows, "machines": found}, indent=2))
            return
        for x in rows:
            more = ""
            if x["kind"] == "group":
                said = {k: "yes" if x[k] else "no" for k in accessmod.FLAGS}
                if x["internet"] and len(in_use) > 1:           # two masters: the one it goes through
                    said["internet"] = "through %s" % (x["exit"] or in_use[0])
                more = "   (%s)" % ", ".join("%s: %s" % (w, said[k]) for k, w in
                                             (("peers", "other devices"), ("internet", "internet"), ("admin", "admin services")))
            elif x["kind"] == "lan":
                more = "   (LAN group; admin services: %s)" % ("yes" if x["admin"] else "no")
            print("%-10s %-15s %s%s" % (x["name"], x["range"] if x["kind"] in ("group", "lan") else "linked network", x["says"], more))
            if x["devices"]:
                print("%-10s %-15s devices: %s" % ("", "", ", ".join(x["devices"])))
        for h, s, a, c, _site in _hidden(fleet, rolesmod.discover(), modset(fleet)) if not args.who else []:
            print("%-10s %-15s %s.%s  (%s)" % ("Tor", "onion service", s, h.name, ("client authorization: " + ", ".join(c)) if c else "anyone with the onion address"))
        grouped = {d for x in rows for d in x["devices"]}
        loose = sorted(d for d in devices if d not in grouped)
        if loose and not args.who:
            print("%-10s %-15s everything\n%-10s %-15s devices: %s" % ("(no group)", "", "", "", ", ".join(loose)))
        pages = ["%s.%s" % (s, m["name"]) for m in found for s in m["admin"]]
        if pages and not args.who:
            print("\nadmin services (only with \"admin services: yes\", or named): %s" % ", ".join(pages))
        print("\nmachines: %s" % "; ".join("%s%s" % (m["name"], (" (%s)" % ", ".join(m["services"])) if m["services"] else "")
                                           for m in found if not m["master"]))
        print("change:   kiwi-server access %s <group> <what…>    what: all, nodes, apps, nothing, a machine, service.machine, machine:port"
              % typed_path(fleet.path))
        return
    what = [w for w in args.what if w != "nothing"]
    if args.who in groups and args.who in partners:
        raise KiwiError("%s is a group and a linked network: rename one of them" % args.who)
    touched = set()             # the nodes whose own web server refuses something else from now on
    if args.who in lan or (args.new and args.lan):
        return _access_lan(args, fleet, master, lan, groups, partners, found, domain, mesh, what, flags)
    if args.lan:
        raise KiwiError("--lan goes with --new: kiwi-server access NETWORK <name> --new --lan 192.168.20.0/24 <what…>")
    if args.who in partners:
        if args.new or any(v is not None for v in flags.values()) or exit_to is not None:
            raise KiwiError("%s is a linked network: it is given machines and services, nothing else" % args.who)
        have = [] if not (args.add or args.remove) else list(partners[args.who]["share"])
        gone = [accessmod.canon(e, found, domain, False) for e in what] if args.remove else []
        for e in ([] if args.remove else what):
            e = accessmod.canon(e, found, domain, False)
            if e not in have:
                have.append(e)
        have = [e for e in have if e not in gone]
        if access_on_node(fleet, args.who, {"reach": have}, None, in_use, partner=True):
            return
        names = {m["name"] for m in found}
        touched = {e.split(".")[-1] for e in list(partners[args.who]["share"]) + have
                   if ":" not in e and "." in e and e.split(".")[-1] in names} | \
                  ({m["name"] for m in found if not m["master"]} if set(have) != set(partners[args.who]["share"]) and not have else set())
        fedmod.set_share(os.path.dirname(os.path.realpath(fleet.path)), args.who, have)
        util.say("%s (linked network) may reach: %s" % (args.who, accessmod.words(have)))
    else:
        only_exit = exit_to is not None and not (what or args.new or args.add or args.remove)
        new = accessmod.change(groups, args.who, found, domain, mesh, reach=None if (args.add or args.remove or only_exit) else what,
                               add=what if args.add else (), remove=what if args.remove else (), new=args.new, flags=flags,
                               partners=list(partners), exit=exit_to, masters=in_use)
        made = flags if args.new and args.who not in groups else None       # (--new of a group there is: a change of it)
        if access_on_node(fleet, args.who, new[args.who], groups.get(args.who) or {}, in_use, made=made):
            if made is not None:
                util.say("a device is added to it with: kiwi-server device add %s <device> --group %s" % (typed_path(fleet.path), args.who))
            return
        pages = lambda m: ["%s.%s" % (s, m["hostname"]) for s in m["admin"]]      # noqa: E731
        touched = {m["name"] for m in found if not m["master"] and
                   accessmod.node_rules(groups, m["name"], m["hostname"], pages(m))
                   != accessmod.node_rules(new, m["name"], m["hostname"], pages(m))}
        path = os.path.realpath(fleet.path)
        before = util.read_text(path)
        text, kept = accessmod.rewrite(before, master.name, master.role, new, everywhere=len(in_use) > 1)
        util.write_text(path, text, 0o600)
        errs = config.Fleet.load(fleet.path).errors
        if errs:
            util.write_text(path, before, 0o600)
            raise KiwiError(errs[0])
        g = new[args.who]
        util.say("%s (%s) may reach: %s" % (args.who, g["subnet"], accessmod.words(g["reach"])))
        if (g.get("exit") or "") != ((groups.get(args.who) or {}).get("exit") or "") and len(in_use) > 1:
            util.say("%s: the Internet goes through %s" % (args.who, g.get("exit") or in_use[0]))
            _exit_moved(config.Fleet.load(fleet.path), args.who, g)
        if args.new:
            util.say("a device is added to it with: kiwi-server device add %s <device> --group %s" % (typed_path(fleet.path), args.who))
        if not kept and any(x.lstrip().startswith("#") for x in before.splitlines()[2:]):
            util.say("%s was written anew: the comments in it are not kept" % os.path.basename(fleet.path))
        plain = lambda gs: {n: {k: v for k, v in (x or {}).items() if k != "exit"} for n, x in gs.items()}     # noqa: E731
        if plain(new) == plain(groups):
            return              # no rule changed, at most the exit: nothing for the machines (the devices' configs, above)
    util.say("bring it to the machines: kiwi-server apply %s %s" % (typed_path(fleet.path),
                                                                    " ".join(in_use + sorted(touched - set(in_use)))))


def _exit_moved(fleet, name, group):
    """A group's exit changed (docs/design/two-masters.md): each phone and device of it gets its one config with
    the exit's peer first, here (no master is asked). A computer of the network follows by its profile."""
    every = fleet.masters()
    if len(every) < 2 or not group.get("subnet"):
        return
    to = next((m for m in every if m.name == group.get("exit")), every[0])
    first, meshes = fleet.mesh_of(to), [fleet.mesh_of(m) for m in every]
    ddir = fleet.resolve_path("secrets/devices")
    net = ipaddress.ip_network(str(group["subnet"]), strict=False)
    for f in sorted(os.listdir(ddir)) if os.path.isdir(ddir) else []:
        if not f.endswith(".conf") or f.startswith(".") or "@" in f:
            continue
        path = os.path.join(ddir, f)
        text = util.read_text(path)
        a = accessmod.device_address(text, meshes[0])
        try:
            if not a or ipaddress.ip_address(a) not in net:
                continue
            fresh = wgeasy.exit_first(text, meshes, first)
        except (ValueError, KiwiError) as e:
            util.warn("%s: its WireGuard config was left as it is (%s): kiwi-server device add %s %s --reuse-peer makes it anew"
                      % (f[:-5], e, typed_path(fleet.path), f[:-5]))
            continue
        if fresh != text:
            mastersmod.note_exit(fleet, f[:-5], text)
            util.write_text(path, fresh, 0o600)
            util.say("%s: its WireGuard config has its exit through %s now; the device needs it again (its QR code)" % (f[:-5], to.name))


def _access_lan(args, fleet, master, lan, groups, partners, found, domain, mesh, what, flags):
    """A group of the local network changed or made (docs/design/lans.md): lan.groups in the
    defaults. Each node keeps it itself, so every node takes it with its next apply."""
    from . import form as formmod
    if args.who in groups or args.who in partners:
        raise KiwiError("%s is a VPN group or a linked network already: a LAN group needs a name of "
                        "its own" % args.who)
    if any(v is not None for k, v in flags.items() if k != "admin") or getattr(args, "exit", None) is not None:
        raise KiwiError("a LAN group has no --peers, --internet or --exit: the router of its site decides those")
    new = args.who not in lan
    if new and not args.lan:
        raise KiwiError("no group called %s; a new LAN group: --new --lan 192.168.20.0/24" % args.who)
    had = dict(lan.get(args.who) or {})
    if new:
        lan = dict(lan, **{args.who: {"subnet": args.lan, "reach": []}})
    elif args.lan:
        lan = dict(lan, **{args.who: dict(lan[args.who] or {}, subnet=args.lan)})
    changed = accessmod.change(lan, args.who, found, domain, mesh, reach=None if (args.add or args.remove) else what,
                               add=what if args.add else (), remove=what if args.remove else (), flags={"admin": flags.get("admin")},
                               partners=list(partners))
    g = changed[args.who]
    # every range the network uses besides its sites' LANs (backlog 98): the VPN groups, the masters' ranges, the linked
    # networks', the Docker subnets; the same check for the control page and Kiwi (POST /api/access runs this command)
    bad = accessmod.lan_problems(changed, mesh, list(groups), fleet.ranges_in_use())
    if bad:                 # (of the group named here: said without its place in the fleet file)
        raise KiwiError(re.sub(r"^lan\.groups\.%s: " % re.escape(args.who), "", bad[0]))
    if access_on_node(fleet, args.who, g, had, [], made={"admin": flags.get("admin")} if new else None,
                      lan={"subnet": args.lan or "", "new": new}):
        return
    path = os.path.realpath(fleet.path)
    before = util.read_text(path)
    doc = formmod.Doc.parse(before)
    doc.set(None, ("lan", "groups"), {n: {k: v for k, v in x.items() if k in ("subnet", "reach", "admin")}
                                      for n, x in changed.items()})
    util.write_text(path, doc.dump(), 0o600)
    errs = config.Fleet.load(fleet.path).errors
    if errs:
        util.write_text(path, before, 0o600)
        raise KiwiError(errs[0])
    util.say("%s (%s, LAN group) may reach: %s" % (args.who, g["subnet"], accessmod.words(g["reach"])))
    nodes = sorted(m["name"] for m in found if not m["master"])
    util.say("bring it to the machines: kiwi-server apply %s %s" % (typed_path(fleet.path), " ".join(nodes)))


def site_names(ms, host, role, with_usable=False):
    """A machine's sites by their short names -> full names: what comes before the machine's
    own name (cloud for cloud.papaya.home), and for a public name what its module calls the
    site (xmpp for chat.example.org). A hidden service is named by the short one."""
    spec = rolesmod.stack_spec(host, role)
    rr = modmod.Renderer(ms)
    ordered = ms.resolve(spec.modules, spec.node_type, spec.without)
    _up, servers = rr.nginx_blocks(spec, ordered, rr.base_context(spec, ordered))
    out, usable, owner = {}, set(), {}
    for s in servers:
        name = s["server_name"]
        if "*" in name or s.get("same_as"):         # (the VPN's own name of a public app follows that app's rule)
            continue
        # a public name: what its module calls the site, else the name's first part (relay for relay.example.org)
        short = name[:-len(host.hostname) - 1] if name.endswith("." + host.hostname) else s.get("site") or name.split(".", 1)[0]
        if short and short not in out:
            out[short] = name
            owner[short] = s.get("module") or ""
            if s.get("onion"):
                usable.add(short)
    return (out, usable, owner) if with_usable else out


def _hidden(fleet, roles, ms):
    """Every hidden service of the fleet: [(host, service, address, clients)]."""
    out = []
    for h in fleet.hosts.values():
        if h.role not in roles or h.validate(roles):
            continue
        try:
            rolesmod.resolve_settings(roles[h.role], h, ms)
        except KiwiError:
            continue
        if "onion" not in (h.modules or []):
            continue
        try:
            full = site_names(ms, h, roles[h.role])
        except KiwiError:
            full = {}
        for name, clients in onionmod.services(h).items():
            out.append((h, name, onionmod.address(onionmod.service_key(fleet, h.name, name,
                                                                      onionmod.rounds(h).get(name, 1))[1]), clients,
                        full.get(name) or "%s.%s" % (name, h.hostname)))
    return out


def onion_on_node(fleet, args, host, service):
    """An onion service made, limited, taken away or given a new address on the control node (POST /api/onion), when
    the network has one and this is not it: the node's data changes, the copy here follows (step 2 of the control
    node's data as the truth). The change as the options say it; its authorized clients are the node's. False: here."""
    from . import controlsync
    if not to_control_node(fleet.dir) or (args.new_address and (args.remove or args.client)):        # (said here)
        return False
    what = "%s.%s" % (service, host.name)
    body = dict({"what": what}, **({"client": args.client} if args.client else {}),
                **{k: True for k in ("remove", "anyway", "new_address") if getattr(args, k)})

    def said(out):
        clients = list(out.get("clients") or [])
        if args.new_address:
            line = ("%s has a new onion address: http://%s. The old one (%s) stops answering with the next apply; whoever "
                    "had it needs the new one" % (what, out.get("address"), out.get("old")))
        elif args.remove and args.client:
            line = "%s can no longer open %s%s" % (args.client, what, ": no authorized client is left, so anyone with the "
                                                   "onion address gets in. --remove without --client takes the onion service "
                                                   "away" if not clients else "")
        elif args.remove:
            line = "%s is no onion service any more" % what
        else:
            line = "%s is an onion service: http://%s" % (what, out.get("address"))
        util.say(line + " (saved on the control node; Apply there brings it to %s)" % host.name)
        if args.client and not args.remove:
            util.say("authorized clients: %s. What %s types when Tor Browser asks for the client authorization key:\n  %s"
                     % (", ".join(clients), args.client, onionmod.browser_line(fleet, host.name, service, args.client)))
        elif not args.remove and not clients:
            util.say("anyone with the onion address gets in, and meets the service's own login")
    controlsync.on_node(fleet.dir, os.path.basename(fleet.path), lambda: controlsync.onion_api(fleet.dir, body), said)
    return True


def cmd_onion(args):
    """Hidden services (docs/design/onion.md): sites of a machine that anyone opens with Tor
    Browser, or only named people. Listed, made, limited to names, taken away."""
    fleet, roles, ms = load(args)
    if not args.what:
        rows = _hidden(fleet, roles, ms)
        if args.porcelain:
            print(json.dumps({"services": [{"host": h.name, "service": s, "site": site,
                                            "address": a, "clients": c} for h, s, a, c, site in rows]}, indent=2))
            return
        for h, s, a, c, _site in rows:
            print("%-22s http://%s  %s" % ("%s.%s" % (s, h.name), a, ("client authorization: " + ", ".join(c)) if c else "anyone with the onion address"))
        if not rows:
            util.say("no onion services yet. Make one: kiwi-server onion %s <service>.<machine>, e.g. git.papaya"
                     % typed_path(fleet.path))
        return
    service, _, hname = args.what.partition(".")
    host = fleet.hosts.get(hname)
    if host is None or host.role not in roles or not roles[host.role].stack:
        raise KiwiError("which service of which machine? <service>.<machine>, e.g. git.papaya (machines: %s)"
                        % ", ".join(h.name for h in fleet.hosts.values() if h.role in roles and roles[h.role].stack))
    if not onionmod.NAME.match(service) or (args.client and not onionmod.NAME.match(args.client)):
        raise KiwiError("a service and an authorized client are named in lowercase letters, digits and hyphens")
    role = roles[host.role]
    rolesmod.resolve_settings(role, host, ms)
    r = Renderer(fleet, roles, out_dir_for(args, fleet), None, ms)
    r.dns_records()
    sites, usable, _owner = site_names(ms, host, role, with_usable=True)
    sites = sorted(sites)
    if service in sites and service not in usable and not args.remove and not args.anyway and service not in (
            onionmod.services(host) if "onion" in host.modules else {}):
        raise KiwiError("%s.%s is not marked as usable over Tor: its pages were not seen to work at a .onion address "
                        "(they may send a visitor to the name on the VPN, or need that name). Usable on %s: %s. "
                        "To try it all the same: --force"
                        % (service, host.name, host.name, ", ".join(sorted(usable)) or "none"))
    if service not in sites:
        raise KiwiError("%s has no service called %s (it has: %s)" % (host.name, service, ", ".join(sites) or "none on the VPN yet"))
    at_home = role.node_type == "master" and bool((host.role_settings or {}).get("at_home"))
    # (the mesh app: the machine gets the VPN client in its place with the onion app)
    if (role.node_type != "master" or at_home) and not {"vpn-client", "mesh"} & set(host.modules):
        direct = bool(((host.role_settings_raw or {}).get("onion") or {}).get("without_vpn"))
        if not direct:
            raise KiwiError("%s has no VPN client, so its Tor would leave through its own connection, where your internet "
                            "provider sees it. Give it one (the network's VPN, or, without a master, a commercial VPN: a vpn-client "
                            "with vpn_provider mullvad, protonvpn, …), or choose Tor without a VPN: onion: { without_vpn: true }"
                            % host.name)
        util.warn("%s: Tor leaves through its own connection (onion.without_vpn): your internet provider can see that "
                  "it uses Tor" % host.name)
    have = onionmod.services(host) if "onion" in host.modules else {}
    rounds = onionmod.rounds(host) if "onion" in host.modules else {}
    if not args.show and onion_on_node(fleet, args, host, service):
        return
    if args.new_address:
        if args.remove or args.client:
            raise KiwiError("--new-address changes the address only: without --remove or --client")
        if service not in have:
            raise KiwiError("%s.%s is no onion service: it has no onion address to change" % (service, host.name))
        old_address = onionmod.address(onionmod.service_key(fleet, host.name, service, rounds.get(service, 1))[1])
        rounds[service] = rounds.get(service, 1) + 1
    address = onionmod.address(onionmod.service_key(fleet, host.name, service, rounds.get(service, 1))[1])
    base = os.path.basename(fleet.path)
    if args.show:
        if args.show not in have.get(service, []):
            raise KiwiError("%s is not an authorized client of %s.%s (authorized clients: %s)" % (args.show, service, host.name, ", ".join(have.get(service, [])) or "none"))
        print("%s opens http://%s in Tor Browser. When it asks for the client authorization key:\n  %s"
              % (args.show, address, onionmod.browser_line(fleet, host.name, service, args.show)))
        return
    if args.remove:
        if service not in have:
            raise KiwiError("%s.%s is no onion service" % (service, host.name))
        if args.client:
            if args.client not in have[service]:
                raise KiwiError("%s is not an authorized client of %s.%s" % (args.client, service, host.name))
            have[service] = [c for c in have[service] if c != args.client]
            said = "%s can no longer open %s.%s%s" % (args.client, service, host.name,
                                                       ": no authorized client is left, so anyone with the onion address gets in. --remove without "
                                                       "--client takes the onion service away" if not have[service] else "")
        else:
            del have[service]
            said = "%s.%s is no onion service any more" % (service, host.name)
    else:
        clients = have.setdefault(service, [])
        if args.client and args.client not in clients:
            clients.append(args.client)
        said = "%s.%s is an onion service: http://%s" % (service, host.name, address)
        if args.new_address:
            said = ("%s.%s has a new onion address: http://%s. The old one (%s) stops answering with the next apply; "
                    "whoever had it needs the new one" % (service, host.name, address, old_address))
    value = {"services": {s: dict(({"clients": c} if c else {}), **({"round": rounds[s]} if rounds.get(s, 1) > 1 else {}))
                          for s, c in have.items()}}
    mods = list(host.modules) if "onion" in host.modules else list(host.modules) + ["onion"]
    if not have:                # no hidden service left: the machine does not run Tor for nothing
        mods = [x for x in mods if x != "onion"]
    path = os.path.realpath(fleet.path)
    before = util.read_text(path)
    text = before
    for where, v in ((["hosts", host.name, host.role, "modules"], mods), (["hosts", host.name, host.role, "onion"], value)):
        text = fleettext.put(text, where, v) if text is not None else None
    if text is None:            # laid out in a way the text edit does not follow: from the data, comments lost
        doc = formmod.Doc.parse(before)
        block = doc.block(host.name).setdefault(host.role, {})
        block["modules"], block["onion"] = mods, value
        text = doc.dump()
        if any(x.lstrip().startswith("#") for x in before.splitlines()[2:]):
            util.say("%s was written anew: the comments in it are not kept" % base)
    util.write_text(path, text, 0o600)
    errs = config.Fleet.load(fleet.path).errors
    if errs:
        util.write_text(path, before, 0o600)
        raise KiwiError(errs[0])
    util.say(said)
    if args.client and not args.remove:
        util.say("authorized clients: %s. What %s types when Tor Browser asks for the client authorization key:\n  %s"
                 % (", ".join(have[service]), args.client, onionmod.browser_line(fleet, host.name, service, args.client)))
    elif not args.remove and not have[service]:
        util.say("anyone with the onion address gets in, and meets the service's own login")
    util.say("bring it to the machine: kiwi-server apply %s %s" % (typed_path(fleet.path), host.name))


# a container of the stack (kn-…, km-…), or one of kiwi's own units on the machine (kiwi-stack-update,
# kiwi-runbook, kiwi-role, …): the owner, 23 Nov 2026, "services like the update thingy we don't see and
# can't restart"
# Nextcloud's containers keep the names its images look for (nextcloud-aio-…): without them its switchover, its move
# and its Restart were refused (18 Dec 2026)
SERVICE_NAME = re.compile(r"^(k[nm]-[a-z0-9][a-z0-9-]{0,40}|kiwi-[a-z0-9][a-z0-9-]{0,40}|nextcloud-aio-[a-z][a-z-]{0,40})$")
SERVICE_ACTIONS = ("restart", "stop", "start", "start-anyway", "logs", "go-back", "forget")
# what an update found for a container (kiwi-stack 0.9.63, facts.went_back_of): back to the image it had before its
# update (go-back), or the note let go (forget: kept on its new image, or a new image tried again at the next update)
UPDATE_NOTE_ACTIONS = ("go-back", "forget")
KIWI_STACK = "/usr/local/bin/kiwi-stack"


def service_script(name, action, lines=200):
    """What runs on the machine for one service of its stack: restart, stop, start, or its last
    lines of log. A container of the stack (kn-…, km-…: a podman machine runs each as its own
    systemd unit, kiwi-stack's quadlets; a docker one as a container), or one of kiwi's own units
    (kiwi-…: the update, the runbook, the role); start runs a oneshot unit once more. go-back and
    forget: a container's note of its update (kiwi-stack update --go-back NAME, --forget NAME)."""
    if not SERVICE_NAME.match(name or ""):
        raise KiwiError("%r is not a container or a kiwi-server unit (a container's name, like kn-nginx, or a unit, like kiwi-stack-update)" % name)
    if action not in SERVICE_ACTIONS:
        raise KiwiError("restart, stop, start, start-anyway, logs, go-back or forget")
    # an app with a warm standby waits after a boot until its standby or the control node says that it does not run elsewhere
    # (kiwi-standby, partstandby.GATE): systemd skips a start without a word meanwhile, so it is said here
    if action == "start-anyway":
        return ('n=%s; g=%s\n[ -x "$g" ] || { echo "$n waits for nobody here: start starts it" >&2; exit 3; }\n'
                '"$g" start "$n" --anyway\n' % (shlex.quote(name), partstandby.GATE_PATH))
    if action in UPDATE_NOTE_ACTIONS:
        if not facts.CONTAINER.match(name):
            raise KiwiError("%s is no container: only a container goes back to an earlier image" % name)
        # 75: an apply holds the machine (kiwi-stack waited 15 minutes for it, and said so)
        # an older kiwi-stack (0.9.62 and before) knows no --go-back or --forget, and runs a whole update with them
        # (a backup, pulls, restarts, outside the window): asked by its text, never by running it (its --help too)
        return ("n=%s\nks=%s\n"
                '[ -x "$ks" ] || { echo "this machine has no kiwi-stack" >&2; exit 3; }\n'
                'grep -q -- "--go-back" "$ks" || { echo "kiwi-stack on this machine is older than 0.9.63: Update network '
                'first, then try again" >&2; exit 3; }\n'
                '"$ks" update --%s "$n"; rc=$?\n'
                '[ "$rc" != 75 ] || echo "$n: nothing changed; try again when the apply on this machine is done" >&2\n'
                'exit "$rc"\n' % (shlex.quote(name), KIWI_STACK, action))
    lines = max(1, min(int(lines), 2000))
    done = {"restart": "restarted", "stop": "stopped", "start": "started"}.get(action)
    unit = ('journalctl -u "$n.service" -n %d --no-pager -o short-iso' % lines if action == "logs"
            else 'systemctl %s "$n.service" || exit 4' % action)
    dock = 'docker logs --tail %d "$n" 2>&1' % lines if action == "logs" else 'docker %s "$n" >/dev/null || exit 4' % action
    if action == "stop":        # what is said to be stopped has stopped: a switchover and a move copy its data right after
        unit += ('\n  case $(systemctl is-active "$n.service" 2>/dev/null) in active|activating|reloading|deactivating) '
                 'echo "$n still runs" >&2; exit 4 ;; esac')
    # a person's stop: the machine's runbook leaves it stopped (runbook.py), until it runs again
    held = ({"stop": '{ mkdir -p /run/kiwi-server/stopped && touch "/run/kiwi-server/stopped/$n"; } 2>/dev/null || true\n',
             "start": 'rm -f "/run/kiwi-server/stopped/$n" 2>/dev/null || true\n',
             "restart": 'rm -f "/run/kiwi-server/stopped/$n" 2>/dev/null || true\n'}.get(action, ""))
    waits = ('g=%s; if [ -x "$g" ] && "$g" lines 2>/dev/null | grep -Eq "^[^ ]+ closed .* $n( |$)"; then\n'
             '    echo "$n waits: neither its warm standby nor the control node said that it still runs here. If it does not run there: '
             'start-anyway" >&2; exit 5\nfi\n' % partstandby.GATE_PATH if action in ("start", "restart") else "")
    return ("n=%s\n" % shlex.quote(name) + waits +
            'if systemctl cat "$n.service" >/dev/null 2>&1; then %s\n'
            'elif command -v docker >/dev/null && docker inspect "$n" >/dev/null 2>&1; then %s\n'
            'else echo "this machine has no container or unit $n" >&2; exit 3; fi\n' % (unit, dock)
            + held + ('echo "$n: %s"\n' % done if done else ""))


def offsite_listed(h):
    """Where a backup server's offsite copy goes, for its Backups tab: {"place": its host name or "", "time"}. Never the
    account. None without the app."""
    if "backup-server" not in (h.modules or []):
        return None
    a = (h.module_settings or {}).get("backup-server") or {}
    try:
        place = urllib.parse.urlsplit(str(a.get("offsite_url") or "")).hostname or ""
    except ValueError:
        place = ""
    return {"place": place, "time": str(a.get("offsite_time") or "05:30"), "until": str(a.get("offsite_until") or "")}


def ai_listed(h):
    """The local AI of a machine (ai module) for its page's Model row: its engine, the model it loads after a start
    (ai.model), Studio's context, whether its machine has Studio's API key, and llama.cpp's models. No secret. None
    without the app (backlog 41, 18 Dec 2026)."""
    if "ai" not in (h.modules or []):
        return None
    a = (h.module_settings or {}).get("ai") or {}
    lean = a.get("engine") == "llama"
    return {"engine": "llama" if lean else "studio", "model": str(a.get("model") or ""),
            "context": int(a.get("studio_context") or 0) or None, "key": bool(lean or a.get("studio_key")),
            "models": [str(x) for x in a.get("models") or []] if lean else []}


def game_servers(h):
    """The game servers of a machine (games module): server, game, its container and where players connect."""
    if "games" not in (h.modules or []):
        return []
    g = (h.module_settings or {}).get("games") or {}
    catalog, out = g.get("catalog") or {}, []
    for name, s in sorted((g.get("servers") or {}).items()):
        game = catalog.get((s or {}).get("game")) or {}
        if not game.get("ports"):
            continue
        port = int(s.get("port") or str(game["ports"][0]).split("/")[0])
        # its password, for the game page only (people of its group): the given one, or the one the games app made
        # for a game that always has one (Abiotic Factor, games 1.8.0; backlog 45, 18 Dec 2026)
        made = (g.get("server_passwords") or {}).get(name, "") if game.get("password_required") else ""
        out.append({"server": name, "game": s.get("game"), "title": game.get("title") or s.get("game"),
                    "container": "kn-game-%s" % name, "address": "%s:%d" % (h.hostname, port),
                    "sleep": int(s.get("sleep") or 0), "password": str(s.get("password") or made or "")})
    return out


def cmd_service(args):
    """One service of a machine's stack, by hand: restarted, stopped, started, or its last lines
    of log. Stopped stays stopped until it is started again or the machine restarts."""
    fleet, _roles, _ms = load(args)
    h = fleet.select([args.host])[0]
    if args.action in ("start", "start-anyway", "restart"):
        for machine, part, rec in partstandby.takes(fleet_state(fleet)):
            if machine == h.name and args.name in (rec.get("units") or []):
                raise KiwiError("%s runs on %s now: %s becomes its warm standby with its next apply. Switch it over to have it here again"
                                % (part, rec.get("to"), h.name) if partstandby.there(rec) else
                                "%s was being started on %s, and that was cut off: start it there again first" % (part, rec.get("to")))
    script = service_script(args.name, args.action, args.lines)
    out = remote.run(remote.reach(h, args.ssh), script).decode(errors="replace")
    if args.action != "logs":
        sys.stdout.write(out)
        return
    if getattr(args, "raw", False):
        sys.stdout.write(out)
    else:
        from . import logview
        logview.say(out, args.name)
    if getattr(args, "save", None):
        util.write_text(args.save, out, 0o600)
        util.say("the full log of %s on %s: %s" % (args.name, h.name, shown_path(os.path.abspath(args.save))))


# what the machine itself remembers (the owner, 23 Nov 2026: "history is nearly empty everywhere"):
# applies (a line of kiwi-server's at each), updates, the runbook's actions, backups, boots
HISTORY_SCRIPT = r'''
d=%(days)d
journalctl --since "-${d}d" -o short-iso --no-pager -t kiwi-role -t kiwi-runbook 2>/dev/null | sed 's/^/J /'
# per unit, with its error lines: a failure says why (a backup refused with 401, 23 Nov 2026)
for u in kiwi-stack-update kn-backup kiwi-backup; do
    journalctl --since "-${d}d" -o short-iso --no-pager -u "$u.service" 2>/dev/null \
        | grep -E 'systemd\[1\]: (Finished|Failed to start)|Fatal|[Ee]rror|ERROR' | sed "s/^/U $u /"
done
# the starts as exact times (JSON, with no time zone to guess); an older journalctl: its table
if b=$(journalctl --list-boots -o json --no-pager 2>/dev/null) && [ "${b#\[}" != "$b" ]; then
    printf 'BJ %%s\n' "$b"
else
    journalctl --list-boots --no-pager 2>/dev/null | tail -n 20 | sed 's/^/B /'
fi
'''

_UNIT_WORDS = {"kiwi-stack-update": "the nightly update", "kn-backup": "a backup", "kiwi-backup": "a backup"}


def history_entries(out):
    """[{time, what, kind}] of HISTORY_SCRIPT's output, newest first: kind is apply, update,
    runbook, backup, boot or failed."""
    found, why = [], {}
    for line in out.splitlines():
        if line.startswith("U "):           # a unit's own lines: its errors, then how it ended
            m = re.match(r"U ([\w.-]+) (\S+) \S+ ([\w.-]+)(?:\[\d+\])?: (.*)$", line)
            if not m:
                continue
            unit, when, tag, msg = m.groups()
            if tag != "systemd":
                msg = re.sub(r"^(Fatal: )+", "", msg.strip())
                if msg and not msg.startswith("kn-backup.service:"):
                    why[unit] = msg[:200]
                continue
            u = re.search(r"(Finished|Failed to start) ([\w.-]+)\.service", msg)
            if not u:
                continue
            word = _UNIT_WORDS.get(unit, unit)
            ok = u.group(1) == "Finished"
            e = {"time": when, "what": "%s %s" % (word, "ran" if ok else "failed"),
                 "kind": ("update" if "update" in unit else "backup") if ok else "failed"}
            if not ok and why.get(unit):
                e["detail"] = why[unit]
            why.pop(unit, None)
            found.append(e)
        elif line.startswith("J "):
            m = re.match(r"J (\S+) \S+ ([\w.-]+)(?:\[\d+\])?: (.*)$", line)
            if not m:
                continue
            when, tag, msg = m.groups()
            if tag == "systemd":
                u = re.search(r"(Finished|Failed to start) ([\w.-]+)\.service", msg)
                if not u:
                    continue
                word = _UNIT_WORDS.get(u.group(2), u.group(2))
                ok = u.group(1) == "Finished"
                found.append({"time": when, "what": "%s %s" % (word, "ran" if ok else "failed"),
                              "kind": ("update" if "update" in u.group(2) else "backup") if ok else "failed"})
            else:
                kind = "apply" if tag == "kiwi-role" else "failed" if re.search(r": line \d+: ", msg) else "runbook"
                found.append({"time": when, "what": msg.strip(), "kind": kind})
        elif line.startswith("BJ "):
            try:
                boots = json.loads(line[3:])
            except ValueError:
                boots = []
            for b in boots[-20:]:
                us = b.get("first_entry") if isinstance(b, dict) else None
                if isinstance(us, (int, float)) and us > 0:
                    when = datetime.datetime.fromtimestamp(us / 1e6, datetime.timezone.utc).isoformat(timespec="seconds")
                    found.append({"time": when, "what": "started", "kind": "boot"})
        elif line.startswith("B "):
            m = re.search(r"\w{3} (\d{4}-\d\d-\d\d) (\d\d:\d\d:\d\d)", line)
            if m:
                found.append({"time": "%sT%s" % m.groups(), "what": "started", "kind": "boot"})
    found.sort(key=lambda e: timeline._ts(e["time"]), reverse=True)      # with and without their zone, compared as times
    return found[:200]


def cmd_history(args):
    """What a machine itself remembers: applies, updates, what its runbook did, backups and
    restarts (its journal, the last DAYS days)."""
    fleet, _roles, _ms = load(args)
    h = fleet.select([args.host])[0]
    out = remote.run(remote.reach(h, args.ssh), HISTORY_SCRIPT % {"days": max(1, min(int(args.days), 365))}).decode(errors="replace")
    entries = history_entries(out)
    if getattr(args, "porcelain", False):
        print(json.dumps({"host": h.name, "entries": entries}))
        return
    if not entries:
        util.say("%s remembers nothing of the last %d days" % (h.name, args.days))
    for e in entries:
        print("  %s  %-8s %s" % (timeline.said_at(e["time"]), e["kind"], e["what"]))


def cmd_ai(args):
    """The local AI (docs/design/ai.md): its key into the store, the model it has loaded, OpenCode's
    settings on this computer, a benchmark."""
    from . import ai as aimod
    fleet, roles, ms = load(args)
    h = fleet.select([args.host])[0]
    if h.role in roles:
        rolesmod.resolve_settings(roles[h.role], h, ms)     # its modules; ai.engine, and llama.cpp's key from the seed
    if "ai" not in (h.modules or []):
        raise KiwiError("%s does not run the ai app" % h.name)
    if args.what == "key" and aimod.lean(h):
        util.say("%s runs llama.cpp's server: its key is made by kiwi-server, there is none to put in "
                 "(kiwi-server logins NETWORK %s shows it)" % (h.name, h.name))
        return
    if args.what == "key":
        key = sys.stdin.readline().strip() if not sys.stdin.isatty() else getpass.getpass("Its API key (from its page, Settings, API): ").strip()
        if not re.fullmatch(r"[A-Za-z0-9_.-]{16,200}", key):
            raise KiwiError("that does not look like an API key")
        util.write_text(aimod.key_path(fleet, h), key + "\n", 0o600)
        util.say("%s: its API key is in the secret store (secrets/ai/%s.key); its machine takes it with its next apply, to "
                 "load ai.model after a start" % (h.name, h.name))
        return
    porcelain = getattr(args, "porcelain", False)
    top_k = args.top_k if args.top_k is not None else aimod.TOP_K
    name = args.model or (args.models[0] if args.models and args.what in ("load", "connect") else None)
    if args.what == "models":
        entries = aimod.models(fleet, h)
        st = aimod.status(fleet, h) if any(e["loaded"] for e in entries) else None
        if porcelain:
            print(json.dumps({"host": h.name, "models": entries, "loaded": st}))
            return
        for e in entries:
            print("  %s %s  %s" % ("*" if e["loaded"] else " ", e["id"], ", ".join(e["quants"])))
        if st and st.get("state") == "sleeping":
            util.say("%s: %s is idle: out of the memory, back with the next request" % (h.name, aimod.short(st["model"])))
        elif st:
            util.say("%s: %s%s is loaded, %s tokens of context" % (h.name, aimod.short(st["model"]),
                                                                  " " + st["quant"] if st["quant"] else "", st["context"]))
        elif aimod.lean(h):
            util.say("%s: no model is in memory: the request that names one loads it" % h.name)
        else:
            util.say("%s: no model is loaded: kiwi-server ai load %s %s [MODEL]" % (h.name, args.fleet, h.name))
        return
    if args.what == "load":
        now = aimod.ready(fleet, h, name, args.quant, args.context, args.images)
        if getattr(args, "save", False):
            save_ai_model(fleet, h, aimod.save_values(h, now))
        if porcelain:
            print(json.dumps(dict(now, host=h.name)))
        return
    if args.what == "connect" and args.apply:
        now = aimod.ready(fleet, h, name, args.quant, args.context, args.images)
        wrote = aimod.connect(fleet, h, now, top_k, args.local_only)
        if not args.no_test:
            speed, tool = aimod.check(fleet, h, now["model"], top_k)
            util.say("test: %.0f tokens per second, tool call %s"
                     % (speed, "works" if tool else "did NOT come: OpenCode cannot edit files with this model"))
        if wrote:
            util.say("close and reopen OpenCode: it reads its settings when it starts")
        return
    if args.what == "connect":
        e = next((x for x in aimod.models(fleet, h) if x["loaded"]), None)
        if e is None:
            raise util.Worded("%s: no model is loaded, so there is no context to write: "
                              "kiwi-server ai connect %s %s --apply loads one and sets OpenCode up" % (h.name, args.fleet, h.name),
                              "%s: no model is loaded, so there is no context to write" % h.name)
        context = aimod.status(fleet, h)["context"] or e["context"]
        print(json.dumps(aimod.opencode_block(h, e["id"], e["quant"], context, None, top_k, args.local_only), indent=2))
        # not on stdout: that is the settings, and `> opencode.json` must give a file OpenCode reads
        print(":: by hand: this into OpenCode's opencode.json, the key into %s, and the network's CA into "
              "NODE_EXTRA_CA_CERTS (%s). --apply does all of it"
              % (aimod.key_env(h), shown_path(fleet.resolve_path("secrets/ca/kiwiCA.pem"))), file=sys.stderr)
        return
    rows = aimod.bench(fleet, h, args.models or None, context=args.context, top_k=top_k)
    if porcelain:
        print(json.dumps({"host": h.name, "rows": rows}))


def save_ai_model(fleet, h, values):
    """`ai load --save`: the model just loaded as the setting its machine loads after every start (ai.model, and with
    Studio ai.studio_context; ai.save_values). With a control node, there, as its page saves settings: its data is the
    truth. Else in this fleet file, in its text (its comments stay); the control node's own copy, which its page writes
    anyway, from its data where the text has no block for it (backlog 41, 18 Dec 2026)."""
    if not values:
        util.say("%s: ai.model says so already: its machine loads it after every start" % h.name)
        return
    named = {".".join(path): v for path, v in values.items()}
    if to_control_node(fleet.dir):
        from . import controlsync
        got = controlsync.settings_api(fleet.dir, [{"host": h.name, "values": named}])
        if got.get("error"):
            raise KiwiError("%s: loaded, but the control node did not keep it as its setting: %s" % (h.name, got["error"]))
    else:
        import yaml
        text = util.read_text(fleet.path)
        new = text
        for path, v in values.items():
            new = fleettext.put(new, ["hosts", h.name] + list(path), v) if new is not None else None
        if new is None:             # its ai: written on one line ({ gpu: amd, … }): the block anew, with them in it
            try:
                was = ((((yaml.safe_load(text) or {}).get("hosts") or {}).get(h.name) or {}).get(h.role) or {}).get("ai")
            except yaml.YAMLError:
                was = None
            was = dict(was) if isinstance(was, dict) else {}
            new = fleettext.put(text, ["hosts", h.name, h.role, "ai"], dict(was, **{p[-1]: v for p, v in values.items()}))
        if new is None:
            if not os.environ.get("KIWI_CONTROL_HOST"):
                keys = ", ".join("%s: %s" % (p[-1], v) for p, v in values.items())
                raise util.Worded("%s: loaded; the fleet file has no place for it that can be written without losing its "
                                  "comments: under %s's %s:, ai:, write %s" % (h.name, h.name, h.role, keys),
                                  "%s: loaded, but not kept as its setting: set Model in its settings" % h.name)
            doc = formmod.Doc.parse(text)
            doc.apply(h.name, values)
            new = doc.dump()
        util.write_text(fleet.path, new, 0o600)
    util.say("%s: kept as %s: its machine loads it after every start%s" % (
        h.name, ", ".join("%s %s" % (k.split(".", 1)[1], v) for k, v in named.items()),
        "" if os.environ.get("KIWI_CONTROL_HOST") or to_control_node(fleet.dir) else " (apply it)"))


def cmd_disks(args):
    """The disks a machine has, as it sees them, and which of them hold data that is not
    mounted: with the line for `mounts` in the fleet file that puts it there."""
    from . import datadisk
    fleet, roles, ms = load(args)
    host = fleet.select([args.host])[0]
    tgt = remote.reach(host, args.ssh)
    # its filesystems, then its whole disks with what is on each (as its status report has them: facts.disks_of)
    out, _mark, whole = remote.run(tgt, "lsblk -P -o NAME,SIZE,TYPE,FSTYPE,LABEL,UUID,MOUNTPOINT -e 7,11; echo %s; %s 2>/dev/null; "
                                   "for p in /dev/disk/by-path/*; do [ -e \"$p\" ] && echo \"bypath ${p##*/} $(readlink -f \"$p\")\"; "
                                   "done 2>/dev/null; %s; %sfor d in $(lsblk -dnpo NAME -e 1,2,7,11 2>/dev/null); do echo \"signs $d $(kiwi_look \"$d\")\"; done; true"
                                   % (DRIVES_MARK, facts.DRIVES_LSBLK, facts.DRIVES_BYID % "echo byid", datadisk.LOOK_SH)).decode().partition(DRIVES_MARK)
    rows = [dict(re.findall(r'(\w+)="([^"]*)"', line)) for line in out.splitlines() if line.strip()]
    plain = datadisk.why_plain(host.cfg, unlock.plain_system(host))      # why a new data disk here is not encrypted
    keyed = unlock.data_way(host)                                        # else: how its key is kept (file, tang)
    mounts = config.mounts_of(host.cfg, system_plain=unlock.plain_system(host))
    set_up = {m[0]: m[1] for m in mounts}
    bypath, signs, byid = {}, {}, []
    for ln in whole.splitlines():
        if ln.startswith("bypath ") and len(ln.split()) == 3 and "-part" not in ln.split()[1]:
            bypath.setdefault(ln.split()[2], ln.split()[1])
        elif ln.startswith("byid ") and len(ln.split()) == 3:
            byid.append(tuple(ln.split()[1:]))
        elif ln.startswith("signs ") and len(ln.split()) > 2:
            signs[ln.split()[1]] = " ".join(ln.split()[2:])     # (what the role's own test of an empty disk looks at)
    drives = facts.disks_of("".join(ln for ln in whole.splitlines() if not ln.startswith(("bypath ", "signs ", "byid "))),
                            bypath, signs, facts.by_id(byid))
    for d in drives:        # what Use for data… can do with each (datadisk.py), in the words every surface shows
        can, why = datadisk.ways(d, mounts)
        d.update(ways=can, why=why, title=datadisk.title(d), what=datadisk.what_is_on(d), type_name=datadisk.name_of(d),
                 at=datadisk.place(mounts) if can else "", plain=plain, keyed=keyed,
                 says={w: datadisk.said(d, mounts, w, plain=plain, keyed=keyed) for w in can},
                 lines={w: datadisk.line_of(w, datadisk.place(mounts), plain, keyed) for w in can})
    if getattr(args, "use", False):
        return disk_use(args, fleet, host, drives, mounts)
    free = []
    for r in rows:
        line = datadisk.keep_line(r)
        if line:
            r["mounts"] = line
            if line.split()[0] not in set_up:
                free.append(r)
    if args.porcelain:
        print(json.dumps({"host": host.name, "disks": rows, "mounts": [list(m) for m in mounts], "drives": drives}, indent=2))
        return
    table = [("NAME", "SIZE", "TYPE", "FILESYSTEM", "LABEL", "MOUNTED AT")] + [
        (r.get("NAME", ""), r.get("SIZE", ""), r.get("TYPE", ""), r.get("FSTYPE", "") or "-",
         r.get("LABEL", "") or "-", r.get("MOUNTPOINT", "") or "-") for r in rows]
    w = [max(len(t[i]) for t in table) for i in range(5)]       # as wide as the longest (LVM names are long)
    for t in table:
        print("%-*s %*s  %-*s %-*s %-*s %s" % (w[0], t[0], w[1], t[1], w[2], t[2], w[3], t[3], w[4], t[4], t[5]))
    for dev, at in set_up.items():
        util.say("in the fleet file: %s at %s" % (dev, at))
    for r in free:
        util.say("%s (%s, %s) holds a filesystem and is not mounted. To use it as a data disk, in %s's settings (Data disks), "
                 "or in the fleet file:\n    mounts: [\"%s\"]" % (r["NAME"], r.get("SIZE", "?"), r["FSTYPE"], host.name, r["mounts"]))
    for d in drives:        # Use for data…: a whole disk, picked by the name of it that stays
        if d["ways"]:
            util.say("%s (%s): %s. Use for data: kiwi-server disks %s %s %s --use%s" % (
                d["title"], d["type_name"], d["what"], typed_path(args.fleet), host.name, d["type_name"],
                "" if d["ways"] == ["use"] else " " + " | ".join(
                    "--keep" if w == "keep" else "--erase %s --mark %s" % (d["type_name"], d["mark"]) for w in d["ways"])))


DRIVES_MARK = "KIWI-WHOLE-DISKS"


def data_disk_keys(h, tgt, away=False):
    """After a machine's role: its encrypted data disks get the machine's LUKS password, and the key file each needs
    (unlock.data_disks). One bound to Tang servers is done by the binding of its system disk (unlock.bind). `away`: that was
    not made, its Tang servers do not answer. Then the LUKS password alone: a new data disk has only the key that the machine
    made for it until then, in a file on its system disk. A disk that could not be changed opens as before: said, and the
    apply goes on."""
    if unlock.wanted(h) and not away or not unlock.data_rows(h):
        return
    try:
        unlock.data_disks(h, tgt, **({"password_only": True} if away else {}))
    except KiwiError as e:
        util.warn("%s: the key slots of its data disks were not looked at: %s" % (h.name, str(e).splitlines()[-1][:160]))


def disk_use(args, fleet, host, drives, mounts):
    """`disks NETWORK MACHINE DISK --use [--keep | --erase NAME --mark MARK]`: Use for data… (datadisk.py). The disk by
    the name of it that stays, as `disks` lists it; never /dev/sdX. A disk with data: --keep mounts it as it is;
    --erase NAME erases it now, on the machine, and NAME is the disk's name typed once more, MARK the mark of what
    `disks` showed on it (a person at a terminal is shown it and asked for the name instead). Only what was shown is
    erased. The disk's line then goes into the machine's Data disks: on the control node where the network has one,
    else into the fleet file here. An apply does the rest."""
    from . import controlsync, datadisk
    if not args.disk:
        raise util.Worded("which disk? kiwi-server disks %s %s lists them by the name to give" % (typed_path(args.fleet), host.name),
                          "which disk? %s's disks are listed with their names" % host.name)
    drive = next((d for d in drives if args.disk in (d["type_name"], d["id"]) and d["id"]), None)
    if drive is None:
        by_dev = next((d for d in drives if args.disk in (d["name"], d["path"])), None)
        if by_dev is not None and by_dev["id"]:
            raise KiwiError("name the disk by the name of it that stays: %s (%s can be another disk after the next start)"
                            % (by_dev["type_name"], by_dev["path"]))
        raise util.Worded("%s reported no disk %s (kiwi-server disks %s %s lists them)"
                          % (host.name, args.disk, typed_path(args.fleet), host.name),
                          "%s reported no disk %s" % (host.name, args.disk))
    if args.keep and args.erase is not None:
        raise KiwiError("--keep or --erase, not both")
    how = "keep" if args.keep else "erase" if args.erase is not None else "use"
    line = datadisk.line(drive, mounts, how, args.format)       # (refused here: what cannot become a data disk this way)
    typed, mark = args.erase or "", args.mark or ""
    if how == "erase" and not args.dry_run:
        if not typed and not mark and sys.stdin.isatty():       # shown now, and asked for its name
            util.say("%s (%s) holds data: %s" % (drive["title"], drive["id"], drive["what"]))
            typed = input("Erasing it cannot be undone. Type its name (%s) to go ahead: " % drive["type_name"]).strip()
            mark = drive["mark"]
        datadisk.confirm(drive, typed, mark)
    util.say(drive["says"][how] if args.format == "xfs" else datadisk.said(drive, mounts, how, args.format, drive["plain"], drive["keyed"]))
    if args.dry_run:
        util.say("nothing done. Its line in Data disks would be: %s" % line)
        return
    if to_control_node(fleet.dir):
        controlsync.on_node(fleet.dir, os.path.basename(fleet.path), lambda: controlsync.disk_use_api(
            fleet.dir, host.name, drive["type_name"], how, typed, mark, args.format),
            lambda _out: util.say("%s: in its Data disks on the control node" % host.name))
    else:
        if how == "erase":
            datadisk.erase(remote.run, remote.reach(host, args.ssh), drive)
            luks.note_data(host, (), gone=[h["uuid"] for h in drive.get("holds") or [] if h.get("uuid")])
            util.say("%s is erased" % drive["title"])
        if getattr(args, "only_erase", False):      # (the control node's own: it writes the line itself, Control.use_disk)
            print(json.dumps({"host": host.name, "erased": drive["mark"]}))
            return
        before = util.read_text(fleet.path)
        raw = (yaml_load(before).get("hosts") or {}).get(host.name)
        now = list((raw or {}).get("mounts") or [])
        if any(str(m).split()[:1] == line.split()[:1] for m in now if not isinstance(m, dict)):
            # (the file as it is now, not as it was at the look: a second command for the same disk got there first)
            raise KiwiError("%s is in %s's Data disks already" % (drive["title"], host.name))
        text = fleettext.put(before, ["hosts", host.name, "mounts"], now + [line]) if isinstance(raw, dict) else None
        if text is None:
            raise KiwiError("the fleet file could not be changed in place: add this line to %s's mounts: by hand:\n    %s"
                            % (host.name, line))
        util.write_text(fleet.path, text, 0o600)
        util.say("%s: in its Data disks (%s)" % (host.name, typed_path(fleet.path)))
    if args.porcelain:
        print(json.dumps({"host": host.name, "line": line, "at": line.split()[1]}))
    util.say("an apply does it: kiwi-server apply %s %s" % (typed_path(args.fleet), host.name))


def yaml_load(text):
    import yaml
    got = yaml.safe_load(text)
    return got if isinstance(got, dict) else {}


def _federation_side(args, path):
    """(fleet, its name, what a partner needs to know of it) for one fleet file."""
    a = argparse.Namespace(**dict(vars(args), fleet=path))
    fleet, roles, ms = load(a)
    masters = [h for h in fleet.hosts.values() if h.role in roles and roles[h.role].node_type == "master" and not h.standby_of]
    if len(masters) != 1:
        raise KiwiError("%s: a linked network needs exactly one master, found %d" % (path, len(masters)))
    h = masters[0]
    rolesmod.resolve_settings(roles[h.role], h, ms)
    vs = h.module_settings.get("vpn-server") or {}
    if not vs.get("wg_host") or not vs.get("federation_secret"):
        raise KiwiError("%s: its master %s has no wg_host or no link key (federation_secret)" % (path, h.name))
    groups = {str(n): str(g["subnet"]) for n, g in (vs.get("groups") or {}).items() if isinstance(g, dict) and g.get("subnet")}
    # its CA's certificate (public): the partner's devices may import it when it signs only this network's
    # names, and it is what the partner checks the certificates this network signs for it against.
    # Made here when the fleet has none yet, as its first render would.
    tls = fleet.defaults.get("tls") or {}
    ca = os.path.join(_fleet_ca(fleet, make=tls.get("auto", True) is not False), "kiwiCA.pem")
    return fleet, fedmod.network_name(fleet.dir, fleet.defaults.get("domain")) or h.name, {
        "endpoint": str(vs["wg_host"]), "public_key": fedmod.public_key(vs["federation_secret"]),
        "mesh": h.role_settings.get("mesh_subnet") or h.role_settings_raw.get("mesh_subnet") or "10.8.0.0/16",
        "domain": h.domain, "dns": vs.get("server_ip") or "", "groups": groups,
        "ca": util.read_text(ca) if os.path.isfile(ca) else ""}


def _seen_as(fleet, entry, them, theirs):
    """How a partner is seen here when its mesh or domain is this network's own (docs/design/
    federation.md, "translated at the link"): {mesh, domain}, or None when nothing collides.
    The alias it had is kept; a new mesh is a free /16 at random, the domain <its name>.<domain>."""
    from . import setup as setupmod
    found = fedmod.partners(fleet.dir)
    # the same network under the name it had (its folder renamed): its endpoint or link key is
    seen_before = next((n for n, x in found.items() if n != them and fedmod.same_network(x, theirs)), None)
    others = {n: x for n, x in found.items() if n not in (them, seen_before)}
    had = (found.get(them) or found.get(seen_before) or {}).get("seen_as") or {}
    for n, x in others.items():
        if x.get("mesh") == theirs.get("mesh"):
            raise KiwiError("%s has the VPN subnet %s, as %s, a linked network already: two linked networks of one VPN subnet cannot share the "
                            "link" % (them, theirs["mesh"], n))
    out = {}
    if theirs.get("mesh") == entry["mesh"]:
        taken = set()
        for net in [entry["mesh"]] + [v for x in others.values() for v in (x.get("mesh"), (x.get("seen_as") or {}).get("mesh")) if v]:
            parts = str(net).split(".")
            if parts[0] == "10":
                taken.add(int(parts[1]))
        for h in fleet.hosts.values():          # the machines' own LANs
            addr = str((h.cfg.get("network") or {}).get("address") or "")
            if addr.startswith("10."):
                taken.add(int(addr.split(".")[1]))
        mine = had.get("mesh")
        out["mesh"] = mine if mine and int(mine.split(".")[1]) not in taken else setupmod.free_mesh(taken=taken)
    if str(theirs.get("domain") or "").lower() == str(entry.get("domain") or "").lower() and entry.get("domain"):
        label = re.sub(r"[^a-z0-9-]", "-", them.lower()).strip("-") or "partner"
        if label in fleet.hosts:
            raise KiwiError("%s would be seen here as %s.%s, which is the name of this network's machine %s: rename "
                            "one of them" % (them, label, entry["domain"], label))
        out["domain"] = "%s.%s" % (label, entry["domain"])
    return out or None


def _say_seen(them, seen):
    if seen:
        util.say("%s has this network's own %s: it is seen here as %s, translated at the link"
                 % (them, " and ".join({"mesh": "VPN subnet", "domain": "domain"}[k] for k in ("mesh", "domain") if seen.get(k)),
                    " and ".join(seen[k] for k in ("mesh", "domain") if seen.get(k))))


def _partner_ca(args):
    """`federate FLEET --ca PARTNER`: the partner's CA certificate on stdout, for this network's
    devices to import, when it can sign only the partner's own names (federation.ca_offer)."""
    fleet, _roles, _ms = load(args, need_roles=False)
    found = fedmod.partners(fleet.dir)
    if args.ca not in found:
        raise KiwiError("no linked network called %s (%s)" % (args.ca, ", ".join(sorted(found)) or "none"))
    p = found[args.ca]
    ok, why = fedmod.ca_offer(p, fleet.defaults.get("domain") or "home", certs.ca_permitted(p["ca"]) if p.get("ca") else [])
    if not ok:
        raise KiwiError("%s's CA is not offered to your devices: %s" % (args.ca, why))
    sys.stdout.write(str(p["ca"]).rstrip("\n") + "\n")


def _fleet_ca(fleet, make=False):
    tls = fleet.defaults.get("tls") or {}
    ca = fleet.resolve_path(tls.get("ca_dir") or "secrets/ca")
    if make:
        certs.ensure_ca(ca, int(tls.get("days") or certs.DAYS), tls.get("name_constraints") or [], tls.get("ca_key"))
    return ca


def _sign_requests(fleet, name, them, alias, requests, folder):
    """A partner's card asked (requests) for the names this network gives its machines: this
    network's CA signs <machine>.<alias> and *.<machine>.<alias> for each request's key, into a
    file for the partner to take (`federate THEIR-FLEET --accept`)."""
    ca, signed = _fleet_ca(fleet, make=True), {}
    for short, req in sorted(requests.items()):
        try:
            signed[short] = certs.sign_request(ca, req, ["%s.%s" % (short, alias), "*.%s.%s" % (short, alias)])
        except KiwiError as e:
            util.warn("%s's %s is not signed: %s" % (them, short, e))
    if signed:
        out = os.path.join(folder, "%s.signed-for-%s.yaml" % (name, them))
        util.write_text(out, fedmod.signed_text(name, them, signed), 0o644)
        util.say("%s's CA signed what its devices call %s's machines (%s): %s. Send it back; %s's admin takes it with: "
                 "kiwi-server link THEIR-NETWORK --accept %s" % (name, them, ", ".join(sorted(signed)), out, them,
                                                                  os.path.basename(out)))


def _take_signed(fleet, name, raw, path):
    """A partner's certificates for this network's machines, as the partner calls them: each one
    kept beside the machine's own certificate when it is for this network, signed by the CA of
    that partner's card, for the machine's key now and for the names it gives them."""
    by, signed = str(raw.get("by") or ""), raw.get("certs") or {}
    if raw.get("for") != name:
        raise KiwiError("%s: these certificates are for %s, not for %s" % (path, raw.get("for"), name))
    found = fedmod.partners(fleet.dir)
    if by not in found:
        raise KiwiError("%s: %s is not a linked network of %s: take its link file first (--accept its link file)" % (path, by, name))
    partner_ca = found[by].get("ca")
    if not partner_ca:
        raise KiwiError("%s: %s's CA is not known here (its link file is from before 2.222.0): take its link file again" % (path, by))
    alias = "%s.%s" % (name, str(fleet.defaults.get("domain") or "home"))       # how a partner with this domain calls it
    took, refused = [], []
    for short, pem in sorted((str(k), str(v)) for k, v in signed.items()):
        why = linkinfo.why_not(fleet, by, alias, short, pem, partner_ca)
        if why:
            refused.append("%s (%s)" % (short, why))
            continue
        util.write_text(linkinfo.alias_path(fleet, by, short), pem, 0o644)
        took.append(short)
    if took:
        util.say("%s's names for %s are trusted by its devices once %s are applied" % (by, ", ".join(took), ", ".join(took)))
    if refused:
        util.warn("refused: %s" % "; ".join(refused))
    if not took:
        raise KiwiError("%s: none of these certificates was taken" % path)


def _alias_certs(signer, owner, seen, signer_name):
    """`signer` sees `owner` under a domain of its own (seen_as.domain, translated at the link): the
    signer's CA signs, for the key of each of the owner's machines that has a certificate, the names
    the signer's devices use (papaya.kiwi2.home, *.papaya.kiwi2.home), into the owner's secrets
    beside the machine's own certificate (alias-<signer>.pem). Its nginx shows it on those names
    (reverse-proxy alias_fullchain) while it fits the machine's key. Nothing secret leaves a fleet."""
    alias = (seen or {}).get("domain")
    if not alias:
        return
    tls = signer.defaults.get("tls") or {}
    signer_ca = signer.resolve_path(tls.get("ca_dir") or "secrets/ca")
    certs.ensure_ca(signer_ca, int(tls.get("days") or certs.DAYS), tls.get("name_constraints") or [], tls.get("ca_key"))
    owner_ca = owner.resolve_path((owner.defaults.get("tls") or {}).get("ca_dir") or "secrets/ca")
    domain = str(owner.defaults.get("domain") or "home")
    signed, later = [], []
    for h in sorted(owner.hosts.values(), key=lambda x: x.name):
        if h.standby_of or not h.hostname.endswith("." + domain):
            continue
        key = os.path.join(owner_ca, "hosts", h.hostname, "privkey.pem")
        if not os.path.isfile(key):
            later.append(h.name)
            continue
        short = h.hostname[:-len(domain) - 1]
        pem = certs.sign_for(signer_ca, key, ["%s.%s" % (short, alias), "*.%s.%s" % (short, alias)])
        util.write_text(os.path.join(owner_ca, "hosts", h.hostname, "alias-%s.pem" % signer_name), pem, 0o644)
        signed.append(h.name)
    if signed:
        util.say("%s's CA signed what its devices call %s's machines (%s): apply them for their pages to be trusted there"
                 % (signer_name, fedmod.network_name(owner.dir, owner.defaults.get("domain")), ", ".join(signed)))
    if later:
        util.say("%s: no certificate of their own yet; after their first apply, link again for theirs" % ", ".join(later))


def link_on_node(fleet, card_path, them, name):
    """Another network's link file taken on the control node (POST /api/federation/accept, as Link network on its
    page), when the network has one and this is not it: the node's data changes, the copy here follows (step 2 of the
    control node's data as the truth). The name it is linked under there; None: here."""
    from . import controlsync
    if not to_control_node(fleet.dir):
        return None
    out = controlsync.on_node(fleet.dir, os.path.basename(fleet.path), lambda: controlsync.link_accept_api(
        fleet.dir, util.read_text(card_path)), lambda out: util.say(
        "%s is a linked network of %s now, on the control node; nothing is shared yet: kiwi-server access %s %s WHAT"
        % (str(out.get("network") or "") or them, name, typed_path(fleet.path), str(out.get("network") or "") or them)))
    return str(out.get("network") or "") or them


def invite_on_node(args):
    """This network's link file made by the control node (POST /api/federation/invite, as Download link file on its
    page), when the network has one and this is not it: from the node's data (its master's link key, its CA), not from
    this copy, which makes nothing here then (no CA of its own). This copy goes there first, as before a change; nothing
    changes there, so nothing comes back. Written where --invite says, as here. False: made here."""
    import yaml
    from . import controlsync
    fleet, _roles, _ms = load(args)
    if not to_control_node(fleet.dir):
        return False
    controlsync.push_api(fleet.dir, os.path.basename(fleet.path))
    card = controlsync.link_invite_api(fleet.dir)
    try:
        name = (yaml.safe_load(card) or {}).get("name")
    except (yaml.YAMLError, AttributeError):
        name = None
    if not name:
        raise KiwiError("the control node's link file could not be read")
    util.write_text(args.invite, card if card.endswith("\n") else card + "\n", 0o644)
    util.say("%s's link file: %s. The other network's admin takes it with: kiwi-server link THEIR-NETWORK --accept %s"
             % (name, args.invite, os.path.basename(args.invite)))
    return True


def cmd_federate(args):
    """Link two networks this computer holds both fleets of: each master's link key, address,
    mesh and DNS into the other's federation.yaml. What each shares stays empty until written.
    Between two operators: --invite writes this network's card for the other one, --accept
    takes theirs (and writes this network's card for them, when there is none yet)."""
    if args.ca:
        return _partner_ca(args)
    if args.invite or args.accept:
        if args.other:
            raise KiwiError("--invite and --accept take one fleet file: the other network is the link file")
        if args.invite and not args.accept and invite_on_node(args):
            return
        import yaml
        fleet, name, entry = _federation_side(args, args.fleet)
        if args.accept:
            try:
                raw = yaml.safe_load(util.read_text(args.accept)) or {}
            except (OSError, yaml.YAMLError):
                raw = {}
            if isinstance(raw, dict) and raw.get("federation-signed") == 1:
                return _take_signed(fleet, name, raw, args.accept)
            them, theirs = fedmod.read_card(args.accept)
            if them == name:
                raise KiwiError("%s: the link file is of a network called %s, as this one: one of them needs another name "
                                "(docs/network.md, Linked networks)" % (args.accept, them))
            requests = theirs.pop("requests", None) or {}
            linked = link_on_node(fleet, args.accept, them, name)
            if linked:              # the control node linked it; the copy here has it now (unless its pull failed: said)
                them = linked
                name = fedmod.network_name(fleet.dir, fleet.defaults.get("domain")) or name    # the one it was linked with there
                seen = (fedmod.partners(fleet.dir).get(them) or {}).get("seen_as")
                _say_seen(them, seen)
            else:
                seen = _seen_as(fleet, entry, them, theirs)
                them = fedmod.write(fleet.dir, them, dict(theirs, seen_as=seen), our_name=name)
                _say_seen(them, seen)
                fedmod.partners(fleet.dir)
                util.say("%s is a linked network of %s now; nothing is shared yet: share and from in %s, then apply the master"
                         % (them, name, os.path.join(fleet.dir, fedmod.FILE)))
            warn = fedmod.whole_ending(dict(theirs, seen_as=seen))
            if warn:
                util.say(warn)
            if requests and (seen or {}).get("domain"):
                _sign_requests(fleet, name, them, seen["domain"], requests, os.path.dirname(os.path.abspath(args.accept)))
        out = args.invite or os.path.join(os.path.dirname(os.path.abspath(args.accept)), "%s.card.yaml" % name)
        if args.invite or not os.path.isfile(out):
            util.write_text(out, fedmod.card_text(name, entry, linkinfo.requests(fleet)), 0o644)
            util.say("%s's link file: %s. The other network's admin takes it with: kiwi-server link THEIR-NETWORK --accept %s"
                     % (name, out, os.path.basename(out)))
        return
    if not args.other:
        raise KiwiError("link NETWORK OTHER-NETWORK, or NETWORK --invite LINK-FILE / NETWORK --accept LINK-FILE")
    sides = [_federation_side(args, path) for path in (args.fleet, args.other)]
    (fa, na, ea), (fb, nb, eb) = sides
    if na == nb:
        raise KiwiError("both networks are called %s: one of them needs another name (docs/network.md, Linked networks)" % na)
    if not ea["mesh"] or not eb["mesh"]:
        raise KiwiError("both VPN subnets must be set (%s, %s)" % (ea["mesh"], eb["mesh"]))
    seen_b, seen_a = _seen_as(fa, ea, nb, eb), _seen_as(fb, eb, na, ea)
    nb, na = (fedmod.write(fa.dir, nb, dict(eb, seen_as=seen_b), our_name=na),         # the names each side knows the other by
              fedmod.write(fb.dir, na, dict(ea, seen_as=seen_a), our_name=nb))
    _say_seen(nb, seen_b)
    _say_seen(na, seen_a)
    _alias_certs(fa, fb, seen_b, na)        # a translated partner's names, signed by the CA of the side that uses them
    _alias_certs(fb, fa, seen_a, nb)
    if args.exit or args.no_exit:
        # the first network leaves to the internet through the second, over the link: the
        # first says so (exit), the second allows it (internet)
        on = bool(args.exit)
        groups = [g for g in str(args.exit).split(",") if g.strip()] if isinstance(args.exit, str) else None
        fedmod.set_flag(fa.dir, nb, "exit", [g.strip() for g in groups] if groups else on)
        fedmod.set_flag(fb.dir, na, "internet", on)
        fedmod.partners(fa.dir)             # says so when two partners would be the exit, or the two leave through each other
        fedmod.partners(fb.dir)
        if on:
            who = ("%s's groups %s" % (na, ", ".join(groups))) if groups else na
            util.say("%s exit%s through %s, over their link. Apply %s's master first (it lets %s out), "
                     "then %s's: until both are done, %s have no internet" % (
                         who, "" if groups else "s", nb, nb, na, na, "those groups" if groups else na + "'s devices"))
        else:
            util.say("%s exits through its own master again. Apply %s's master, then %s's" % (na, na, nb))
        return
    if fedmod.partners(fa.dir)[nb]["share"] or fedmod.partners(fb.dir)[na]["share"]:
        util.say("%s and %s are linked; what each shares is as it was" % (na, nb))
    else:
        util.say("%s and %s are linked; nothing is shared yet: share and from in each federation.yaml, then apply both masters"
                 % (na, nb))


def certificate_again(fleet, p, tgt):
    """A part with a public name went to machine `p["to"]`: it asked Let's Encrypt at its own apply,
    before the master handed the name on, and got none. Asked again now, not at the daily run
    (20 Nov 2026: the pastebin's public name was dead after a switch)."""
    from . import partmove
    host = fleet.hosts.get(p["to"])
    if host is None or not partmove.is_public(p.get("name"), host):
        return
    try:
        remote.run(tgt, "systemctl start --no-block kn-acme.service 2>/dev/null || systemctl start --no-block km-acme.service")
        util.say("%s: asks for the certificate of %s again, now that the master passes the name through (TLS passthrough)" % (p["to"], p["name"]))
    except KiwiError as e:
        util.warn("%s: the certificate of %s was not asked for again (it asks by itself within ten minutes): %s"
                  % (p["to"], p["name"], e))


GONE_QUIET = 600        # seconds without a report from its agent before a machine may be taken for lost (move --gone)


def wait_self_apply(tgt, limit=900, step=5, sleep=time.sleep):
    """Until the control node's own machine has finished applying itself (kiwi-self-apply, detached): True when it
    did within `limit` seconds."""
    for _ in range(max(1, int(limit / step))):
        try:
            state = remote.run(tgt, "systemctl is-active kiwi-self-apply.service 2>/dev/null || true").decode().strip()
        except KiwiError:
            state = "unknown"           # (a moment without an answer while its network restarts: asked again)
        if state not in ("active", "activating", "deactivating", "reloading", "unknown"):
            return True
        sleep(step)
    return False


def control_hosts(fleet):
    """The machines that run the control node (the `control` part)."""
    return {h.name for h in fleet.hosts.values() if "control" in (h.modules or [])}


def to_control_node(fleet_dir):
    """A change made here goes to the network's control node (its data as the truth, step 2): this copy belongs to
    one, this is not it, and KIWI_NO_FORWARD does not keep it here."""
    from . import controlsync
    return not (os.environ.get("KIWI_CONTROL_HOST") or os.environ.get("KIWI_NO_FORWARD")) and bool(controlsync.remote_of(fleet_dir))


def allow_at_control(fleet, name, address):
    """A new address of a machine that waits at boot is allowed by the control node wherever one answers: one record, one
    after the other (bootrelay.allow). True: done there, as its job. False: this is the control node, or none answers, and
    it is done here. Its refusal is raised: nothing goes around it."""
    from . import controlsync
    if os.environ.get("KIWI_CONTROL_HOST") or os.environ.get("KIWI_NO_FORWARD"):
        return False
    c, joined = agentmod.control_host(fleet), controlsync.remote_of(fleet.dir)
    if joined:
        try:
            controlsync.api_for(fleet.dir, timeout=20)
        except KiwiError as e:
            if not util.named(e, "control-node-silent", "does not answer"):
                raise
        else:
            util.say("the control node does it")
            if not controlsync.run_api(fleet.dir, os.path.basename(fleet.path), "address-allow", [name], None, at=address, bare=True):
                sys.exit(1)
            return True
    elif c is not None and remote.answering(c):
        raise KiwiError("the control node answers: allow it on its page (%s, New address)" % name)
    if c is not None or joined:
        util.warn("the control node does not answer: allowed from here. It does not know what another computer allowed meanwhile")
    return False


def forward_to_control(fleet, action, hosts, part, at=""):
    """A move, a switchover or a machine's removal as a job on the control node, when this copy belongs to one and this is not it: the
    control node keeps what it changes, and the machines that keep themselves current follow its copy (recovery
    audit, 9 Dec 2026: done here, the next pieces took the app away from its new machine again). True when sent
    there (it exits on failure); False: do it here."""
    from . import controlsync
    if not to_control_node(fleet.dir):
        return False
    util.say("the control node does it, and keeps what it changes")
    if not controlsync.run_api(fleet.dir, os.path.basename(fleet.path), action, list(hosts), None, module=part, **({"at": at} if at else {})):       # (at: a name typed for it)
        sys.exit(1)
    return True


def move_part(args, part, src_name, dst_name):
    held = []
    with one_change_of(args, part) if getattr(args, "yes", False) else contextlib.nullcontext():
        try:
            return _move_part(args, part, src_name, dst_name, held=held)
        finally:
            let_agents_go(held)


def _move_part(args, part, src_name, dst_name, held=None):
    """A part to another machine, with its data, its secrets and its name (partmove.py). Without
    --yes: the plan. --gone: the machine it leaves is dead, the part comes from its newest backup
    (a person's decision: what came after that backup is lost)."""
    from . import partmove
    fleet, roles, ms = load(args)
    out_dir = out_dir_for(args, fleet)
    gone = bool(getattr(args, "gone", False))
    # the control node keeps a record of the data the move leaves behind and removes it after old_days: as its job,
    # or when this copy belongs to one (the move goes there)
    on_control = os.environ.get(partmove.JOB_ENV) == "1"
    old_days = partmove.old_data_days(fleet) if on_control or to_control_node(fleet.dir) else None
    quiet, util.QUIET = util.QUIET, util.QUIET or bool(args.porcelain)      # (a line said on the way, a certificate made, is no JSON)
    try:
        p = partmove.plan(fleet, roles, ms, part, src_name, dst_name, applied=fleet_state(fleet).get("applied") or {},
                          render=lambda f, h: Renderer(f, roles, out_dir, None, ms).script(h), gone=gone, old_days=old_days)
    finally:
        util.QUIET = quiet
    reports = os.environ.get("KIWI_AGENT_REPORTS") or ""
    last = util.do('"Use last backup"', "--gone")       # the switch of the apps' Move app
    if gone and not p["stops"] and reports:
        # one SSH try that fails is no proof (a cut between here and there): its agent's last report says more
        try:
            ago = time.time() - os.stat(os.path.join(reports, src_name + ".txt")).st_mtime
        except OSError:
            ago = None
        if ago is not None and ago < GONE_QUIET:
            p["stops"].append("%s's machine agent reported to the control node %d minutes ago: it is not gone. A move "
                              "without %s stops %s there and makes one last backup" % (src_name, ago // 60, last, part))
    if gone and p["carry"] and not p["stops"]:
        # (known before anything is applied: its backups were lost with it)
        whole = config.Fleet(fleet.path, copy.deepcopy(fleet.raw))
        left = recoverymod._resolved(whole, roles, ms).get(src_name)
        servers = {recoverymod._server_host(whole, u) for u in recoverymod._servers(left)} if left is not None else set()
        if servers == {src_name}:
            p["stops"].append("%s's backups are only on %s itself: there is nothing to take %s from" % (src_name, src_name, part))
    if not p["stops"] and src_name in fleet.hosts:
        try:
            remote.run(remote.reach(fleet.hosts[src_name], None), "true")
            if gone:
                p["stops"].append("%s answers: a move without %s stops %s there and makes one last backup, "
                                  "so nothing is lost" % (src_name, last, part))
        except KiwiError as e:
            if not gone:
                p["stops"].append("%s is unreachable (%s): if it is lost, %s takes %s from its newest backup"
                                  % (src_name, str(e).splitlines()[-1][:80], last, part))
    # its warm standby, when it goes to another machine: it still says to the one the app leaves that it may run there
    ready = partstandby.kept(fleet.hosts[src_name]).get(part) if src_name in fleet.hosts else None
    ready = ready if ready in fleet.hosts else None
    r_tgt = None
    if ready and not p["stops"]:
        try:
            r_tgt = remote.reach(fleet.hosts[ready], None)
            remote.run(r_tgt, "true")
        except KiwiError:
            r_tgt = None
            if gone:
                p["notes"].append("%s, its warm standby, is unreachable too: %s, or %s may start on %s as well" % (
                    ready, "the control node tells it when it is back. Keep the control node on" if reports else
                    "apply it before %s is back" % src_name, part, src_name))
    if args.porcelain:
        print(json.dumps({k: v for k, v in p.items() if k != "data"}, indent=1))
        if p["stops"]:
            raise SystemExit(1)
        if not getattr(args, "yes", False):
            return
    else:
        partmove.say(p)
        if p["stops"]:
            raise SystemExit(1)
        if not getattr(args, "yes", False):
            print("\nNothing was changed. With --yes it is done: kiwi-server move %s %s %s %s%s --yes"
                  % (typed_path(fleet.path), part, src_name, dst_name, " --gone" if gone else ""))
            return
    if forward_to_control(fleet, "move-gone" if gone else "move", [src_name, dst_name], part):
        return
    src, dst = fleet.hosts[src_name], fleet.hosts[dst_name]
    # rendered as an apply renders it: only then its settings hold what the network adds (20 Nov 2026:
    # resolved alone, a machine with a public name was refused for want of its master)
    _script, bundle = Renderer(fleet, roles, out_dir_for(args, fleet), None, ms).script(src)
    services = sorted(c for c, mod in (getattr(bundle, "service_modules", {}) or {}).items() if mod == part)
    old = None              # what the move leaves on src, for the control node's record
    if on_control and not gone and (p["carry"] or part == partmove.STORE):
        try:
            docker_dir = rolesmod.stack_spec(src, roles[src.role]).docker_dir
            old = partmove.old_data(bundle, part, docker_dir,
                                    partmove.store_of(src, bundle, docker_dir) if part == partmove.STORE else "")
        except (KiwiError, KeyError, AttributeError) as e:
            util.warn("%s: where %s's data lies there was not found: it stays there (%s)" % (src_name, part, e))
    s_tgt, d_tgt = remote.reach(src, None), remote.reach(dst, None)
    if gone:
        services = []           # nothing to stop or start there again: it is gone
        util.say("%s is lost: %s comes from its newest backup" % (src_name, part))
    if p["carry"]:              # before anything stops: the last backup and the restore need the backup script on both
        for name, tgt in ([] if gone else [(src_name, s_tgt)]) + [(dst_name, d_tgt)]:
            wait_for_backup(name, tgt)
    # (an older copy of the network moves nothing: its app may run elsewhere since)
    for h, tgt in ([] if gone else [(src, s_tgt)]) + [(dst, d_tgt)]:
        refuse_older_copy(fleet, h, tgt)
    # 1. it stops where it is, and that machine makes its last copy of it
    hold_agents(held, *([] if gone else [(src_name, s_tgt)]), (dst_name, d_tgt))
    stop_app(src_name, s_tgt, part, services)
    if not gone:
        util.say("%s: %s stopped%s" % (src_name, part, " (%s)" % ", ".join(services) if services else ""))
    since, was = None, None
    try:                        # (until the fleet file changes, a failure leaves the app running where it was)
        if p["carry"] and not gone:
            now = remote.run(s_tgt, "date +%s").decode(errors="replace").strip()     # (its own clock: the snapshots have that time)
            since = int(now) if now.isdigit() else None
            util.say("%s: one last backup" % src_name)
            rc = remote.run_stream(s_tgt, "kiwi-stack backup")
            if rc != 0:
                raise KiwiError("%s's last backup failed (exit %d)" % (src_name, rc))
        # 2. its secrets stay what its data was made with
        n, was = partmove.pin_secrets(fleet, part, src, dst, p["pins"])
        if n:
            util.say("%s: %s kept for %s" % (part, util.count(n, "generated secret"), dst_name))
        if partmove.carry_kept(fleet, part, src, dst, p.get("kept") or []):
            util.say("%s: %s kept for %s too" % (part, partmove.kept_words(p["kept"]), dst_name))
    except (KiwiError, OSError) as e:
        if was is not None:
            partmove.put_back(fleet, part, dst, was)
        for c in services:
            try:
                remote.run(s_tgt, service_script(c, "start"))
            except KiwiError as e2:
                util.warn("%s: %s was not started again: %s" % (src_name, c, e2))
        raise KiwiError("%s. %s runs there again; nothing was changed" % (str(e).rstrip("."), part))
    def again(argv):            # a command of this kiwi-server, its exit status (a refused fleet ends with SystemExit)
        try:
            return main(argv) or 0
        except SystemExit as e:
            return e.code if isinstance(e.code, int) else 1

    # its warm standby keeps no copy of it any more, before it starts elsewhere: told later, it let the machine that came back start it a
    # second time. One that cannot be told is remembered, until its apply
    if ready:
        said = b""
        if r_tgt is not None:
            with contextlib.suppress(KiwiError):
                said = remote.run(r_tgt, partstandby.leave_script(part, src.hostname))
        if b"kiwi-gone" not in said:
            change_state(fleet, lambda state: state.setdefault(partstandby.STALE, {}).setdefault(ready, {}).__setitem__(part, src.hostname))

    # 3. the fleet file
    before = util.read_text(fleet.path)
    # 4. the new machine, and the data. If either fails, everything goes back to how it was: the
    # part must never be left running empty in its new place (20 Nov 2026: it was, and a move
    # back then carried the empty copy home). The fleet file that cannot be written (a full disk) as well
    why = None
    try:
        partmove.write_fleet(fleet, p["data"])
        change_state(fleet, lambda state: partstandby.know(state, part))
        util.say("the fleet file: %s is among %s's apps now%s" % (part, dst_name, ", as %s" % p["name"] if p["name"] else ""))
        if again(["apply", fleet.path, dst_name]):
            why = "%s could not be applied" % dst_name
        elif dst_name == os.environ.get("KIWI_CONTROL_HOST") and not wait_self_apply(d_tgt):
            # (the control node's own machine applies itself detached: the part is not there before that ends;
            # the lab, 9 Dec 2026: the restore came first and found no paste)
            why = "%s did not finish applying itself within 15 minutes" % dst_name
        elif p["carry"]:
            fleet2, roles2, ms2 = load(args)
            util.say("%s: %s's data from %s's backups" % (dst_name, part, src_name))
            sys.stdout.write(restore_from(fleet2, roles2, ms2, fleet2.hosts[dst_name], fleet2.hosts[src_name], [part],
                                          tgt=d_tgt, out_dir=out_dir, after=since))
    except (KiwiError, OSError) as e:
        why = "%s's data did not come over: %s" % (part, e)
    if why:
        util.warn("%s. Putting everything back as it was" % why)
        util.write_text(fleet.path, before, 0o600)
        back = again(["apply", fleet.path, dst_name])       # the part leaves the new machine again
        partmove.put_back(fleet, part, dst, was)
        if ready and ready != dst_name:
            change_state(fleet, lambda state: partstandby.told(state, ready))
            if again(["apply", fleet.path, ready]):         # (it keeps the app ready again)
                util.warn("%s keeps no replica of %s until its next apply" % (ready, part))
        for c in services:
            try:
                remote.run(s_tgt, service_script(c, "start"))
            except KiwiError as e:
                util.warn("%s: %s was not started again: %s" % (src_name, c, e))
        runs = ("Nothing runs it now (%s is lost);" % src_name if gone else
                "%s runs on %s again, with its data as it was;" % (part, src_name))
        raise util.Worded("%s. %s the fleet file is as before%s"
                          % (why, runs, "" if not back else
                             ". %s still has the app's leftovers: kiwi-server apply %s %s" % (dst_name, typed_path(fleet.path), dst_name)),
                          "%s. %s the network is as before%s" % (util.in_words(why), runs, "" if not back else
                                                                 ". %s still has the app's leftovers: its Apply takes them off"
                                                                 % dst_name))
    partmove.leave_secrets(fleet, part, src, p["pins"])
    if p["carry"]:              # its backups on src are its history from now on: they age with the new ones (cmd_prune)
        change_state(fleet, lambda state: partmove.note_move(state, part, src_name, dst_name, time.time()))
    # it runs on dst now: what it left on src, for the control node's record (it reads this line from the job's log)
    recorded = old is not None and bool(old["paths"] or old["volumes"] or old["outside"])
    if recorded:
        print(json.dumps({"moved": part, "from": src_name, "to": dst_name, "paths": old["paths"], "volumes": old["volumes"],
                          "containers": services, "outside": old["outside"]}), flush=True)
    # 5. the old machine, and everyone the change reaches (a machine that is gone: not it)
    if gone:
        fleet2, roles2, ms2 = load(args)
        now = [n for n in changed_since_apply(fleet2, roles2, Renderer(fleet2, roles2, out_dir, None, ms2)) if n != src_name]
        failed = again(["apply", fleet.path] + now) if now else 0
    else:
        failed = again(["apply", fleet.path, src_name])
        failed = again(["apply", fleet.path, "--changed"]) or failed
    certificate_again(fleet, p, d_tgt)
    # 6. from now on it is in the new machine's own store
    if p["carry"]:
        try:
            remote.run(d_tgt, "systemctl start --no-block kn-backup.service 2>/dev/null || systemctl start --no-block km-backup.service")
            util.say("%s: a backup started: %s is backed up from this machine from now on" % (dst_name, part))
        except KiwiError as e:
            util.warn("%s: its backup was not started (the nightly one does it): %s" % (dst_name, e))
    if failed:
        raise util.Worded("%s runs on %s, but an apply after it failed: kiwi-server apply %s --changed" % (part, dst_name, typed_path(fleet.path)),
                          "%s runs on %s, but an apply after it failed: Apply on Overview brings the rest" % (part, dst_name))
    if gone:
        util.say("%s runs on %s now%s, with the data of %s's newest backup. Should %s be reachable again, apply it "
                 "(kiwi-server apply %s %s): until then it runs its old one" % (
                     part, dst_name, ", as %s" % p["name"] if p["name"] else "", src_name, src_name,
                     typed_path(fleet.path), src_name))
        return
    if recorded:
        util.say("%s runs on %s now%s. %s" % (part, dst_name, ", as %s" % p["name"] if p["name"] else "",
                                              partmove.old_note(part, src_name, old_days)))
        return
    util.say("%s runs on %s now%s. Its data is still on %s's disk, unused: delete it there when all is well"
             % (part, dst_name, ", as %s" % p["name"] if p["name"] else "", src_name))


def cmd_parts(args):
    """The table per part (policy.py): for every part of every machine, what happens to it when its
    machine stops, in one sentence; --porcelain: the rows."""
    from . import policy as policymod
    fleet, roles, ms = load(args)
    want = set(args.hosts or [])
    for h in want - set(fleet.hosts):
        raise KiwiError("no machine %s in %s" % (h, typed_path(fleet.path)))
    for h in fleet.hosts.values():
        settings_errors(roles, ms, h)        # its parts, resolved as the role gives them
    rows = [dict(r, sentence=policymod.sentence(r)) for r in policymod.rows(fleet, roles) if not want or r["machine"] in want]
    from . import runbook as runbookmod
    book = {n: runbookmod.for_machine(fleet.hosts[n]) for n in sorted(want)}
    if args.porcelain:
        print(json.dumps({"parts": rows, "runbook": {n: {c: runbookmod.sentence(c, l) for c, l in got.items()}
                                                     for n, got in book.items()}}, indent=2))
        return
    by = {}
    for r in rows:
        by.setdefault(r["machine"], []).append(r)
    for machine, mine in by.items():
        print(policymod.summary(machine, mine))
        if want:                                    # a machine named: each of its parts, and its runbook
            for r in mine:
                print("   %s" % r["sentence"])
            for case, line in (book.get(machine) or {}).items():
                print("   %s" % runbookmod.sentence(case, line))
    if not rows:
        util.say("no machine has an app yet")
    elif not want:
        util.say("each app: kiwi-server parts %s <machine>; change one: defaults.parts in the fleet file" % typed_path(fleet.path))


def cmd_standby(args):
    """The parts another machine keeps ready (keep_ready, partstandby.py), and how old each copy is.
    """
    from . import lifecycle as lifecyclemod
    fleet, roles, ms = load(args)
    rows = []
    for a, part, m in partstandby.links(fleet):
        age = None
        try:
            age = partstandby.ages(remote.run(remote.reach(fleet.hosts[m], None), partstandby.AGE).decode(errors="replace")).get(part)
        except KiwiError:
            pass
        rows.append({"part": part, "on": a, "ready_on": m, "age": age})
    if args.porcelain:
        print(json.dumps({"standby": rows}, indent=1))
        return
    if not rows:
        print("No app has a warm standby. In the fleet file, on the machine that runs it:  keep_ready: { vault: medlar }")
        return
    for r in rows:
        how = "no replica yet (or %s is unreachable)" % r["ready_on"] if r["age"] is None else "its replica is %s old" % lifecyclemod._ago(r["age"]) \
            if r["age"] >= 90 else "its replica is current"
        print("%-14s on %-10s warm standby on %-10s %s" % (r["part"], r["on"], r["ready_on"], how))
    print("\nWhile its machine runs, an app moves with nothing lost: kiwi-server switchover %s APP --yes. When its machine does "
          "not answer: kiwi-server switchover %s APP --gone. Nothing switches over automatically."
          % (typed_path(fleet.path), typed_path(fleet.path)))


MOVING_FILE = "%s-pihole/moving/kiwi.hosts"          # in a machine's stack folder (kiwi-modules' dns part)
# The machine's Pi-hole re-reads its hosts files at once: a name that moved must not wait in a cache
RELOAD_NAMES = (". /etc/kiwi-server/stack.env 2>/dev/null; d=%(dir)s; [ -d \"$d\" ] || exit 0; "
                "cat > \"$d/.kiwi.hosts.new\" && mv \"$d/.kiwi.hosts.new\" \"$d/kiwi.hosts\" && "
                "${STACK_RUNTIME:-podman} exec %(pihole)s pihole reloaddns >/dev/null 2>&1; echo kiwi-told")
# and one that answers from the zone (zone.view): the zone made now in its place, its view written at once
RELOAD_ZONE = ("( %(put)s ) && /usr/local/bin/kiwi-stack names >/dev/null && { . /etc/kiwi-server/stack.env; "
               "${STACK_RUNTIME:-podman} exec %(pihole)s pihole reloaddns >/dev/null 2>&1; echo kiwi-told; }")


def point_moving_name(args, name, skip=()):
    """Right after a switch wrote the fleet file: every machine that answers for names gets its file
    of the names that can move as it has it now (the name at its new machine), and reloads it. In
    seconds, where an apply of each of them takes minutes; their applies follow. A machine that does
    not answer, or has no such file yet (not applied since its first standby), gets it by its apply.
    One whose Pi-hole answers from the zone gets the zone made now (zone.fresh). Returns the machines told."""
    from . import zone as zonemod
    fleet, roles, ms = load(args)
    r = Renderer(fleet, roles, out_dir_for(args, fleet), None, ms)
    r.also_moving = {name}
    told, servers, names = [], [], None
    for h in fleet.hosts.values():
        if h.standby_of or h.role not in roles or h.name in skip:      # (one that does not answer: its apply waits)
            continue
        try:
            role = r.prepare(h)
            if not role.stack or "dns" not in (h.modules or []):
                continue
            _script, b = r.script(h)
            if getattr(b, "names_view", ""):
                servers.append((h, b.prefix))
                continue
            rel = MOVING_FILE % b.prefix
            if rel not in b.files:
                continue
            data = b.files[rel][0]
            folder = os.path.dirname(rolesmod.stack_spec(h, role).docker_dir.rstrip("/") + "/" + rel)
            said = remote.run(remote.reach(h, None), RELOAD_NAMES % {"dir": shlex.quote(folder), "pihole": "%s-pihole" % b.prefix},
                              data.encode() if isinstance(data, str) else data).decode(errors="replace")
            if "kiwi-told" in said:
                told.append(h.name)
        except (KiwiError, OSError) as e:
            util.warn("%s: %s points at its new machine there with its apply (%s)" % (h.name, name, str(e).splitlines()[-1][:100]))
    for h, prefix in servers:
        try:
            names = names if names is not None else zonemod.fresh(fleet, roles, ms)
            said = remote.run(remote.reach(h, None), RELOAD_ZONE % {"put": zonemod.PUT, "pihole": "%s-pihole" % prefix},
                              names).decode(errors="replace")
            if "kiwi-told" in said:
                told.append(h.name)
        except (KiwiError, OSError) as e:       # (its agent fetches the zone at its next report)
            util.warn("%s: %s points at its new machine there with the network's names (%s)" % (h.name, name, str(e).splitlines()[-1][:100]))
    return told


SWITCHING = "/run/kiwi-server/switching"


def hold_agents(held, *machines):
    """An app changes machines: from here on the agents of both (`machines`: (name, its ssh target)) run no pieces of their
    own, and one that applies right now ends first. Older pieces stopped Nextcloud right after a switchover started it
    (kiwi2, 18 Dec 2026); on the machine it leaves they would start it again, and it would run twice. `held` takes the
    targets for let_agents_go; a mark left behind counts for half an hour (machineagent: apply_lock)."""
    for name, tgt in machines:
        held.append(tgt)
        try:
            remote.run(tgt, "mkdir -p %s && touch %s && { ! command -v flock >/dev/null 2>&1 || flock -w 300 /run/kiwi-apply.lock true; }"
                       % (os.path.dirname(SWITCHING), SWITCHING))
        except KiwiError as e:
            raise KiwiError("%s is busy with an apply, or could not be asked to wait (%s): nothing was changed" % (name, str(e).splitlines()[-1][:80]))


def let_agents_go(held):
    for tgt in held:
        try:
            remote.run(tgt, "rm -f %s" % SWITCHING)
        except KiwiError:
            pass                        # (its mark ends by itself)


def stop_app(name, tgt, part, services):
    """Every container of an app stopped, or none: one that does not stop, and those stopped before it run again and
    nothing was changed (an app that still writes while its data is copied loses what it writes)."""
    done = []
    for c in services:
        done.append(c)
        try:
            remote.run(tgt, service_script(c, "stop"))
        except KiwiError as e:
            start_app(name, tgt, done)
            raise KiwiError("%s: %s did not stop (%s): %s runs there again, nothing was changed" % (name, c, str(e).splitlines()[-1][:80], part))


def start_app(name, tgt, services):
    for c in services:
        try:
            remote.run(tgt, service_script(c, "start"))
        except KiwiError as e:
            util.warn("%s: %s did not start again (%s)" % (name, c, str(e).splitlines()[-1][:80]))


# The last copy of a switchover, on the warm standby: this release's own script, on its input, so that an older one that lies
# there is not asked (it took any copy that had ended since the stop for the last one: also one that had begun before it, when
# the last one itself then failed or never ran; a review, 20 Dec 2026)
LAST_FETCH = ("t=$(mktemp /run/kiwi-last.XXXXXX) || exit 1\ncat > \"$t\"\nbash \"$t\" --last %(part)s </dev/null\nrc=$?\n"
              "rm -f \"$t\"\nexit $rc\n")


@contextlib.contextmanager
def one_change_of(args, part):
    """An app changes machines once at a time: a second switchover, start on the standby or move of it, given while the first one
    runs, is refused before it asks anything. Its way back undid what the first one had done, and both machines ran the app
    (the drill, 25 Dec 2026). Another app's is not held up."""
    import fcntl
    network = os.path.dirname(os.path.realpath(args.fleet))
    folder = os.path.join(network, "output", ".changes", re.sub(r"[^A-Za-z0-9_-]", "_", part))
    if not os.path.isdir(network):
        yield                           # (no such network: load says it)
        return
    os.makedirs(folder, mode=0o700, exist_ok=True)
    fd = os.open(os.path.join(folder, ".kiwi-lock"), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise KiwiError("another switchover or move of %s is under way here: nothing was done" % part)
        yield
    finally:
        os.close(fd)


def cmd_switch(args):
    held = []
    with one_change_of(args, args.part) if getattr(args, "yes", False) else contextlib.nullcontext():
        try:
            return _switch(args, held)
        finally:
            let_agents_go(held)


def last_heard(name, state, reports=""):
    """When a machine was last heard, as far as is known here: its machine agent's last report, else the last look that saw
    it answer, else when it was noted as gone or switched off. None: not known."""
    times = [float((state.get(k) or {}).get(name) or 0) for k in ("seen_ok", "gone", "off")]
    with contextlib.suppress(OSError):
        times.append(os.stat(os.path.join(reports, name + ".txt")).st_mtime if reports else 0)
    return max(times) or None


def gone_checks(fleet, state, src, dst, part, d_tgt, reports=None, now=None):
    """Before an app starts on its warm standby although its machine does not answer (`switchover --gone`): {stops, copied,
    heard, backup}. `stops`: what is in the way, each with the way out. Nothing here starts or changes anything.
    An automatic takeover (backlog 66) asks the same questions: a third machine's word would only be one more stop."""
    from . import watchdog
    now = time.time() if now is None else now
    reports = os.environ.get("KIWI_AGENT_REPORTS") or "" if reports is None else reports
    app, stops = util.from_an_app(), []
    out = {"stops": stops, "copied": None, "heard": last_heard(src.name, state, reports), "backup": (state.get("backup_last") or {}).get(src.name)}
    ordinary = ("Switch over moves %s with nothing lost" % part if app else
                "kiwi-server switchover %s %s moves %s with nothing lost" % (typed_path(fleet.path), part, part))
    # 1. is it really away? Its SSH, its machine agent, its own word that it restarts
    try:
        remote.run(remote.reach(src, None), "true")
        stops.append("%s answers: %s" % (src.name, ordinary))
        return out
    except KiwiError:
        pass
    quiet = heard_ago(src.name, reports, now)
    if quiet is not None and quiet < partstandby.QUIET:
        stops.append("%s's machine agent reported %s ago: it is not gone. When it stays silent, try again in %s"
                     % (src.name, util.count(int(quiet), "second"), util.count(max(1, int((partstandby.QUIET - quiet) / 60 + 1)), "minute")))
        return out
    with contextlib.suppress(OSError, ValueError, KeyError, TypeError):
        word = json.loads(util.read_text(os.path.join(reports, src.name + ".last"))) if reports else {}
        if word.get("reason") == "reboot" and now - word["at"] < watchdog.PLANNED_WAIT:
            stops.append("%s said %s ago that it restarts: it is back within %s, normally" % (
                src.name, util.count(max(1, int((now - word["at"]) / 60)), "minute"), util.count(watchdog.PLANNED_WAIT // 60, "minute")))
            return out
    # 2. does it ask before it starts the app again?
    if part not in ((state.get(partstandby.GATED) or {}).get(src.name) or []):
        stops.append("%s would start %s again when it comes back, and it would run twice: %s" % (src.name, part, (
            "its containers run under Docker, which starts them at every boot before anybody is asked"
            if str((src.role_settings_raw or {}).get("runtime") or "") == "docker" else
            "it was not applied since %s got its warm standby, or that apply could not change its services" % part) + way_from_backup(fleet, src, dst, part, out["backup"], now)))
    # 3. what the standby has, and whether it still reaches the machine
    port = int((src.cfg.get("admin") or {}).get("ssh_port") or (fleet.defaults.get("admin") or {}).get("ssh_port") or 22)
    addrs = where_it_was(src, reports)
    try:
        got = partstandby.looked(remote.run(d_tgt, partstandby.look_script(part, addrs, port)).decode(errors="replace"))
    except KiwiError as e:
        stops.append("%s is unreachable: %s" % (dst.name, str(e).splitlines()[-1][:120]))
        return out
    if got["sees"]:
        stops.append("%s still reaches %s: it runs, and %s may run on it. Only its way to here is cut, or it hangs: restart it or "
                     "switch it off first" % (dst.name, src.name, part))
    # and whoever else could still see it: its app may run on for everybody at home while only its VPN is broken
    if not got["sees"]:
        more, out["alone"] = who_sees(fleet, src, dst, part, addrs, port)
        stops += more
    there = lambda t: now - (got["now"] - t) if t and got["now"] else None        # noqa: E731 -- (its clock's time as this one's)
    out["copied"] = there(got["ok"])
    out["files"], out["newer"] = there(got["files"]), got["newer"]
    out["heard"] = max([t for t in (out["heard"], there(got["seen"])) if t], default=None)
    if out["heard"] and now - out["heard"] < partstandby.QUIET and not stops:
        stops.append("%s answered %s ago: it may be back in a moment. When it stays silent, try again in %s" % (
            src.name, util.count(max(1, int(now - out["heard"])), "second"), util.count(max(1, int((partstandby.QUIET - (now - out["heard"])) / 60 + 1)), "minute")))
    if out["copied"] and out["copied"] > now + 60:         # (its clock says it is from the future: nobody knows how much is lost)
        stops.append("%s's clock was set back since its last copy of %s: how old its replica is cannot be said%s" % (
            dst.name, part, way_from_backup(fleet, src, dst, part, out["backup"], now)))
    elif out["copied"] is None:
        stops.append("%s has no whole replica of %s's data yet%s" % (dst.name, part, way_from_backup(fleet, src, dst, part, out["backup"], now)))
    elif got["half"]:
        stops.append("%s's replica of %s is broken: %s fell silent while its database was copied%s" % (
            dst.name, part, src.name, way_from_backup(fleet, src, dst, part, out["backup"], now)))
    elif out["backup"] and out["backup"] > out["copied"]:
        # the limit: the machine's own newest backup. From there on the backup loses less than the copy
        stops.append("%s's replica of %s is from %s, older than the newest backup%s" % (
            dst.name, part, partstandby.clock_words(out["copied"], now), way_from_backup(fleet, src, dst, part, out["backup"], now)))
    return out


def where_it_was(host, reports=""):
    """Every address a machine may answer at: its LAN address as written or as its last report says, on the VPN, its name."""
    from . import near
    lan = ""
    with contextlib.suppress(OSError):
        lan = near.said(util.read_text(os.path.join(reports, host.name + ".txt")))["lan"] if reports else ""
    fixed = str((host.cfg.get("network") or {}).get("address") or "").split("/")[0]
    found = [fixed if fixed != "dhcp" else "", lan] + remote.addresses(host)[1:] + [host.hostname]
    return [a for i, a in enumerate(found) if a and a not in found[:i]]


def who_sees(fleet, src, dst, part, addresses, port):
    """Whether anybody but its standby still sees a machine that does not answer here: (what is in the way, whether nothing else at
    its site answers either). Asked at once: every master in use, whether the machine shook hands with its VPN server in the
    last three minutes, and every other machine at its site that answers, whether it reaches it there."""
    from . import masters as mastersmod
    masters = [m for m in fleet.masters() if m.name != src.name]
    near = [h for h in fleet.hosts.values() if h.name not in [src.name, dst.name] + [m.name for m in masters]
            and not getattr(h, "standby_of", None) and site_of(h) == site_of(src)]

    def ask(h):
        """What it said, "" when it does not see it, None when it does not answer."""
        try:
            tgt = remote.answering(h)
            if not tgt:
                return None
            if h in masters:
                key = next((c.get("publicKey") for c in mastersmod._peers(fleet, h.name) or [] if c.get("name") == src.hostname), None)
                said = carefulmod.shook(h, tgt, run=remote.run)
                ago = said[1].get(key) if said and key else None
                return "" if ago is None or ago >= partstandby.QUIET else "%s heard %s on the VPN %s ago" % (h.name, src.name, util.count(ago, "second"))
            sees = "kiwi-sees" in remote.run(tgt, partstandby.sees_script(addresses, port)).decode(errors="replace").split()
            return "%s still reaches %s" % (h.name, src.name) if sees else ""
        except (KiwiError, OSError):
            return None
    asked = masters + near
    if not asked:
        return [], False
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(16, len(asked))) as pool:
        said = dict(zip([h.name for h in asked], pool.map(ask, asked)))
    stops = ["%s: it runs, and %s may run on it for the people there. Repair its connection, or switch it off first" % (x, part)
             for x in said.values() if x]
    return stops[:3], bool(near) and all(said[h.name] is None for h in near) and site_of(dst) != site_of(src)


def heard_ago(name, reports, now=None):
    """Seconds since the machine agent's last report; None when none is known here."""
    try:
        return (time.time() if now is None else now) - os.stat(os.path.join(reports, name + ".txt")).st_mtime if reports else None
    except OSError:
        return None


def way_from_backup(fleet, src, dst, part, at, now):
    """The other way to have the app on the standby, with what it loses: from the lost machine's newest backup."""
    if not at:
        return ". No backup of %s is known here either" % src.name
    return (". Its newest backup is from %s: " % partstandby.clock_words(at, now)) + (
        "Move app on %s's Backups, with Use last backup" % src.name if util.from_an_app() else
        "kiwi-server move %s %s %s %s --gone" % (typed_path(fleet.path), part, src.name, dst.name))


def _switch(args, held):
    """A part to the machine that keeps it ready (partstandby.py). While the machine it runs on answers: the part stops
    there, the copy is fetched once more, and it starts on the other one with nothing lost. --gone: that machine does not
    answer, and a person starts the part on its standby with the copy it has (backlog 291); what was written after the
    copy is lost. Without --yes: the plan. One that was cut off in its middle: a start goes on, given again. An ordinary one
    begins again from its stop, which needs the machine it leaves: one that does not answer is not one that has stopped. While
    it is away a person can start the part on the standby all the same (--gone), with the questions of any such start."""
    from . import lifecycle as lifecyclemod, partmove
    fleet, roles, ms = load(args)
    part, gone = args.part, bool(getattr(args, "gone", False))
    state = fleet_state(fleet)
    cut = [(a, rec) for a, p, rec in partstandby.takes(state)
           if p == part and not rec.get("done") and rec.get("to") in fleet.hosts and (not args.host or a == args.host)]
    found = [(cut[0][0], cut[0][1]["to"])] if cut else [
        (a, m) for a, p, m in partstandby.links(fleet) if p == part and (not args.host or a == args.host)]
    if len(found) != 1:
        now = [a for a, p, _m in partstandby.links(fleet) if p == part]
        if not found and now:           # (the same command again: it was done)
            raise KiwiError("%s does not run on %s: it runs on %s" % (part, args.host, " and ".join(now)))
        raise KiwiError("%s has no warm standby" % part) if not found else util.Worded(
            "%s has a warm standby for several machines: name the one it runs on (kiwi-server switchover <network> %s <machine>)" % (part, part),
            "%s has a warm standby for several machines: switch it over from the machine it runs on" % part)
    src_name, dst_name = found[0]
    src, dst = fleet.hosts[src_name], fleet.hosts[dst_name]
    going = cut[0][1] if cut else None          # (what an earlier run remembered: a person decided it, this one goes on)
    again = going if going and not going.get("gone") else None          # (an ordinary one that was cut off)
    if again:
        going = None
    listed = bool(cut) and part in partmove._listed(dst)        # (the fleet file has it there already)
    gone = gone or bool(going)
    out_dir = out_dir_for(args, fleet)
    d_tgt, s_tgt = remote.reach(dst, None), None
    if gone and not going:
        # the standby has it already, and this copy of the network does not know it (an older one, or a backup of it): it learns it
        with contextlib.suppress(KiwiError):
            for w in (x.split() for x in remote.run(d_tgt, partstandby.RECORDS % {"dir": partstandby.DIR}).decode(errors="replace").splitlines()):
                if w[:4] == ["kiwi-record", "taken", part, src.hostname] and not again and w[5:] != [(state.get(partstandby.LEFT) or {}).get(dst_name)]:
                    going = {"gone": True, "at": int(w[4]), "learned": True}
    if listed:                                          # the rest is applies
        p = {"part": part, "from": src_name, "to": dst_name, "name": namesmod.name_of(fleet, dst, part, ms, namesmod.plan(fleet, ms)) or "",
             "carry": bool(getattr(ms.modules.get(part), "backup", None)), "pins": [], "kept": [], "stops": [], "notes": [], "data": None}
    else:
        p = partmove.plan(fleet, roles, ms, part, src_name, dst_name, applied=state.get("applied") or {},
                          render=lambda f, h: Renderer(f, roles, out_dir, None, ms).script(h), standby=True)
    age, seen, pair = None, {}, "backup" in partmove._listed(dst)
    if gone:
        if not going:
            if not p["carry"]:
                p["stops"].append("%s keeps no data: move it instead" % part)
            elif not p["stops"] and src_name in control_hosts(fleet) and to_control_node(fleet.dir) and sparemod.machine(fleet):
                p["stops"].append("%s is the control node too: first Take over on the spare control node, %s, then start %s from there"
                                  % (src_name, sparemod.machine(fleet).name, part))
            if not p["stops"]:
                seen = gone_checks(fleet, state, src, dst, part, d_tgt)
                p["stops"] += seen["stops"]
    else:
        try:
            age = partstandby.ages(remote.run(d_tgt, partstandby.AGE).decode(errors="replace")).get(part)
        except KiwiError as e:
            p["stops"].append("%s is unreachable: %s" % (dst_name, e))
        try:
            s_tgt = remote.reach(src, None)
            remote.run(s_tgt, "true")
        except KiwiError as e:
            p["stops"].append("%s is unreachable (%s): a switchover needs it, to stop %s there and give the last of its data. %s"
                              % (src_name, str(e).splitlines()[-1][:80], part,
                                 "Start on %s starts it with the replica there" % dst_name if util.from_an_app() else
                                 "With --gone it starts on %s with the replica there" % dst_name))
        if p["carry"] and age is None and not again and not p["stops"]:
            p["stops"].append("%s has no replica of %s's data yet" % (dst_name, part))
    if gone:
        print("Start %s on its warm standby %s; %s does not answer%s" % (part, dst_name, src_name, ": it stays %s" % p["name"] if p["name"] else ""))
    else:
        print("Switch over %s from %s to its warm standby %s%s" % (part, src_name, dst_name, ": it stays %s" % p["name"] if p["name"] else ""))
    if p["stops"]:
        print("\n%s blocked:" % ("Start" if gone else "Switchover"))
        for x in p["stops"]:
            print("  - %s" % x)
        raise SystemExit(1)
    if going:
        print("  %s has it since %s: this copy of the network learns it" % (dst_name, partstandby.clock_words(going["at"])) if going.get("learned") else
              "  it was begun %s and cut off: it goes on" % partstandby.clock_words(going.get("at") or time.time()))
    elif gone:
        for x in gone_words(part, src_name, dst_name, seen, pair):
            print("  - %s" % x)
    elif again:
        print("  it was begun %s and cut off: %s is stopped on %s again and its data fetched once more" % (
            partstandby.clock_words(again.get("at") or time.time()), part, src_name))
    else:
        print("  %s's replica of its data is %s" % (dst_name, "current" if (age or 0) < 90 else lifecyclemod._ago(age) + " old"))
    for x in p.get("notes") or []:
        print("  - %s" % x)
    if not args.yes:
        print("\nNothing was changed. With --yes it is done: kiwi-server switchover %s %s%s --yes"
              % (typed_path(fleet.path), part, " --gone" if gone else ""))
        return
    if src_name not in control_hosts(fleet) and forward_to_control(fleet, "switch-gone" if gone else "switch", [src_name], part):
        return                          # (the control node's own machine away: switched from here)
    began = time.time()                 # the part is away from here on, until the standby is applied
    run = os.urandom(6).hex()           # (this run's own: what it undoes is what it did)
    # the machine it leaves: which containers of the part are there
    services, folders, why_not = [], [], ""
    try:
        _script, bundle = Renderer(fleet, roles, out_dir, None, ms).script(src)
        services = partstandby.units_of(bundle, part)
        f = partstandby.folders(bundle, part) or {}
        folders = (f.get("frozen") or []) + (f.get("bulk") or []) + ["volume %s" % v for v in f.get("volumes") or []]
    except KiwiError as e:
        why_not = str(e).splitlines()[-1][:120]
    services = services or (cut[0][1].get("units") if cut else None) or []
    if not going and not services:
        raise KiwiError("which containers of %s run on %s could not be worked out (%s): nothing was %s"
                        % (part, src_name, why_not or "none found", "started" if gone else "switched over"))

    def remember(gone_now):
        """Before the part starts anywhere else, on the disk: from here on the control node never tells the machine it left
        that it may run it, also when it restarts and has lost what the fleet file says from now on."""
        had = going or again or {}
        change_state(fleet, lambda now: partstandby.begin(
            now, src_name, part, fresh=gone_now and not cut, run=run, sealed=None if gone_now else False, to=dst_name,
            at=int(had.get("at") or began), gone=gone_now, units=services or None, folders=folders or None,
            copied=int(seen["copied"]) if seen.get("copied") else None, tried=int(began), tries=int(had.get("tries") or 0) + 1))

    def seal(gone_now):
        """The standby takes it, or KiwiError with its why ("" when it said none)."""
        after = int((fleet_state(fleet).get(partstandby.KNOWN) or {}).get(part) or 0)
        said = remote.run(d_tgt, partstandby.seal_script(part, src.hostname, services, run, gone_now, p["carry"], after)).decode(errors="replace").splitlines()
        at = partstandby.taken_at(said)
        if at is None:
            raise partstandby.NotTaken(next((x[8:] for x in said if x.startswith("kiwi-no ")), ""))

        def note(now):          # from here on the control node says no to the machine it left; before, only the standby knew
            partstandby.mark(now, src_name, part, "sealed")
            partstandby.mark(now, src_name, part, "when", at)
            partstandby.know(now, part, at)
        change_state(fleet, note)
        return at

    fetches = again and p["carry"] and b"kiwi-fetches" in remote.run(
        d_tgt, partstandby.FETCHES % {"dir": partstandby.DIR, "host": shlex.quote(src.hostname)})

    def over_there():
        """The standby was applied already and has no key for another fetch, and the machine it leaves has noted that the app went (GATE
        close), which a person's start there takes back: the standby holds it all, and it goes on as it is (the drill, 25 Dec 2026:
        the last fetch failed on every try, and nothing ran the app). While it can fetch it does: that misses nothing."""
        if fetches:
            return False
        took, went = (partstandby.recorded(remote.run(tgt, partstandby.RECORDS % {"dir": partstandby.DIR}).decode(errors="replace"), what, part, other)
                      for tgt, what, other in ((d_tgt, "taken", src.hostname), (s_tgt, "went", dst_name)))
        return 0 < took <= went
    hold_agents(held, *(([] if gone else [(src_name, s_tgt)]) + [(dst_name, d_tgt)]))
    timer = "systemctl %%s %s.timer 2>/dev/null || true" % partstandby.UNIT
    taken_when = 0              # (when the standby took it, by its clock)
    if gone:
        remember(True)

        def undo(why, taken=True):      # (`taken`: the standby may have taken it, in this run or the one before)
            if cut and (taken or listed or partstandby.there(cut[0][1])):
                raise KiwiError("%s: %s. Nothing runs %s until this start is done: try it again" % (part, why, part))
            left = True
            with contextlib.suppress(KiwiError):        # (it may have taken it and not been able to say so)
                left = b"kiwi-left" in remote.run(d_tgt, partstandby.unseal_script(part, run))
            also = ". Apply %s when it answers again: until then it may hold %s, and %s does not start it" % (dst_name, part, src_name) if left else ""

            def nothing(now):
                partstandby.forget(now, src_name, part, run)
                if left:                # (a control node applies it by itself then: Control._standby_ended)
                    now.setdefault(partstandby.LEFT, {})[dst_name] = run
            change_state(fleet, nothing)
            raise KiwiError("%s: nothing was started on %s%s" % (why, dst_name, also))
        # a report that was taken just before that note was answered without it: the machine may have been told to run it
        quiet = heard_ago(src_name, os.environ.get("KIWI_AGENT_REPORTS") or "")
        if not going and quiet is not None and quiet < partstandby.QUIET:
            undo("%s answers again" % src_name)
        undone = (state.get(partstandby.LEFT) or {}).get(dst_name)
        if undone and not going:    # (an earlier start that was undone, and it could not be told: that one ends first)
            with contextlib.suppress(KiwiError):
                remote.run(d_tgt, partstandby.unseal_script(part, undone))
        try:
            taken_when = seal(True)
        except partstandby.NotTaken as no:
            undo(str(no) or "%s could not take it over" % dst_name, taken=not str(no))
        except KiwiError as e:
            undo("%s could not take it over (%s)" % (dst_name, str(e).splitlines()[-1][:80]))
    elif again and (runs_on(d_tgt, services) or over_there()):
        # it was cut off after its start there, or right before it: that stays, and the machine it left is stopped again
        remember(False)
        taken_when = seal(False)
    else:
        if again and p["carry"] and not fetches:
            why = "%s was started on %s again after it had gone to %s, which was applied since and cannot fetch what was written on %s meanwhile: " \
                "nothing was changed" % (part, src_name, dst_name, src_name)
            raise util.Worded("%s. To go on without that: sudo kiwi-standby close %s on %s, then switch over again" % (why, part, src_name),
                              "%s. The command line says how it goes on without that" % why)
        if again:               # (counted before anything can fail: the control node tries it three times, not for ever)
            change_state(fleet, lambda now: partstandby.begin(now, src_name, part, tried=int(began), tries=int(again.get("tries") or 0) + 1))
        if again and b"kiwi-left" in remote.run(d_tgt, partstandby.unseal_script(part, again.get("run") or run)):
            raise KiwiError("%s: %s was switched over from elsewhere too, or another copy still runs: nothing was done" % (dst_name, part))

        def as_it_was():
            """Nothing runs there yet, and the fleet file says here: the part goes on where it was, and nothing is to be remembered.
            (After one that was cut off when the fleet file was written already: nothing runs it, until this is given again)"""
            with contextlib.suppress(KiwiError, OSError):
                if b"kiwi-left" in remote.run(d_tgt, partstandby.unseal_script(part, run)) or listed:
                    return "nothing runs %s until this switchover is done: try it again" % part
                start_app(src_name, s_tgt, services)
                change_state(fleet, lambda now: partstandby.forget(now, src_name, part))
                return "%s runs on %s again, nothing was switched over" % (part, src_name)
            return "%s could not be asked: nothing runs %s until this switchover is done: try it again" % (dst_name, part)
        try:
            # the minute's copy does not get in the way of the last one: one under way ends first, while the part still runs (a
            # big one takes minutes, and the part was away for them)
            remote.run(d_tgt, (timer % "stop") + "\nflock -w 900 /run/kiwi-standby.lock true || { echo 'another copy still runs' >&2; exit 1; }")
            stop_app(src_name, s_tgt, part, services)
        except KiwiError:
            remote.run(d_tgt, timer % "start")
            raise
        util.say("%s: %s stopped" % (src_name, part))
        try:
            if p["carry"]:
                remote.run(d_tgt, LAST_FETCH % {"part": shlex.quote(part)}, partstandby.PULL.encode())
            else:
                remote.run(d_tgt, partstandby.PULL_PATH)
            util.say("%s: fetched its data once more" % dst_name)
        except KiwiError as e:
            # another switchover of it, from another controller, ended in the meantime: it runs there now, and not here as well
            there = b""
            with contextlib.suppress(KiwiError):
                there = remote.run(d_tgt, partstandby.STILL_FETCHES % {"part": part, "dir": partstandby.DIR})
            if there.strip() == b"kiwi-not-ready":
                raise KiwiError("%s runs on %s already, switched over a moment ago: nothing more was done" % (part, dst_name))
            # without the last of its data the copy is older: the part goes on where it was
            raise KiwiError("%s: the last fetch of %s did not work (%s): %s" % (dst_name, part, str(e).splitlines()[-1][:80], as_it_was()))
        # From here on it is the standby's, the same as after a start without the machine it left, on that one's own disk: nothing
        # is fetched over it, and the day it is kept ready here again (the pair turned round), its first fetch finds data of its
        # own in the folder and keeps it (partstandby.PULL)
        try:
            remember(False)
            taken_when = seal(False)
        except (KiwiError, OSError) as e:
            raise KiwiError("%s could not take %s over (%s): %s" % (dst_name, part, str(e).splitlines()[-1][:80] if str(e) else "it did not say why", as_it_was()))
    ready, was = [], None
    if p["data"] is not None:
        try:
            n, was = partmove.pin_secrets(fleet, part, src, dst, p["pins"])
            if n:
                util.say("%s: %s kept for %s" % (part, util.count(n, "generated secret"), dst_name))
            if partmove.carry_kept(fleet, part, src, dst, p.get("kept") or []):
                util.say("%s: %s kept for %s too" % (part, partmove.kept_words(p["kept"]), dst_name))
            try:
                ready = (Renderer(fleet, roles, out_dir, None, ms).script(dst)[1].module_services or {}).get(part) or []
            except KiwiError:
                ready = []
            partmove.write_fleet(fleet, p["data"])
        except (KiwiError, OSError, subprocess.SubprocessError):
            # nothing runs there yet, and the fleet file still says here: the part goes on where it was. (It stayed down on both
            # when the connection broke at this point)
            if not going:
                with contextlib.suppress(KiwiError, OSError):
                    if was is not None:
                        partmove.put_back(fleet, part, dst, was)
                if gone:
                    with contextlib.suppress(KiwiError, OSError):
                        if b"kiwi-left" not in remote.run(d_tgt, partstandby.unseal_script(part, run)):
                            change_state(fleet, lambda now: partstandby.forget(now, src_name, part, run))
                else:
                    util.warn("%s: %s" % (dst_name, as_it_was()))
            raise
        partmove.leave_secrets(fleet, part, src, p["pins"])     # (no way back from here: also when its apply fails)
        util.say("the fleet file: %s is among %s's apps now%s" % (part, dst_name, ", as %s" % p["name"] if p["name"] else ""))
    if not gone:                # it knows it itself from now on, on its disk, and nothing of it runs there: else nothing starts here
        try:
            remote.run(s_tgt, partstandby.close_script(part, dst_name, taken_when))
        except KiwiError as e:
            raise KiwiError("%s: %s did not stop there (%s): it was not started on %s. Try the switchover again"
                            % (src_name, part, str(e).splitlines()[-1][:80], dst_name))
    _run_there(args, fleet, p, src_name, dst_name, d_tgt, ready, began, gone, out_dir)
    if os.environ.get(partmove.JOB_ENV) != "1":         # (the control node's job: when the fleet file is on its disk)
        change_state(fleet, lambda now: partstandby.mark(now, src_name, part, "done"))
    if gone:
        copied = seen.get("copied") or (going or {}).get("copied")
        util.say("%s runs on %s now%s%s. When %s answers again it does not start %s%s"
                 % (part, dst_name, ", as %s" % p["name"] if p["name"] else "",
                    ", with the replica from %s" % partstandby.clock_words(copied) if copied else "", src_name, part,
                    ": it becomes its warm standby" if pair else ""))
        util.say("What %s wrote after that is kept there for 14 days, beside the folders of %s: %s" % (
            src_name, part, ", ".join("%s.kept-<date>" % x for x in folders) or "<folder>.kept-<date>") if pair else
            "What %s wrote after that stays there, in the folders of %s" % (src_name, part))
    else:
        util.say("%s runs on %s now%s. %s no longer runs it" % (part, dst_name, ", as %s" % p["name"] if p["name"] else "", src_name))


def runs_on(tgt, services):
    """Whether any container of an app runs on a machine."""
    return bool(services) and b"kiwi-runs" in remote.run(
        tgt, "for u in %s; do case \"$(systemctl is-active \"$u.service\" 2>/dev/null) $(podman inspect -f '{{.State.Status}}' \"$u\" 2>/dev/null || "
             "docker inspect -f '{{.State.Status}}' \"$u\" 2>/dev/null)\" in active*|activating*|reloading*|*' running'|*' paused'|*' restarting') "
             "echo kiwi-runs; break ;; esac; done" % " ".join(shlex.quote(c) for c in services))


def gone_words(part, src, dst, seen, pair=True):
    """What a person should know before the app starts on its standby (`seen`: gone_checks). `pair`: the machine it leaves becomes
    its warm standby afterwards; a replica goes by the backup app of the machine that runs the app."""
    behind = max(0, seen["heard"] - seen["copied"]) if seen.get("heard") else None
    out = ["%s's replica is from %s%s" % (dst, partstandby.clock_words(seen["copied"]), "" if behind is None else
                                       ", %s before %s was last heard" % ("less than a minute" if behind < 60 else
                                                                         util.count(int(behind / 60), "minute"), src)),
           "lost: what was written on %s after that. It %s" % (src, "is kept there for 14 days once %s is back" % src if pair else "stays there, in the app's folders")]
    if seen.get("files"):
        out.append(partstandby.files_words(seen["files"], seen.get("newer")))
    if seen.get("alone"):
        out.append("nothing else at its site answers either, as when the connection there is down: %s may still run for the people there, "
                   "and what they write is not in this replica" % part)
    if seen.get("backup"):
        out.append("to compare: the newest backup of %s is from %s" % (src, partstandby.clock_words(seen["backup"])))
    return out + ["%s does not start %s again when it comes back%s" % (src, part, ": it becomes its warm standby" if pair else ""),
                  "%s may still run on %s: switched off or only cut off looks the same from here. What is written there from now on is "
                  "lost for %s on %s. Switch %s off first if you can" % (part, src, part, dst, src)]


def _run_there(args, fleet, p, src_name, dst_name, d_tgt, ready, began, gone, out_dir):
    """The part is among the standby's apps in the fleet file: it starts there, its name follows it, and every machine the
    change reaches is applied. The same after a switchover and after a start without the machine it ran on (`gone`)."""
    from . import partmove
    part = p["part"]

    def again(argv):
        try:
            return main(argv) or 0
        except SystemExit as e:
            return e.code if isinstance(e.code, int) else 1
    # kept ready there (its containers made, its images there): it starts now, and the apply below
    # makes it that machine's own
    runs = False
    verb = "start" if gone else "switchover"

    def point():
        told = point_moving_name(args, p["name"], skip=(src_name,) if gone else ()) if p["name"] else []
        if told:
            util.say("%s points at %s now on %s (%s after the %s began)" % (
                p["name"], dst_name, ", ".join(told), util.count(int(time.time() - began), "second"), verb))
    if ready:
        try:
            names = " ".join(shlex.quote(c) for c in ready)
            # (stopped here by an earlier switchover: no person's stop, or this machine's runbook would leave it down)
            said = remote.run(d_tgt, "(cd /run/kiwi-server/stopped 2>/dev/null && rm -f -- %s); kiwi-stack ready start %s 2>&1"
                              % (names, names)).decode(errors="replace")
            runs = True
            util.say("%s: %s runs there, %s after the %s began (warm standby)%s"
                     % (dst_name, part, util.count(int(time.time() - began), "second"), verb,
                        "; its name answers there" if "the proxy answers for them now" in said else ""))
        except KiwiError as e:
            util.say("%s: the warm standby of %s did not start (%s): the apply starts it"
                     % (dst_name, part, str(e).splitlines()[-1][:100]))
    if runs:                # (its name follows it once it runs there, not before: nobody is sent to a machine without it)
        point()
    failed = again(["apply", fleet.path, dst_name])
    if failed and not runs and ready:
        # (the apply may have started it and failed at something else: its name follows it then)
        with contextlib.suppress(KiwiError, OSError):
            if remote.run(d_tgt, "for c in %s; do [ \"$(podman inspect -f '{{.State.Status}}' \"$c\" 2>/dev/null || docker inspect -f '{{.State.Status}}' \"$c\" 2>/dev/null)\" = running ] || exit 0; done; echo runs"
                          % " ".join(shlex.quote(c) for c in ready)).decode(errors="replace").strip().endswith("runs"):
                point()
    if failed:
        raise util.Worded("%s is on %s in the fleet file, but %s could not be applied: kiwi-server apply %s %s"
                          % (part, dst_name, dst_name, typed_path(fleet.path), dst_name),
                          "%s is on %s now, but %s could not be applied: its Apply tries again" % (part, dst_name, dst_name))
    if not runs:
        point()
    if p["carry"]:              # (cmd_prune: its backups on src age with the new ones)
        def moved(state):       # (once, also when this goes on after it was cut off)
            if not any((m.get("from"), m.get("to")) == (src_name, dst_name) and float(at) >= first
                       for at, m in ((state.get("moved") or {}).get(part) or {}).items()):
                partmove.note_move(state, part, src_name, dst_name, time.time())
        first = float((partstandby.taken(fleet_state(fleet), src_name, part) or {}).get("at") or began)
        change_state(fleet, moved)
    # how long the part was away, said now: what follows only tells the other machines where it is
    util.say("%s runs on %s%s. Now the machines the change reaches"
             % (part, dst_name, "" if gone else ": it was away for %s" % util.count(int(time.time() - began), "second")))
    # everyone the change reaches, the machine it left among them (not one that is gone: its apply waits for it)
    fleet2, roles2, ms2 = load(args)
    now = [n for n in changed_since_apply(fleet2, roles2, Renderer(fleet2, roles2, out_dir, None, ms2)) if not (gone and n == src_name)]
    failed = again(["apply", fleet.path] + now) if now else 0
    certificate_again(fleet, p, d_tgt)
    if gone and p["carry"] and "backup" in partmove._listed(fleet2.hosts[dst_name]):        # (nobody backs it up else until tonight)
        try:
            remote.run(d_tgt, "systemctl start --no-block kn-backup.service 2>/dev/null || systemctl start --no-block km-backup.service")
            util.say("%s: a backup started: %s is backed up from this machine from now on" % (dst_name, part))
        except KiwiError as e:
            util.warn("%s: its backup was not started (the nightly one does it): %s" % (dst_name, e))
    if failed:
        raise util.Worded("%s runs on %s, but an apply after it failed: kiwi-server apply %s --changed"
                          % (part, dst_name, typed_path(fleet.path)),
                          "%s runs on %s, but an apply after it failed: Apply on Overview brings the rest" % (part, dst_name))


def cmd_move(args):
    """A part to another machine (`move FLEET PART FROM TO`, partmove.py). Or, for just in case:
    what moving the whole network to another mesh and/or domain would change (move.py); that
    one is a plan only."""
    what = list(getattr(args, "what", None) or [])
    if what:
        if len(what) != 3:
            raise KiwiError("kiwi-server move <network> <app> <from> <to>   (the whole network: kiwi-server renumber --vpn-subnet or --domain)")
        return move_part(args, *what)
    from . import move as movemod
    fleet, roles, ms = load(args)
    p = movemod.plan(fleet, roles, ms, mesh=args.mesh, domain=args.domain)
    if args.porcelain:
        print(json.dumps(p, indent=1))
    else:
        movemod.say(p)
    if p["problems"]:
        raise SystemExit(1)


def cmd_old_data(args):
    """The old data of an app that moved away, off the machine it left (partmove.py): the control node's job, when its
    record says the time has come. Only what the record names (JSON on standard input: paths, volumes, containers),
    only while the fleet file has the app elsewhere and none of its containers is there any more, and only what lies
    under the machine's stack folder; the machine asks that again itself (partmove.REMOVE). Its last line says what
    it did, as JSON, for the control node."""
    from . import partmove
    part, name = args.part, args.host
    try:
        rec = json.loads(sys.stdin.read() or "null")
    except ValueError:
        rec = None
    if not isinstance(rec, dict):
        raise KiwiError("which data? The control node gives its record of it on standard input")
    fleet, roles, ms = load(args)
    out = {"old-data": part, "machine": name, "removed": [], "absent": [], "kept": [], "runs": [], "back": False,
           "down": "", "stop": ""}

    def end(failed):
        print(json.dumps(out), flush=True)
        if failed:
            raise SystemExit(1)
    host = fleet.hosts.get(name)
    if host is None:
        out["stop"] = "%s is no longer in the network" % name
        util.warn("%s's old data: %s" % (part, out["stop"]))
        return end(True)
    if part in partmove._listed(host) or any(p == part and m == name for _a, p, m in partstandby.links(fleet)):
        out["back"] = True              # it runs there again, or its warm standby is there: that is its data now
        util.say("%s: %s runs there again or is kept ready there: its data there stays" % (name, part))
        return end(False)
    role = Renderer(fleet, roles, out_dir_for(args, fleet), None, ms).prepare(host)
    docker_dir = rolesmod.stack_spec(host, role).docker_dir
    paths = []
    for path in rec.get("paths") or []:
        why = partmove.unsafe(path, docker_dir)
        (out["kept"].append([str(path), why]) if why else paths.append(path))
    volumes = [v for v in rec.get("volumes") or [] if partmove.plain_name(v)]
    containers = [c for c in rec.get("containers") or [] if partmove.plain_name(c)]
    try:
        said = remote.run(remote.reach(host, None), partmove.removal_script(),
                          partmove.removal_input(paths, volumes, containers)).decode(errors="replace")
    except KiwiError as e:
        out["down"] = (str(e).strip().splitlines() or ["it does not answer"])[-1][:200]
        util.warn("%s does not answer: %s's old data there stays until the next try (%s)" % (name, part, out["down"]))
        return end(True)
    partmove.read_removal(said, out)
    if out["runs"]:
        util.warn("%s: %s still has its containers there (%s): nothing removed; its next apply takes them off"
                  % (name, part, ", ".join(out["runs"])))
    elif out["stop"]:
        util.warn("%s: nothing removed: %s" % (name, out["stop"]))
    for what in out["removed"]:
        util.say("%s: %s's old data removed: %s" % (name, part, what))
    for what, why in out["kept"]:
        util.say("%s: %s stays (%s)" % (name, what, why))
    return end(bool(out["runs"] or out["stop"]))


def cmd_wake(args):
    """Wake a machine on site that is switched off (Wake-on-LAN): another machine of its LAN sends
    the magic packet. Its card must have waking on (network.wol, and often its firmware)."""
    unlocks = not getattr(args, "no_unlock", False)
    fleet, roles, ms = load(args, need_roles=unlocks)
    host = fleet.select([args.host])[0]
    if unlocks:                         # Unlock it too: its Tang servers answer for it while it starts (docs/design/unlock.md)
        unlock_too(fleet, roles, ms, [host])
    wakemod.wake(fleet, host, mac=args.mac, address=args.address, via=args.via)
    mark_off(fleet, host.name, False)
    util.say("%s: it takes a minute or two to start; kiwi-server status %s shows when it answers" % (host.name, typed_path(args.fleet)))


def netboot_hours(text):
    """--hours: more than 0, at most a day (netboot.hours_of)."""
    try:
        return netbootmod.hours_of(text)
    except KiwiError as e:
        raise argparse.ArgumentTypeError(str(e))


def cmd_netboot(args):
    """Reinstall over the network (docs/design/local-first.md, 2): the netboot app of the machine's site
    answers its next network boot (PXE) with its installer, the one its install media carry, made the same
    way; once fetched, the machine waits no more and starts from its disk. Without a machine: what waits.

    With a control node (this folder joined to it) the control node makes the installer and the netboot
    node's machine agent fetches it from there (machines pull); without one kiwi-server hands it to the
    netboot node over SSH. A running UEFI machine gets a one-time BootNext to its network boot."""
    from . import controlsync
    if getattr(args, "dry_run", False) and (args.cancel or args.out or args.restart):
        raise KiwiError("--dry-run says what a reinstall would do; leave out --cancel, --out and --restart")
    fleet, roles, ms = load(args)
    fleet_path = os.path.abspath(args.fleet)
    fleet_dir = os.path.dirname(fleet_path)

    def modules_of(h):
        if h.role in roles:
            rolesmod.resolve_settings(roles[h.role], h, ms)
        return list(h.modules or [])

    if not args.host:
        found = [h for h in fleet.hosts.values() if not h.standby_of and "netboot" in modules_of(h)]
        if args.via:
            found = [fleet.select([args.via])[0]]
        if not found:
            raise KiwiError("no machine runs the netboot app: add netboot to a node of the site whose machines it installs")
        for n in found:
            data = netbootmod.listing(remote.reach(n))
            names = ", ".join("%s (%s)" % (w["name"] or w["mac"], w["mac"]) for w in data.get("waiting") or []) or "nobody"
            util.say("%s: waiting for a reinstall: %s" % (n.name, names))
            for e in (data.get("events") or [])[-5:]:
                util.say("  %s %s %s %s" % (util.at(e.get("t", 0), "%d %b %H:%M"), e.get("name") or e.get("mac"),
                                            e.get("what"), e.get("detail") or ""))
        return
    host = fleet.select([args.host])[0]
    if getattr(args, "porcelain", False):
        # where its reinstall is at and whether it can be, as JSON (Kiwi Server's ⋮ and banner): the control node's
        # word with one (GET /api/machines/NAME/netboot), else the same checks here (what waits is not known here)
        if controlsync.remote_of(fleet_dir):
            print(json.dumps(controlsync.netboot_api(fleet_dir, host.name)))
            return
        row = {"state": "none", "until": None, "node": None, "mac": None, "why": None, "at": None, "job": None,
               "can": True, "cant_why": None, "cant_line": None}
        try:
            node, mac = netbootmod.check(fleet, host, modules_of, args.mac, args.via)
            row.update(node=node.name, mac=mac)
        except KiwiError as e:
            row.update(can=False, cant_why=getattr(e, "cli", None) or str(e), cant_line=getattr(e, "page", None))
        print(json.dumps(row))
        return
    if host.target not in netbootmod.KINDS:
        raise KiwiError("%s: netboot installs CoreOS, uCore and Debian machines; %s is not one" % (host.name, host.target))
    mac = netbootmod.mac_of(fleet, host, args.mac)
    if args.out and args.cancel:
        raise KiwiError("--cancel goes to the netboot app, --out to a file: one of them")
    queue = getattr(args, "queue", None)
    if not queue and not args.out and (args.yes or args.cancel) and controlsync.remote_of(fleet_dir):
        # the control node makes it, the netboot node's machine agent fetches it from there (machines pull)
        key = None
        if getattr(args, "identity", None):
            st_here = store.Store.for_fleet(fleet_path)
            key = store.key_in_file(args.identity, st_here.pq() if st_here.exists() else None)
        if not controlsync.run_api(fleet_dir, os.path.basename(fleet_path), "netboot", [host.name], key,
                                   module="cancel" if args.cancel else "restart" if args.restart else "",
                                   at="%g" % args.hours):
            sys.exit(1)
        return
    book = getattr(args, "book", None) or os.path.join(fleet_dir, "control", "netboot")
    if args.cancel:
        if queue:           # (its netboot node as the request named it: also when it runs the netboot app no more)
            rec = netbootmod.booked(book).get(mac) or {}
            netbootmod.unqueue(queue, mac, book)
            util.say("%s (%s): waits for no reinstall: the control node tells %s with its next report"
                     % (host.name, mac, rec.get("via") or "its netboot node"))
        else:
            via = netbootmod.nodes(fleet, host, modules_of, args.via)[0]
            netbootmod.drop(remote.reach(via), mac)
            util.say("%s (%s): waits for no reinstall on %s" % (host.name, mac, via.name))
        netbootmod.boot_next(host, mac, False)
        return
    # its installer holds its secrets for up to a day on the netboot node: only a disk encrypted and bound to Tang
    # servers, as the network writes it; over SSH also as the machine says (with a control node: when its agent fetches)
    said = None
    if args.yes:
        said = (lambda n: (None, None)) if queue else (lambda n: netbootmod.measured(remote.reach(n)))
    via, mac = netbootmod.check(fleet, host, modules_of, mac, args.via, said)
    if not args.yes and not args.out:
        util.say("%s (%s): at its next network boot (PXE) %s installs it again: its disk is wiped. Nothing done: add --yes"
                 % (host.name, mac, via.name))
        return
    https = netbootmod.https_of(via)
    make_bare(fleet, [host], util.say)          # as its install media: the role and its secrets come with apply
    check(fleet, roles, ms, [host])
    tc = make_tc(args)
    r = Renderer(fleet, roles, out_dir_for(args, fleet), tc, ms, media_dir_for(args, fleet))
    cache = cache_dir_for(args)
    isomod.LAN_CACHE = lan_cache(fleet, roles, ms, cache)
    o, _ = r.render(host)
    ca = r.ca_cert(host)
    if not ca:
        raise KiwiError("%s: the network has no CA (tls.auto is off): the installer could not check the netboot node's "
                        "certificate, and its own file goes over HTTPS only" % host.name)
    if host.target == "debian":
        piece = netbootmod.debian_piece(tc, host, debian_t.preseed(host, VERSION, poweroff=False), o.files, cache, mac, https, ca)
    else:
        if not os.path.isfile(o.ign):
            raise util.Worded("%s: no Ignition config: butane is needed (see kiwi-server doctor)" % host.name,
                              "%s: no Ignition config: butane is missing here (Check tools, under Help)" % host.name)
        piece = netbootmod.coreos_piece(tc, host, o.ign, cache, mac, https, ca)
    data = netbootmod.tar(host, piece, args.hours, mac=mac, via=via.name)
    if args.out:
        util.write_bytes(args.out, data, 0o600)
        util.say("%s (%s): its installer for %s in %s (it holds its secrets: hand it on, then delete it)"
                 % (host.name, mac, via.name, args.out))
        return
    if queue:
        pid = netbootmod.enqueue(queue, mac, data, book)
        util.say("%s (%s): its installer waits on the control node; %s fetches it with its next report (within a minute)"
                 % (host.name, mac, via.name))
        if args.restart:
            ok, why = netbootmod.wait_fetched_by_node(queue, mac, pid)
            if not ok:
                raise KiwiError("%s does not hold the installer: %s. %s is not restarted; it still waits for its reinstall"
                                % (via.name, why, host.name))
            util.say("%s holds the installer" % via.name)
    else:
        util.say("%s: its installer to the netboot app on %s (it fetches the installer's own files once)" % (host.name, via.name))
        netbootmod.put(remote.reach(via), mac, data)
    util.say("%s (%s) waits for its reinstall on %s for %g hours: its disk is wiped at its next network boot"
             % (host.name, mac, via.name, args.hours))
    netbootmod.boot_next(host, mac, True, restart=args.restart)


def reboot_several(args, fleet, roles, ms, hosts):
    """Several machines rebooted one after the other (careful.reboot): on the control node, where the network has one."""
    from . import power as powermod
    if args.action != "restart":
        raise KiwiError("power off takes one machine at a time")
    if args.ssh:
        raise KiwiError("--ssh goes with exactly one machine")
    for e in check(fleet, roles, ms, hosts, strict=False):      # (nothing is written: a wrong setting is no reason to stay up)
        util.warn(e)
    names, me = [h.name for h in hosts], agentmod.control_host(fleet)
    words = powermod.several(names, [h.name for h in hosts if unlock._way(h).startswith("by a person")],
                             control=me is not None and me.name in names)
    if args.porcelain:
        print(json.dumps({"hosts": names, "action": args.action, "what": [words]}))
        return
    print(words)
    sys.stdout.flush()
    if args.dry_run:
        return
    if not args.yes:
        raise KiwiError("nothing done: add --yes to reboot %s" % ", ".join(names))
    if forward_to_control(fleet, "reboot", names, "", at="no-unlock" if getattr(args, "no_unlock", False) else ""):
        return
    opened = () if getattr(args, "no_unlock", False) else unlock_too(fleet, roles, ms, hosts)
    r = Renderer(fleet, roles, out_dir_for(args, fleet), None, ms)
    r.scan()
    carefulmod.reboot(fleet, roles, hosts, r, me=os.environ.get("KIWI_CONTROL_HOST"), opened=opened)


def cmd_power(args):
    """Switch a machine off or restart it, or restart several, after saying what that means (power.py)."""
    from . import power as powermod
    fleet, roles, ms = load(args)
    hosts = fleet.select(list(dict.fromkeys(args.host)))
    self_on = getattr(args, "self_unlock", False)
    if self_on and (args.action != "restart" or len(hosts) > 1):
        raise KiwiError("--self-unlock goes with restart, one machine at a time")
    if len(hosts) > 1:
        return reboot_several(args, fleet, roles, ms, hosts)
    host = hosts[0]
    if host.role in roles:
        rolesmod.resolve_settings(roles[host.role], host, ms)       # its modules: the control page, say
    words = powermod.what(host, roles, args.action, self_on)
    if args.porcelain:
        print(json.dumps({"host": host.name, "action": args.action, "what": words}))
        return
    for w in words:
        print(w)
    sys.stdout.flush()
    if args.dry_run:
        return
    if not args.yes:
        raise KiwiError("nothing done: add --yes to %s %s" % ("power off" if args.action == "off" else "reboot", host.name))
    if self_on and not args.ssh and forward_to_control(fleet, "reboot", [host.name], "", at="self"):
        return                      # (its audit log says who)
    if args.action == "restart" and not getattr(args, "no_unlock", False) and not args.dry_run:
        unlock_too(fleet, roles, ms, [host])
    in_use = [m.name for m in fleet.masters()]
    if host.name in in_use and len(in_use) > 1:
        # two masters in use are never away at once (docs/design/two-masters.md): with a control node this is its job,
        # where a master's restart waits until the other one is back, also from Kiwi Server and the command line (a
        # review, 22 Dec 2026: only the page's button waited)
        if not args.ssh and forward_to_control(fleet, "poweroff" if args.action == "off" else "reboot", [host.name], ""):
            return
        # the master its turn waited for reported again: its VPN server and its Pi-hole first (its report can come
        # before them where it reaches the control node without its own VPN server)
        for name in [n for n in os.environ.get("KIWI_WAITED_FOR", "").split() if n in in_use and n != host.name]:
            other = fleet.hosts[name]
            util.say("%s reported again: asking its VPN server and its Pi-hole before %s goes" % (name, host.name))
            try:
                bad = carefulmod.master_back(other, remote.reach(other), ("", []))
            except KiwiError as e:
                bad = ["%s does not answer (%s)" % (name, str(e).splitlines()[-1][:80])]
            if bad:
                raise KiwiError("%s is not %s: %s is not back (%s), and %s carries the network alone. Asked again, it is done"
                                % (host.name, "switched off" if args.action == "off" else "restarted", name, "; ".join(bad), host.name))
    if args.action == "off":
        # off on purpose: not gone. Nothing switches its parts away and nothing restarts it, until it answers again
        mark_off(fleet, host.name, True)
    if self_on:                     # tried before the reboot: without it nothing is rebooted
        selfunlock.turn_on(host, remote.reach(host, args.ssh), 1)
        util.say("%s: Self-unlock is on" % host.name)
    try:
        powermod.run(host, args.action, args.ssh)
    except KiwiError:
        if self_on:                 # refused: it runs on, and nothing of it is left on
            selfunlock.turn_off(host, remote.reach(host, args.ssh))
        raise


def cmd_firmware(args):
    """The firmware updates fwupd offers on a machine (firmware.py): listed (asked at once), or with --yes
    installed, device by device, then finished by a restart in its update window, or now (--now). --only:
    the ones the page or the app showed (their tokens); when one of them changed since, nothing is installed."""
    from . import firmware as firmwaremod, power as powermod
    fleet, roles, ms = load(args)
    host = fleet.select([args.host])[0]
    if host.role in roles:
        rolesmod.resolve_settings(roles[host.role], host, ms)       # its modules: the control page, say
    only = (args.only or "").strip()
    if only and not firmwaremod.TOKENS.match(only):
        raise KiwiError("--only takes the tokens the page shows (DEVICE:SUM, comma-separated)")
    tgt = remote.reach(host, args.ssh)
    # before anything is written: its window's restart waits while fwupd writes (a machine set up before this)
    script = (firmwaremod.prepare_script(host) if args.yes else "") + firmwaremod.LIST
    found, how, none = firmwaremod.found_in(remote.run(tgt, script, timeout=180).decode(errors="replace"))
    if none:
        raise KiwiError("fwupd, the firmware updater, is not on %s" % host.name)
    if not args.yes:
        if args.porcelain:
            print(firmwaremod.porcelain(host.name, found, host.target, host.updates(), how))
            return
        firmwaremod.say_found(host.name, found, host.target, host.updates(), how)
        if found:
            util.say("nothing installed: add --yes to install them (--now: and reboot it at once)")
        return

    def keep(updates):                  # what fwupd said just now, for the page's next look (as the look keeps it)
        try:
            remote.run(tgt, firmwaremod.KEEP, firmwaremod.kept(updates).encode())
        except KiwiError as e:
            util.warn("%s: the list of firmware updates was not kept for the page: %s" % (host.name, e))
    if only:
        offered_now = found
        found, gone = firmwaremod.chosen(found, only)
        if found is None:
            keep(offered_now)               # the page shows what fwupd offers now, with the next look
            raise KiwiError("the firmware updates fwupd offers on %s changed since they were shown%s: nothing was "
                            "installed. Look at its page again, then install what it shows now"
                            % (host.name, " (%s)" % ", ".join(gone) if gone else ""))
    if not found:
        util.say("%s: fwupd offers no firmware update now" % host.name)
        return
    util.say("%s: installing %s" % (host.name, firmwaremod.listed(found)))
    said = remote.run(tgt, firmwaremod.install_script([u["id"] for u in found])).decode(errors="replace")
    for line in said.splitlines():          # fwupd's own words, in the job's log
        if line.strip() and not line.startswith("kiwi-firmware"):
            print("  " + line.rstrip())
    sys.stdout.flush()
    done, there = firmwaremod.results(said)
    if not there:
        raise KiwiError("fwupd, the firmware updater, is not on %s" % host.name)
    # asked again: what fwupd no longer offers is installed, whatever its own exit code (a composite device's
    # parts are updated together, the second then has nothing to do)
    try:
        after = firmwaremod.found_in(remote.run(tgt, firmwaremod.LIST, timeout=180).decode(errors="replace"))[0]
        keep(after)
        offered = {u["id"] for u in after}
    except KiwiError as e:
        util.warn("%s: fwupd was not asked again after the install: %s" % (host.name, e))
        offered = None
    got = firmwaremod.outcome(host.name, found, done, offered)
    for w in got["words"]:                  # what was installed, and what had nothing to install; the rest below
        if w.startswith(host.name + ": "):
            util.say(w)
    if firmwaremod.waits(got["installed"]) and (args.now or not got["restart"]):
        remote.run(tgt, firmwaremod.WAITS)          # (MARK says it too)
    if got["restart"]:
        if args.now:
            powermod.run(host, "restart", args.ssh, why="firmware updates installed (kiwi-server firmware)")
        else:
            remote.run(tgt, firmwaremod.MARK)      # its update window restarts it, as for a system update
            util.say("%s: %s" % (host.name, firmwaremod.restart(host.target, host.updates(), how)[0]))
    elif got["installed"]:
        util.say("%s: none of them needs a reboot" % host.name)
    trouble = got["refused"] or got["failed"]
    if trouble:
        raise KiwiError(" ".join(w for w in got["words"] if not w.startswith(host.name + ": ")))


def boot_systems(fleet, names=()):
    """The machines whose boot system holds SSH keys: set up, encrypted, unlocked over SSH too."""
    new = not_installed(fleet)
    return [h for h in (fleet.select(names) if names else fleet.hosts.values())
            if h.name not in new and unlock.takes_password(h) and unlock._way(h) != "not encrypted"]


def self_unlock(args, fleet):
    """Self-unlock (selfunlock.py): its TPM unlocks its disk at its next restart, once: on, off, or for the update that waits."""
    if not args.host:
        raise KiwiError("which machine?")
    h, state = fleet.select([args.host])[0], args.self_unlock or "on"
    if args.hours is not None and state != "on":
        raise KiwiError("--hours goes with --self on")
    if (state == "update") != bool(args.question):
        raise KiwiError("--self update goes with --question: what its maintenance window asks with")
    hours = selfunlock.hours(h, args.hours)
    if state != "update" and forward_to_control(fleet, "self-unlock-%s" % state, [h.name], "", at=str(hours) if state == "on" else ""):
        return
    if state == "off":
        selfunlock.turn_off(h, remote.reach(h))
        util.say("%s: Self-unlock is off" % h.name)
        return
    until = selfunlock.turn_on(h, remote.reach(h), hours, selfunlock.UPDATE if state == "update" else selfunlock.RESTART, args.question or "")
    util.say("%s: Self-unlock until %s, for one reboot. %s" % (h.name, util.at(until), selfunlock.INFO))


def cmd_unlock(args):
    """A machine waiting at boot for a ring it cannot reach by itself: forward the ring in."""
    fleet, roles, ms = load(args)
    if getattr(args, "self_unlock", None):
        return self_unlock(args, fleet)
    if getattr(args, "hours", None) is not None or getattr(args, "question", None):
        raise KiwiError("--hours goes with --self on, --question with --self update")
    if getattr(args, "boot_key", False) or getattr(args, "accept_boot_key", None):
        # a boot system that shows a key not on record (installed anew): its fingerprint, and on the person's yes
        # that key on record (the research of 13 Dec 2026: "boot key not on record" had no button)
        if not args.host or args.host not in fleet.hosts:
            raise KiwiError("which machine?")
        h = fleet.hosts[args.host]
        if args.accept_boot_key:
            seen = unlock.accept_boot_key(h, args.accept_boot_key)
            util.say("%s: its boot key %s is on record now; Unlock disk sends it its disk's key" % (h.name, seen["fingerprint"]))
            return 0
        seen = unlock.boot_key_seen(h)
        if args.porcelain:
            print(json.dumps(seen or {}))
        elif seen:
            print("%s's boot system at %s:%d shows %s" % (h.name, seen["address"], seen["port"], seen["fingerprint"]))
        else:
            print("%s shows no boot key that is not on record" % h.name)
        return 0
    if getattr(args, "tunnel", False):      # for who sends the LUKS password itself (Kiwi): may it go through a master now?
        from . import bootrelay as relaymod
        if not args.host or args.host not in fleet.hosts:
            raise KiwiError("which machine?")
        why = relaymod.tunnel_doubt(fleet.hosts[args.host], master=args.through)
        if args.porcelain:
            print(json.dumps({"safe": not why, "why": why}))
        elif why:
            raise KiwiError("%s: send nothing through a master: %s" % (args.host, why))
        else:
            print("%s: its unlock tunnel comes from an address that is let in" % args.host)
        return 0
    if getattr(args, "addresses", False) or getattr(args, "allow_address", None):
        # a machine that waits at boot and dials a master from an address it does not know: named, and allowed once by a
        # person (backlog 395). Straight to the masters, so it works while the control node is the one that waits
        from . import bootrelay as relaymod
        if args.allow_address:
            if not args.host or args.host not in fleet.hosts:
                raise KiwiError("which machine?")
            if allow_at_control(fleet, args.host, args.allow_address):
                return 0
            try:
                got, silent = relaymod.allow(fleet.hosts[args.host], args.allow_address)
            finally:
                store.Store.for_fleet(fleet.path).sync()
            util.say("%s: its new address is allowed on %s until %s, for its unlock tunnel only: it dials within 20 s, then unlock its disk"
                     % (args.host, ", ".join(got["masters"]), util.at(got["until"])))
            if silent:
                util.warn("%s could not be asked: it lets nothing in there" % ", ".join(silent))
            return 0
        got = relaymod.ask_dials(fleet)
        if args.host:
            got.update({k: [x for x in got[k] if x["machine"] == args.host] for k in ("asks", "allowed")})
        if args.porcelain:
            print(json.dumps(got, indent=2))
            return 0
        for x in got["asks"]:
            print("%s dials %s from %s" % (x["machine"], ", ".join(x["masters"]), x["address"]))
            for line in relaymod.dial_words(x):
                print("   " + line)
        for x in got["allowed"]:
            print("%s may dial from %s until %s" % (x["machine"], x["address"], util.at(x["until"])))
        if got["silent"]:
            util.warn("%s could not be asked: what it knows is missing here" % ", ".join(got["silent"]))
        if not got["asks"] and not got["allowed"]:
            print("not known: does a machine dial a master from an unknown address?" if got["silent"]
                  else "no machine dials a master from an unknown address")
        elif any(not x["site"] and not x["wait"] for x in got["asks"]):
            print("%s Then: kiwi-server unlock %s <machine> --allow-address ADDRESS" % (relaymod.COMPARE, args.fleet))
        return 0
    if getattr(args, "allow_log", None) is not None:
        # who allowed a new address at the masters themselves: for the control node's audit log. MASTER=LINES...: those are in it
        from . import bootallow
        taken = {}
        for x in args.allow_log.split(",") if args.allow_log else []:
            m, _sep, n = x.partition("=")
            if m not in fleet.hosts or not n.isdigit():
                raise KiwiError("--allow-log: MASTER=LINES")
            taken[m] = int(n)
        got, left = bootallow.log(fleet, taken or None)
        if args.porcelain:
            print(json.dumps({"entries": got, "left": left}))
            return 0
        for e in got:
            if e.get("time"):
                print("%s  %s: %s allowed %s for its unlock tunnel" % (util.at(e["time"]), e["master"], e["controller"], e["machine"]))
        for m, why in sorted(left.items()):
            util.warn(why)
        if not got and not left:
            print("nothing that is not in the audit log")
        return 0
    if getattr(args, "allow_logins", False):
        # who may allow a new address at the masters themselves (admins' phones), and what the masters judge by, as it is now
        from . import bootallow
        done, left = bootallow.follow(fleet)
        store.Store.for_fleet(fleet.path).sync()
        if args.porcelain:
            print(json.dumps({"done": done, "left": left}))
            return 0
        if done:
            util.say("%s: the login for Allow once is as it should be: %s" % (", ".join(done), ", ".join(bootallow.may(fleet)) or "nobody may use it"))
        for m, why in sorted(left.items()):
            util.warn("%s has it as it was before, until it answers: %s" % (m, why))
        if not done and not left:
            print("every master has the login for Allow once as it should be")
        return 0
    if getattr(args, "boot_keys", False):
        # the boot systems' SSH keys as the network has them now (a controller phone's key came or went:
        # docs/design/unlock-kit.md): written and the boot system rebuilt, nothing else of the machine touched
        servers = unlock.ring_servers(fleet, lambda x: rolesmod.resolve_settings(roles[x.role], x, ms))
        todo = boot_systems(fleet, [args.host] if args.host else ())
        failed = []
        for h in todo:
            try:
                unlock._initramfs_ssh(h, remote.reach(h), servers)
                util.say("%s: its boot system has the SSH keys of now" % h.name)
            except KiwiError as e:
                failed.append(h.name)
                util.warn("%s: its boot system's SSH keys were not written: %s" % (h.name, str(e).splitlines()[-1][:160]))
        store.Store.for_fleet(fleet.path).sync()
        if failed:
            raise KiwiError("failed: %s" % ", ".join(failed))
        return
    if getattr(args, "tang", False):    # the Tang servers at home for the machines that wait for their LUKS password (rings.plan)
        from . import rings as ringsmod
        got = ringsmod.plan(fleet, unlock.ring_servers(fleet, lambda x: rolesmod.resolve_settings(roles[x.role], x, ms)))
        if not got["unlock"]:
            util.say("every machine that can is unlocked by a Tang server already")
            return
        anew = ringsmod.write_plan(fleet, got)
        for name, by in sorted(got["by"].items()):
            util.say("%s: %s unlocks it at boot, once its disk is bound" % (name, " or ".join(by)))
        if anew:
            return main(["apply", args.fleet] + anew)
        return
    if getattr(args, "settle", False):  # every Tang server told whom it may answer for now (Control._settle_tang)
        _settle(fleet.path, unlock.ring_servers(fleet, lambda x: rolesmod.resolve_settings(roles[x.role], x, ms)))
        return
    if getattr(args, "pause", None) or getattr(args, "at_boot", None):     # the settings of when (docs/design/unlock.md)
        servers = unlock.ring_servers(fleet, lambda x: rolesmod.resolve_settings(roles[x.role], x, ms))
        names = [args.host] + list(getattr(args, "more", None) or []) if args.host else []
        if args.pause:
            if names:
                raise KiwiError("--pause is the whole network's: name no machine")
            set_pause(fleet, servers, args.pause == "on")
        else:
            set_at_boot(fleet, servers, names, args.at_boot)
        return
    if getattr(args, "all", False):     # Unlock all: every machine that waits at boot now, in the order they need each other
        from concurrent.futures import ThreadPoolExecutor
        can = [h for h in fleet.hosts.values() if unlock.takes_password(h)]
        with ThreadPoolExecutor(max_workers=8) as pool:
            waits = [h.name for h, place in zip(can, pool.map(lambda h: unlock.waiting_place(h, tunnels=not args.no_tunnel), can)) if place]
        if not waits:
            util.say("no machine waits for unlock")
            return
        args.host, args.more = waits[0], waits[1:]
    if not args.host:                   # who opens whom (docs/design/unlock.md)
        rows = unlock.picture(fleet, roles, ms, new=not_installed(fleet))
        if args.porcelain:
            print(json.dumps({"machines": rows, "summary": list(unlock.summary(rows))}, indent=2))
        else:
            unlock.say_picture(rows)
        return
    names = [args.host] + [n for n in getattr(args, "more", None) or [] if n != args.host]
    if getattr(args, "data", False):    # it runs, and a data disk of it is locked: its Tang servers are away
        h = fleet.select(names[:1])[0]
        st = store.Store.for_fleet(fleet.path)
        unlock.open_data(h, remote.reach(h), keep=lambda: st.exists() and st.sync())
        share(args.fleet, "push")
        return
    servers = unlock.ring_servers(fleet, lambda x: rolesmod.resolve_settings(roles[x.role], x, ms))
    if getattr(args, "bind", False):    # its disk bound to its Tang servers now, nothing else applied (Control.bind_tick)
        h = fleet.select(names[:1])[0]
        unlock.bind(h, remote.reach(h), servers)
        return
    if getattr(args, "over", False):    # a planned restart is over (the control node saw the new boot): its minutes end now
        for h in fleet.select(names):
            planned_over(fleet, roles, ms, h)
        return
    tunnels = not getattr(args, "no_tunnel", False)
    if args.manual:
        h = fleet.select(names[:1])[0]
        unlock.type_key(h, address=args.address, port=args.port, timeout=args.timeout, tunnels=tunnels)
        return
    if unlock_by_control(fleet, names, args):
        return
    unlock_disks(fleet, servers, names, planned=getattr(args, "planned", False), minutes=getattr(args, "minutes", None),
                 ring=args.ring, address=args.address, port=args.port, timeout=args.timeout, tunnels=tunnels,
                 person=not getattr(args, "no_emergency", False))


FIRST_MINUTE = "its Tang servers get a minute first"


def tang_asking(folder):
    """The machines whose boot system asked a Tang server in vain in the last minutes, as the fresh reports of the Tang servers'
    machines say (facts' tang_asks): they wait for unlock now, also where their boot system has no SSH to look at."""
    out = set()
    if not folder or not os.path.isdir(folder):
        return out
    for f in os.listdir(folder):
        if f.endswith(".txt"):
            got = agentmod.fresh_report_at(folder, f[:-4])
            if got and "tang_asks=" in got[0]:
                out |= set(facts.parse(got[0]).get("tang_asks") or [])
    return out


def fallback_refused(h, state, now):
    """Why the control node does not send this waiting machine its LUKS password over Boot SSH by itself (docs/design/unlock.md,
    "Automatic without Tang"), or "" when it does: its At boot lets it unlock now (or a person's Unlock disk, or a planned
    restart, within its minutes), it has Boot SSH, and no Tang server of its own was switched off, none is required beside
    another, it has no leash, and its Tang servers had a minute first. Only on this node's LAN: the watchdog looks without
    tunnels."""
    from . import rings as ringsmod
    u = h.cfg.get("unlock") or {}
    asked = ((state.get("unlock_windows") or {}).get(h.name) or 0) > now
    if not unlock.takes_password(h):
        return "%s has no Boot SSH: its LUKS password at its screen, or Unlock disk" % h.name
    if not asked and unlock.waits_for_a_person(h):
        return "%s waits for Unlock disk: its At boot says so" % h.name
    if not u.get("rings"):
        return ""
    # a machine with Tang servers gets it only on this node's own LAN: never through a tunnel, never over the Internet (the
    # outside review, 5.3). One without (the master of a first network) gets it as opened_unasked says, over the Internet too
    if unlock._forwarded_rings(h):
        return "%s waits: its Tang servers come through a tunnel, so its LUKS password is not sent by itself" % h.name
    if not unlock.on_control_lan(h, agentmod.control_host(h.fleet)):
        return "%s waits: it is not on the control node's LAN, so its LUKS password is not sent by itself" % h.name
    if ringsmod.held_off(h):
        return "%s waits: a person switched its Tang server off" % h.name
    if int(u.get("threshold") or 1) > 1:
        return "%s waits: it needs more than one Tang server, so its LUKS password is not sent by itself" % h.name
    if u.get("leash"):
        return "%s waits: it has a leash (Reboot on Tang loss)" % h.name
    since = (state.get("waiting_since") or {}).get(h.name) or now
    if now - since < 60:
        return "%s: %s" % (h.name, FIRST_MINUTE)
    return ""


def _pc_adv(fleet):
    """adv(server, ring, key) for clientagent.unlock_tree: the PC's own key on that Tang server (tangkeys.py)."""
    from . import tangkeys
    return lambda server, ring, key: tangkeys.advs(fleet, server, ring, [key])[key]


def planned_open(fleet, roles, ms, h):
    """Before the restart of an update the control node makes: a machine whose At boot is Planned restarts (or Automatic while
    paused) has its Tang servers answer for it for some minutes, without its emergency key. Not On demand: no person asked.
    True when they were told."""
    from . import tangkeys
    if not unlock.wanted(h) or tangkeys.acts(fleet, h.cfg["unlock"]) != "planned":
        return False
    try:
        unlock_disks(fleet, unlock.ring_servers(fleet, lambda x: rolesmod.resolve_settings(roles[x.role], x, ms)), [h.name], planned=True)
        return True
    except KiwiError:
        return False


def unlock_by_control(fleet, names, args):
    """Unlock disk from a controller as a job on the control node, as the page's button: its audit log names who (the outside
    review of 25 Dec 2026, 6.3). True when it ran there. Not for the control node itself, for a way of one's own (an address,
    a port, one Tang server, minutes, without tunnels, the LUKS password by hand), and not while the control node does not
    answer: then from here, and said."""
    from . import controlsync
    if any(getattr(args, k, None) for k in ("manual", "address", "port", "ring", "minutes", "planned", "no_tunnel")) \
            or not to_control_node(fleet.dir):
        return False
    control = agentmod.control_host(fleet)
    if control is not None and control.name in names:
        return False
    try:
        if controlsync.run_api(fleet.dir, os.path.basename(fleet.path), "unlock", names, bare=True):
            return True
    except (KiwiError, OSError) as e:
        util.warn("the control node does not answer (%s): unlocked from here, without an entry in its audit log"
                  % str(e).splitlines()[-1][:120])
        return False
    raise SystemExit(1)                 # (it ran there and did not unlock: its log said why)


def planned_over(fleet, roles, ms, h):
    """After the restart of an update, once the machine runs again, or when it was not restarted after all: what planned_open put
    in is taken back at once (docs/design/unlock.md), so that a power cut in its minutes does not open it. One that cannot be
    told ends them by its timer."""
    from . import tangkeys
    # (and the control node no longer sends its LUKS password by itself: a restart after this one is no planned one)
    change_state(fleet, lambda st: (st.get("unlock_windows") or {}).pop(h.name, None))
    try:
        failed = tangkeys.shut(fleet, unlock.ring_servers(fleet, lambda x: rolesmod.resolve_settings(roles[x.role], x, ms)), [h.name])
    except KiwiError as e:
        failed = {("", ""): str(e)}
    for (ring, _machine), why in sorted(dict(failed or {}).items()):
        util.warn("%s: its planned minutes on the Tang server %s end by its timer (%s)" % (h.name, ring or "?", why))


def unlock_too(fleet, roles, ms, hosts):
    """"Unlock it too" of Reboot and Power on, a person's word that it may unlock (docs/design/unlock.md): Unlock disk before
    it starts, also for On demand. The names it was done for; one that failed is said and starts as its At boot says."""
    want = [h.name for h in hosts if unlock._way(h) not in ("not encrypted", "in RAM")]
    if not want:
        return []
    servers = unlock.ring_servers(fleet, lambda x: rolesmod.resolve_settings(roles[x.role], x, ms))
    try:
        # (its minutes as a planned restart's: a big server takes more than unlock.minutes to start, docs/design/unlock.md)
        unlock_disks(fleet, servers, want, restart=True)
    except KiwiError as e:
        util.warn("Unlock it too: %s: it unlocks after the restart as its At boot says" % str(e).splitlines()[-1])
        return [n for n in want if n not in str(e)]
    return want


def unlock_order(fleet, names):
    """These machines in the order they need each other: one whose Tang servers run on another of them comes after it."""
    left, out = sorted(set(names)), []
    runs = {}
    for h in fleet.hosts.values():
        for r in ((h.module_settings.get("tang") or {}).get("rings") or {}) if "tang" in (h.modules or []) else ():
            runs[str(r)] = h.name
    while left:
        free = [n for n in left if not any(runs.get(str(r)) in left and runs.get(str(r)) != n
                                           for r in ((fleet.hosts[n].cfg.get("unlock") or {}).get("rings") or []) if n in fleet.hosts)]
        pick = free[0] if free else left[0]         # (a circle: by name)
        out.append(pick)
        left.remove(pick)
    return out


def unlock_disks(fleet, servers, names, planned=False, minutes=None, ring=None, address=None, port=None, timeout=300, tunnels=True,
                 person=True, restart=False):
    """Unlock disk (docs/design/unlock.md), for one machine or several, in the order they need each other: its Tang servers
    answer for it for its minutes (unlock.minutes), with its emergency key; one that waits at boot now and that they do not
    open gets its LUKS password over Boot SSH. One that runs unlocks at its next start within the minutes: its Tang servers,
    or the control node with its LUKS password. `planned`: the control node's own, before a planned restart: no emergency key,
    nothing sent now, and nothing said unless it fails. `person` False: the control node's own beside other jobs
    (Control._open_beside_jobs): no emergency key, and no LUKS password to a machine with Tang servers. `restart`: a person's
    Reboot or Power on with "Unlock it too": a restart Kiwi makes, as long as a planned one (PLANNED_MINUTES), with its emergency key."""
    from . import tangkeys
    hosts = {h.name: h for h in fleet.select(names)}
    failed = []
    for name in unlock_order(fleet, list(hosts)):
        h = hosts[name]
        mins = max(1, min(int(minutes or h.cfg["unlock"].get("minutes") or 5), 1440))
        if planned or restart:
            mins = max(mins, PLANNED_MINUTES)
        until = time.time() + mins * 60
        change_state(fleet, lambda st: st.setdefault("unlock_windows", {}).__setitem__(name, until))
        by = []
        if unlock.wanted(h):
            by = tangkeys.let(fleet, servers, [name], mins, person=person and not planned).get(name) or []
        if planned:
            if unlock.wanted(h) and not by:
                failed.append(name)
                change_state(fleet, lambda st: (st.get("unlock_windows") or {}).pop(name, None))     # (no restart: nothing opens)
                util.warn("%s: none of its Tang servers could be told: it stays up until its next window" % name)
            continue
        place = unlock.waiting_place(h, tunnels=tunnels) if unlock.takes_password(h) and address is None else None
        if place is None and address is None and not unlock._forwarded_rings(h):
            if by or unlock.takes_password(h):
                util.say("%s unlocks at its next start, until %s" % (name, util.at(until)))
            else:
                failed.append(name)
                util.warn("%s: none of its Tang servers could be told, and it has no Boot SSH: its LUKS password at its screen" % name)
            continue
        util.say("Unlocking %s…" % name)
        try:
            if unlock._forwarded_rings(h) and by:   # its Tang server comes to it through a tunnel
                try:
                    unlock.open_disk(h, servers, ring=ring, address=address, port=port, timeout=timeout, tunnels=tunnels)
                    util.say("%s is unlocked. It boots." % name)
                    continue
                except (unlock.NotForwarded, KiwiError) as e:
                    if ring or not unlock.takes_password(h) or isinstance(e, unlock.NotKnown) or not person:
                        raise
            elif by and _left_boot(h, tunnels):     # its Tang servers opened it within seconds
                util.say("%s is unlocked. It boots." % name)
                continue
            if ring:            # one Tang server asked for (--ring): that way only, never its LUKS password instead
                raise KiwiError("its Tang server %s did not open it; without --ring its LUKS password goes over Boot SSH" % ring)
            if not person and unlock.wanted(h):
                raise KiwiError("its Tang servers did not open it: its LUKS password is not sent by itself")
            unlock.type_key(h, address=address, port=port, timeout=timeout, tunnels=tunnels)
            util.say("%s is unlocked. It boots." % name)
        except KiwiError as e:
            failed.append(name)
            util.warn("%s did not answer. Try again, or its screen (%s)" % (name, str(e).splitlines()[-1][:200]))
    if failed:
        raise KiwiError("not unlocked: %s" % ", ".join(failed))


PLANNED_MINUTES = 15        # a planned restart: so long at least (a big server takes minutes to start)


def _left_boot(h, tunnels, wait=20, step=2):
    """Did it leave its boot system within `wait` seconds: no longer waiting there?"""
    end = time.monotonic() + wait
    while time.monotonic() < end:
        time.sleep(step)
        if unlock.waiting_place(h, tunnels=tunnels) is None:
            return True
    return False


def set_at_boot(fleet, servers, names, value):
    """At boot for these machines and PCs, or the network's (no name): into the fleet file, then every Tang server told whom it
    may answer for. Nothing on a disk changes, so it holds for a machine that is off as well."""
    import yaml
    from . import fleettext, tangkeys
    text = util.read_text(fleet.path)
    raw = yaml.safe_load(text) or {}
    for name in names or [None]:
        if name is None:
            path = ("defaults", "unlock")
            block = dict(((raw.get("defaults") or {}).get("unlock")) or {})
        elif name in (raw.get("hosts") or {}):
            path = ("hosts", name, "unlock")
            block = dict(((raw["hosts"][name] or {}).get("unlock")) or {})
        elif name in (raw.get("clients") or {}):
            path = ("clients", name, "unlock")
            block = dict(((raw["clients"][name] or {}).get("unlock")) or {})
        else:
            raise KiwiError("%s is no machine or PC of this network" % name)
        block["at_boot"] = value
        new = fleettext.put(text, path, block)
        if not new:
            raise KiwiError("%s could not be written into the fleet file" % ".".join(path))
        text = new
    _write_checked(fleet, text)
    words = {"automatic": "unlocks without a person", "planned": "unlocks without a person after a planned restart",
             "on-demand": "waits for Unlock disk after every restart"}[value]
    util.say("%s: %s" % (", ".join(names) if names else "the network", words))
    _settle(fleet.path, servers)


def set_pause(fleet, servers, on):
    """Pause automatic unlock: the whole network's switch (defaults.unlock.paused). Automatic machines act as Planned restarts
    while it is on; no machine's setting changes."""
    import yaml
    from . import fleettext
    text = util.read_text(fleet.path)
    block = dict((((yaml.safe_load(text) or {}).get("defaults") or {}).get("unlock")) or {})
    if on:
        block["paused"] = True
    else:
        block.pop("paused", None)
    new = fleettext.put(text, ("defaults", "unlock"), block) if block else _without(text, ("defaults", "unlock"))
    if not new:
        raise KiwiError("defaults.unlock could not be written into the fleet file")
    _write_checked(fleet, new)
    util.say("Automatic unlock is paused: machines unlock after planned restarts only" if on else "Automatic unlock is on again")
    _settle(fleet.path, servers)


def _without(text, path):
    from . import fleettext
    return fleettext.put(text, path, {})


def _write_checked(fleet, text):
    from . import config
    before = util.read_text(fleet.path)
    util.write_text(fleet.path, text, 0o600)
    errs = config.Fleet.load(fleet.path).errors
    if errs:
        util.write_text(fleet.path, before, 0o600)
        raise KiwiError("nothing was changed: %s" % errs[0])


def _settle(path, servers):
    """Every Tang server told the new lists now; one that is away hears them with its next report."""
    from . import config, tangkeys
    for (ring, machine), why in sorted(tangkeys.settle(config.Fleet.load(path), servers).items()):
        util.warn("%s has not heard it (%s): it hears it with its next report; until then a restart goes by what it had"
                  % (machine, why))


def cmd_ring(args):
    """A Tang server's own switch (docs/design/unlock.md): off, it answers nobody and the machines it unlocks wait for Unlock
    disk; on, it answers as their At boot says. At once and without an apply (the owner, 20 Dec 2026)."""
    from . import rings as ringsmod
    fleet, roles, ms = load(args)
    servers = unlock.ring_servers(fleet, lambda x: rolesmod.resolve_settings(roles[x.role], x, ms))
    if args.ring not in servers or isinstance(servers[args.ring][0], unlock.OperatorRing):
        raise KiwiError("no machine of this network serves the Tang server %s (the `tang` app's Tang servers)" % args.ring)
    server = servers[args.ring][0]
    who = ringsmod.bound(fleet, args.ring) or ["no machine"]
    why = ringsmod.switch(fleet, server, args.ring, args.state, servers)
    util.say("The Tang server on %s is %s: %s %s" % (server.name, args.state, ", ".join(who),
                                                    "wait for Unlock disk after a restart" if args.state == "off" else "unlock as At boot says"))
    if why:
        util.warn("%s has not heard it (%s): it hears it with its next report" % (server.name, why))


def cmd_prune(args):
    """Old snapshots off the backup nodes. A machine can only add to its backups, so this
    is done from here, where the seed is. An app that moved has its history in two repositories: the
    rules count both, and its old backups go as they would had it stayed (backup.outlived)."""
    from . import partmove
    if args.every and args.dry_run:
        util.say("the timer on this controller would be set to prune every %s. Nothing done" % args.every
                 if args.every != "off" else "the timer on this controller that prunes would be removed. Nothing done")
        return
    if args.every:
        return backupmod.prune_timer(os.path.abspath(args.fleet), args.every)
    fleet, roles, ms = load(args)
    if fleet.errors:
        raise KiwiError(fleet.errors[0])
    by_hostname, servers = {}, []
    for h in fleet.hosts.values():
        try:
            rolesmod.resolve_settings(roles[h.role], h, ms)
        except KiwiError as e:
            util.warn("%s is skipped: %s" % (h.name, e))
            continue
        if "backup-server" in (h.modules or []):
            fill_backup_clients(h)      # whose backups it takes, as its render has them (a machine that names it: not on its list)
        by_hostname[h.hostname] = h
    servers = [h for h in fleet.select(args.hosts) if h.hostname in by_hostname and "backup-server" in h.modules]
    if not servers:
        raise KiwiError("none of these machines runs the backup-server app")
    if args.ssh and len(servers) != 1:
        raise KiwiError("--ssh goes with exactly one machine")
    flags = {"daily": args.keep_daily, "weekly": args.keep_weekly, "monthly": args.keep_monthly,
             "yearly": getattr(args, "keep_yearly", None)}
    failed, failed_by, later = [], {}, set()
    stores = [h for h in fleet.hosts.values() if h.hostname in by_hostname and "backup-server" in h.modules]
    state, asked = fleet_state(fleet), {}

    def repo_of(server, client):
        """(the backup server's container runtime, a machine's repository there, its image, its password)"""
        data = server.module_settings["backup-server"].get("data_dir") or "%s/kn-backup-server/data" % (
            server.role_settings.get("docker_dir") or "/home/user/docker")
        b = client.module_settings["backup"]
        return server.role_settings.get("runtime") or "podman", "%s/%s" % (data, client.hostname), b["image"], b["repo_password"]

    def later_of(server, part, since):
        """An app's snapshots since it left a machine: from the repositories of the machines it moved to, on the same backup server
        or else on another of theirs. One that cannot be read: said, and the old ones stay."""
        found = []
        for name, begin, end in since:
            m = fleet.hosts.get(name)
            if m is None or m.hostname not in by_hostname or "backup" not in m.modules:
                continue
            places = [s for s in sorted(stores, key=lambda s: s.name != server.name)
                      if m.hostname in (s.module_settings["backup-server"].get("clients") or [])]
            why = "no backup server holds them"
            for s in places:
                if (s.name, name, part) not in asked:
                    try:
                        asked[s.name, name, part] = backupmod.snapshots_in(
                            remote.reach(s, args.ssh if s is server else None), *repo_of(s, m), m.hostname, part)
                    except KiwiError as e:
                        asked[s.name, name, part] = str(e).splitlines()[-1][:160]
                got = asked[s.name, name, part]
                if isinstance(got, list):
                    found += [x for x in got if begin < backupmod.taken(x).timestamp() <= end]
                    break
                why = got
            else:
                util.warn("%s: %s's backups on %s could not be read (%s): the old ones of it stay" % (server.name, part, name, why))
        return found
    for h in servers:
        cfg = h.module_settings["backup-server"]
        keep = {k: v if v is not None else int(cfg.get("keep_" + k, backupmod.KEEP[k]) or 0) for k, v in flags.items()}
        if not any(keep.values()):
            raise KiwiError("%s: keeping 0 days, weeks, months and years would keep nothing" % h.name)
        tgt = remote.reach(h, args.ssh)
        offsite = "%s/kiwi/backup-offsite.sh" % (h.role_settings.get("docker_dir") or "/home/user/docker")
        lock = "%s/kn-backup-server/offsite.lock" % (h.role_settings.get("docker_dir") or "/home/user/docker")
        for name in cfg.get("clients") or []:
            client = by_hostname.get(name)
            if client is None or "backup" not in client.modules:
                util.warn("%s: %s is not a machine of this network with the backup app, so its repository password is not here" % (h.name, name))
                continue
            moved = [dict(x, later=later_of(h, x["part"], x["since"])) for x in partmove.left_behind(state, client.name)]
            try:
                r = backupmod.prune_repository(tgt, *repo_of(h, client), keep, args.dry_run, moved=moved, fewer=(
                    "[ ! -x %(f)s ] || %(f)s fewer %(n)s </dev/null || :" % {"f": shlex.quote(offsite), "n": shlex.quote(name)}),
                    lock=lock if cfg.get("offsite_url") else "")
            except KiwiError as e:
                if util.named(e, "offsite-busy"):           # (no failure: its record stays as it was, the next try prunes)
                    util.say("%s: %s: %s" % (h.name, name, e))
                    later.add(h.name)
                    continue
                util.warn("%s: %s: %s" % (h.name, name, e))
                failed.append(name)
                failed_by.setdefault(h.name, []).append(name)
                continue
            freed = ", freed %s" % r["freed"] if r["freed"] else ""
            util.say("%s: %s: %d backups kept, %d %s%s%s" % (
                h.name, name, r["kept"], r["removed"], "would go" if args.dry_run else "removed", freed,
                ", %d of them of apps that moved away" % r["moved"] if r.get("moved") else ""))
    if not args.dry_run:
        backupmod.record_prune(fleet, [h.name for h in servers if h.name not in later or h.name in failed_by], failed, failed_by=failed_by)
    if failed:
        raise KiwiError("not pruned: %s" % ", ".join(failed))


def keyring_way(st, name):
    """A key of its own for this computer, kept in its keyring, as one more way to open the
    open store. The way's name; None when no keyring took a key."""
    ways, sid = st.ways(), st.store_id()
    held = store.keyring_get(sid)
    if held:
        try:
            mine = next((n for n, k in ways if k == store.public_of(held)), None)
        except KiwiError:
            mine = None
        if mine:
            return mine                     # it could open this store before
    secret, public = store.keygen(st.pq())
    if not store.keyring_put(sid, secret):
        return None
    name = re.sub(r"[^a-z0-9-]", "-", name.lower()).strip("-")[:24] or "computer"
    base, n = name, 2
    while any(w == name for w, _k in ways):
        name, n = "%s-%d" % (base, n), n + 1
    st.add(name, public)
    return name


def restore_copy(args, name, data, into):
    """A fleet with a store, from its copy: the recovery key opens it, and this computer gets
    a key of its own for the store. Returns the restored fleet file's path."""
    identity = getattr(args, "identity", "") or backupmod.recovery_key(args.recovery_file, args.passphrase_file)
    fleet_name, files = backupmod.restore_copy(data, identity, into, getattr(args, "unsigned", False))
    fleet_path = os.path.join(into, fleet_name)
    util.say("restored %d files from %s into %s" % (len(files), name, into))
    st, made = store.Store(into), backupmod.made_at(data)
    again = [n for n, _k in st.ways() if n not in NOT_REMOVED]
    if again:                               # (nothing here can tell who was removed since: a person does)
        util.warn("these controllers of the network backup%s open the secret store again: %s. Remove who was removed since: %s"
                  % (" of %s" % util.at(made, "%d %b %Y %H:%M") if made else "", ", ".join(again),
                     util.do("Controllers, Remove", "kiwi-server secrets remove %s NAME" % typed_path(fleet_path))), "restored-controllers")
    if os.path.isdir(st.runtime()):         # one place in memory per store: opening this one would take the other's
        util.say("this network's secret store is open on this controller already, from another folder, so this one stays closed: "
                 "kiwi-server secrets close there, then kiwi-server secrets open %s" % fleet_path)
        return fleet_path
    st.unlock(identity)
    for n in st.one_key_each(recovery=store.public_of(identity)):
        util.warn("this network backup had two keys for %s: one is left" % n)
    if backupmod.roles_restored(fleet_path, st) == "again":
        util.say("this network backup knows no controller's person: on the control page, log in with the network password and set "
                 "them under Controllers. Until then only the network password and the recovery key are an admin's")
    way = keyring_way(st, socket.gethostname().split(".")[0])
    if way:
        util.say("the secret store is open, and this controller's keyring holds a controller key for it now (%s)" % way)
    else:
        util.warn("no keyring took a controller key: opening the secret store will ask for the recovery key")
    if any(f.startswith("outside/") for f in files):
        util.say("files that lived outside the fleet file's folder are under %s/outside — point the settings at them" % into)
    util.say("next: kiwi-server list %s — are these your machines?" % typed_path(fleet_path))
    util.say("then: kiwi-server status %s" % typed_path(fleet_path))
    return fleet_path


def fetch_secrets(recovery_file):
    """(recovery key, the network password) for `restore --fetch`: typed; or both on stdin, a line each (an app)."""
    if sys.stdin.isatty():
        import getpass
        return backupmod.recovery_key(recovery_file, None), getpass.getpass("network password (as it was last): ")
    lines = sys.stdin.read().splitlines() + ["", ""]
    if recovery_file or os.environ.get("KIWI_RECOVERY_KEY"):
        lines.insert(0, backupmod.recovery_key(recovery_file, None))
    if not lines[0].strip() or not lines[1].strip():
        raise KiwiError("restore --fetch needs the recovery key and the network password: typed, or a line each on stdin")
    return "".join(lines[0].split()).upper(), lines[1]


def offsite_host_key(url, said=None, runner=subprocess.run):
    """The known_hosts line of an SFTP offsite host whose key a person confirmed: by its fingerprint (`said`, as the offsite
    host's provider shows it), or typed yes to it here. Nothing else: the password goes only to that one."""
    from . import offsite as offsitemod
    keys = offsitemod.host_keys(url, runner)
    if said:
        line = next((ln for ln, fp in keys if fp.split()[0] == said.strip()), None)
        if not line:
            raise util.NamedError("offsite-host-key", "the SFTP server shows %s, not %s: nothing was sent there"
                                  % (", ".join(fp for _ln, fp in keys), said.strip()))
        return line
    for _ln, fp in keys:
        util.say("the SFTP server's host key: %s" % fp, "offsite-host-key")
    if not sys.stdin.isatty():
        raise util.NamedError("offsite-host-key", "confirm the SFTP server's host key first: --offsite-host-key %s" % keys[0][1].split()[0])
    if input("is it the one your offsite host's provider shows? (yes/no) ").strip().lower() != "yes":
        raise KiwiError("not confirmed: nothing was sent there")
    return keys[0][0]


def offsite_secrets(recovery_file):
    """(recovery key, the offsite host's password) for `restore --offsite`: KIWI_OFFSITE_PASSWORD, typed, or a line each on stdin."""
    pw = os.environ.get("KIWI_OFFSITE_PASSWORD")
    if sys.stdin.isatty():
        import getpass
        return backupmod.recovery_key(recovery_file, None), pw or getpass.getpass("the offsite host's password: ")
    lines = sys.stdin.read().splitlines() + ["", ""]
    if recovery_file or os.environ.get("KIWI_RECOVERY_KEY"):
        lines.insert(0, backupmod.recovery_key(recovery_file, None))
    if pw:
        lines.insert(1, pw)
    if not lines[0].strip() or not lines[1]:
        raise KiwiError("restore --offsite needs the recovery key and the offsite host's password: typed, or a line each on stdin")
    return "".join(lines[0].split()).upper(), lines[1]


def keep_offsite_host_key(fleet_path, url, line):
    """The SFTP host key confirmed at a restore, into the restored network: its backup server takes that one and no other."""
    from . import offsite as offsitemod
    try:
        text, names = offsitemod.keep_host_key(util.read_text(fleet_path), url, line)
    except OSError:
        return
    if text is None:
        util.warn("the SFTP host key could not be written into %s: set Offsite host key yourself: %s" % (fleet_path, line))
    elif names:
        util.write_text(fleet_path, text, 0o600)
        util.say("%s keeps the confirmed SFTP host key of its offsite host" % ", ".join(names))


def cmd_restore(args):
    if not args.archive and not args.ssh and not args.fetch and not getattr(args, "offsite", None):
        raise KiwiError("give a network backup file, --fetch ADDRESS of a machine of the network (--ssh user@node where this controller "
                        "has its SSH key), or --offsite URL of a backup server's offsite host")
    line = None
    if getattr(args, "offsite", None):
        from . import offsite as offsitemod
        if not args.offsite_user:
            raise KiwiError("--offsite needs --offsite-user: the account's user name at the offsite host")
        if offsitemod.where(args.offsite)[0] == "sftp":
            line = offsite_host_key(args.offsite, args.offsite_host_key)
        args.identity, pw = offsite_secrets(args.recovery_file)
        if args.list:
            for n in offsitemod.names(args.offsite, args.offsite_user, pw, args.offsite_ca, line):
                print(n)
            return
        name, data = offsitemod.network_backup(args.offsite, args.offsite_user, pw, args.identity, args.name, args.offsite_ca, line)
        util.say("fetched the network backup of %s from the offsite host" % name[:-4])
        name = "the network backup of %s at the offsite host" % name[:-4]
        into = os.path.abspath(args.into or ".")
        fleet_path = restore_copy(args, name, data, into)
        if line:                # (the restored network's own fleet file, whatever its name)
            keep_offsite_host_key(fleet_path, args.offsite, line)
        return
    if args.fetch:
        from . import copylogin
        args.identity, pw = fetch_secrets(args.recovery_file)
        data = copylogin.fetch(args.fetch, args.identity, pw)
        name = "the network backup of %s" % args.fetch
        util.say("fetched the newest network backup from %s" % args.fetch)
    elif args.archive:
        name, data = os.path.basename(args.archive), util.read_bytes(args.archive)
    else:
        if args.list:
            for n in backupmod.list_remote(args.ssh):
                print(n)
            return
        name, data = backupmod.fetch_remote(args.ssh, args.name)
        util.say("fetched %s from %s" % (name, args.ssh))
    into = os.path.abspath(args.into or ".")
    kind = backupmod.kind(data)
    if kind == "store":
        return restore_copy(args, name, data, into)
    if kind is None:
        raise KiwiError("%s is not a network backup" % name)
    if args.recovery_file:
        util.say("this network backup is of the older kind: a backup passphrase opens it, the recovery key is not used")
    pw = backupmod.passphrase(None, args.passphrase_file)
    files = backupmod.restore(data, pw, into)
    util.say("restored %d files from %s into %s" % (len(files), name, into))
    if any(f.startswith("outside/") for f in files):
        util.say("files that lived outside the fleet file's folder are under %s/outside — point the settings at them" % into)
    util.say("next: kiwi-server validate %s" % os.path.join(into, "fleet.yaml"))


def cmd_render(args):
    _render_or_build(args, build=False)


def cmd_build(args):
    if args.starter:
        build_starter(args)
        return
    if args.output or args.stream or args.base or args.debug_shell:
        raise KiwiError("--output, --stream and --base are for the starter stick (--starter); "
                        "a network's install media go to -o/--output-dir DIR")
    if not args.fleet:
        raise KiwiError("build needs a fleet file: kiwi-server build <network> [machine...], or the starter stick: "
                        "kiwi-server build --starter")
    if not getattr(args, "offline", False) and (join_on_node(args) or build_on_node(args)):
        return
    _render_or_build(args, build=True)


def join_on_node(args):
    """A machine's one-time VPN key from a computer that joined the network's control node: its install media made there,
    where the network's data is the truth. There the key gets an address no peer of a master has, and its group where the
    master has none (join.groupless), made as for the first phone code (Control.media_join_group). Made from this copy, an
    older one gave the key the address of a machine that was joining, and its peers pushed to a master replaced that
    machine's (lab, 26 Dec 2026). False: made here, as ever."""
    from . import controlsync
    if getattr(args, "on_node", False) or os.environ.get("KIWI_CONTROL_HOST"):
        return False
    fleet, roles, ms = load(args)
    if not controlsync.remote_of(fleet.dir) or agentmod.control_host(fleet) is None:
        return False
    # (also where this copy has a key already: the control node's data says whether it is still the one on the masters)
    if not any(joinmod.wanted(h) for h in fleet.select(args.hosts)):
        return False
    try:
        groupless = joinmod.groupless(fleet, _join_master(fleet, roles, ms)[0])
    except KiwiError:
        return False            # (no master: the build here says so)
    util.say("the control node makes the install media: %s" % (
        "their one-time VPN key needs the group %s, which it makes" % accessmod.JOIN_GROUP if groupless
        else "it gives their one-time VPN key an address that is free on the masters"))
    args.on_node = True
    return build_on_node(args)


# what every kind of install media needs at least one of; without them, and without a container to run them in, none is made here
MEDIA_TOOLS = ("butane", "coreos-installer", "xorriso")


def build_on_node(args):
    """Install media made by the network's control node and fetched here, where this computer has no programs for them (a
    Flatpak, a fresh computer) and belongs to one. False: make them here, as ever."""
    from . import controlsync
    tc, asked = make_tc(args), getattr(args, "on_node", False)
    if not asked and (tc.runtime() or any(util.which(t) for t in MEDIA_TOOLS)):
        return False
    fleet, _roles, _ms = load(args)
    if os.environ.get("KIWI_CONTROL_HOST") or not controlsync.remote_of(fleet.dir):
        if asked:
            raise util.Worded("this network's control node is not known here: kiwi-server control join",
                              "this computer has not joined the network's control node: Join as controller")
        return False
    hosts = fleet.select(args.hosts)
    folder = media_dir_for(args, fleet)
    if not asked:
        util.say("this computer has no programs for install media: the control node makes them")
    if getattr(args, "no_backup", False):
        util.warn("--no-backup is for media made on this computer: the control node makes its network backup after them, as "
                  "after every change")
    for h in hosts:
        path, size = controlsync.media_api(fleet.dir, os.path.basename(fleet.path), h.name, folder)
        o = Outputs(folder, h, folder)
        if path == o.iso:
            util.write_text(o.bare_mark, "this ISO carries no role and none of its secrets\n", 0o644)
        util.say("%s: %s (%d MB)" % (h.name, path, size >> 20))
    util.say("done — this install media wipes its machine's disk on boot; label it")
    return True


def build_starter(args):
    """The starter image (docs/design/starter.md): no fleet, no secret, the same for everybody."""
    if args.fleet or args.hosts:
        raise KiwiError("the starter stick has no network in it: kiwi-server build --starter [--output FILE]")
    for flag in ("bare", "offline", "no_backup", "output_dir"):
        if getattr(args, flag, None):
            raise KiwiError("--%s is for a network's install media, not for the starter stick" % {"offline": "self-contained"}.get(flag, flag).replace("_", "-"))
    if args.base and not os.path.isfile(args.base):
        raise KiwiError("no such file: %s" % args.base)
    out = os.path.abspath(args.output or "kiwi-starter.iso")
    util.say("building the starter stick -> %s" % out)
    startermod.build_iso(make_tc(args), out, cache_dir_for(args), stream=args.stream or "stable",
                         base=args.base, debug_shell=args.debug_shell)
    util.say("%s (%d MB): write it to a USB stick, start the machine from it" % (out, os.path.getsize(out) >> 20))


def cmd_toolchain(args):
    tc = make_tc(args)
    sub = args.action or "status"
    if sub == "build":
        tc.build_image(os.path.join(util.home_dir(), "container"))
        return
    st = tc.status()
    data = {"runtime": tc.runtime(), "image": tc.image, "image_present": tc.image_present(),
            "mode": tc.mode, "tools": {t: {"how": h, "why": w} for t, (h, w) in st.items()}}
    if args.porcelain:
        print(json.dumps(data, indent=2))
        return
    print("runtime: %s    image: %s (%s)" % (data["runtime"] or "none", tc.image,
                                             "present" if data["image_present"] else "missing"))
    for t, (h, w) in st.items():
        print("  %-17s %s" % (t, h or "MISSING — " + w))


def cmd_stick(args):
    """Install media onto a USB stick through UDisks2 (stick.py): the computer's password dialog asks where it wants
    to, in the installed app and in the Flatpak; no sudo dd."""
    if not os.path.isfile(args.file):
        raise KiwiError("%s: no such file" % args.file)
    sticks = stickmod.usb_sticks()
    if not args.device:
        if sticks:
            util.say("USB sticks plugged in right now: %s" % ", ".join("%s (%s)" % s for s in sticks))
            util.say("kiwi-server stick %s %s writes it there" % (shown_path(args.file), sticks[0][0]))
        elif sticks is None:
            util.say("the USB sticks could not be listed")
        else:
            util.say("no USB stick is plugged in right now")
        return
    if not args.erase and not sys.stdin.isatty():      # erasing a stick is never taken for granted
        raise KiwiError("writing %s erases everything on %s: run this in a terminal, or with --erase" % (args.file, args.device))
    # the drive asked about is the drive written: another stick under that name later is refused (stick.pin)
    bus = stickmod.Bus()
    objects = bus.objects()
    stickmod.check(objects, args.device, os.path.getsize(args.file))
    drive, _stable, shown = stickmod.pin(objects, args.device)
    what = dict(sticks or ()).get(shown, "")
    if not args.erase:
        fixed = stickmod.not_removable(objects, args.device)
        if fixed:
            util.say("%s is not removable: %s" % (shown, fixed))
        if input("Write %s to %s%s? EVERYTHING ON IT IS ERASED. [y/N]: " % (
                os.path.basename(args.file), shown, " (%s)" % what if what else "")).strip().lower() not in ("y", "yes"):
            util.say("nothing written")
            return
    written = stickmod.write(args.file, args.device, bus=bus, drive=drive,
                             progress=lambda done, total: util.say("%d %% written" % (done * 100 // total)))
    util.say("%s is on %s (%d MB): take the stick out and start the machine from it" % (
        os.path.basename(args.file), shown, written // 10 ** 6))


def cmd_doctor(args):
    checks = []

    def add(name, ok, detail=""):
        checks.append({"name": name, "ok": bool(ok), "detail": detail})

    add("python %d.%d" % sys.version_info[:2], sys.version_info >= (3, 9), "3.9 or newer needed")
    try:
        import yaml  # noqa: F401
        add("python3-pyyaml", True)
    except ImportError:
        add("python3-pyyaml", False, "install python3-pyyaml (rpm-ostree install / pip install --user pyyaml)")
    add("python3-jinja2 (renders the modules)", modmod.jinja2 is not None,
        "" if modmod.jinja2 else "pip install --user jinja2  or  rpm-ostree install python3-jinja2")
    add("openssl (the network's CA and host certificates)", bool(util.which("openssl")))
    add("awk (unlock tunnels: a new address of a site)", bool(util.which("awk")))
    add("ssh (apply, status, device add and the network backup reach the machines over it)", bool(util.which("ssh")),
        "" if util.which("ssh") else "install openssh-clients (Fedora) / openssh-client (Debian)")
    try:
        util.sha512_crypt("probe", "kiwikiwikiwikiwi")
        add("password hashing", True)
    except KiwiError as e:
        add("password hashing", False, str(e))
    try:
        roles = rolesmod.discover()
        add("roles", True, ", ".join(roles))
    except KiwiError as e:
        add("roles", False, str(e))
    try:
        ms = modmod.discover()
        add("modules", True, ", ".join(ms.names()))
    except KiwiError as e:
        add("modules", False, str(e))
    tc = make_tc(args)
    rt = tc.runtime()
    add("container runtime", bool(rt), rt or "neither podman nor docker — native tools only")
    if rt:
        add("toolchain image %s" % tc.image, tc.image_present(), "" if tc.image_present() else "kiwi-server toolchain build")
    for t, (h, w) in tc.status().items():
        add(t, bool(h), h or w)
    compose = False
    if util.which("docker"):
        compose = subprocess.run(["docker", "compose", "version"], capture_output=True).returncode == 0
    add("docker compose (optional, validates rendered Compose files)", compose)
    add("shellcheck (optional, lints rendered scripts)", bool(util.which("shellcheck")))
    gui = False
    try:
        import gi
        gi.require_version("Gtk", "4.0")
        gi.require_version("Adw", "1")
        gui = True
    except (ImportError, ValueError):
        pass
    add("GTK4 + libadwaita (for Kiwi Server)", gui, "" if gui else "headless is fine; the CLI does everything")
    optional = ("shellcheck", "GTK4", "container", "toolchain", "docker compose")
    ok = all(c["ok"] for c in checks if not c["name"].startswith(optional))
    if args.porcelain:
        print(json.dumps({"ok": ok, "checks": checks}, indent=2))
        return
    for c in checks:
        print("  %s %s%s" % ("ok " if c["ok"] else "!! ", c["name"], ("  — " + c["detail"]) if c["detail"] else ""))
    print(":: %s" % ("everything needed is here" if ok else "something is missing — see above"))
    if not ok:
        sys.exit(1)


def cmd_agent(args):
    """A kiwi-server that stays running beside the app and answers its reading commands (agent.py)."""
    from . import agent
    agent.serve(args.parent)


def cmd_version(_args):
    print("kiwi-server %s" % VERSION)


# when a device last shook hands with a master's VPN server: its public key asked, never `wg show dump`
SEEN_SH = """[ -f /etc/kiwi-server/stack.env ] && . /etc/kiwi-server/stack.env
rt=${STACK_RUNTIME:-podman}
"$rt" exec "${STACK_PREFIX:-km}-vpn-server" wg show wg0 latest-handshakes 2>/dev/null | awk -v k=%s '$1 == k { print $2 }'
"""


def device_public_key(fleet, name, master=None):
    """A device's WireGuard public key: its .pub (a key made on the phone), else from its config's private key. `master`: the
    one it has there (a desktop of the network has a key of its own on each master in use, conf_stem)."""
    stem = conf_stem(fleet, master, name) if master is not None else name
    if stem != name and any(os.path.isfile(fleet.resolve_path("secrets/devices/%s.%s" % (stem, x))) for x in ("pub", "conf")):
        name = stem
    pub = fleet.resolve_path("secrets/devices/%s.pub" % name)
    if os.path.isfile(pub):
        return util.read_text(pub).strip()
    conf = fleet.resolve_path("secrets/devices/%s.conf" % name)
    if not os.path.isfile(conf):
        raise KiwiError("there is no device called %s" % name)
    key = wgeasy.private_key(util.read_text(conf))
    if not key:
        raise KiwiError("%s: its config has no key to tell it by" % name)
    return wgeasy.public_key(key)


def device_seen(fleet, name, run=None):
    """{master: when the device last shook hands with its VPN server (seconds since the epoch), 0: never, None: the
    master did not answer}. The add-a-device page's live row asks this until the phone is on (backlog 83)."""
    run = run or remote.run
    out = {}
    for m in fleet.masters():
        key = device_public_key(fleet, name, m)
        try:
            said = run(remote.reach(m), SEEN_SH % shlex.quote(key), timeout=30).decode(errors="replace").split()
        except KiwiError:
            out[m.name] = None
            continue
        out[m.name] = int(said[0]) if said and said[0].isdigit() else 0
    return out


_VPN_SERVER_SH = """[ -f /etc/kiwi-server/stack.env ] && . /etc/kiwi-server/stack.env
rt=${STACK_RUNTIME:-podman} c=${STACK_PREFIX:-km}-vpn-server bad= k=@KEY@
f=${STACK_DIR:-/home/user/docker}/$c/wg0.conf
"""
# the list first, then the interface: what the VPN server loads in between is without the key too
CUT_SH = _VPN_SERVER_SH + wgplain.NEVER_LOAD_SH + """"$rt" exec "$c" wg set wg0 peer "$k" remove || bad=1
[ -z "$bad" ]
"""
# plain WireGuard sees the shorter list within ten seconds and loads the key; wg-easy is told to
UNCUT_SH = _VPN_SERVER_SH + wgplain.LOAD_AGAIN_SH + """"$rt" exec "$c" bash -c '[ "${KIWI_WG:-}" = plain ] || wg syncconf wg0 <(wg-quick strip wg0)' || bad=1
[ -z "$bad" ]
"""


# on a second master that is a standby master again, until its next apply: its VPN server may not run any more, and takes nobody then
CUT_LEFT_SH, UNCUT_LEFT_SH = (sh.replace('"$rt" exec', """n=$("$rt" ps --format '{{.Names}}') || bad=1
! printf '%s\\n' "$n" | grep -qxF "$c" || "$rt" exec""") for sh in (CUT_SH, UNCUT_SH))


def cut_left(fleet, host, name, run=None, undo=False):
    """A device or desktop off the VPN server of `host` (masters.changing), by the key it has there: whether that is done."""
    script = (UNCUT_LEFT_SH if undo else CUT_LEFT_SH).replace("@KEY@", shlex.quote(mastersmod.key_left(fleet, host.name, name)))
    try:
        (run or remote.run)(remote.reach(host), script, timeout=30)
        return True
    except KiwiError:
        return False


def device_cut(fleet, name, run=None, undo=False):
    """A device off every master's VPN server now, and not loaded there again (wgplain.NEVER_LOAD_SH): {master: whether that is
    done}. Only what is on the masters: no file of the network changes, so this waits for no job. `device remove` then takes it
    out of the network's data. `undo`: it stays after all, its key is loaded again. The standby masters carry the same peers and
    get the same list, for the day one takes over; they are not in the answer (a standby's VPN server does not run). One that was a
    master in use until lately is: it runs with its own keys and peers until its next apply (masters.changing)."""
    run = run or remote.run
    left = [b for b in mastersmod.changing(fleet) if mastersmod.key_left(fleet, b.name, name)]

    def one(m, of):
        try:
            key = shlex.quote(device_public_key(fleet, name, of))
            run(remote.reach(m), (UNCUT_SH if undo else CUT_SH).replace("@KEY@", key), timeout=30)
            return True
        except KiwiError:
            return False
    device_public_key(fleet, name)              # (no such device: said before anybody is asked)
    masters = fleet.masters()
    asked = [(m, m) for m in masters] + [(b, m) for m in masters for b in fleet.standbys(m.name)]
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, len(asked))) as pool:     # (at once: one that is off takes its time)
        done = list(pool.map(lambda x: one(*x), asked))
        there = list(pool.map(lambda b: cut_left(fleet, b, name, run, undo), left))
    return dict({m.name: ok for (m, _of), ok in zip(asked, done[:len(masters)])}, **{b.name: ok for b, ok in zip(left, there)})


def cmd_update(args):
    """`update [machine…]`: Update network, as the control page's button and Kiwi Server's. With a control node, its
    update job there (its own newer release first, then the machines one after the other). Without one, here what that
    job runs: apply --update --careful --reboot over the machines that are set up, the control node's own last."""
    fleet, _roles, _ms = load(args, need_roles=False)
    fleet.select(args.hosts)                    # a name that is no machine of it: said here, with a guess
    if getattr(args, "dry_run", False):         # only say: the preview of the machines it would take, asked from here
        a = build_parser().parse_args(update_argv(args.fleet, fleet, args.hosts) + ["--dry-run"])
        for k in ("output_dir", "cache", "toolchain", "image", "porcelain", "quiet", "verbose"):
            setattr(a, k, getattr(args, k))
        return cmd_apply_or_preview(a)
    if forward_to_control(fleet, "update", args.hosts, ""):
        return
    nodes = control_hosts(fleet)
    if nodes and not (os.environ.get("KIWI_NO_FORWARD") or os.environ.get("KIWI_CONTROL_HOST")):
        # (review of #746: it updated from here while the node keeps the network's data and runs its own update)
        raise util.Worded("this network has a control node (%s): join it as a controller (kiwi-server control join %s "
                          "<controller invite from its control page>), or set KIWI_NO_FORWARD=1 to update from here"
                          % (", ".join(sorted(nodes)), typed_path(args.fleet)),
                          "this network has a control node (%s): join it as a controller, then its Update network updates it"
                          % ", ".join(sorted(nodes)))
    a = build_parser().parse_args(update_argv(args.fleet, fleet, args.hosts))
    for k in ("output_dir", "cache", "toolchain", "image", "porcelain", "quiet", "verbose"):
        setattr(a, k, getattr(args, k))
    return cmd_apply(a)


def update_argv(path, fleet, hosts=()):
    """The apply that Update network is, run here: the machines as the control node's job takes them
    (control.update_hosts, from `list --porcelain` as the node reads it)."""
    import contextlib
    import io
    from . import control as controlmod
    listed, out, quiet = build_parser().parse_args(["list", path, "--porcelain"]), io.StringIO(), util.QUIET
    util.QUIET = True                           # (a line it says on the way is no JSON)
    try:
        with contextlib.redirect_stdout(out):
            cmd_list(listed)
    finally:
        util.QUIET = quiet
    names = controlmod.update_hosts(json.loads(out.getvalue()).get("hosts") or [], hosts,
                                    control_hosts(fleet) | {os.environ.get("KIWI_CONTROL_HOST")})
    return ["apply", path, "--update", "--careful", "--reboot"] + names


def cmd_network(args):
    """`network use FILE`: the network a command takes when none is named; `network list`: the networks this
    computer knows, and which is the default (front.py)."""
    if args.action == "use":
        path = frontmod.use(args.file)
        util.say("the default network: %s" % shown_path(path))
        if os.environ.get("KIWI_FLEET"):
            util.note("KIWI_FLEET names %s, and wins while it is set" % shown_path(os.environ["KIWI_FLEET"]))
        return
    if args.file:
        raise KiwiError("network list takes no fleet file")
    got = frontmod.listing()
    if args.porcelain:
        print(json.dumps(got, indent=2))
        return
    if not got["networks"]:
        util.say("this computer knows no network: kiwi-server init makes one")
        return
    real = os.path.realpath(got["default"]) if got["default"] else None
    for n in got["networks"]:
        mine = os.path.realpath(n) == real
        print("%s %s%s" % ("*" if mine else " ", shown_path(n), "   (the default: %s)" % got["why"] if mine else ""))
    if not real:
        print("no default: name the network in each command, or kiwi-server network use <fleet file>")


def device_list(args):
    """`device list`: the devices on the VPN as the control page's Devices table and Kiwi Server read them
    (machtable.device_rows): name, VPN group, VPN address, split or full tunnel. From their WireGuard configs in
    secrets/devices; no key is read out."""
    import contextlib
    import io
    from . import machtable
    fleet, _roles, _ms = load(args)
    listed, out, quiet = build_parser().parse_args(["list", args.fleet, "--porcelain"]), io.StringIO(), util.QUIET
    listed.output_dir = args.output_dir         # (-o, as `list` takes it)
    util.QUIET = True                           # (a line it says on the way is no JSON)
    try:
        with contextlib.redirect_stdout(out):
            cmd_list(listed)
    finally:
        util.QUIET = quiet
    folder = fleet.resolve_path("secrets/devices")
    rows = machtable.device_rows(folder, machtable.device_names(folder), json.loads(out.getvalue()))
    if args.porcelain:
        print(json.dumps({"devices": rows}))
        return
    if not rows:
        util.say("no device yet: kiwi-server device add %s <name>" % typed_path(args.fleet))
        return
    width = max(len(r["name"]) for r in rows)
    for r in rows:
        places = ", ".join("%s %s" % (p.get("address") or "-", p.get("master") or "") for p in r["places"])
        print("%s  %-12s %-18s %s%s" % (r["name"].ljust(width), r["group"] or "-", places or r["address"] or "-",
                                        "split tunnel" if r["split"] else "full tunnel",
                                        ", exit %s" % r["internet"] if r["internet"] else ""))


def cmd_device(args):
    """`device add|remove NETWORK NAME`, `device seen NETWORK NAME` and `device qr FILE`: the word list's names
    (8 Dec 2026) for `enroll`, `enroll --remove` and `qr`, which keep working."""
    if getattr(args, "this_computer", False):       # the front makes it `connect` before the parser sees it
        raise KiwiError("device %s --this-computer: write the option out in full" % args.action)
    if args.action == "seen":
        if not args.name:
            raise KiwiError("which device? kiwi-server device seen <network> <name>")
        fleet, _roles, _ms = load(args)
        seen = device_seen(fleet, args.name.strip().lower())
        if args.porcelain:
            print(json.dumps({"name": args.name, "seen": max([t for t in seen.values() if t] or [0]), "masters": seen}))
            return 0
        for m, t in seen.items():
            util.say("%s on %s: %s" % (args.name, m, "no answer" if t is None else "not seen yet" if not t
                                       else "last handshake %d s ago" % max(0, int(time.time()) - t)))
        return 0
    if args.action == "cut":
        if not args.name:
            raise util.Worded("which device? kiwi-server device cut <network> <name>", "Which device?")
        fleet, _roles, _ms = load(args)
        cut = device_cut(fleet, args.name.strip().lower(), undo=args.undo)
        if args.porcelain:
            print(json.dumps({"name": args.name, "masters": cut}))
        else:
            for m, done in cut.items():
                util.say("%s on %s: %s" % (args.name, m, ("on its VPN server again" if args.undo else "off its VPN server") if done
                                           else "no answer: still %s it" % ("off" if args.undo else "on")))
            from . import clientagent, near
            if not args.undo and near.carriers(fleet):       # (near.py: the nodes know no cut)
                util.say("A %s at home stays connected to the nodes of its site until it is removed: kiwi-server device remove %s %s"
                         % ("PC" if args.name.strip().lower() in clientagent.names(fleet) else "phone", typed_path(args.fleet),
                            args.name.strip().lower()))
        return 0 if all(cut.values()) else 1
    if args.action == "qr":
        args.file, args.fleet = args.fleet, None        # no fleet: nothing for save_store to write
        return cmd_qr(args)
    if args.action == "list":
        return device_list(args)
    if not args.name:
        raise KiwiError("which device? kiwi-server device %s <network> <name>" % args.action)
    args.remove = args.action == "remove"
    return cmd_enroll(args)


def cmd_completion(_args):
    """What bash completion offers, asked once per shell by data/bash-completion/kiwi-server, so that it offers what
    this release takes: a line for each command and for each action of one, tab-separated: the command, the action
    (- for the command itself), its options, and `old` for an action the help does not list (an old name, an inner one)."""
    from . import actions as actionsmod
    for name, sub in sorted(frontmod._subs(build_parser()).items()):
        cmd, acts = sub.prog.split()[-1], sub._option_string_actions

        def line(action, options, old=""):
            print("\t".join((name, action, " ".join(o for n in options for o in acts[n].option_strings), old)))
        if cmd not in actionsmod.ACTIONS:
            line("-", [a.option_strings[0] for a in sub._actions if a.option_strings and a.help is not argparse.SUPPRESS])
            continue
        rows = actionsmod.ACTIONS[cmd]
        line("-", tuple(rows.get("", ("", "", ""))[2].split()) + actionsmod.EVERY + ("--help",))
        for action, (_usage, what, opts) in rows.items():
            if action:
                line(action, tuple(opts.split()) + actionsmod.EVERY + ("--help",), "" if what else "old")
        for old, new in actionsmod.OLD_NAMES.get(cmd, {}).items():
            line(old, tuple(rows[new][2].split()) + actionsmod.EVERY + ("--help",), "old")


def cmd_adopt_any(args):
    """`adopt NETWORK MACHINE --as USER@ADDR` (a machine that runs Debian), or `adopt NETWORK ADDRESS --code
    CODE --preset P` (a machine the starter stick runs; the word list's name for `take-in`, which keeps working)."""
    if args.code:
        if not args.preset:
            raise KiwiError("adopt --code: which preset? --preset %s" % "|".join(sorted(_setup_presets())))
        args.address = args.host
        return cmd_take_in(args)
    if not getattr(args, "as"):
        raise KiwiError("adopt: --as USER@ADDR (a machine that runs Debian), or --code CODE --preset P "
                        "(a machine the starter stick runs)")
    return cmd_adopt(args)


def _setup_presets():
    from . import setup as setupmod
    return setupmod.PRESETS


# the word list's names for actions (8 Dec 2026); the old names keep working
NEW_ACTIONS = {"secrets": {"open": "unlock", "close": "lock", "rekey": "move-pq"}, "control": {"events": "watch"}}
# One way to look first (the review of 1 Dec 2026, item 5): --dry-run only says, on every command that has it, and
# wins over --yes (main); --yes does it without asking, and is taken where a command asks nobody anyway.
DRY_RUN = "only say what it would do: nothing is changed, also with --yes"
YES_ANYWAY = "do it without asking, as it does anyway (so that --yes and --dry-run stand on the same commands)"


USAGE = frontmod.TITLE + "\n\n" + frontmod.NETWORK_RULE + """

  kiwi-server init [fleet.yaml]                 a new network: the first-run setup (--example: the commented example)
  kiwi-server add <network> master|node|bare|standby [name]
                                                a new machine, named after a fruit dish (master) or a fruit;
                                                standby: a standby master
  kiwi-server names [network]                   free names for new machines, as JSON
  kiwi-server validate <network> [machine...]   check it (exit 2 on errors)
  kiwi-server list <network>                    machines and what has been generated
  kiwi-server show <network> <machine>          the effective configuration of one machine
  kiwi-server render <network> [machine...]     role scripts, Compose files, Butane/Ignition or preseed
  kiwi-server build <network> [machine...]      render, then the install media per machine: the base system
                                                (--self-contained: the role and its secrets too)
  kiwi-server build --starter [--output FILE]   the starter stick: one ISO for any machine, no network in it; the network starts on its page
  kiwi-server script <network> <machine>        print the script for any machine: the base system (--self-contained: the role and its secrets too)
  kiwi-server ca <network>                      the network's CA (created on first use)
  kiwi-server openwrt <network> --wireguard FILE [--full] | --via NODE|IP
                                                a uci script that puts an OpenWrt router on the VPN
  kiwi-server apply <network> <machine...>      render again and run the role script on a running machine (SSH)
  kiwi-server update <network> [machine...]     Update network: on its control node, else here (apply --update --careful --reboot)
  kiwi-server next <network> [machine] [--yes]
                                                the next step of building the network, done: run it again until all runs
  kiwi-server adopt <network> <machine> --as USER@ADDR
                                                a board that runs Debian already becomes the machine, then it is applied
  kiwi-server adopt <network> <address> --code CODE --preset P [--name N]
                                                a machine the starter stick runs, waiting on site: adopted and set up
                                                (old name: take-in)
  kiwi-server serve <network> [--listen A:P]    the control node: the control page and API (--set-password first)
  kiwi-server accounts <network> invite|requests|accept|deny|create|link|list|delete …
                                                the network's accounts: invite codes, sign-up requests, accounts, reset links
  kiwi-server signup serve|invite|requests|…    the accounts' sign-up page, in the accounts app's container
  kiwi-server device add|remove <network> <name> [--group G] [--split] [--public-key KEY] [--qr]
                                                a device (a phone, tablet, laptop or router) on the VPN, through the
                                                master's wg-easy; a node's config goes to secrets/ (old name: enroll)
  kiwi-server device list <network>             the devices on the VPN: VPN group, VPN address, split or full tunnel
  kiwi-server device seen <network> <name>      when a device last shook hands with each master's VPN server
  kiwi-server device qr <file> [--png|--svg]    a device's WireGuard config as a QR code, for the Kiwi app or the
                                                WireGuard app (old name: qr)
  kiwi-server control push|pull <network>       the network data to the control node, or back (encrypted)
  kiwi-server control join <network> <link>     Join as controller, with a controller invite from the control page
  kiwi-server control invite <network>          makes that controller invite here, for one more controller
  kiwi-server control invites <network> [--withdraw ID]
                                                the controller invites that are out; --withdraw voids one
  kiwi-server control add <network> phone|vpn|desktop|managed <name> [--group G] [--manage] [--traffic network] [--tunnel-choice on]
                                                add a device or a desktop through the control node (with --manage
                                                a controller too: a phone gets one QR code for the Kiwi app)
  kiwi-server control settings <network>        changed settings (JSON on stdin) to the control node, as its Settings
                                                saves them; then this copy follows (Kiwi Server's Save)
  kiwi-server control push|pull|join <network> --dir FOLDER
                                                the same through a synced folder (Nextcloud, …);
                                                then control requests|accept|deny <network> [name]
  kiwi-server control diff|ring|activity|run|events|ack|order|orders <network> …
                                                the control node: this network data against its own; its Tang servers;
                                                the audit log; a job; its events as they come (old name: watch);
                                                acknowledge an incident; a job for a machine agent, and the jobs it has
  kiwi-server ram-watch <network> [machine...]
                                                send the role to a RAM master that booted (--timer on: every minute)
                                                (old name: watch)
  kiwi-server status <network> [machine...]     what the machines report: role applied, Compose project status
  kiwi-server container <network> <machine> <name> restart|stop|start|logs|go-back|forget
                                                one container of a machine by hand, e.g. kn-nginx (old name: service)
  kiwi-server history <network> <machine> [--days N]
                                                what the machine itself remembers: applies, updates, its runbook, backups, starts
  kiwi-server ai key|models|load|connect|bench <network> <machine> [MODEL...]
                                                the local AI: its API key, its models, loading one, a benchmark;
                                                connect --apply sets up OpenCode on this computer
  kiwi-server ring <network> <name> off|on
                                                a Tang server's own switch: off, it answers nobody and its machines
                                                wait for Unlock disk; on again (docs/design/unlock.md)
  kiwi-server runbook <network> [--dry-run]     unreachable machines and what their runbook allows done (old name: gone)
  kiwi-server remove <network> <machine> [--yes] [--erase]
                                                a machine leaves for good: off the VPN, out of the fleet file
  kiwi-server delete-network <network> [--dry-run]
                                                every machine of it erased, the control node last; asks for its name
  kiwi-server connect <network> [--name N] [--remove]
                                                this computer on the network: VPN connection, names, certificates
  kiwi-server desktop add|invite|install|iso|list|remove|policy <network> [name] [--vpn] [--here|--ssh U@A]
                                                a desktop: its Kiwi Agent reports to the control node; policy: its
                                                Clevis policy (old name: client)
  kiwi-server logins <network> [machine...]     the services to log in to: address, user name and password
  kiwi-server ssh-config <network> [--write]    ssh's own configuration for the machines: `ssh papaya` with the network's SSH key
  kiwi-server ssh <network> <machine> [command...]   a shell on a machine; the audit log names who logged in
  kiwi-server secrets show <network> <machine> [setting]
                                                print a machine's password (no setting: their names)
  kiwi-server secrets init|open|close|status <network>
                                                the secret store: secrets/ as one encrypted file, opened into memory
                                                (old names: unlock, lock)
  kiwi-server secrets admin-password <network>
                                                the console password into the secret store, its hash in the fleet file
  kiwi-server secrets rekey <network> --hybrid [--delete-old]
                                                a classic secret store rekeyed to hybrid keys (classical and post-quantum
                                                combined), if you choose (old name: move-pq)
  kiwi-server mtu <network> <node|device|address> [--write]
                                                measure a tunnel's real MTU; say what to set
  kiwi-server vps login <network>               log in to netcup's API, in a browser
  kiwi-server vps list|probe <network> [server]
                                                netcup's servers; what one really is, its disk among them
  kiwi-server vps install <network> <machine>   wipe a netcup server and install the machine's built ISO
  kiwi-server vps snapshot|snapshots|revert <network> <machine>
                                                netcup's server snapshots: take one while it runs, list, go back (--name)
  kiwi-server vps rescue <network> <machine> --name on|off
                                                netcup's rescue system for a server that no longer starts (its disk untouched)
  kiwi-server backup <network> [machine...]     the network backup: the fleet file's folder, encrypted, to its nodes (or --local DIR)
  kiwi-server restore --ssh user@node [--into DIR]
                                                restore the network backup on a fresh machine (or restore FILE)
  kiwi-server prune <network> [machine...] [--dry-run]
                                                old backups off the backup servers
  kiwi-server preview <network> [machine...]    what an apply would change and restart, before an update (old name: plan)
  kiwi-server check <network>                   the name check, after an update: every name over HTTPS, DNS, the exit
  kiwi-server backups <network> <machine> [module...]
                                                a machine's backups; --now (back up now), --restore [--time TIME]
  kiwi-server recovery <network>                Recovery plan: could the network come back, and what to do
  kiwi-server compliance <network> [--lang de|en] [--out DIR | --zip FILE]
                                                documents for audits, as drafts: measures, record of processing activities, crypto, backups
  kiwi-server link <network> <other network>    link two networks (then share with: access) (old name: federate)
  kiwi-server link <network> --invite|--accept FILE
                                                the same between two admins, by link files
  kiwi-server link <network> --ca NETWORK       a linked network's CA certificate, for your devices to import
  kiwi-server access <network> [group] [what…]
                                                Access rules: what a VPN group or a linked network may reach
  kiwi-server onion <network> [service.machine]
                                                onion services: a service for anyone with Tor, or with client authorization
  kiwi-server disks <network> <machine>         the machine's disks, and the line that mounts a data disk
  kiwi-server disks <network> <machine> <disk> --use [--keep | --erase NAME --mark MARK]
                                                Use for data: a disk becomes a data disk (an empty one gets a
                                                filesystem; one with data is kept as it is, or erased with its name typed)
  kiwi-server sshca <network> [sign KEY|trust]
                                                the network's SSH CA: host certificates, short-lived SSH certificates
  kiwi-server nbde <network>                    Disk unlock: which Tang servers unlock which machine (network unlock, NBDE)
  kiwi-server unlock <network> <machine>        unlock its disk at boot: forward a Tang server into its initramfs
                                                (--manual: type its LUKS password)
  kiwi-server rotate <network> [ssh|seed|machine-key [NAME]|ring NAME|ring all|ca|wireguard MASTER]
                                                rotate keys: what is due, or one kind (ca and wireguard in steps:
                                                --finish; wireguard --switch between)
  kiwi-server wake <network> <machine>          Wake-on-LAN: another machine of its LAN starts it
  kiwi-server netboot <network> [machine]       reinstall over the network: the netboot app of its site installs it
                                                at its next network boot (PXE; --yes: hand it its installer)
  kiwi-server power <network> <machine> off|restart
                                                power off or reboot it (says first what that means)
  kiwi-server firmware <network> <machine>      the firmware updates fwupd offers (--yes: install them, a reboot
                                                in its maintenance window finishes them; --now: reboot at once)
  kiwi-server move <network> <app> <from> <to>
                                                an app to another machine, with its data, secrets and name (--yes: do it)
  kiwi-server warm-standby <network>            the apps another machine keeps a warm standby of (keep_ready), and
                                                how old each replica is (old name: standby)
  kiwi-server parts <network> [machine...]      for every app, what happens to it when its machine stops (defaults.parts)
  kiwi-server switchover <network> <app>        switch an app over to its warm standby (--yes: do it; --gone: its
                                                machine does not answer) (old name: switch)
  kiwi-server masters <network> [master --in-use | --standby]
                                                the masters in use and their standby masters; --in-use: the standby
                                                master becomes a second master in use, with a range for phones;
                                                --standby: the second master becomes a standby master again
  kiwi-server renumber <network> --vpn-subnet S --domain D
                                                what renumbering the whole network would change (a preview only;
                                                also: move --mesh)
  kiwi-server roles [-v]                        what a machine can become, and which modules that is
  kiwi-server modules [-v]                      the kiwi-v2 modules and their settings
  kiwi-server sources <network> [add|update|remove LINK] | sources new DIR
                                                module sources: modules from other repositories, pinned to a commit
  kiwi-server targets                           coreos, ucore, debian, armbian, coreos-ram: the operating systems
  kiwi-server toolchain [status|build]          the build tools: butane / coreos-installer / xorriso, native or container
  kiwi-server stick <file> [device] [--erase]   install media onto a USB stick (everything on it is erased);
                                                without a device: the USB sticks plugged in now
  kiwi-server doctor                            is everything here?

The same commands by what they act on (the names above keep working; kiwi-server <noun> lists its own):
  kiwi-server machine list|show|add|adopt|remove|restart|off|wake|history ...
                                                the machines (list, show, add, adopt, remove, power, wake, history)
  kiwi-server device add|remove [name] --this-computer
                                                this computer on the VPN (connect, connect --remove)
  kiwi-server data backup|snapshots|restore <machine> [app...]
                                                a machine's data (backups --now, backups, backups --restore)
  kiwi-server data prune [machine...]           old backups off the backup servers (prune)
  kiwi-server network use <fleet file> | list   the default network; the networks this computer knows
  kiwi-server network backup|restore|recovery|renumber ...
                                                the network (backup, restore, recovery, renumber)
  kiwi-server app move|switchover|warm-standby|list ...
                                                the apps (move, switchover, warm-standby, parts)
  kiwi-server disk list|use|unlock <machine>    a machine's disks (disks, disks --use, unlock)

options, where a command reads them (kiwi-server <command> --help says which):
          -o/--output-dir DIR   --cache DIR   --toolchain auto|native|container   --image IMAGE
          --porcelain (JSON)    --quiet       --verbose
"""


# The common options, and the commands each means something for: a command's --help shows those (the review of
# 1 Dec 2026, item 7). Every command still takes all seven, as before: a call that names one where it means nothing
# runs. tests/test_cli_common.py holds each row to what the command's handler reads.
COMMON = {
    "output_dir": "access adopt apply build bundle check connect device list move mtu netboot next old-data onion openwrt power preview "
                  "ram-watch remove render renumber script status switchover take-in update vps",
    "cache": "adopt apply build desktop netboot ram-watch render take-in update",
    "toolchain": "adopt apply build bundle check connect desktop doctor netboot next preview ram-watch render script "
                 "take-in toolchain update",
    "porcelain": "access ai apply backups ca control delete-network desktop device disks doctor enroll firmware history list logins masters modules "
                 "move mtu nbde netboot network notify onion parts power preview recovery remove renumber roles rotate runbook "
                 "secrets show sources status targets toolchain unlock update validate vps warm-standby",
    "verbose": "modules roles",     # (and where --toolchain means something: the build tools' command lines)
}
COMMON["image"] = COMMON["toolchain"]
COMMON["verbose"] += " " + COMMON["toolchain"]
COMMON = {dest: frozenset(names.split()) for dest, names in COMMON.items()}
SAY_NOTHING = frozenset(("help", "names", "qr", "targets", "version"))       # print their answer, and no line beside it


def build_parser():
    def common(s, name):
        def text(dest, words):
            return words if name in COMMON[dest] else argparse.SUPPRESS
        s.add_argument("-o", "--output-dir", metavar="DIR",
                       help=text("output_dir", "rendered files and install media into DIR (default: output/ beside the fleet "
                                               "file; rendered files in memory while the secret store is open)"))
        s.add_argument("--cache", metavar="DIR",
                       help=text("cache", "where downloaded install images are kept (default: ~/.cache/kiwi-server)"))
        s.add_argument("--toolchain", choices=("auto", "native", "container"), default="auto",
                       help=text("toolchain", "the build tools: the ones installed here, the ones in the container image, "
                                              "or auto (the default): installed ones first"))
        s.add_argument("--image", metavar="IMAGE",
                       help=text("image", "the container image with the build tools (default: %s)" % tcmod.IMAGE))
        s.add_argument("--porcelain", action="store_true", help=text("porcelain", "the answer as JSON, for a program"))
        s.add_argument("--quiet", action="store_true",
                       help=argparse.SUPPRESS if name in SAY_NOTHING else "leave out the lines that start with ::")
        s.add_argument("-v", "--verbose", action="store_true",
                       help=text("verbose", "the settings of each too" if name in ("modules", "roles")
                                 else "show the command line of each build tool"))

    p = argparse.ArgumentParser(prog="kiwi-server", add_help=False, usage=USAGE)
    p.add_argument("-h", "--help", action="store_true")
    p.add_argument("--version", action="store_true")
    sp = p.add_subparsers(dest="cmd")

    def sub(name, fn, **kw):
        # `kiwi-server <cmd> -h` shows that command's own line and options
        line = next((ln.strip() for ln in USAGE.splitlines() if ln.strip().startswith("kiwi-server %s " % name)
                     or ln.strip() == "kiwi-server %s" % name), "kiwi-server %s" % name)
        usage, _, desc = line.partition("   ")
        s = sp.add_parser(name, add_help=True, usage=usage.strip() + " [options]",
                          description=desc.strip() or None, **kw)
        common(s, name)
        s.set_defaults(fn=fn)
        return s

    s = sub("init", cmd_init); s.add_argument("path", nargs="?")
    s.add_argument("--domain", help="the commented example with this domain (default home; .internal, .corp and .mail are the other safe ones)")
    s.add_argument("--example", action="store_true", help="the commented example fleet file instead of the first-run setup's questions")
    s.add_argument("--questions", action="store_true", help="the first-run setup's questions as JSON, with what this controller knows filled in (for Kiwi Server)")
    s.add_argument("--answers", metavar="FILE", help="the answers as JSON (- for stdin) instead of asking")
    s.add_argument("--check", metavar="FILE", help="what is wrong with these answers (JSON, - for stdin), by question: for Kiwi Server")
    s.add_argument("--provider", default=next(iter(providers.PROVIDERS)), choices=list(providers.PROVIDERS),
                   help="the hosting provider for the two options below (default %(default)s)")
    s.add_argument("--provider-login", metavar="FILE", help="log in at the hosting provider through the browser, the token into FILE: for Kiwi Server")
    s.add_argument("--provider-servers", metavar="FILE", help="the servers of the account whose token is in FILE, as JSON: for Kiwi Server")
    s.add_argument("--api", metavar="URL", help=argparse.SUPPRESS)
    s.add_argument("--all", action="store_true", help="also ask what has an answer that works: names, disks, the operating system, the domain")
    s.add_argument("--no-store", action="store_true", help="no secret store: the keys stay plain files (for a test)")
    s = sub("names", cmd_names); s.add_argument("fleet", nargs="?", metavar="network")
    s = sub("add", cmd_add); s.add_argument("fleet", metavar="network"); s.add_argument("role", choices=["master", "node", "bare", "standby"],
                                                                     help="standby: a standby master")
    s.add_argument("name", nargs="?", help="default: a free fruit (a node) or fruit dish (a master)")
    s.add_argument("--at-boot", choices=("automatic", "planned", "on-demand"), help="At boot: when it unlocks without a person (default: the network's)")
    s.add_argument("--preset", choices=["gateway", "cloud", "minimal"], help="a node's preset: gateway (Gateway), cloud (Files and passwords), minimal (VPN only; the default)")
    s.add_argument("--os", "--target", dest="target", choices=["ucore", "coreos", "debian", "armbian"],
                   help="its operating system (default: the network's); --target is its old name")
    s.add_argument("--address", help="a master: its public IP address or name (vpn-server.wg_host); a node: its static IP address on site")
    s.add_argument("--default-gateway", "--gateway", dest="gateway",
                   help="a node with --address: its default gateway (the router), when no machine of the network names it; "
                        "--gateway is its old name")
    s.add_argument("--lan-address", "--home", dest="home", action="store_true",
                   help="a node on site as Add machine adds one (its LAN address: --address, or the router's); "
                        "--home is its old name")
    s.add_argument("--modules", metavar="A,B", help="with --home: its apps, in place of the preset's")
    s.add_argument("--take-over", metavar="USER@ADDR", help="a node that runs Debian already: added, then adopted (adopt)")
    s.add_argument("--password-stdin", action="store_true", help="with --take-over: its login's password on stdin, used once")
    s.add_argument("--arch", choices=["amd64", "arm64"], help="with --take-over: its processor (a board: arm64)")
    s.add_argument("--accept-plain-disk", action="store_true",
                   help="its disk is not encrypted (an adopted machine, a board's plain disk image) and that is accepted; "
                        "without, such a machine gets no secret")
    s.add_argument("--board", metavar="NAME", help="with --os armbian: the board's name at dl.armbian.com")
    s.add_argument("--builder", metavar="MACHINE", help="with --os armbian: the machine of the network that builds its encrypted "
                                                         "image (without, --accept-plain-disk: Armbian's own image)")
    s.add_argument("--dns", metavar="ADDRESS", help="a node with --address: its DNS server (default: its default gateway)")
    from . import netdelete
    s = sub("delete-network", netdelete.run); s.add_argument("fleet", metavar="network")
    netdelete.options(s)
    s = sub("remove", cmd_remove); s.add_argument("fleet", metavar="network"); s.add_argument("host", metavar="machine")
    s.add_argument("--yes", action="store_true", help="do not ask")
    s.add_argument("--erase", nargs="?", const="", metavar="NAME",
                   help="erase it first: its disks lose their LUKS keys (rented: formatted at its provider), and it powers off. NAME: "
                        "its name again")
    s.add_argument("--lose", metavar="A,B", help="with --erase: the data that is only on this machine and may go, as it is named")
    s.add_argument("--seen", metavar="MARK", help=argparse.SUPPRESS)      # what the page or the app showed when the name was typed (wipe.shown_as)
    s.add_argument("--dry-run", action="store_true", help=DRY_RUN)
    s.add_argument("--master", help="which master, when the network has more than one")
    s.add_argument("--ssh", metavar="USER@ADDR", help="how to reach the master")
    s.add_argument("--api", metavar="URL", help=argparse.SUPPRESS)   # wg-easy reachable directly (tests)
    s = sub("validate", cmd_validate); s.add_argument("fleet", metavar="network"); s.add_argument("hosts", nargs="*", metavar="machine")
    sub("list", cmd_list).add_argument("fleet", metavar="network")
    s = sub("next", cmd_next); s.add_argument("fleet", metavar="network")
    s.add_argument("host", nargs="?", metavar="machine", help="this machine, also when it was set up before: it was installed anew")
    s.add_argument("--yes", action="store_true", help="do the step without asking first")
    s.add_argument("--dry-run", action="store_true", help="only say the next step: nothing is done, also with --yes")
    s.add_argument("--address", "--at", dest="at", metavar="ADDR",
                   help="its IP address right now, for a machine on site that gets its address by DHCP "
                        "(your router's page lists it); --at is its old name")
    s.add_argument("--set-up", action="store_true", dest="set_up",
                   help="LUKS password and set-up only: no media, no provider install (Kiwi Server's Set up); --yes alone erases an unreachable rented server")
    s = sub("show", cmd_show); s.add_argument("fleet", metavar="network"); s.add_argument("host", metavar="machine")
    s = sub("logins", cmd_logins); s.add_argument("fleet", metavar="network"); s.add_argument("hosts", nargs="*", metavar="machine")
    s = sub("ssh-config", cmd_ssh_config); s.add_argument("fleet", metavar="network")
    s.add_argument("--write", action="store_true", help="into ~/.ssh/config.d/ instead of printing it")
    s = sub("ssh", cmd_ssh); s.add_argument("fleet", metavar="network"); s.add_argument("host", metavar="machine")
    s.add_argument("command", nargs=argparse.REMAINDER, help="a command to run there instead of a shell")
    for name, fn in (("render", cmd_render), ("build", cmd_build)):
        s = sub(name, fn); s.add_argument("fleet", nargs="?" if name == "build" else None, metavar="network"); s.add_argument("hosts", nargs="*", metavar="machine")
        s.add_argument("--bare", action="store_true",
                       help="the base system only: the role and its secrets come later with apply (what build does by default)")
        if name == "build":
            s.add_argument("--self-contained", "--offline", dest="offline", action="store_true",
                           help="the role and its secrets on the install media too, for a machine that cannot be reached "
                                "over SSH; --offline is its old name")
            s.add_argument("--on-node", action="store_true",
                           help="built on the control node and fetched here (the default where this computer lacks the media tools)")
            s.add_argument("--starter", action="store_true",
                           help="the starter stick instead: no fleet file, no secret; installs itself and shows the first-run setup")
            s.add_argument("--output", metavar="FILE", help="--starter: where the ISO goes (default ./kiwi-starter.iso)")
            s.add_argument("--stream", choices=("stable", "testing", "next"), help="--starter: the Fedora CoreOS stream (default stable)")
            s.add_argument("--base", metavar="ISO", help="--starter: this Fedora CoreOS live ISO instead of the stream's latest")
            s.add_argument("--debug-shell", action="store_true", help=argparse.SUPPRESS)   # drills: a root shell on ttyS1
        s.add_argument("--no-backup", action="store_true", help="skip the network backup to backup.hosts afterwards")
    s = sub("script", cmd_script); s.add_argument("fleet", metavar="network"); s.add_argument("host", metavar="machine")
    s.add_argument("--self-contained", "--offline", dest="offline", action="store_true",
                   help="the whole role and its secrets, not only the base system; --offline is its old name")
    s.add_argument("--masked", action="store_true",
                   help="the whole role with every secret as •••• and its setting's name (the control page's Inspect)")
    s.add_argument("--compose", action="store_true", help="with --masked: its Compose file instead of its role script")
    s.add_argument("--stdin", action="store_true", help="with --masked: mask what comes on stdin (JSON) instead")
    sub("ca", cmd_ca).add_argument("fleet", metavar="network")
    s = sub("secrets", cmd_secrets); s.add_argument("action", choices=["show", "init", "open", "close", "unlock", "lock", "status", "join", "add", "remove", "copy-key",
                                      "recovery", "autolock", "screen-watch", "password", "admin-password", "keep", "forget",
                                      "rekey", "move-pq"],
                   help="open, close: the secret store (old names: unlock, lock); rekey: to hybrid keys (old name: move-pq)")
    s.add_argument("fleet", metavar="network")
    s.add_argument("--hybrid-keys", "--combined-keys", dest="combined_keys", action="store_true",
                   help="init: hybrid keys (X25519 + ML-KEM-768), the default with age 1.3 or later; --combined-keys is its old name")
    s.add_argument("--classic-keys", dest="classic_keys", action="store_true",
                   help="init: classic keys (X25519) only, for controllers with an older age")
    s.add_argument("--hybrid", action="store_true", help="rekey: to hybrid keys (the only kind it rekeys to)")
    s.add_argument("host", nargs="?", metavar="machine"); s.add_argument("setting", nargs="?", help="e.g. vpn-server.wg_password, or wg_password")
    s.add_argument("--for", default=None, metavar="TIME", help="open: close again after this long unused (default: autolock's idle, 30m; 0: stay open)")
    s.add_argument("--idle", metavar="TIME", help="autolock: close after this long unused, e.g. 15m, 1h; 0: never")
    s.add_argument("--screen", metavar="on|off", help="autolock: close with the screen lock")
    s.add_argument("--password-stdin", action="store_true", help="open, password: the password(s) on stdin, one per line")
    s.add_argument("--off", action="store_true", help="password: the keyring alone opens the secret store again")
    s.add_argument("--identity", metavar="FILE", help="open: a file with the controller key or the recovery key (an age secret key), instead of the keyring; - reads it from stdin")
    s.add_argument("--out", metavar="FILE", help="recovery: the new recovery key into this new file (0600), not on the screen")
    s.add_argument("--make", action="store_true", help=argparse.SUPPRESS)        # recovery, move-pq, for the app: a key, nothing else
    s.add_argument("--delete-old", action="store_true", help="rekey: delete the secret store as it was before the rekey to hybrid keys")
    s.add_argument("--key-stdin", action="store_true", help=argparse.SUPPRESS)   # recovery, move-pq, for the app: that key, kept
    s = sub("mtu", cmd_mtu); s.add_argument("fleet", metavar="network"); s.add_argument("target", help="a node, a device in secrets/devices/, or a VPN address")
    s.add_argument("--master", help="which master, when the network has more than one")
    s.add_argument("--ssh", metavar="USER@ADDR", help="how to reach the machine that measures: the node, or for a device the master")
    s.add_argument("--write", action="store_true", help="a node's result: write wg_mtu into the fleet file")
    s = sub("vps", cmd_vps); s.add_argument("action", choices=["login", "list", "probe", "install", "restart", "snapshot", "snapshots", "revert", "rescue"])
    s.add_argument("fleet", metavar="network")
    s.add_argument("--name", metavar="NAME", help="snapshot: the server snapshot's name (default kiwi-YYYYmmdd-HHMM); revert: the server snapshot to go back to; rescue: on or off")
    s.add_argument("--delete", metavar="NAME", help="snapshots: remove this server snapshot")
    s.add_argument("target", nargs="?", help="a machine of the network, or a server's id, address, name or nickname")
    s.add_argument("--server", help="the netcup server, when the machine does not say (vps.server in the fleet file)")
    s.add_argument("--yes", action="store_true", help="install: wipe the server's disk without asking")
    s.add_argument("--dry-run", action="store_true", help=DRY_RUN)
    s.add_argument("--api", metavar="URL", help=argparse.SUPPRESS)   # a fake netcup (tests)
    s = sub("runbook", cmd_recover, aliases=["gone", "recover"]); s.add_argument("fleet", metavar="network")   # gone: its name until 2.339, recover: in 2.93.0
    s.add_argument("--yes", action="store_true", help=YES_ANYWAY)
    s.add_argument("--status", metavar="FILE", help="what `status --porcelain` said, instead of asking the machines again")
    s.add_argument("--dry-run", action="store_true", help="say what would be done, do nothing, remember nothing")
    s.add_argument("--reports", metavar="DIR", help="the machine agents' reports (the control node's): a machine is unreachable since its last one")
    s.add_argument("--api", metavar="URL", help=argparse.SUPPRESS)   # a fake provider (tests)
    s = sub("notify", cmd_notify); s.add_argument("fleet", metavar="network")
    s.add_argument("--test", action="store_true", help="send one test notification on every channel that is set")
    s.add_argument("--status", metavar="FILE", help="what `status --porcelain` said, instead of asking the machines again")
    s.add_argument("--events", metavar="FILE", help="the control node's automatic actions in this status check (its recover.json)")
    s.add_argument("--restarts", metavar="FILE", help="the machines that came back from a restart nobody planned (the control node's)")
    s.add_argument("--state", metavar="FILE", help="where the problems are kept (default: .kiwi-health.json beside the fleet file)")
    s.add_argument("--no-send", action="store_true", help="keep the state, send nothing")
    s = sub("openwrt", cmd_openwrt); s.add_argument("fleet", metavar="network")
    s.add_argument("--wireguard", metavar="FILE", help="the WireGuard config the master issued for the router (a device)")
    s.add_argument("--full", action="store_true", help="full tunnel: everything through the VPN, not only the VPN subnet (without: split tunnel)")
    s.add_argument("--via", metavar="NODE|IP", help="no tunnel: a static route to a gateway node on the LAN")
    s.add_argument("--name", default="kiwi", help="the interface and zone name on the router (default kiwi)")
    s.add_argument("--apply", metavar="USER@ADDR", help="run the script on the router itself, over SSH (its root login)")
    s.add_argument("--router", metavar="NAME", help="its name on the VPN: it is put on the VPN when it is not")
    s.add_argument("--password-stdin", action="store_true", help="with --apply: the router's password on stdin, used once")
    s = sub("check", cmd_check); s.add_argument("fleet", metavar="network"); s.add_argument("hosts", nargs="*", metavar="machine")
    s.add_argument("--no-public", action="store_true", help="skip the public names (asked from this computer)")
    s.add_argument("--ssh", metavar="USER@ADDR", help="how to reach the master")
    s = sub("preview", cmd_plan, aliases=["plan"]); s.add_argument("fleet", metavar="network"); s.add_argument("hosts", nargs="*", metavar="machine")
    s.add_argument("--ssh", metavar="USER@ADDR", help="how to reach the one machine given, instead of admin@hostname")
    s = sub("apply", cmd_apply_or_preview); s.add_argument("fleet", metavar="network"); s.add_argument("hosts", nargs="*", metavar="machine")
    s.add_argument("--changed", action="store_true",
                   help="every machine with changes not applied yet (its role script is another now), besides those named")
    s.add_argument("--at-once", type=int, metavar="N",
                   help="at most N machines at the same time (default: all that may go together)")
    s.add_argument("--reboot", action="store_true",
                   help="with --careful: reboot a machine whose OS update waits for it; the next waits until it is back (disk unlocked, Tang answering, services OK)")
    s.add_argument("--careful", action="store_true",
                   help="one machine at a time, least important first; checks its services after each, stops at the first failure. For untried changes")
    s.add_argument("--ssh", metavar="USER@ADDR", help="how to reach the one machine given, instead of admin@hostname")
    s.add_argument("--no-run", action="store_true", help="only put the script in place")
    s.add_argument("--new-host-key", action="store_true",
                   help="with --ssh: the machine was installed anew, forget the SSH host key it showed before")
    s.add_argument("--update", action="store_true", help="afterwards, restart the containers a newer container image came for (kiwi-stack update)")
    s.add_argument("--dry-run", action="store_true", help="only say what it would change on each machine, as kiwi-server preview does; nothing is sent to a machine")
    s.add_argument("--yes", action="store_true", help=YES_ANYWAY)
    s = sub("desktop", cmd_client, aliases=["client"])
    s.add_argument("action", choices=["add", "invite", "install", "iso", "list", "remove", "policy", "set", "joined"])
    s.add_argument("fleet", metavar="network")
    s.add_argument("name", nargs="?", help="the desktop: a person's computer with Kiwi Agent (lowercase letters, digits, hyphens)")
    s.add_argument("values", nargs="*", metavar="KEY=VALUE",
                   help="set: its settings, as its Settings on the control page: managed=yes|no, tunnel=full|split|off, tunnel_choice=yes|no, auto_connect=yes|no, "
                        "rings=home,away, apps=org.mozilla.firefox,… (a managed desktop's, from Flathub), and how it is installed: system, keymap, timezone, lang, disk, disk_key=network|own, "
                        "network=dhcp or ADDRESS/PREFIX,GATEWAY[,DNS…], wifi=NAME (its password on stdin), admin_key; "
                        "an empty value puts it back to its default")
    s.add_argument("--here", action="store_true", help="install: on this computer (sudo asks for its password)")
    s.add_argument("--vpn", action="store_true", help="add: on the VPN too; its profile sets the VPN connection up")
    s.add_argument("--tunnel", choices=["full", "split"],
                   help="add, set: full tunnel (a managed desktop's default) or split tunnel; on any other only its config's default")
    s.add_argument("--tunnel-choice", choices=["on", "off"],
                   help="add, set: a managed desktop's person may change its tunnel, full or split, and Auto-connect (default: off)")
    s.add_argument("--managed", action="store_true", help="add: a managed desktop: its people log in with the network's "
                                                         "accounts, without admin rights (docs/design/clients.md)")
    s.add_argument("--group", help="add --vpn: its VPN group, which sets its access (a pentest system: a group of its own)")
    s.add_argument("--system", choices=["silverblue", "bluefin", "bluefin-dx", "phoenix", "phoenix-dx", "phoenix-nvidia", "phoenix-dx-nvidia",
                                         "phoenix-t14amd", "phoenix-dx-t14amd"],
                   help="iso: what is installed (bluefin; phoenix: Bluefin with a Clevis binding: its Tang servers unlock its disk)")
    s.add_argument("--container", metavar="IMAGE", help="iso: another bootc OS image to install, like ghcr.io/ublue-os/aurora:stable")
    s.add_argument("--base", metavar="ISO", help="iso: this Fedora installer ISO, instead of the one kiwi-server fetches (about 1.3 GB, once)")
    s.add_argument("--join-stdin", action="store_true", help=argparse.SUPPRESS)     # the control node's own: its join command on the input
    s.add_argument("--output", metavar="ISO", help="iso: where it goes (NAME-SYSTEM.iso)")
    s.add_argument("--days", type=int, help="iso: how long its enrolment code works (14, at most 14)")
    s.add_argument("--keymap", help="iso: the keyboard at the install and at the LUKS password prompt (us)")
    s.add_argument("--timezone", help="iso: the desktop's time zone (UTC)")
    s.add_argument("--luks-password-file", "--passphrase-file", dest="passphrase_file", metavar="FILE",
                   help="iso: the LUKS password on the install media, for test machines only; --passphrase-file is its old name")
    s.add_argument("--link", action="store_true", help="invite: the short link for Kiwi Agent, not the shell command")
    s.add_argument("--code", action="store_true", help="invite: the enrolment code for Kiwi Agent (as the control page shows it), not the shell command")
    s.add_argument("--admin-key", metavar="FILE", help="iso: an SSH public key: a local admin user `kiwi` who logs in by it only "
                                                       "(the admin's SSH key), and sshd on")
    s.add_argument("--ssh", metavar="USER@ADDR", help="install, remove: on another desktop, over SSH")
    s = sub("qr", cmd_qr); s.add_argument("file", help="a device's WireGuard config")
    s.add_argument("--png", action="store_true", help="a PNG image on standard output")
    s.add_argument("--svg", action="store_true", help="an SVG image on standard output")
    s = sub("control", cmd_control)
    s.add_argument("action", choices=["push", "pull", "diff", "join", "invite", "requests", "accept", "deny", "ring", "activity", "run",
                                      "events", "watch", "ack", "order", "orders", "add", "device", "invites", "controllers", "admins", "settings",
                                      "scim", "spare", "former", "publish", "spare-send", "charge", "take-over", "new-password", "credential-reset", "offboard"],
                   help="events: the control node's events as they come (old name: watch); activity: the audit log; "
                        "ring: its Tang servers; order, orders: a job for a machine agent, and its jobs; add: a device or "
                        "desktop through the control node; device: its tunnel; invites: the controller invites that are out; controllers: the "
                        "controllers the control node knows; settings: changed settings (JSON on stdin) saved there; "
                        "scim: the SCIM token for Entra ID and Okta; spare: the machine that can become the control node; "
                        "former: the control page's names from before that desktops still use; "
                        "publish: a network restored from a network backup reaches the machines (without --yes: only shown); "
                        "take-over: that machine becomes the control node now (asks for the network password); "
                        "new-password: a new network password, with the recovery key; "
                        "credential-reset: that password and the recovery key both lost: a controller asks for new ones; "
                        "offboard: an account's access ends and what it could know is rotated (without --yes: only listed)")
    s.add_argument("fleet", metavar="network")
    s.add_argument("link", nargs="?", help="join: the controller invite from the control page; accept, deny: the controller's name; "
                                           "run: the job (apply, update, status, plan, check, backup …); ack: the incident; "
                                           "order, orders: the machine; add: phone, vpn (a device), desktop or managed; device: its name; "
                                           "scim: new (shown once) or withdraw; spare: the machine, or off; "
                                           "credential-reset: ask, confirm, stop or finish")
    s.add_argument("more", nargs="*", help="credential-reset confirm, stop: the request (NAME@TIME); run: the machines; order: restart|start|stop CONTAINER, or update (a desktop: update, profile, restart, enforce); add: the name")
    s.add_argument("--group", help="add: the VPN group of the device or desktop")
    s.add_argument("--manage", action="store_true", help="add: also a controller (a phone: one QR code for the Kiwi app; a desktop: a controller invite for Kiwi Server)")
    s.add_argument("--traffic", choices=["everything", "network"],
                   help="add, device: everything (full tunnel) or network (split tunnel); add without it: full for a phone or device, split for a desktop")
    s.add_argument("--tunnel-choice", choices=["on", "off"], help="add, device: the person of a managed desktop, or of a phone that is a controller, may change its tunnel (off unless given)")
    s.add_argument("--withdraw", metavar="ID", help="invites: void this controller invite (its id, as the list shows it)")
    s.add_argument("--emergency", choices=["on", "off"], help="admins: the network password for emergencies only (on), or the daily login (off)")
    s.add_argument("--roles", choices=["on", "off"], help="admins: a controller has its person's role (on), or every one is an admin (off)")
    s.add_argument("--remove", metavar="NAME", help="former: end this name; controllers: remove this one (not the one asking); "
                                                    "publish: remove these first (NAME,NAME)")
    s.add_argument("--yes", action="store_true", help="offboard, publish: do it (without: only listed); former: do not ask")
    s.add_argument("--dry-run", action="store_true", help="offboard: only listed, also with --yes")
    s.add_argument("--only", metavar="KEYS", help="offboard: rotate only these, as listed (ssh,seed,luks …); empty: none")
    s.add_argument("--mark", metavar="WHAT=KEY", help="offboard, under way: retry=KEY, skip=KEY or done=KEY of one line")
    s.add_argument("--person", metavar="NAME=ACCOUNT", help="controllers: whose this controller is, for the audit log: an account's "
                                                            "name, shared (whoever is logged in there) or nobody")
    s.add_argument("--admin-here", metavar="NAME=on|off", help="controllers: an account at this shared controller keeps its own role "
                                                               "(on) or is operator at most (off); set from another one")
    s.add_argument("--part", metavar="NAME", help="run: the app (move, switch), the container or the Tang server the job is for")
    s.add_argument("--action", "--at", dest="at", metavar="WHAT",
                   help="run: what to do with it (container: restart, stop, start, start-anyway, go-back, forget) or a backup's time (restore); "
                        "--at is its old name")
    s.add_argument("--gone", action="store_true", help="spare: the other control node is off or gone: automatic jobs start on this one")
    s.add_argument("--unsent", action="store_true", help="diff: against the changes the spare keeps, which it had as the control node and never sent")
    s.add_argument("--number", type=int, help=argparse.SUPPRESS)       # (charge, spare-send: the control node's own)
    s.add_argument("--dir", metavar="FOLDER", help="a synced folder (Nextcloud, …) instead of a control node: push, pull, join")
    s.add_argument("--name", help="join: what this controller is called there (default: its hostname)")
    s.add_argument("--fingerprint", metavar="FP", help="accept: the fingerprint of the key that this controller may have, as it shows it "
                                                       "(without: asked at the terminal)")
    s.add_argument("--address", help="join: where to connect when the control node's name does not resolve here")
    s.add_argument("--to", metavar="MACHINE", help="which control node, when several machines have the control app")
    s.add_argument("--force", action="store_true", help="overwrite a side that changed since the last sync")
    s.add_argument("--keep", choices=["here", "there"], help="push, pull: of a file both sides changed, keep this controller's "
                                                             "(here) or the other's (there); everything else is merged")
    s.add_argument("--identity", metavar="FILE",
                   help="a file with this controller's controller key (an age secret key), instead of the keyring (join writes it)")
    s.add_argument("--ssh", metavar="USER@ADDR", help="how to reach the control node")
    s.add_argument("--by-ssh", action="store_true",
                   help="push, pull: over SSH to the control node's machine, not its control page (its network data damaged, or it was installed anew)")
    s = sub("accounts", cmd_accounts); s.add_argument("fleet", metavar="network"); s.add_argument("what"); s.add_argument("arg", nargs="*")
    s.add_argument("--to", metavar="MACHINE", help="the machine with the accounts app, when there are several")
    s.add_argument("--jabber", action="store_true", help="XMPP's sign-up page instead: its invite codes and sign-up requests")
    s.add_argument("--public", action="store_true",
                   help="the public accounts instead (the app accounts-public: people from outside)")
    s.add_argument("--ssh", metavar="USER@ADDR", help="how to reach it")
    s.add_argument("--uses", type=int, default=1, help="invite: how many accounts the invite code makes (Uses)")
    s.add_argument("--days", type=int, default=14, help="invite: how long the invite code is valid (days)")
    s.add_argument("--note", default="", help="invite: a note, for whom")
    s.add_argument("--only", metavar="APP@MACHINE,…",
                   help="erase: only these apps (as where lists them), else the ticked ones; the account always. export: only these, else all")
    s.add_argument("--yes", action="store_true", help="erase: it cannot be undone, so it asks for this")
    s.add_argument("--later", action="store_true", help=argparse.SUPPRESS)      # the control node tells the apps itself, after its answer
    s.add_argument("--no-link", action="store_true", help=argparse.SUPPRESS)    # create: no reset link, which nobody would read (SCIM)
    s.add_argument("--dry-run", action="store_true", help=DRY_RUN)
    s.add_argument("--out", metavar="FILE", help="export: the AES-256 zip to write (on the control node: into control/exports/)")
    s.add_argument("--password-stdin", action="store_true",
                   help="export: the file's password on stdin (the control node made it); without it one is made and printed once")
    s = sub("signup", cmd_signup); s.add_argument("what"); s.add_argument("arg", nargs="?")
    s.add_argument("--state", default="/state", metavar="DIR", help="where the invite codes and sign-up requests are kept")
    s.add_argument("--kanidm", default="", metavar="URL", help="Kanidm's address on the Compose project's network")
    s.add_argument("--kanidm-cert", default="", metavar="FILE",
                   help="the certificate Kanidm shows (its chain file): the only one this trusts there")
    s.add_argument("--token-file", default="", metavar="FILE", help="the sign-up's token for Kanidm")
    s.add_argument("--id-host", default="", metavar="NAME", help="the accounts' public web address (the links point there)")
    s.add_argument("--brand", default="", help="the network's name on the page")
    s.add_argument("--terms-file", default="", metavar="FILE", help="the terms shown on the page, a paragraph a line")
    s.add_argument("--listen", default="0.0.0.0:8080", metavar="ADDR:PORT")
    s.add_argument("--ejabberd", default="", metavar="JSON",
                   help='XMPP addresses instead: {"<page name>": {"api": "http://…:5281/api", "host": "<XMPP domain>", "onion": "…"}}')
    s.add_argument("--ways", default="", help="invites,requests,captcha: the ways to sign up the page offers")
    s.add_argument("--id-onion", default="", help="the accounts' onion service: links stay on Tor for who came over Tor")
    s.add_argument("--uses", type=int, default=1, help="invite: how many accounts the invite code makes (Uses)")
    s.add_argument("--days", type=int, default=14, help="invite: how long the invite code is valid (days)")
    s.add_argument("--note", default="", help="invite: a note, for whom (shown on the control page)")
    s = sub("serve-public", cmd_serve_public); s.add_argument("folder")
    s.add_argument("--listen", default="0.0.0.0:8741", help="where the public pages answer")
    s = sub("serve", cmd_serve); s.add_argument("fleet", metavar="network")
    s.add_argument("--listen", default="127.0.0.1:8740", metavar="ADDR:PORT")
    s.add_argument("--status-minutes", type=int, default=10, metavar="N", help="check interval: how often it checks every machine (minutes)")
    s.add_argument("--set-password", action="store_true",
                   help="set the password that opens the secret store on the control node (from the terminal or stdin)")
    s.add_argument("--wait", action="store_true", help="wait for the network data and its password instead of ending (the control app)")
    s.add_argument("--https", metavar="ADDR:PORT",
                   help="the pages over HTTPS there, with a certificate of their own; --listen then only sends the browser on (the starter stick)")
    s = sub("adopt", cmd_adopt_any); s.add_argument("fleet", metavar="network")
    s.add_argument("host", metavar="machine", help="the machine; with --code: the IP address the waiting machine shows")
    s.add_argument("--as", metavar="USER@ADDR",
                   help="the board's own login (root or a sudo user, a password works), e.g. odroid@192.168.2.40")
    s.add_argument("--new-host-key", action="store_true",
                   help="the board was flashed again: forget the SSH host key the network knows for that address")
    s.add_argument("--key", metavar="FILE", help="os coreos (a machine the starter stick installed): the SSH key that login takes")
    s.add_argument("--password-stdin", action="store_true",
                   help="its login's password (and sudo's) on the first line of stdin, used once, never kept: the control "
                        "page and Kiwi Server pass it this way")
    from . import setup as _setupmod
    adopt = s
    s = sub("take-in", cmd_take_in); s.add_argument("fleet", metavar="network"); s.add_argument("address", help="the IP address the waiting machine shows")
    s.add_argument("--at-boot", choices=("automatic", "planned", "on-demand"), help="At boot: when it unlocks without a person (default: the network's)")
    for t in (adopt, s):            # adopt --code: the new name of take-in
        t.add_argument("--code", required=t is s, help="the setup code on its screen" + (" (adopts a machine the starter stick runs)" if t is adopt else ""))
        t.add_argument("--preset", required=t is s, choices=sorted(_setupmod.PRESETS), help="with --code: its preset, as the first-run setup offers them")
        t.add_argument("--name", help="with --code: its name in the network (made up when left out)")
        t.add_argument("--default-gateway", "--gateway", dest="gateway", metavar="ADDR",
                       help="with --code: its default gateway (your router), if no machine names one and this computer is not on that LAN; --gateway is its old name")
        t.add_argument("--modules", metavar="A,B", help="with --code: its apps, in place of the preset's (Add machine's ticks)")
    s = sub("ram-watch", cmd_watch, aliases=["watch"]); s.add_argument("fleet", metavar="network"); s.add_argument("hosts", nargs="*", metavar="machine")
    s.add_argument("--ssh", metavar="USER@ADDR", help="how to reach the one machine given, instead of admin@hostname")
    s.add_argument("--once", action="store_true", help="one status check, then exit (what the timer runs)")
    s.add_argument("--interval", type=int, default=60, metavar="SECONDS", help="between status checks (default %(default)s)")
    s.add_argument("--timer", choices=("on", "off"), help="a user timer on this controller that checks every minute")
    s = sub("status", cmd_status); s.add_argument("fleet", metavar="network"); s.add_argument("hosts", nargs="*", metavar="machine")
    s.add_argument("--ssh", metavar="USER@ADDR")
    s.add_argument("--stream", action="store_true", help="each machine as one line of JSON, as it answers")
    s.add_argument("--reports", metavar="DIR", help="the folder with the machines' own reports (the machine agent): a machine "
                   "that reported in the last minutes is not logged in to")
    s.add_argument("--as-they-answer", action="store_true", help="--porcelain, one line of JSON each: the control node's last "
                   "status check whole, else each machine as it answers (the app)")
    s.add_argument("--direct", action="store_true", help="--porcelain: ask the machines from here even when this controller "
                   "has joined a control node (whose last status check is read otherwise)")
    s = sub("connect", cmd_connect); s.add_argument("fleet", metavar="network")
    s.add_argument("--name", help="what this computer is called on the VPN (default: its own name)")
    s.add_argument("--group", help="its VPN group on the master")
    s.add_argument("--remove", action="store_true", help="take this computer off the network again")
    s.add_argument("--reuse-peer", "--existing", dest="existing", action="store_true",
                   help="the device of this name is this computer: take its WireGuard config again; --existing is its old name")
    s.add_argument("--no-trust", action="store_true", help="leave the browsers' certificate stores alone")
    s.add_argument("--ssh", metavar="USER@ADDR", help="how to reach the master")
    def peer_options(s, device):
        s.add_argument("--group", help="its VPN group on the master (its VPN subnet decides the VPN address)")
        s.add_argument("--address", help="the VPN address to give it")
        s.add_argument("--split", action="store_true",
                       help="split tunnel: only the network through the VPN (devices that keep their own Internet); without: full tunnel")
        s.add_argument("--reuse-peer", "--existing", dest="existing", action="store_true",
                       help="fetch the WireGuard config of a device or machine on the VPN already; --existing is its old name")
        s.add_argument("--mtu", type=int, metavar="N",
                       help="the tunnel's packet size in this config (a device gets 1280, which fits mobile networks; a machine the master's wg_mtu)")
        if not device:
            s.add_argument("--remove", action="store_true", help="take a device off the VPN: its WireGuard key stops working")
        s.add_argument("--ends", type=int, metavar="EPOCH", help=argparse.SUPPRESS)   # a one-time VPN key: the master ends it then
        s.add_argument("--public-key", metavar="KEY",
                       help="the WireGuard public key the device made itself: no master keeps a private key for it, its config has an empty PrivateKey line")
        s.add_argument("--master", help="which master, when the network has more than one")
        s.add_argument("--ssh", metavar="USER@ADDR", help="how to reach the master")
        s.add_argument("--api", metavar="URL", help=argparse.SUPPRESS)   # wg-easy reachable directly (tests)
        s.add_argument("--qr", action="store_true",
                       help="print the WireGuard config as a QR code, for the Kiwi app (or the WireGuard app on a device without it)")

    s = sub("device", cmd_device)
    s.add_argument("action", choices=["add", "remove", "list", "qr", "seen", "cut"],
                   help="add, remove: a device on the VPN (old name: enroll, enroll --remove); list: the devices on the VPN; "
                        "qr: a WireGuard config as a QR code (old name: qr); "
                        "seen: when it last shook hands with each master's VPN server; cut: off the VPN servers now, "
                        "and not loaded there again, before remove takes it out of the network's data")
    s.add_argument("fleet", metavar="network", help="the fleet file; qr: the device's WireGuard config")
    s.add_argument("name", nargs="?", help="add, remove: a machine of the network, or a device's name")
    peer_options(s, True)
    s.add_argument("--png", action="store_true", help="qr: a PNG image on standard output")
    s.add_argument("--svg", action="store_true", help="qr: an SVG image on standard output")
    s.add_argument("--undo", action="store_true", help="cut: the device stays: its key works again")
    s.add_argument("--this-computer", action="store_true", help="add, remove: this computer, as connect does (connect --remove)")
    s = sub("enroll", cmd_enroll); s.add_argument("fleet", metavar="network"); s.add_argument("name", help="a machine of the network, or a device's name")
    peer_options(s, False)
    s = sub("backup", cmd_backup); s.add_argument("fleet", metavar="network"); s.add_argument("hosts", nargs="*", metavar="machine")
    s.add_argument("--local", metavar="DIR", help="also (or only) write the network backup here")
    s.add_argument("--ssh", metavar="USER@ADDR", help="how to reach the one machine given, instead of admin@hostname")
    s.add_argument("--backup-passphrase-file", "--passphrase-file", dest="passphrase_file", metavar="FILE",
                   help="the backup passphrase; not needed with a secret store (its recovery key opens the backup). --passphrase-file is its old name")
    s = sub("backups", cmd_backups); s.add_argument("fleet", metavar="network"); s.add_argument("host", metavar="machine")
    s.add_argument("modules", nargs="*", metavar="app", help="only these apps (by module name)")
    s.add_argument("--now", action="store_true", help="back up now")
    s.add_argument("--new", action="store_true", help="a rebuilt machine that waits: back up without restoring")
    s.add_argument("--start-anyway", action="store_true", help="an app that stays down because its restore broke off: start it on what is there")
    s.add_argument("--to", metavar="MACHINE", help="back up to this machine too, from now on: both get the app they need and an apply")
    s.add_argument("--restore", action="store_true", help="restore these apps from their backups (none named: all of them)")
    s.add_argument("--time", "--at", dest="at", metavar="TIME",
                   help="with --restore: the newest backup from then or before, e.g. '2026-11-10 19:00'; --at is its old name")
    s.add_argument("--before", metavar="TIME",
                   help="with --restore: the newest backup as it was then, for a restore that is run again: what was backed up since is left out")
    s.add_argument("--from-machine", "--from", dest="from_host", metavar="MACHINE",
                   help="with --restore: the backups MACHINE made of these apps (an app that moved here from it); "
                        "--from is its old name")
    s.add_argument("--from-offsite", nargs="*", metavar="NAME",
                   help="MACHINE is a reinstalled backup server: restore every repository it lacks (or the hostnames named) from the offsite copy")
    s.add_argument("--ssh", metavar="USER@ADDR")
    s = sub("recovery", recoverymod.cmd); s.add_argument("fleet", metavar="network")
    s.add_argument("--status", metavar="FILE", help="what status --porcelain said last: then it also says how old each machine's last backup is")
    s.add_argument("--try", dest="try_key", action="store_true",
                   help="is the recovery key you kept this network's? Asked for, or on stdin; it changes nothing but the day it was tried")
    s = sub("compliance", compliancemod.cmd); s.add_argument("fleet", metavar="network")
    s.add_argument("--status", metavar="FILE", help="what status --porcelain said last: what the machines have to prove counts only with it")
    s.add_argument("--lang", choices=compliancemod.LANGS, help="German (de, the default) or English (en)")
    s.add_argument("--out", metavar="DIR", help="the folder the documents go into (default ./pruefunterlagen, or ./audit-documents in English)")
    s.add_argument("--zip", metavar="FILE", help="one zip file instead of a folder; - for stdout")
    s.add_argument("--checks", action="store_true", help="the measures the rules ask for, checked against the network, as JSON")
    s = sub("sshca", cmd_sshca); s.add_argument("fleet", metavar="network")
    s.add_argument("action", nargs="?", choices=("sign", "trust"),
                   help="sign: sign an SSH key (a short-lived SSH certificate); trust: trust the SSH CA here")
    s.add_argument("key", nargs="?", help="sign: the SSH public key to sign")
    s.add_argument("--user", help="sign: the user the SSH key logs in as (default: admin.user)")
    s.add_argument("--days", type=int, default=sshca.USER_DAYS, help="sign: how long the SSH certificate is valid (default %(default)s)")
    s.add_argument("--known-hosts", metavar="FILE", help="trust: instead of ~/.ssh/known_hosts")
    s = sub("rotate", cmd_rotate); s.add_argument("fleet", metavar="network")
    s.add_argument("action", nargs="?", choices=("ssh", "seed", "machine-key", "ring", "ca", "wireguard", "vpn-key", "luks", "tang"),
                   help="without: the list of what can be rotated. "
                   "ssh: the admin SSH key and the SSH CA. seed: the service secrets that a restart can change. "
                   "machine-key: the machines' own WireGuard keys, made on each machine. "
                   "ring NAME: the Tang keys of a Tang server, and every disk bound to it bound again. "
                   "ca: a new CA beside the old one (both trusted until --finish). "
                   "wireguard MASTER: the master's WireGuard key, announced, then --switch, then --finish (vpn-key: the same). "
                   "luks MACHINE: a new LUKS password for its disk, the old one out. "
                   "tang MACHINE: a new Tang key for it alone on each of its Tang servers (its disk was copied)")
    s.add_argument("hosts", nargs="*", metavar="machine", help="only these machines (default: all that still wait); for ring: the Tang server's name first")
    s.add_argument("--asked", metavar="ID", help=argparse.SUPPRESS)      # seed: the one to be replaced, when it was asked for (rotate.seed_asked)
    s.add_argument("--skip", "--waive", dest="waive", action="append", metavar="MACHINE",
                   help="skip this machine (retired, or about to be reinstalled); --waive is its old name")
    s.add_argument("--why", help="a note for the audit log, e.g. laptop lost")
    s.add_argument("--own", action="store_true", help="luks: a LUKS password of your own, typed or on the input; without, one is generated")
    s.add_argument("--anew", metavar="MACHINES", help="luks: on these (a,b), a new LUKS password that waits from a run cut "
                                                      "off is finished, then replaced by another (offboarding)")
    s.add_argument("--again", action="store_true", help="seed: no new seed; the secrets that kept their value at the last one "
                                                         "(their app did not run) are tried again")
    s.add_argument("--key-type", choices=("rsa4096", "ecdsa-p384", "ecdsa-p256", "ed25519"),
                   help="ca: the new CA's kind of key (default: tls.ca_key, else rsa4096). Browsers and Android take RSA and ECDSA only")
    s.add_argument("--finish", action="store_true", help="ca, wireguard: the rotation is done; the old CA or the announcement goes")
    s.add_argument("--undo", action="store_true", help="ca: back to the old CA while the rotation is under way")
    s.add_argument("--switch", action="store_true", help="wireguard: the master takes its new WireGuard key now")
    s.add_argument("--back", action="store_true", help="wireguard: after the switch, the old WireGuard key on the master again")
    s.add_argument("--cancel", action="store_true", help="wireguard: before the switch, the new WireGuard key forgotten")
    s.add_argument("--tell", action="store_true", help="ca, wireguard: say the step on the network's notification channels "
                   "(the control node's own steps)")
    s = sub("link", cmd_federate, aliases=["federate"]); s.add_argument("fleet", metavar="network")
    s.add_argument("other", nargs="?", help="the linked network's fleet file")
    s.add_argument("--invite", metavar="FILE", help="write this network's link file for a linked network run by someone else")
    s.add_argument("--accept", metavar="FILE", help="take a linked network's link file (and write this network's for them)")
    s.add_argument("--exit", nargs="?", const=True, metavar="GROUPS",
                   help="exit: the first network reaches the Internet through the second, over the link; with GROUPS (family,phones): only those VPN groups")
    s.add_argument("--no-exit", action="store_true", help="the first network goes out to the Internet by its own master again")
    s.add_argument("--ca", metavar="NETWORK", help="print the linked network's CA certificate, for your devices to import, "
                   "when it can sign only the linked network's own names")
    s = sub("warm-standby", cmd_standby, aliases=["standby"]); s.add_argument("fleet", metavar="network")
    s = sub("parts", cmd_parts); s.add_argument("fleet", metavar="network"); s.add_argument("hosts", nargs="*", metavar="machine")
    s = sub("switchover", cmd_switch, aliases=["switch"]); s.add_argument("fleet", metavar="network"); s.add_argument("part", metavar="app")
    s.add_argument("host", nargs="?", metavar="machine", help="the machine with its warm standby, when it has more than one")
    s.add_argument("--gone", action="store_true", help="the machine it runs on does not answer: start it on its warm standby with the "
                                                       "replica there; what was written after that replica is lost")
    s.add_argument("--yes", action="store_true", help="do it (without: the preview)")
    s.add_argument("--dry-run", action="store_true", help="only the preview: nothing is changed, also with --yes")
    s = sub("masters", mastersmod.cmd); s.add_argument("fleet", metavar="network")
    s.add_argument("name", nargs="?", metavar="master", help="a standby master, with --in-use; the second master in use, with --standby or --places")
    s.add_argument("--in-use", action="store_true",
                   help="the standby master becomes a second master in use: its own VPN server keys, a range for phones")
    s.add_argument("--vpn-subnet", metavar="SUBNET", help="with --in-use: its range for phones (default: the next free /16)")
    s.add_argument("--standby", action="store_true",
                   help="the way back: the second master in use becomes the first one's standby master again")
    s.add_argument("--anyway", action="store_true", help="with --standby: also while a machine or device goes through that master only")
    s.add_argument("--asked", action="store_true", help=argparse.SUPPRESS)      # stdin: what --standby --dry-run said just now (the control node)
    s.add_argument("--dry-run", action="store_true",
                   help="with --in-use or --standby: what it changes and what comes after; nothing is changed, also with --yes")
    s.add_argument("--yes", action="store_true", help="with --in-use or --standby: do not ask")
    s.add_argument("--places", action="store_true",
                   help="every machine, desktop and device gets a place on this master in use, with the key it has")
    for name in ("move", "renumber"):
        s = sub(name, cmd_move); s.add_argument("fleet", metavar="network")
        if name == "move":
            s.add_argument("what", nargs="*", metavar="APP FROM TO", help="an app to another machine, with its data, secrets and name")
            s.add_argument("--yes", action="store_true", help="do it (without: the preview)")
            s.add_argument("--dry-run", action="store_true", help="only the preview: nothing is changed, also with --yes")
            s.add_argument("--gone", action="store_true",
                           help="FROM is permanently unreachable: the app is restored from its newest backup (later changes are lost)")
        s.add_argument("--vpn-subnet", "--mesh", dest="mesh", metavar="SUBNET",
                       help="renumber: the new VPN subnet, like 10.42.0.0/16 (a preview only); --mesh is its old name")
        s.add_argument("--domain", help="renumber: the new domain, like internal (a preview only)")
    # the control node's job: a moved app's old data off the machine it left, its record on stdin (partmove.py)
    s = sub("old-data", cmd_old_data); s.add_argument("fleet", metavar="network"); s.add_argument("host", metavar="machine")
    s.add_argument("part", metavar="app")
    s = sub("wake", cmd_wake); s.add_argument("fleet", metavar="network"); s.add_argument("host", metavar="machine")
    s.add_argument("--mac", help="its network interface's MAC address, where no apply learned it (aa:bb:cc:dd:ee:ff)")
    s.add_argument("--address", help="its static IP address on the LAN, where the fleet file has none")
    s.add_argument("--via", metavar="MACHINE", help="the machine of its LAN that sends the packet")
    s.add_argument("--no-unlock", action="store_true", help="without Unlock it too: it unlocks as its At boot says")
    s = sub("netboot", cmd_netboot); s.add_argument("fleet", metavar="network"); s.add_argument("host", nargs="?", metavar="machine")
    s.add_argument("--mac", help="its network interface's MAC address, where the fleet file has none and no apply learned it")
    s.add_argument("--via", metavar="MACHINE", help="the machine whose netboot app installs it (default: the one at its site)")
    s.add_argument("--yes", action="store_true", help="hand the netboot app its installer: its disk is wiped at its next network boot")
    s.add_argument("--dry-run", action="store_true", help=DRY_RUN)
    s.add_argument("--cancel", action="store_true", help="it waits for no reinstall any more")
    s.add_argument("--hours", type=netboot_hours, default=netbootmod.HOURS,
                   help="how long it waits for its reinstall, at most a day (default %(default)s)")
    s.add_argument("--out", metavar="FILE", help="its installer as the netboot app takes it, into FILE (a tar), handed to nobody")
    s.add_argument("--restart", action="store_true", help="restart it now (a UEFI machine starts from the network once, "
                   "its disk stays first)")
    s.add_argument("--identity", metavar="FILE", help="this controller's key, where the keyring has none (with a control node)")
    s.add_argument("--queue", metavar="DIR", help=argparse.SUPPRESS)       # the control node's job: its installer into DIR
    s.add_argument("--book", metavar="DIR", help=argparse.SUPPRESS)        # ...and what waits where, on its disk
    s = sub("container", cmd_service, aliases=["service"]); s.add_argument("fleet", metavar="network"); s.add_argument("host", metavar="machine")
    s.add_argument("name", help="the container, e.g. kn-nginx")
    s.add_argument("action", choices=list(SERVICE_ACTIONS), help="start-anyway: an app that waits for its warm standby's word after a restart, without it; go-back: a container its update kept on a failing new image, back to its previous image; forget: drop that note, the next update takes the newest image")
    s.add_argument("--lines", type=int, default=200, help="logs: how many of the last lines")
    s.add_argument("--raw", action="store_true", help="logs: every line as the machine has it, podman's too")
    s.add_argument("--save", metavar="FILE", help="logs: the full log into this file as well")
    s.add_argument("--ssh", metavar="USER@ADDR")
    s = sub("ai", cmd_ai); s.add_argument("what", choices=["key", "models", "load", "connect", "bench"]); s.add_argument("fleet", metavar="network"); s.add_argument("host", metavar="machine")
    s.add_argument("models", nargs="*", help="bench: these models only (default: every one it has, one quant of each); load: the model. "
                                             "A name is its id, id:QUANT, or a part of the id that only one model has")
    s.add_argument("--apply", action="store_true", help="connect: load the model and set up every OpenCode on this computer "
                                                        "(without it: only print the settings)")
    s.add_argument("--model", help="load, connect --apply: this model (default: the loaded one, else the one chosen last)")
    s.add_argument("--quant", help="load, connect --apply: this quant of it, e.g. UD-Q4_K_S")
    s.add_argument("--context", type=int, metavar="TOKENS",
                   help="load, connect --apply, bench: how much it keeps in mind (default: as loaded, else as chosen last, else 131072)")
    s.add_argument("--images", action=argparse.BooleanOptionalAction, default=None,
                   help="load, connect --apply: load the image reader too (takes memory of the card; off unless asked for)")
    s.add_argument("--local-only", action="store_true", help="connect: hide OpenCode's own cloud models, so no answer comes from outside")
    s.add_argument("--top-k", type=int, metavar="N", help="connect, bench: sent with every request (default 20; Studio's own 0 is a third slower)")
    s.add_argument("--no-test", action="store_true", help="connect --apply: no test answer and tool call at the end")
    s.add_argument("--save", action="store_true", help="load: keep it as the setting ai.model (and Studio's context): its machine "
                                                       "loads it after every start")
    s = sub("bundle", cmd_pieces, aliases=["pieces"]); s.add_argument("fleet", metavar="network"); s.add_argument("hosts", nargs="*", metavar="machine")
    s.add_argument("--out", required=True, metavar="DIR", help="where the bundles are kept: a folder in RAM on the control node")
    s.add_argument("--record", metavar="DIR", help="a folder on the disk for their checksums alone: what each machine had, after a reboot")
    s = sub("history", cmd_history); s.add_argument("fleet", metavar="network"); s.add_argument("host", metavar="machine")
    s.add_argument("--days", type=int, default=30, help="how far back (default 30)")
    s.add_argument("--ssh", metavar="USER@ADDR")
    s = sub("disks", cmd_disks); s.add_argument("fleet", metavar="network"); s.add_argument("host", metavar="machine")
    s.add_argument("disk", nargs="?", help="with --use: the disk, by its name as this command lists it (the name that stays)")
    s.add_argument("--use", action="store_true", help="Use for data: the disk becomes a data disk. An empty one is encrypted "
                   "(LUKS) and gets a filesystem; an apply does it")
    s.add_argument("--keep", action="store_true", help="--use on a disk with data: mount it as it is, nothing is erased")
    s.add_argument("--erase", metavar="NAME", nargs="?", const="",
                   help="--use on a disk with data: erase it now. NAME: the disk's name once more (a person at a terminal "
                        "is asked for it). It cannot be undone")
    s.add_argument("--mark", metavar="MARK", help="--erase: the mark of what this command showed on the disk; nothing else is erased")
    s.add_argument("--only-erase", action="store_true", help=argparse.SUPPRESS)      # the control node's own: no line written
    s.add_argument("--format", choices=("xfs", "ext4"), default="xfs", help="--use: the filesystem made on an empty or erased disk (default xfs)")
    s.add_argument("--yes", action="store_true", help="do it without asking, as it does anyway: an erase needs the disk's name all the same")
    s.add_argument("--dry-run", action="store_true", help="--use: only say what would become of the disk; nothing is changed, also with --yes")
    s.add_argument("--ssh", metavar="USER@ADDR")
    s = sub("onion", cmd_onion); s.add_argument("fleet", metavar="network"); s.add_argument("what", nargs="?", help="<service>.<machine>, e.g. git.papaya")
    s.add_argument("--client", metavar="NAME", help="client authorization: add this authorized client (with --remove: take it away)")
    s.add_argument("--show", metavar="NAME", help="the client authorization key this person types into Tor Browser")
    s.add_argument("--remove", action="store_true", help="take the onion service away, or with --client that authorized client")
    s.add_argument("--new-address", action="store_true",
                   help="a new onion address for this onion service; the old one stops answering with the next apply")
    s.add_argument("--force", "--anyway", dest="anyway", action="store_true",
                   help="make it of a service that is not marked as usable over Tor (it may send visitors to its name on the VPN); "
                        "--anyway is its old name")
    s = sub("access", cmd_access); s.add_argument("fleet", metavar="network")
    s.add_argument("who", nargs="?", metavar="group", help="a VPN group, a LAN group or a linked network")
    s.add_argument("what", nargs="*", help="all, nodes, apps (every app, no admin services), nothing, a machine, service.machine or machine:port")
    s.add_argument("--add", action="store_true", help="give these too, and keep what it has")
    s.add_argument("--remove", action="store_true", help="take these away, and keep the rest")
    s.add_argument("--new", action="store_true", help="make the group, with the next free VPN subnet")
    s.add_argument("--peers", choices=["yes", "no"], help="Reach other devices: may the group reach other devices on the VPN")
    s.add_argument("--internet", choices=["yes", "no"], help="may the group go out to the Internet through the VPN")
    s.add_argument("--admin", choices=["yes", "no"], help="may the group open the admin services: the control page, Portainer, Pi-hole and the like")
    s.add_argument("--lan", metavar="SUBNET", help="with --new: a LAN group, this subnet at a site (a guest Wi-Fi, a VLAN)")
    s.add_argument("--exit", metavar="MASTER", help="exit: with two masters in use, the master the group goes out to the Internet through "
                                                   "(without it: the network's first master)")
    s = sub("power", cmd_power); s.add_argument("fleet", metavar="network"); s.add_argument("host", metavar="machine", nargs="+")
    s.add_argument("action", choices=["off", "restart"], help="off: power off; restart: reboot (several machines: one after the other)")
    s.add_argument("--yes", action="store_true", help="do it (without: only say what it means)")
    s.add_argument("--dry-run", action="store_true", help="only say what it means: nothing is done, also with --yes")
    s.add_argument("--self-unlock", action="store_true", help="restart: its TPM unlocks its disk, once (Self-unlock)")
    s.add_argument("--no-unlock", action="store_true",
                   help="restart: without Unlock it too: it unlocks after the restart only as its At boot says")
    s.add_argument("--ssh", metavar="USER@ADDR")
    s = sub("firmware", cmd_firmware); s.add_argument("fleet", metavar="network"); s.add_argument("host", metavar="machine")
    s.add_argument("--yes", action="store_true", help="install them (without: only say which fwupd offers)")
    s.add_argument("--dry-run", action="store_true", help="only say which fwupd offers: nothing is installed, also with --yes")
    s.add_argument("--now", action="store_true", help="with --yes: reboot it at once (without: in its maintenance window)")
    s.add_argument("--only", metavar="TOKENS", help="with --yes: only these updates, as the page showed them (--porcelain names "
                                                    "their tokens); nothing when one changed since")
    s.add_argument("--ssh", metavar="USER@ADDR")
    s = sub("ring", cmd_ring); s.add_argument("fleet", metavar="network"); s.add_argument("ring", metavar="name", help="the Tang server")
    s.add_argument("state", choices=["off", "on"], help="off: it answers nobody, its machines wait for Unlock disk; on: as their At boot says")
    s = sub("nbde", cmd_unlock); s.add_argument("fleet", metavar="network"); s.set_defaults(host=None, more=[])
    s = sub("unlock", cmd_unlock); s.add_argument("fleet", metavar="network")
    s.add_argument("host", nargs="?", metavar="machine", help="none: Disk unlock, which Tang servers unlock which machine (new name: nbde)")
    s.add_argument("more", nargs="*", metavar="machine", help="more machines: unlocked in the order they need each other")
    s.add_argument("--all", action="store_true", help="Unlock all: every machine that waits at boot now")
    s.add_argument("--at-boot", choices=("automatic", "planned", "on-demand"),
                   help="At boot of these machines and PCs, or the network's: unlocked without a person after every restart, after "
                        "planned ones, or never")
    s.add_argument("--pause", choices=("on", "off"),
                   help="Pause automatic unlock, the whole network's: Automatic acts as Planned restarts while it is on")
    s.add_argument("--minutes", type=int, metavar="N", help="how long its Tang servers answer for it (default: unlock.minutes, 5)")
    s.add_argument("--planned", action="store_true", help="the control node's own, before a planned restart: no emergency key")
    s.add_argument("--no-emergency", action="store_true",
                   help="the control node's own beside other jobs: no emergency key, no LUKS password to a machine with Tang servers")
    s.add_argument("--over", action="store_true", help="the control node's own: the planned restart is over, its minutes end now")
    s.add_argument("--bind", action="store_true", help="its disk bound to its Tang servers now, nothing else applied")
    s.add_argument("--settle", action="store_true", help="every Tang server told whom it may answer for now, after a change of the fleet file")
    s.add_argument("--tang", action="store_true",
                   help="Tang servers on site for machines that wait for their LUKS password at boot, as a new network has; a second one there serves the first")
    s.add_argument("--self", dest="self_unlock", nargs="?", const="on", choices=("on", "off", "update"),
                   help="Self-unlock: its TPM unlocks its disk at its next reboot, once; off takes it back "
                        "(update: for the update that waits)")
    s.add_argument("--question", metavar="WORD", help="with --self update: what its maintenance window asks with (the control node's)")
    s.add_argument("--hours", type=int, metavar="N", help="with --self: how long it waits for that reboot, 1 to 168 (default: unlock.self_hours, 8)")
    s.add_argument("--ring", metavar="NAME", help="which Tang server, when unlock.via forwards more than one")
    s.add_argument("--data", action="store_true",
                   help="it runs and a data disk of it is locked (its Tang servers are away): open the disk with the machine's LUKS password")
    s.add_argument("--manual", action="store_true", help="type its LUKS password instead of forwarding a Tang server")
    s.add_argument("--boot-key", action="store_true",
                   help="the fingerprint of the SSH key the machine's boot system shows, when it is not on record (installed anew)")
    s.add_argument("--accept-boot-key", metavar="SHA256:…",
                   help="that key on record, when it still has this fingerprint: Unlock disk sends it its disk's key again")
    s.add_argument("--addresses", action="store_true",
                   help="the machines that wait at boot and dial a master from an address it does not know (a new one after a power cut)")
    s.add_argument("--tunnel", action="store_true",
                   help="does this machine's unlock tunnel come from an address that is let in? Nothing is sent (for Kiwi, before it sends the LUKS password)")
    s.add_argument("--through", metavar="MASTER", help="with --tunnel: at this master alone, the one the VPN goes through")
    s.add_argument("--allow-address", metavar="ADDRESS",
                   help="that address for this machine's unlock tunnel, once: 30 minutes at most, or until it is on the VPN again")
    s.add_argument("--boot-keys", action="store_true",
                   help="write the boot systems' SSH keys as the network has them now (each SSH-unlocked machine, or the one named), after a controller phone changed")
    s.add_argument("--allow-log", nargs="?", const="", metavar="MASTER=LINES", help=argparse.SUPPRESS)      # for the control node
    s.add_argument("--allow-logins", action="store_true",
                   help="bring the masters' login for Allow once up to date: which admins' phones may use it")
    s.add_argument("--address", metavar="ADDR", help="where the machine answers, instead of the network's addresses for it")
    s.add_argument("--no-tunnel", action="store_true",
                   help="only where it answers itself, never through a master's tunnel (the watchdog's automatic unlock)")
    s.add_argument("--port", type=int, metavar="N", help="the initramfs's SSH port, where something forwards it elsewhere")
    s.add_argument("--timeout", type=int, default=300, metavar="SECONDS", help="how long to wait for its initramfs (default %(default)s)")
    s = sub("prune", cmd_prune); s.add_argument("fleet", metavar="network"); s.add_argument("hosts", nargs="*", metavar="machine")
    s.add_argument("--keep-daily", type=int, metavar="N", help="retention policy: days with a backup to keep (default: the backup server's keep_daily)")
    s.add_argument("--keep-weekly", type=int, metavar="N", help="weeks (default: keep_weekly)")
    s.add_argument("--keep-monthly", type=int, metavar="N", help="months (default: keep_monthly)")
    s.add_argument("--keep-yearly", type=int, metavar="N", help="years (default: keep_yearly; 10 for a company's records, GoBD)")
    s.add_argument("--dry-run", action="store_true", help="only say what would go")
    s.add_argument("--yes", action="store_true", help=YES_ANYWAY)
    s.add_argument("--ssh", metavar="USER@ADDR", help="how to reach the one machine given, instead of admin@hostname")
    s.add_argument("--every", choices=("day", "week", "off"),
                   help="instead of pruning now: a timer on this controller that does it (a missed run comes at the next login), or none")
    s = sub("restore", cmd_restore); s.add_argument("archive", nargs="?", help="a network backup file, instead of fetching one")
    s.add_argument("--ssh", "--from", dest="ssh", metavar="USER@ADDR",
                   help="fetch the network backup from this node (its LAN address works before any VPN); --from is its old name")
    s.add_argument("--fetch", metavar="ADDRESS",
                   help="fetch the newest network backup from this machine, with the recovery key and the network password (203.0.113.40 or 203.0.113.40:2222)")
    s.add_argument("--offsite", metavar="URL",
                   help="fetch the newest network backup from a backup server's offsite host (its Offsite URL), with its login and the recovery key")
    s.add_argument("--offsite-user", metavar="USER", help="with --offsite: the account's user name there (its password: typed, KIWI_OFFSITE_PASSWORD, or stdin)")
    s.add_argument("--offsite-ca", metavar="FILE", help="with --offsite: the CA certificate of a WebDAV server that has a CA of its own")
    s.add_argument("--offsite-host-key", metavar="SHA256:…", help="with an sftp:// --offsite: the SFTP server's host key fingerprint, as its provider shows it")
    s.add_argument("--name", help="which network backup; default the newest")
    s.add_argument("--list", action="store_true", help="only list the network backups the node (or the offsite host) keeps")
    s.add_argument("--into", metavar="DIR", help="where the fleet file's folder is made again (default .)")
    s.add_argument("--recovery-file", metavar="FILE",
                   help="the recovery key of a network with a secret store (or KIWI_RECOVERY_KEY, or typed)")
    s.add_argument("--unsigned", action="store_true",
                   help="open a network backup without a signature: one of yours made before 2.170.0 (anyone could make such a one)")
    s.add_argument("--backup-passphrase-file", "--passphrase-file", dest="passphrase_file", metavar="FILE",
                   help="the backup passphrase of a network backup of the older kind; --passphrase-file is its old name")
    for name, fn in (("roles", cmd_roles), ("modules", cmd_modules)):
        sub(name, fn).add_argument("--fleet", dest="fleet_file", metavar="NETWORK",
                                   help="with the modules of this network's module sources too (its fleet file)")
    s = sub("sources", cmd_sources)
    s.add_argument("fleet", nargs="?", metavar="network", help="the fleet file (not for new)")
    s.add_argument("what", nargs="?", default="list", help="list (default), add, update, remove; or `sources new FOLDER`")
    s.add_argument("arg", nargs="*")
    s.add_argument("--ref", help="add, update: a branch, tag or commit instead of the repository's default branch")
    s.add_argument("--name", help="add: the source's name (default: the repository's); new: the example module's")
    s.add_argument("--path", help="add: a folder on this computer instead of a link (while you write a module)")
    s.add_argument("--check", action="store_true", help="list: ask each repository for its newest version")
    s = sub("update", cmd_update); s.add_argument("fleet", metavar="network")
    s.add_argument("hosts", nargs="*", metavar="machine",
                   help="only these, one after the other (without: every machine that is set up, and a control node "
                        "takes its own newer release first)")
    s.add_argument("--dry-run", action="store_true", help="only say what it would change on each machine, as kiwi-server preview does; nothing is sent to a machine")
    s.add_argument("--yes", action="store_true", help=YES_ANYWAY)
    s = sub("network", cmd_network); s.add_argument("action", choices=["use", "list"])
    s.add_argument("file", nargs="?", metavar="fleet file", help="use: the network's fleet file, or its folder")
    sub("targets", cmd_targets)
    sub("toolchain", cmd_toolchain).add_argument("action", nargs="?", choices=("status", "build"))
    s = sub("stick", cmd_stick); s.add_argument("file", help="the install media: an .iso or .img file")
    s.add_argument("device", nargs="?", help="the USB stick, as /dev/sdX (without: the sticks plugged in now)")
    s.add_argument("--erase", action="store_true", help="write without asking first: everything on the stick is erased")
    sub("doctor", cmd_doctor)
    sub("version", cmd_version)
    s = sub("helper", cmd_agent, aliases=["agent"])
    s.add_argument("--parent", type=int, help="end when this process (Kiwi Server) ends")
    sub("help", lambda a: print(USAGE))
    sub("completion", cmd_completion)
    return p


def save_store(args):
    """What this command changed in an open store, encrypted before it exits:
    a disk key that exists only in memory is gone with the next power cut. False: it could not be saved."""
    fleet = getattr(args, "fleet", None)
    if not fleet:
        return True
    try:
        store.Store.for_fleet(fleet).sync()
    except (KiwiError, OSError) as e:
        print("warning: changes in secrets/ were not saved to %s: %s" % (store.FILE, e), file=sys.stderr)
        return False
    return True


# commands the machines and the control node run themselves: not in the help, never suggested
INNER = {"agent", "helper", "notify", "pieces", "bundle", "serve-public", "recover", "help", "version", "old-data",
         "completion"}
# the names commands had before the word list of 8 Dec 2026: they keep working, the help names the new ones
INNER |= {"gone", "federate", "standby", "switch", "service", "plan", "watch", "client", "enroll", "qr", "take-in"}


def main(argv=None):
    p = build_parser()
    words = sys.argv[1:] if argv is None else list(argv)
    if not words:                               # kiwi-server alone: the everyday commands (help all: every one)
        print(frontmod.short_help())
        return 0
    try:
        words = frontmod.rewrite(words, p)      # a new name, a network left out: the old spelling, else untouched
    except frontmod.Answered as done:
        return done.code
    except KiwiError as e:
        util.error(e)
        return 2
    known = next(a for a in p._actions if isinstance(a, argparse._SubParsersAction)).choices
    first = next((w for w in words if not w.startswith("-")), None)
    if first is not None and first not in known and words and not words[0].startswith("-"):
        import difflib                          # a typo: one line and a guess, not the whole help
        near = difflib.get_close_matches(first, sorted((set(known) - INNER) | set(frontmod.NOUNS)),
                                         n=2, cutoff=0.7)
        print("kiwi-server: there is no command %r%s; kiwi-server --help lists them"
              % (first, " (did you mean %s?)" % " or ".join(near) if near else ""), file=sys.stderr)
        return 2
    args = p.parse_args(words)
    for name, fn in (("secrets", cmd_secrets), ("control", cmd_control)):
        if getattr(args, "fn", None) is fn:
            args.action = NEW_ACTIONS[name].get(args.action, args.action)
    if getattr(args, "dry_run", False) and getattr(args, "yes", False):
        args.yes = False                        # --dry-run only says, whatever else is asked for
    if args.version:
        cmd_version(args)
        return 0
    if args.help or not args.cmd:
        print(USAGE)
        return 0
    util.QUIET = bool(getattr(args, "quiet", False))
    if getattr(args, "fleet", None):
        util.network_zone(os.path.abspath(args.fleet))
    rc, saved = 0, True
    try:
        args.fn(args)
        sys.stdout.flush()      # a closed pipe must surface here, not in the interpreter's exit flush
    except KiwiError as e:
        util.error(e)           # `error: …`, and its name for a caller that asked (KIWI_NAMES=1)
        rc = 1
    except KeyboardInterrupt:
        rc = 130
    except BrokenPipeError:
        # `kiwi-server roles -v | head`: the reader went away, which is fine
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
    finally:
        util.QUIET = False      # (a command whose stdout is a value or a script sets it, for itself)
        saved = save_store(args)
    # what is not saved is not done. (Run by the control page: what the command did stands, and the page saves and judges: control.Gate)
    return rc or (1 if saved is False and not os.environ.get(util.PARENT_SAVES) else 0)
