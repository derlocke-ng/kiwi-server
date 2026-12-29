"""Settings resolution for one machine, and the spec the renderer takes.

The machine is any object with: name, hostname, target, cfg (timezone),
role_settings_raw, admin, and a `secrets` with derive_secret(*parts),
resolve_path(p), seed_id() — kiwi-server's Host (its fleet is the secrets
source) or the standalone Machine."""
import base64
import hashlib
import os
import re

from . import modules as modmod
from .machine import Secrets
from .schema import coerce, is_empty
from . import util
from .util import KiwiError, deep_merge


def _htpasswd_sha(secret):
    """htpasswd's {SHA}, which is unsalted and fast. That costs nothing here: what it hashes
    is a generated 32-character secret, and the same render must give the same file."""
    return "{SHA}" + base64.b64encode(hashlib.sha1(secret.encode()).digest()).decode()


def _resolve_block(settings, block, host, where, files, file_prefix):
    values = {}
    # A fleet needs the link key even before its first linked network. With a seed, keep the same values too:
    # a backup can hold a Talk password even while Talk is off. Only a machine without a seed has to supply them.
    manual = isinstance(host.secrets, Secrets) and not host.secrets.has_seed()
    if manual:
        # A switch (the games catalog, for one) can come after the secret it decides.
        settings = sorted(settings, key=lambda s: bool(s.needed_when))

    def needed(s, item=None):
        if not manual or not s.needed_when:
            return True
        try:
            return modmod._expression(modmod._jinja(), s.needed_when)(**dict(values, item=item))
        except modmod.jinja2.TemplateError as e:
            raise KiwiError("%s.%s needed_when: %s" % (where, s.key, e))

    for s in settings:
        if s.targets and host.target not in s.targets:
            values[s.key] = coerce(s, s.default, where)
            continue
        given = block.get(s.key)
        v = coerce(s, s.default if given is None else given, where)
        if is_empty(v) and s.type == "secret" and not getattr(s, "generate", False) and hasattr(host.secrets, "pins"):
            # a password nothing can generate (a provider's key, a router's password), kept in the
            # secret store instead of the fleet file: `kiwi-server secrets keep` puts it there
            kept = host.secrets.pins().get("%s/%s/%s" % (host.hostname, file_prefix.rstrip("/") or "role", s.key))
            if kept:
                v = coerce(s, kept, where)
        if is_empty(v) and getattr(s, "generate", False) and needed(s):
            # hostname, module, key — never the fleet's host key or the role name, so a
            # renamed role (node-cloud -> node) or a standalone render keeps the same secrets
            v = host.secrets.derive_secret(host.hostname, file_prefix.rstrip("/") or "role", s.key)
        if is_empty(v) and getattr(s, "generate_each", "") and s.generate_hash_of:
            module, _, key = s.generate_hash_of.partition("/")
            v = {h: _htpasswd_sha(host.secrets.derive_secret(h, module, key)) for h in values.get(s.generate_each) or []}
        elif is_empty(v) and getattr(s, "generate_each", ""):
            # one generated secret per entry of `generate_each` (a game server's password, backlog 45,
            # 18 Dec 2026): hostname, module, key, entry — kiwi-server derives the same to show it
            v = {n: host.secrets.derive_secret(host.hostname, file_prefix.rstrip("/") or "role", s.key, n, length=16)
                 for n in values.get(s.generate_each) or [] if needed(s, n)}
        if is_empty(v) and getattr(s, "fallback_file", ""):
            cand = s.fallback_file.format(hostname=host.hostname, name=host.name)
            if os.path.isfile(host.secrets.resolve_path(cand)):
                v = cand
        if s.required and is_empty(v):
            raise KiwiError("%s.%s is required" % (where, s.key))
        if s.type == "file" and not is_empty(v):
            p = host.secrets.resolve_path(v)
            if not os.path.isfile(p):
                raise KiwiError("%s.%s: file not found: %s" % (where, s.key, v))
            files[file_prefix + s.key] = util.read_bytes(p)
            v = os.path.basename(p)
        values[s.key] = v
    for s in settings:
        if s.required_unless and is_empty(values.get(s.key)) and is_empty(values.get(s.required_unless)):
            raise KiwiError("%s.%s or %s.%s is required" % (where, s.key, where, s.required_unless))
    return values


_WG_ADDRESS = re.compile(r"^\s*Address\s*=\s*([0-9.]+)(?:/\d+)?", re.M)


def _one_end_per_key(host, module_files, where):
    """The mesh app and a VPN client beside it have a WireGuard key each: with one key, the master would send each packet to
    whichever of the two it heard last. (vpn_app takes a config named otherwise for another VPN's.)"""
    if not {"mesh", "vpn-client"} <= set(host.modules):
        return
    of = lambda name: {k.decode() for k in re.findall(rb"(?mi)^\s*PrivateKey\s*=\s*(\S+)", module_files.get(name) or b"")}      # noqa: E731
    vals = host.module_settings["vpn-client"]        # (a provider's tunnel has its key here and reads no config)
    client = of("vpn-client/wireguard_config") if (vals.get("vpn_provider") or "custom") == "custom" else set()
    client |= {str(vals.get("wireguard_private_key") or "")} - {""}
    if client & (of("mesh/config_a") | of("mesh/config_b")):
        raise KiwiError("%s: mesh and vpn-client have the same WireGuard key, and a key is for one of them: take `mesh` out of its "
                        "modules, or give vpn-client a config of its own" % where)


def _mesh_address_from_wireguard(host, module_files, where):
    """A node's vpn_ip is the Address of its WireGuard config:
    fill it in when it is empty, warn when the two disagree (the DNAT
    rules and the fleet's DNS records would point at the wrong address). The
    mesh part's first config (config_a) is that same config: a node moved
    from vpn-client to mesh needs no vpn_ip of its own (lab, 8 Dec 2026)."""
    data = module_files.get("vpn-client/wireguard_config") or module_files.get("mesh/config_a")
    if not data or "vpn-server" in (host.modules or []):
        return      # a master's client config is another network's (multi-hop): its own address is server_ip
    m = _WG_ADDRESS.search(data.decode("utf-8", "replace"))
    if not m:
        return
    addr, vpn_ip = m.group(1), host.role_settings.get("vpn_ip") or ""
    if not vpn_ip:
        host.role_settings["vpn_ip"] = addr
    elif vpn_ip != addr:
        host.warnings.append("%s: vpn_ip is %s but the WireGuard config's Address is %s — "
                             "VPN traffic for this machine arrives at %s" % (where, vpn_ip, addr, addr))


def _no_daily_restart_on_own_master(host, raw, module_files):
    """The daily VPN client restart gave a fresh exit address with a provider (the v1 cron). A node whose
    tunnel goes to the network's own master (the config the master issued) gets nothing from it but a few
    seconds without the master every morning: its default is empty there (the research of 13 Dec 2026, the
    owner's yes). A time set in the machine's own block still counts."""
    if "daily_vpn_restart" in raw or "daily_vpn_restart" not in (host.role_settings or {}):
        return
    if "vpn-server" in (host.modules or []):
        return      # a master's client is another network's or a provider's: an exit, kept as it is
    if module_files.get("vpn-client/wireguard_config") or module_files.get("mesh/config_a"):
        host.role_settings["daily_vpn_restart"] = ""


def _warn(host, msg):
    if msg not in host.warnings:    # settings are resolved more than once per command
        host.warnings.append(msg)


def _legacy_mtu(host, raw, where, block):
    """`mtu` was one value for the stack network and the tunnels both. What
    fleets set it to was meant for the tunnels; the bridge carries the
    tunnels' encrypted packets and keeps its own bridge_mtu (1500)."""
    old = host.role_settings.get("mtu")
    if not old:
        return
    if raw.get("wg_mtu") is not None:
        raise KiwiError("%s: mtu and wg_mtu are both set — mtu is the old name of wg_mtu; "
                        "drop it (the stack network is bridge_mtu)" % where)
    bridge = host.role_settings.get("bridge_mtu") or modmod.DEFAULT_BRIDGE_MTU
    if old > modmod.wg_mtu_limit(bridge):
        # 1412, what fleets set, was the bridge's MTU too; as the tunnels' it does not fit a
        # 1500 bridge once WireGuard pads it (1424 + 80), nor a 1452-byte DS-Lite path
        raise KiwiError("%s: mtu %s is the old name of wg_mtu, and as the tunnels' MTU it does not fit the "
                        "stack network (bridge_mtu %s, at most %d once WireGuard pads it) — drop mtu; the "
                        "default wg_mtu %d fits a DS-Lite or PPPoE path" % (where, old, bridge,
                                                                          modmod.wg_mtu_limit(bridge),
                                                                          modmod.DEFAULT_WG_MTU))
    host.role_settings["wg_mtu"] = old
    # kiwi-server puts the host's name in front of a warning; a machine file is one host
    _warn(host, "%s.mtu is the old name of wg_mtu — taken as wg_mtu %s, the tunnels' MTU; the stack "
                "network has its own bridge_mtu (%s). Rename it; %d fits a DS-Lite or PPPoE path"
                % (block, old, bridge, modmod.DEFAULT_WG_MTU))


def _implied_module_defaults(name, ordered):
    """Defaults one module takes from another being enabled — below the
    role's and the host's, which still decide."""
    if name == "vpn-client" and "gateway" in ordered and "mesh" not in ordered:
        # LAN clients routed through the node advertise MSS 1460, more than the tunnel carries
        # (with the mesh app they leave through the machine's own WireGuard, and gw.sh clamps there)
        return {"mss_clamp": True}
    return {}


def another_vpn(client, hostname):
    """Is a machine's VPN client, by its settings, another VPN's than the network's own? The network's WireGuard config is
    secrets/<hostname>.conf, or named so somewhere else."""
    conf = str(client.get("wireguard_config") or "")
    return (str(client.get("vpn_provider") or "custom") != "custom" or str(client.get("vpn_type") or "wireguard") != "wireguard"
            or bool(client.get("wireguard_private_key")) or bool(conf and conf.split("/")[-1] != "%s.conf" % hostname))


def vpn_app(ms, wanted, raw, node_type, hostname, master_ip=""):
    """What takes a node whose list `wanted` has the mesh app onto the VPN: (the list, the apps for which the VPN client is in
    the mesh app's place, the settings `raw`). A machine whose VPN client somebody set up or named keeps it, and one with an
    app that runs in the client's network or goes out through it: one WireGuard key has one end."""
    if "mesh" not in wanted or node_type == "master":
        return wanted, [], raw
    blocks = {m: raw[m] for m in ms.modules if isinstance(raw.get(m), dict)}
    named, others = "vpn-client" in wanted, [m for m in wanted if m != "vpn-client"]
    apps = ms.on_vpn_client(others, node_type, [m for m in ("onion", "tor") if (blocks.get(m) or {}).get("without_vpn")])
    apps += [m for m in ms.resolve(others) if m not in apps and (blocks.get(m) or {}).get("through_vpn")]
    client = blocks.get("vpn-client") or {}
    chosen = raw.get("modules") is None and client
    if not chosen and another_vpn(client, hostname):        # another VPN's tunnel for those apps: beside the mesh app
        return (["vpn-client"] + wanted if apps and not named else wanted), [], raw
    if not (apps or chosen or named):
        return wanted, [], raw
    mesh = blocks.get("mesh") or {}
    raw = {k: v for k, v in raw.items() if k != "mesh"}         # (its settings do not wait for anything)
    # the same place on the VPN, and open there what the mesh app would open
    same = {"wireguard_config": mesh.get("config_a"), "mesh_ssh": mesh.get("mesh_ssh"), "vpn_ports": mesh.get("vpn_ports")}
    if mesh.get("standby_endpoints") and client.get("standby_endpoints") is None:
        # The client takes the same tunnel and checks the same master. Its settings have no pattern for these addresses.
        setting = next(s for s in ms.get("mesh").settings if s.key == "standby_endpoints")
        same.update(standby_endpoints=coerce(setting, mesh["standby_endpoints"], hostname + ".mesh"), standby_ping=master_ip)
    same = {k: v for k, v in same.items() if v is not None and client.get(k) is None}
    if same:
        raw["vpn-client"] = dict(client, **same)
    return ["vpn-client" if m == "mesh" else m for m in others], apps, raw


def resolve_settings(role, host, modset=None):
    """Fill defaults, coerce and check the host's block for this role, and
    for a module role the block of every enabled module. File settings are
    read now, relative to the fleet file, and kept on the host so the
    renderer can embed them."""
    raw = host.role_settings_raw or {}
    if not isinstance(raw, dict):
        raise KiwiError("%s: the %s block must be a mapping" % (host.name, role.name))
    where = "%s: %s" % (host.name, role.name)
    role_keys = {s.key for s in role.settings}
    files, module_files = {}, {}
    host.role_settings = _resolve_block(role.settings, raw, host, where, files, "")
    _legacy_mtu(host, raw, where, role.name)
    host.modules, host.module_settings = [], {}
    host.waiting = []       # modules that are off and have settings in the file
    host.vpn_client_for = []        # the apps for which it stays on the VPN client, though its list has the mesh app
    if role.stack:
        ms = modset or modmod.discover()
        wanted = raw.get("modules")
        if wanted is None:
            wanted = role.default_modules(host.role_settings)
        elif isinstance(wanted, str):
            wanted = wanted.split()
        elif not isinstance(wanted, list):
            raise KiwiError("%s.modules must be a list of module names" % where)
        wanted = [str(m) for m in wanted]
        no_vpn = host.role_settings.get("vpn") is False and role.node_type != "master"
        if no_vpn:      # a network without a master (yet): the presets' VPN client is left out
            exit_only = raw.get("modules") is not None and "vpn-client" in wanted
            provider = str(((raw.get("vpn-client") or {}) if isinstance(raw.get("vpn-client"), dict) else {}).get(
                "vpn_provider") or "custom")
            vtype = str(((raw.get("vpn-client") or {}) if isinstance(raw.get("vpn-client"), dict) else {}).get(
                "vpn_type") or "wireguard")
            # custom WireGuard is the mesh's config; a provider's own .ovpn (Riseup, say) is an exit
            if exit_only and provider == "custom" and vtype != "openvpn":
                raise KiwiError("%s: vpn is false, so its vpn-client can only be a commercial VPN's (an exit for Tor "
                                "or downloads: vpn_provider mullvad, protonvpn, …), not the network's own VPN" % where)
            wanted = [m for m in wanted if m != "mesh" and (exit_only or m != "vpn-client")]
        elif "mesh" in wanted:
            wanted, host.vpn_client_for, raw = vpn_app(ms, wanted, raw, role.node_type, host.hostname, host.role_settings.get("master_ip") or getattr(host, "master_ip", ""))
        # a node whose sites strangers reach bans who keeps failing at them: fail2ban comes with it
        if (role.node_type != "master" and "reverse-proxy" in wanted and "fail2ban" not in wanted
                and isinstance(raw.get("reverse-proxy"), dict) and raw["reverse-proxy"].get("public")
                and "fail2ban" in ms.modules):
            wanted.append("fail2ban")
        ordered = ms.resolve(wanted, role.node_type, ("vpn-client",) if no_vpn else ())
        host.modules = ordered
        for name in ordered:
            mod = ms.get(name)
            block = raw.get(name) or {}
            if not isinstance(block, dict):
                raise KiwiError("%s.%s must be a mapping" % (where, name))
            block = deep_merge(deep_merge(_implied_module_defaults(name, ordered),
                                          role.defaults_for(name, host.role_settings)), block)
            if name in ("fail2ban", "vpn-client", "mesh") and "ssh_port" not in (raw.get(name) or {}):
                # the jail and the rate limit watch the port sshd listens on
                block["ssh_port"] = int((getattr(host, "admin", None) or {}).get("ssh_port") or 22)
            keys = {s.key for s in mod.settings} | {"container_ip"}
            unknown = set(block) - keys
            if name == "vpn-server":
                gone = unknown & {"wg_easy", "wg_password", "wg_hostname", "ui_traffic_stats"}
                if gone:
                    _warn(host, "wg-easy is gone. The VPN server is plain WireGuard.")
                    unknown -= gone
            if unknown:
                raise KiwiError("%s.%s: unknown setting(s): %s (known: %s)" % (
                    where, name, ", ".join(sorted(unknown)), ", ".join(sorted(keys))))
            vals = _resolve_block(mod.settings, block, host, "%s.%s" % (where, name),
                                  module_files, name + "/")
            if block.get("container_ip"):
                vals["container_ip"] = str(block["container_ip"])
            host.module_settings[name] = vals
            # A saved setting may still be useful when the app moves to a machine with ports of its own.
            if isinstance(vals.get("listen"), str) and vals["listen"] and (vals.get("network_mode") or "ports:" not in (mod.template("compose") or "")):
                _warn(host, "%s.listen has no effect here. This app publishes no ports of its own." % name)
            elif name in ("portainer", "tor") and vals.get("listen"):
                _warn(host, "%s.listen has no effect here. Any published ports already have a fixed address." % name)
        if "vpn-server" in ordered:
            server = host.module_settings["vpn-server"]
            links = server.get("federation")
            for name, link in (links.items() if isinstance(links, dict) else []):
                share = link.get("share") if isinstance(link, dict) else None
                for dest in share if isinstance(share, list) else []:
                    if modmod._ipv4(dest):
                        _warn(host, "For linked network %s, share opens %s on TCP port 443 only. Give a port to open another one." % (name, dest))
        # A relative name can be a volume already in use. Ask for the host path without changing what the app mounts.
        for app, keys in (("cloud", ("nextcloud_datadir", "nextcloud_mount")), ("paperless", ("store_dir", "consume_dir")),
                          ("immich", ("library_dir",)), ("opencloud", ("data_dir",)), ("sftp", ("sftp_dir",)),
                          ("btcpay", ("data_dir",)), ("downloader", ("download_dir",)), ("ai", ("models_dir",))):
            for key in keys:
                path = host.module_settings.get(app, {}).get(key)
                if path and not os.path.isabs(path):
                    _warn(host, "Use an absolute path for %s.%s. A relative name can point to a volume instead of a folder on this machine." % (app, key))
        if "git" in ordered:
            port = host.module_settings["git"]["ssh_port"]
            if port and str(port) == str(host.admin.get("ssh_port") or 22):
                _warn(host, "git.ssh_port is %s, which SSH also uses. Choose another Git port." % port)
        if "cloud" in ordered:
            cloud = host.module_settings["cloud"]
            data = os.path.normpath(cloud["nextcloud_datadir"] or os.path.join(host.role_settings.get("docker_dir") or "/home/user/docker", "knnc-data"))
            # Some installations already mount a parent such as /mnt. Do not keep them from starting.
            for key, paths in (("shared_folders", cloud["shared_folders"].values()), ("read_only_folders", cloud["read_only_folders"].values()),
                               ("nextcloud_mount", [cloud["nextcloud_mount"]])):
                for path in paths:
                    if os.path.isabs(data) and os.path.isabs(path) and os.path.commonpath([data, path]) in (data, os.path.normpath(path)):
                        _warn(host, "cloud.%s overlaps the Nextcloud data directory. Choose a separate folder." % key)
        if "sftp" in ordered:
            port = host.module_settings["sftp"]["sftp_port"]
            vpn = host.module_settings.get("mesh") or host.module_settings.get("vpn-client") or {}
            if port == 0:
                _warn(host, "Choose a fixed sftp.sftp_port from 1 to 65535 so clients know where to connect.")
            # SSH over the VPN still takes port 22 when sshd on the machine has moved.
            if str(port) == str(host.admin.get("ssh_port") or 22) or (str(port) == "22" and not no_vpn and vpn.get("mesh_ssh")):
                _warn(host, "sftp.sftp_port is %s, which SSH also uses. Choose another SFTP port." % port)
        _one_end_per_key(host, module_files, where)
        _mesh_address_from_wireguard(host, module_files, where)
        _no_daily_restart_on_own_master(host, raw, module_files)
        if no_vpn:
            _home_address_as_mesh(host, where)
        if "tor" in ordered:       # a node's address may have come from its WireGuard file
            rs = host.role_settings
            address = (host.module_settings.get("vpn-server") or {}).get("server_ip", "")
            _, port, taken = modmod._vpn_socks(host.module_settings, address, rs.get("mesh_subnet") or "10.8.0.0/16", role.node_type,
                                               rs.get("at_home"), rs.get("vpn_ip") or address)
            if taken:
                _warn(host, "Tor's SOCKS port %s is in use by a page. SOCKS is off until tor.socks_bind names another port." % port)
            tor = host.module_settings["tor"]
            if modmod._network(tor["socks_policy_accept"]) is None:
                _warn(host, "Check tor.socks_policy_accept. Tor expects one network here.")
            codes = ms.get("tor").derived.get("country_codes", "").split(",")
            for code in tor["countries"].lower().replace(" ", "").split(","):
                if code and code not in codes:
                    _warn(host, "tor.countries: %s is not a two-letter country code known to this module." % code)
        allowed = role_keys | {"modules"} | set(ordered)
        left = sorted(set(raw) - allowed)
        # A module that is off keeps its settings: switched on again it has them. (It was an error,
        # "module … is not enabled here; add it to modules:", so a part with a setting of its own
        # could not be switched off in a settings form: the list was saved without it, its
        # settings stayed, and the file was refused.) `host.waiting` names them for whoever shows it.
        host.waiting = [u for u in left if u in ms.modules]
        unknown = [u for u in left if u not in ms.modules]
        if unknown:
            raise KiwiError("%s: unknown key(s): %s" % (where, ", ".join(unknown)))
    else:
        unknown = sorted(set(raw) - role_keys)
        if unknown:
            raise KiwiError("%s: unknown setting(s): %s" % (where, ", ".join(unknown)))
    host.role_files = files
    host.module_files = module_files
    if role.stack:
        _network_warnings(host)
        _app_warnings(host, role, ms, raw)
        _admin_pages(host, role, ms)
    return host.role_settings


def _network_warnings(host):
    apps = host.module_settings

    def warn(key, value, reason):
        _warn(host, "%s: %s %r: %s" % (host.hostname, key, value, reason))

    def port(key, value):
        digits = str(value).lstrip("0")
        if not (re.fullmatch("[0-9]{1,5}", digits) and int(digits) <= 65535):
            warn(key, value, "use a port from 1 to 65535")

    dns = apps.get("dns", {})
    if dns.get("dhcp_enabled"):
        for key in ("dhcp_start", "dhcp_end", "dhcp_router"):
            if not modmod._address(dns[key], 4):
                warn("dns." + key, dns[key], "DHCP needs an IPv4 address")
    for name, address in dns.get("extra_records", {}).items():
        if not modmod._host(name.rstrip(".")) or not (modmod._address(address, 4) or modmod._address(address, 6)):
            warn("dns.extra_records", name + "=" + address, "use a host name and one IPv4 or IPv6 address")
    if "netboot" in apps:
        nb = apps["netboot"]
        if dns.get("dhcp_enabled") and not nb["address"]:
            _warn(host, "Set netboot.address to this machine's LAN address so Pi-hole can answer PXE requests.")
        if bool(nb["tls_fullchain"]) != bool(nb["tls_privkey"]):
            _warn(host, "Give netboot.tls_fullchain and netboot.tls_privkey together.")
        for key in ("http_port", "https_port"):
            port("netboot." + key, nb[key])
        if nb["http_port"] == nb["https_port"]:
            warn("netboot.http_port", nb["http_port"], "choose a different netboot.https_port")

    server = apps.get("vpn-server", {})
    phones = modmod._network(server.get("phones_subnet"))
    links = server.get("federation")
    for name, link in links.items() if isinstance(links, dict) else ():
        seen = link.get("seen_as") if isinstance(link, dict) else None
        alias = modmod._network(seen.get("mesh")) if isinstance(seen, dict) else None
        if phones and alias and phones.overlaps(alias):
            warn("vpn-server.federation.%s.seen_as.mesh" % name, seen["mesh"], "overlaps phones_subnet %s" % server["phones_subnet"])
    for key, rings in (("tang.rings", apps.get("tang", {}).get("rings", {})), ("vpn-server.local_rings", server.get("local_rings", {}))):
        for name, value in rings.items():
            port(key + "." + name, value)
    for value, dest in server.get("unlock_relay", {}).items():
        port("vpn-server.unlock_relay", value)
        port("vpn-server.unlock_relay." + value, dest.rsplit(":", 1)[-1])

    if "vip" in apps:
        vip = apps["vip"]
        if not vip["password"]:
            _warn(host, "vip.password is empty. The bundled image uses the shared fallback password kiwi.")
        if not modmod._ipv4(vip["address"], bits=True):
            warn("vip.address", vip["address"], "use an IPv4 address with an optional prefix")
        router = vip["router_id"] or int(vip["address"].split("/")[0].split(".")[-1])
        if not 1 <= router <= 255:
            warn("vip.router_id", router, "use a VRRP router ID from 1 to 255")
        if vip["interface"] and not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", vip["interface"]):
            warn("vip.interface", vip["interface"], "check the LAN interface name")
        for peer in vip["peers"]:
            if not modmod._address(peer, 4):
                warn("vip.peers", peer, "use a LAN IPv4 address")
        for addr in vip["check_ping"]:
            if not modmod._host(addr) and not modmod._address(addr, 6):
                warn("vip.check_ping", addr, "use an address or host name")

    if "fail2ban" in apps:
        jail = apps["fail2ban"]
        port("fail2ban.ssh_port", jail["ssh_port"])
        for key in ("findtime", "bantime", "bantime_max"):
            if key == "bantime" and jail[key] == "-1":
                continue
            duration = re.sub(r"\s+", "", jail[key])
            if not re.fullmatch(r"(?:[0-9]+(?:s|sec|second|m|min|minute|h|hour|d|day|w|week|mo|month|y|year)s?)+|[0-9]+", duration, re.I):
                warn("fail2ban." + key, jail[key], "check the duration, for example 10m or 1h")
        for addr in jail["ignore"]:
            if not modmod._network(addr) and not modmod._host(addr):
                warn("fail2ban.ignore", addr, "use an address, network or host name")
    for app, keys in (("turn", ("user_quota", "total_quota", "session_kbps", "total_mbps")), ("fail2ban", ("maxretry", "ratelimit"))):
        for key in keys:
            minimum = 1 if key == "maxretry" else 0
            if app in apps and apps[app][key] < minimum:
                warn(app + "." + key, apps[app][key], "use %d or more" % minimum)
    for rule in apps.get("gateway", {}).get("lan_groups", []):
        if not modmod._lan_rule(rule):
            warn("gateway.lan_groups", rule, "check the subnet, destination and ports")
    if "cache" in apps and not apps["cache"]["registries"]:
        _warn(host, "cache.registries is empty. There is no registry mirror to answer /v2/.")

    keys = apps.get("onion", {}).get("keys")
    for name, data in keys.items() if isinstance(keys, dict) else ():
        if not isinstance(data, dict):
            _warn(host, "Each onion.keys entry needs an address and keys.")
            continue
        if not re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]*", str(name)):
            warn("onion.keys service name", name, "check the service name")
        if not re.fullmatch(r"[a-z2-7]{56}\.onion", str(data.get("address", ""))):
            warn("onion.keys address", data.get("address"), "check the v3 onion address")
        for field in ("secret", "public"):
            try:
                if not base64.b64decode(data.get(field) or "", validate=True):
                    raise ValueError
            except (TypeError, ValueError):
                _warn(host, "onion.keys for %s needs a base64 %s key." % (name, field))
        clients = data.get("clients")
        for client, key in clients.items() if isinstance(clients, dict) else ():
            if not re.fullmatch(r"[A-Za-z0-9_-]+", str(client)) or not re.fullmatch(r"[A-Za-z2-7]{52}", str(key)):
                _warn(host, "Check the client name and base32 key in onion.keys for %s." % name)


def _app_warnings(host, role, ms, raw):
    apps = host.module_settings
    proxy, control = apps.get("reverse-proxy", {}), apps.get("control", {})
    onions = proxy.get("onion") or {}
    if onions:
        renderer, spec = modmod.Renderer(ms), stack_spec(host, role)
        _, sites = renderer.nginx_blocks(spec, host.modules, renderer.base_context(spec, host.modules))
        for site in sites:
            name = site["server_name"]
            if name in onions and (site["admin"] or not site["onion"]):
                _warn(host, "%s is not set up for Tor. Its VPN address rules may be lost." % name[:65])
    if not proxy.get("public"):
        if "accounts-public" in apps:
            _warn(host, "accounts-public has no public certificate here. Set reverse-proxy.public to publish it.")
        if control.get("website_hostname") or control.get("public_status_hostname"):
            _warn(host, "The public control sites need reverse-proxy.public for public certificates.")
    if (control.get("website_hostname") or "").startswith("www."):
        _warn(host, "control.website_hostname starts with www. The proxy also adds www. to that name.")
    if (control.get("website_cdn_hostname") or "").endswith("." + host.domain):
        _warn(host, "control.website_cdn_hostname is inside this network. Use a public name for a public CDN.")
    if "btcpay" in apps:
        pay = apps["btcpay"].get("pay_hostname") or "pay." + host.hostname
        if pay in onions or (proxy.get("public") and not pay.endswith("." + host.domain)):
            _warn(host, "Keep BTCPay private until you verify the first account. It becomes the admin.")
        if any(name in apps for name in ("downloader", "xmpp", "onion", "tor")):
            _warn(host, "BTCPay uses PostgreSQL trust on 127.0.0.1:5432. Other apps sharing vpn-client can connect without a password.")
    ai = apps.get("ai", {})
    if ai.get("engine") == "studio":
        if not ai.get("studio_key") and (ai.get("model") or "studio_context" in (raw.get("ai") or {})):
            _warn(host, "Set ai.studio_key and ai.model to load a Studio model with ai.studio_context after startup.")
        if "control" in apps or "control-spare" in apps:
            _warn(host, "AI Studio shares /dev/shm with the host and may read the unlocked control store.")
    backup = apps.get("backup-server", {})
    if backup.get("through_vpn") and backup.get("offsite_url"):
        _warn(host, "backup-server.through_vpn covers the server only. The offsite copy uses the host network.")
    for key in ("keep_daily", "keep_weekly", "keep_monthly", "keep_yearly"):
        if backup.get(key, 0) < 0:
            _warn(host, "backup-server.%s should be zero or more." % key)
    relay = apps.get("nostr-relay", {})
    if any(not re.fullmatch("[0-9a-f]{64}", k) for k in relay.get("write_pubkeys", [])):
        _warn(host, "nostr-relay.write_pubkeys needs 64 lowercase hex characters per admin key.")
    for key in ("keep_days", "register_per_hour", "notes_per_hour", "max_event_bytes", "max_filter_limit", "max_subs_per_connection"):
        minimum = int(key.startswith("max_"))
        if relay.get(key, minimum) < minimum:
            _warn(host, "nostr-relay.%s should be %d or more." % (key, minimum))
    xmpp = apps.get("xmpp", {})
    if xmpp.get("admins"):
        _warn(host, "xmpp.admins grants rights by name. Check that the intended people already own those accounts.")
    if xmpp.get("through_vpn") and role.node_type != "master":
        _warn(host, "xmpp.through_vpn only affects the sign-up page and a separate public server. The first server already uses the VPN.")
    hub = apps.get("hub", {})
    if not hub.get("ice") and any(hub.get(k) for k in ("ice_secret", "ice_username", "ice_credential")):
        _warn(host, "Set hub.ice to use the TURN login you supplied.")
    elif bool(hub.get("ice_username")) != bool(hub.get("ice_credential")):
        _warn(host, "A fixed TURN login needs both hub.ice_username and hub.ice_credential.")
    if "ice_hours" in (raw.get("hub") or {}) and not (hub.get("ice_secret") if hub.get("ice") else "turn" in apps):
        _warn(host, "hub.ice_hours only applies to TURN logins the hub signs with a shared secret.")


def _admin_pages(host, role, ms):
    # Ask nginx_blocks for the actual names: a page can have two, or be switched off.
    pages = {name: [] for name, cfg in host.module_settings.items() if "public_admin" in cfg}
    proxy = host.module_settings.get("reverse-proxy", {})
    onion = proxy.get("onion") or {}
    if pages and (proxy.get("public") or onion):
        renderer, spec = modmod.Renderer(ms), stack_spec(host, role)
        _, servers = renderer.nginx_blocks(spec, list(pages), renderer.base_context(spec, host.modules))
        for s in servers:
            name = s["server_name"] if s["public"] else onion.get(s["server_name"])
            if name:
                if s["admin_page"]:
                    pages[s["module"]].append(name)
                for loc in s["extra_locations"]:
                    if loc["admin"]:
                        pages[s["module"]].append(name + loc["path"].split()[-1])
    for name, names in pages.items():
        if host.module_settings[name]["public_admin"]:
            if not names:
                _warn(host, "%s.public_admin does nothing without a public name." % name)
        else:
            for page in names:
                _warn(host, "%s is closed for the Internet. Set %s.public_admin to true to open it." % (page, name))


def _home_address_as_mesh(host, where):
    """vpn: false: the machine's fixed address at home stands in for its mesh address, so every
    part that answers "at the mesh address" answers on the home network."""
    import ipaddress
    net = (getattr(host, "cfg", None) or {}).get("network") or {}
    addr = str(net.get("address") or "")
    if net.get("dhcp", True) or not addr:
        raise KiwiError("%s: vpn is false, so its services answer at its LAN address: give it a static IP address "
                        "(network: { dhcp: false, address: 192.168.1.30/24 })" % where)
    try:
        iface = ipaddress.ip_interface(addr if "/" in addr else addr + "/24")
    except ValueError:
        raise KiwiError("%s: network.address %r is not an address like 192.168.1.30/24" % (where, addr))
    rs = host.role_settings
    if not rs.get("vpn_ip"):
        rs["vpn_ip"] = str(iface.ip)
    # and the home network stands in for the mesh: what is "ours" (admin pages, fail2ban) is the home's.
    # Whatever mesh the fleet has in mind for later: this machine is on none. (Only the default mesh
    # was replaced until 0.108.0; a new network gets a mesh of its own since kiwi-server 2.2xx, so the
    # control page of a network without a master let the future mesh in and refused the home: 403.)
    rs["mesh_subnet"] = str(iface.network)


def stack_spec(host, role, dns_records=None, master_ip="", ca_cert=None, lan_addresses=None, mesh_only=None, ready=None,
               moving=None, leased=None, name_servers=None, linked=None):
    """`ready`: {part: (settings, files)} of parts kept ready here for the machine they run on,
    resolved as there (its settings, its secrets): see StackSpec.ready."""
    rs = host.role_settings
    vpn_ip = rs.get("vpn_ip") or ""
    if not vpn_ip and "vpn-server" in host.modules:
        vpn_ip = host.module_settings["vpn-server"].get("server_ip") or ""
    config, files = dict(host.module_settings), dict(host.module_files)
    # A fleet can supply the master's address here, after the VPN client took over the mesh app's standby list.
    master_ip = rs.get("master_ip") or master_ip or ""
    client = config.get("vpn-client") or {}
    if master_ip and client.get("standby_endpoints") and not client.get("standby_ping"):
        given = (host.role_settings_raw or {}).get("vpn-client") or {}
        if given.get("standby_endpoints") is None and given.get("standby_ping") is None:
            config["vpn-client"] = dict(client, standby_ping=master_ip)
    for part, (settings, part_files) in (ready or {}).items():
        if part in host.modules:
            continue
        config[part] = dict(settings)
        files.update({k: v for k, v in (part_files or {}).items() if k.startswith(part + "/")})
    return modmod.StackSpec(
        node_type=role.node_type, hostname=host.hostname, modules=host.modules,
        without=("vpn-client",) if rs.get("vpn") is False and role.node_type != "master" else (),
        docker_dir=rs.get("docker_dir") or "/home/user/docker",
        docker_subnet=rs.get("docker_subnet") or None,
        wg_mtu=rs.get("wg_mtu") or None, bridge_mtu=rs.get("bridge_mtu") or None,
        timezone=host.cfg.get("timezone") or "UTC", vpn_ip=vpn_ip,
        pub_iface=rs.get("pub_iface") or "", variables=rs.get("variables") or {}, at_home=bool(rs.get("at_home")),
        module_config=config, files=files, ready=[p for p in (ready or {}) if p not in host.modules], moving=moving or (), leased=leased or (),
        dns_records=dns_records or [], lan_addresses=lan_addresses or {}, mesh_only=mesh_only or [],
        service_user=service_user(host),
        master_ip=master_ip, mesh_subnet=rs.get("mesh_subnet") or "10.8.0.0/16",
        domain=host.domain, runtime=rs.get("runtime") or "podman", ca_cert=ca_cert,
        auto_update=rs.get("auto_update") or "registry", name_servers=name_servers or (), secrets=host.secrets, warnings=host.warnings,
        linked=linked or ())




def service_user(host):
    """Who owns the stack's data directories: the stack setting, or the admin
    user — uid 1000 on a fresh CoreOS or Debian install, which is what the
    containers that drop privileges (PUID, sftp_uid) default to."""
    return (host.role_settings or {}).get("service_user") or host.admin["user"]
