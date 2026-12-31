"""Podman quadlets from the rendered compose file.

The modules describe their containers as compose fragments, and that stays
the source: `docker compose config` validates it and the docker runtime runs
it as it is. For the podman runtime the same compose dict becomes quadlet
units — one .container per service, one .network per network — that systemd
runs on the host: ordering, restarts and logs come from systemd, nothing but
podman is needed on the machine, and `podman auto-update` pulls new images.

Only the compose subset the modules use is translated; anything else is an
error at render time rather than a surprise on the host.
"""
import ipaddress
import json
import re
import urllib.parse

from .util import LEASED, READY, KiwiError

KNOWN_SERVICE_KEYS = {
    "image", "container_name", "environment", "volumes", "networks", "network_mode", "ports", "expose",
    "cap_add", "cap_drop", "sysctls", "devices", "restart", "logging", "security_opt", "init", "read_only",
    "tmpfs", "user", "shm_size", "stop_grace_period", "hostname", "command", "depends_on", "healthcheck",
    "profiles", "labels", "extra_hosts", "dns", "entrypoint", "ipc", "ulimits", "oom_score_adj", "pids_limit",
    # what podman does with a container that stays unhealthy (kill: systemd starts it anew);
    # docker has no such thing and leaves it marked unhealthy
    "x-kiwi-health-on-failure",
    # folders on the host it binds that have to be there before it starts, made then (each start, so also after a
    # reboot for a folder in the machine's memory, /dev/shm); docker makes a missing bind folder by itself
    "x-kiwi-host-dirs",
    # units of the machine that run before it (a part's own script): podman starts them first; docker's containers do not wait
    "x-kiwi-after",
    # a command on the machine that has to say yes before the container starts (kiwi-stack asks it on docker); several: A && B
    "x-kiwi-check",
}


def _esc(value):
    """A systemd assignment value: % is a specifier, so %%; quoted when it
    has whitespace or quotes; compose's $$ (its own escaping) back to $."""
    v = str(value).replace("$$", "$").replace("%", "%%")
    if v == "" or re.search(r"[\s\"'\\]", v):         # an empty argument stays one: ""
        v = '"' + v.replace("\\", "\\\\").replace('"', '\\"') + '"'
    return v


def _json(words):
    """A command as a JSON array, for a key quadlet passes on as it stands."""
    return json.dumps([str(w).replace("$$", "$") for w in words], separators=(",", ":")).replace("%", "%%")


def _seconds(value):
    s = str(value).strip()
    m = re.match(r"^(\d+)\s*(ms|s|m|h)?$", s)
    if not m:
        raise KiwiError("quadlet: cannot read the duration %r" % value)
    n, unit = int(m.group(1)), m.group(2) or "s"
    return {"ms": max(1, n // 1000), "s": n, "m": n * 60, "h": n * 3600}[unit]


def _env_items(env):
    if isinstance(env, dict):
        return [(str(k), "" if v is None else str(v)) for k, v in env.items()]
    out = []
    for e in env or []:
        e = str(e)
        k, _, v = e.partition("=")
        out.append((k, v))
    return out


def publish_port(port):
    """Quadlet takes only Compose's short form, [address:][host:]target[/protocol]."""
    if not isinstance(port, dict):
        return str(port)
    if not port.get("target"):
        raise KiwiError("a port needs a target in the container")
    host = port.get("host_ip") or ""
    if ":" in host and not host.startswith("["):
        host = "[%s]" % host
    published = port.get("published") or ""
    target = str(port["target"])
    if port.get("protocol"):
        target += "/" + port["protocol"]
    if host:
        return "%s:%s:%s" % (host, published, target)
    return "%s:%s" % (published, target) if published else target


def _unit_name(service):
    return service + ".service"


def _spellings(secret):
    """How a secret can stand in a setting built around it: as it is, inside JSON (Python's, and the one jinja's `tojson`
    writes, with <, >, & and ' as \\u003c …), in an address, or in a .NET connection string (" doubled)."""
    plain = json.dumps(secret)[1:-1]
    html = plain
    for c in "<>&'":
        html = html.replace(c, "\\u%04x" % ord(c))
    return {secret, plain, html, json.dumps(secret, ensure_ascii=False)[1:-1], urllib.parse.quote(secret, safe=""),
            urllib.parse.quote(secret), urllib.parse.quote_plus(secret), secret.replace('"', '""')}


def _is_secret(value, secrets):
    """The value is a secret, or embeds one (a database URL, a service's login as JSON). A short secret counts where it
    is the whole value, a JSON string of its own or an address's password: anywhere, and every value with that letter in it
    would move."""
    v = str(value)
    for sec in secrets if v else ():
        if not sec:
            continue
        for x in _spellings(sec):
            if x == v or (len(sec) >= 8 and x in v) or '"%s"' % x in v or ":%s@" % x in v:
                return True
    return False


def fixed_mac(address):
    """The hardware address that belongs to a container's fixed IPv4 address (02:42 and its four bytes, as Docker made
    them). podman gives each new container another one, and the machine and the containers beside it went on sending to
    the old one until their ARP entry ran out: 25 to 45 seconds without the service after every restart, where it was
    up again within one (kiwi2, 22 Dec 2026). "" for anything but an IPv4 address."""
    try:
        return "02:42:" + ":".join("%02x" % b for b in ipaddress.IPv4Address(str(address)).packed)
    except ValueError:
        return ""


def container_unit(service, body, networks, services, secrets=(), env_file=None, auto_update=True, mesh_via=""):
    """One .container quadlet for a compose service. Returns (unit text, env
    file text or None): environment entries that carry a secret-typed setting
    go into a root-only env file instead of the unit, which any local user can
    read through systemctl show. mesh_via: the address on the stack network the
    host routes the mesh through (the container that has it sets the route
    again after each of its starts)."""
    body = body or {}
    unknown = sorted(set(body) - KNOWN_SERVICE_KEYS)
    if unknown:
        raise KiwiError("quadlet: service %s uses compose keys the podman runtime does not translate: %s"
                        % (service, ", ".join(unknown)))
    unit, container, svc = [], [], []
    unit.append("Description=kiwi stack: %s" % service)
    deps = body.get("depends_on") or {}
    dep_names = list(deps) if isinstance(deps, (dict, list)) else [str(deps)]
    requires = []
    addresses = []
    net_mode = body.get("network_mode")
    if net_mode:
        if net_mode in ("host", "none"):       # none: no network at all (Tor that may not leave on the home line)
            container.append("Network=%s" % net_mode)
        elif net_mode.startswith("service:"):
            other = net_mode.split(":", 1)[1]
            if other not in services:
                raise KiwiError("quadlet: %s shares the network of %s, which is not in the stack" % (service, other))
            container.append("Network=container:%s" % other)
            requires.append(other)
        elif net_mode.startswith("container:"):
            container.append("Network=%s" % net_mode)
        else:
            raise KiwiError("quadlet: %s: network_mode %r is not translated" % (service, net_mode))
    else:
        nets = body.get("networks") or {}
        names = list(nets) if isinstance(nets, dict) else [str(n) for n in nets]
        for n in names:
            if n not in networks:
                raise KiwiError("quadlet: %s joins network %s, which the stack does not define" % (service, n))
            container.append("Network=%s.network" % n)
            cfg = nets.get(n) if isinstance(nets, dict) else None
            if isinstance(cfg, dict) and cfg.get("ipv4_address"):
                container.append("IP=%s" % cfg["ipv4_address"])
                addresses.append(str(cfg["ipv4_address"]))
        if len(names) == 1 and addresses and fixed_mac(addresses[0]):      # (podman takes one for one network only)
            container.append("PodmanArgs=--mac-address=%s" % fixed_mac(addresses[0]))
    for d in dep_names:
        if d in services and d not in requires:
            unit.append("After=%s" % _unit_name(d))
            unit.append("Wants=%s" % _unit_name(d))
    for u in body.get("x-kiwi-after") or []:
        unit += ["After=%s" % u, "Wants=%s" % u]
    # It lives in r's network namespace, which goes when r does: stopped, crashed or replaced by an
    # update. Bound, it goes too, and r's start brings it back into the new namespace (Requires let
    # it run on, cut off, or left it stopped when r came back).
    for r in requires:
        unit.append("BindsTo=%s" % _unit_name(r))
        unit.append("After=%s" % _unit_name(r))
    container.insert(0, "Image=%s" % body["image"])
    container.insert(1, "ContainerName=%s" % (body.get("container_name") or service))
    if auto_update:
        container.append("AutoUpdate=registry")
    labels = body.get("labels") or {}
    # (kiwi.update.go-back: kiwi-stack's update reads it from the container, so podman's has to carry it too)
    for item in (["%s=%s" % (k, "" if v is None else v) for k, v in labels.items()] if isinstance(labels, dict)
                 else [str(x) for x in labels]):
        container.append("Label=%s" % _esc(item))
    if body.get("hostname"):
        container.append("HostName=%s" % body["hostname"])
    if body.get("init"):
        container.append("RunInit=true")
    if body.get("read_only"):
        container.append("ReadOnly=true")
    if body.get("user") is not None:
        container.append("User=%s" % body["user"])
    for c in body.get("cap_add") or []:
        container.append("AddCapability=%s" % c)
    for c in body.get("cap_drop") or []:
        container.append("DropCapability=%s" % c)
    for opt in body.get("security_opt") or []:
        if str(opt) == "label:disable":
            container.append("SecurityLabelDisable=true")
        else:
            container.append("PodmanArgs=--security-opt=%s" % opt)
    for s in body.get("sysctls") or []:
        if isinstance(body["sysctls"], dict):
            s = "%s=%s" % (s, body["sysctls"][s])
        container.append("Sysctl=%s" % s)
    for d in body.get("devices") or []:
        container.append("AddDevice=%s" % d)
    for t in body.get("tmpfs") or []:
        container.append("Tmpfs=%s" % t)
    if body.get("shm_size") is not None:
        container.append("ShmSize=%s" % body["shm_size"])
    if body.get("ipc"):                     # quadlet has no key of its own for it
        container.append("PodmanArgs=--ipc=%s" % _esc(str(body["ipc"])))
    if body.get("oom_score_adj") is not None:      # (nor for this one)
        container.append("PodmanArgs=--oom-score-adj=%d" % int(body["oom_score_adj"]))
    if body.get("pids_limit") is not None:
        container.append("PodmanArgs=--pids-limit=%d" % int(body["pids_limit"]))
    for name, limit in sorted((body.get("ulimits") or {}).items()):
        if isinstance(limit, dict):
            soft, hard = limit.get("soft"), limit.get("hard")
        else:
            soft = hard = limit
        container.append("Ulimit=%s=%s:%s" % (name, soft, hard))
    if body.get("stop_grace_period"):
        container.append("StopTimeout=%d" % _seconds(body["stop_grace_period"]))
    env_lines = []
    for k, v in _env_items(body.get("environment")):
        # Compose doubles each dollar. Compare the value the container gets with the secret as given.
        raw = str(v).replace("$$", "$")
        if env_file and _is_secret(raw, secrets):
            env_lines.append("%s=%s" % (k, raw))
        else:
            container.append("Environment=%s" % _esc("%s=%s" % (k, v)))
    if env_lines:
        container.append("EnvironmentFile=%s" % env_file)
    for h in body.get("extra_hosts") or []:
        container.append("AddHost=%s" % (("%s:%s" % (h, (body["extra_hosts"] or {})[h])) if isinstance(body["extra_hosts"], dict) else h))
    dns = body.get("dns")
    for d in ([dns] if isinstance(dns, str) else (dns or [])):
        container.append("DNS=%s" % d)
    for v in body.get("volumes") or []:
        if isinstance(v, dict):
            raise KiwiError("quadlet: %s: long-form volumes are not translated" % service)
        container.append("Volume=%s" % v)
    for p in body.get("ports") or []:
        container.append("PublishPort=%s" % publish_port(p))
    for p in body.get("expose") or []:
        container.append("ExposeHostPort=%s" % p)
    entrypoint = body.get("entrypoint")
    if isinstance(entrypoint, list) and len(entrypoint) == 1:
        entrypoint = entrypoint[0]
    if isinstance(entrypoint, list):
        raise KiwiError("quadlet: %s: an entrypoint of several words is not translated; put them in command" % service)
    if entrypoint:
        container.append("PodmanArgs=--entrypoint=%s" % entrypoint)
    if body.get("command"):
        cmd = body["command"]
        # each word quoted as systemd reads it: a word with spaces or quotes (JSON) stays one word
        container.append("Exec=%s" % (" ".join(_esc(c) for c in cmd) if isinstance(cmd, list) else cmd))
    hc = body.get("healthcheck")
    if hc and not hc.get("disable"):
        test = hc.get("test")
        if isinstance(test, list) and test[:1] == ["CMD"] and test[1:]:
            # as a JSON array podman runs it directly; as a string it goes through /bin/sh,
            # which not every image has. Quadlet passes this value on as it stands: no quoting.
            health = _json(test[1:])
        else:
            if isinstance(test, list):
                test = " ".join(test[1:] if test[:1] == ["CMD-SHELL"] else test)
            # quotes inside: podman 5.4 (Debian 13) takes off the outer ones and leaves the backslashes, and the check never ran
            health = _json(["/bin/sh", "-c", test]) if re.search(r'["\\]', test or "") else _esc(test) if test else ""
        if health:
            container.append("HealthCmd=%s" % health)
            for key, opt in (("interval", "HealthInterval"), ("timeout", "HealthTimeout"),
                             ("start_period", "HealthStartPeriod")):
                if hc.get(key):
                    container.append("%s=%ds" % (opt, _seconds(hc[key])))
            if hc.get("retries"):
                container.append("HealthRetries=%d" % int(hc["retries"]))
            on_failure = str(body.get("x-kiwi-health-on-failure") or "")
            if on_failure:
                if on_failure not in ("kill", "restart", "stop", "none"):
                    raise KiwiError("quadlet: %s: x-kiwi-health-on-failure %r is not one of kill, restart, stop, none"
                                    % (service, on_failure))
                container.append("HealthOnFailure=%s" % on_failure)
    container.append("LogDriver=journald")
    restart = str(body.get("restart") or "no")
    svc.append("Restart=%s" % ("always" if restart in ("always", "unless-stopped") else
                               "on-failure" if restart.startswith("on-failure") else "no"))
    if restart != "no":
        svc.append("RestartSec=15")
    svc.append("TimeoutStartSec=900")
    if body.get("stop_grace_period"):       # systemd's own limit is 90 s: it ended podman's stop, and then the container, before that time
        svc.append("TimeoutStopSec=%d" % (_seconds(body["stop_grace_period"]) + 15))
    if body.get("x-kiwi-check"):
        svc += ["ExecStartPre=%s" % c.replace("%", "%%") for c in str(body["x-kiwi-check"]).split(" && ")]
    for d in body.get("x-kiwi-host-dirs") or []:
        d = str(d)
        if not d.startswith("/") or any(c.isspace() for c in d) or ".." in d.split("/"):
            raise KiwiError("quadlet: %s: x-kiwi-host-dirs %r is not an absolute folder" % (service, d))
        svc.append("ExecStartPre=/usr/bin/install -d -m 0700 %s" % d)
    if any(str((b or {}).get("network_mode") or "") == "service:%s" % service for b in services.values()):
        # others live in its network namespace: a container left there (one started by hand, say)
        # keeps the old one from being replaced, and the unit would fail to start over and over
        svc.append("ExecStartPre=-/usr/bin/podman rm -f -i --depend %s" % (body.get("container_name") or service))
    if mesh_via and mesh_via in addresses:
        # The host routes the mesh through this container (the VPN server on a master, the VPN client on a node).
        # Its stack network can go with it (podman removes a bridge nobody is on, and on a master the proxy and
        # DNS live in its namespace), and the host's route with it: restarted alone, by hand, after a crash or
        # by an update, it left the machine without the mesh (lab, 8 Dec 2026). Each start sets the route again.
        svc.append("ExecStartPost=-/usr/local/bin/kiwi-stack mesh-route")
    # a cold image pull or a dependency that is not up yet must not exhaust the
    # start limit and leave the unit dead until the next boot
    unit.append("StartLimitIntervalSec=0")
    # a part kept ready for another machine: nothing starts it but a switch (kiwi-stack ready start)
    # and one that runs only with a permission (kiwi-lease): nothing starts it but that permission
    install = [] if {READY, LEASED} & set(body.get("profiles") or []) else \
        ["", "[Install]", "WantedBy=kiwi-stack.target"] + ["WantedBy=%s" % _unit_name(r) for r in requires]
    text = ["# kiwi-server stack — generated; the fleet file is the place to change it",
            "[Unit]"] + unit + ["", "[Container]"] + container + ["", "[Service]"] + svc + install + [""]
    return "\n".join(text), ("\n".join(env_lines) + "\n") if env_lines else None


def network_unit(name, body):
    body = body or {}
    lines = ["# kiwi-server stack — generated; the fleet file is the place to change it",
             "[Network]", "NetworkName=%s" % (body.get("name") or name), "Driver=%s" % (body.get("driver") or "bridge")]
    ipam = (body.get("ipam") or {}).get("config") or []
    for cfg in ipam:
        if cfg.get("subnet"):
            lines.append("Subnet=%s" % cfg["subnet"])
        if cfg.get("gateway"):
            lines.append("Gateway=%s" % cfg["gateway"])
        if cfg.get("ip_range"):
            lines.append("IPRange=%s" % cfg["ip_range"])
    opts = body.get("driver_opts") or {}
    if str(opts.get("com.docker.network.enable_ipv6", "")).lower() in ("true", "1"):
        lines.append("IPv6=true")
    if opts.get("com.docker.network.driver.mtu"):
        lines.append("Options=mtu=%s" % opts["com.docker.network.driver.mtu"])
    lines.append("")
    return "\n".join(lines)


def target_unit(description):
    return ("# kiwi-server stack — generated\n[Unit]\nDescription=%s\nAfter=network-online.target\n"
            "Wants=network-online.target\n\n[Install]\nWantedBy=multi-user.target\n" % description)


def from_compose(compose, description="Kiwi Server stack", secrets=(), env_dir=""):
    """{file name: text} — the .container and .network quadlets plus the target.
    With secrets and env_dir, the secret-carrying environment entries are
    returned separately: see from_compose_with_env."""
    return from_compose_with_env(compose, description, secrets, env_dir)[0]


def from_compose_with_env(compose, description="Kiwi Server stack", secrets=(), env_dir="", auto_update=True, mesh_via=""):
    """(quadlets, env files): env files are {relative path under the stack
    directory: text}, referenced from the units as <env_dir>/<service>.env."""
    services = compose.get("services") or {}
    networks = compose.get("networks") or {}
    out, envs = {}, {}
    for n, body in networks.items():
        out["%s.network" % n] = network_unit(n, body)
    for svc, body in services.items():
        env_file = ("%s/%s.env" % (env_dir.rstrip("/"), svc)) if env_dir and secrets else None
        text, env_text = container_unit(svc, body, networks, services, secrets, env_file, auto_update, mesh_via)
        out["%s.container" % svc] = text
        if env_text:
            envs["kiwi/env/%s.env" % svc] = env_text
    out["kiwi-stack.target"] = target_unit(description)
    return out, envs
