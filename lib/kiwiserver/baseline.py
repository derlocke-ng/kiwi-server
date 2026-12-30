"""The security baseline of a server (docs/design/debian-baseline.md, backlog 35). Every server gets the same kernel
settings (sysctl). Debian, Armbian and Fedora CoreOS, also in RAM, get a firewall for what reaches the machine itself
and a guard against SSH logins in bulk. uCore keeps firewalld and gets neither. Managed desktops get none of this.

The role script carries the texts (roles.baseline_setting_lines) and writes them at every apply, a small step of its
own after the role's (roles.baseline_lines, ks_baseline): /etc/kiwi-server/firewall.nft, loaded at once and at every
boot by kiwi-firewall.service, and /etc/sysctl.d/60-kiwi-baseline.conf. The firewall is one nftables table, `inet
kiwi`, with an input chain only: what the machine forwards (the containers' published ports, which podman and docker
DNAT, the gateway's LAN, the VPN) stays with podman, docker and the modules' own rules.

What is open comes from the render (open_ports): SSH at admin.ssh_port, the ports the machine's modules open
(module.yaml network.open_ports, the list kiwi-stack opens in firewalld and ufw), VRRP for the vip module. The
machine's container networks and its WireGuard interfaces are trusted, as firewalld's trusted zone trusts them on
uCore (lib.sh ks_firewall_trust_stack, ks_firewall_trust_mesh)."""
import re

from . import targets as systems
from . import modules as modmod
from .tangkeys import PEER_PORT

TARGETS = tuple(s.NAME for s in systems.every() if s.FIREWALL == "nftables")
SYSCTL_TARGETS = tuple(s.NAME for s in systems.every())
TABLE = "inet kiwi"
NFT_PATH = "/etc/kiwi-server/firewall.nft"
UNIT = "kiwi-firewall.service"
SYSCTL_PATH = "/etc/sysctl.d/60-kiwi-baseline.conf"
# where the step puts every port sshd listens on now, beside the network's own (roles.baseline_lines)
SSH_PORTS = "@SSH_PORTS@"
# where the step puts what listened on the machine before its firewall came on (OWN_PATH): a service of a person's own,
# on a board they adopted, stays open. Learned once, whenever the firewall comes on; a line "tcp:8123" each
OWN_PORTS = "        # @OWN_PORTS@"
OWN_PATH = "/etc/kiwi-server/firewall.own"
# new SSH connections a minute from one address, and the burst: the fail2ban module's `ratelimit`, which kiwi-server's
# own bursts of logins have lived with on every master since 2.56.0
SSH_GUARD = 20
# the container networks of podman and docker on any machine: their DNS (aardvark-dns at the bridge's address) and
# whatever a container asks of the machine. The stack's own network is a podmanN bridge, or under docker the bridge
# name its compose file gives (trusted_interfaces)
CONTAINER_IFACES = ("podman*", "cni-podman*", "docker0")
# the lists a Tang host holds for the other Tang hosts of its site (tangkeys.PEER_PORT; its socket answers them alone): open to
# its LAN. Closed, one that started while the control node was away got no list from them and stayed silent
LISTS = "tang (its lists for the site's other Tang servers)"
_PORT = re.compile(r"^(\d{1,5})(?:-(\d{1,5}))?/(tcp|udp)$")


def applies(host):
    """Does the machine get the nftables firewall and its SSH guard? On uCore kiwi-stack sets up firewalld."""
    return systems.get(host.target).FIREWALL == "nftables"


def firewall_on(host):
    """The machine's own firewall from the network: `firewall:` in its settings, on unless false."""
    return applies(host) and host.cfg.get("firewall", True) is not False


def _lan(host):
    """The network of its fixed LAN address, or None (unlock._lan): the other Tang hosts of its site are in it."""
    from . import unlock
    lan = unlock._lan(host)
    return lan.network if lan else None


def own_ports(host):
    """The ports a person opens on this machine for services of their own (`open_ports` in its settings, like 8123/tcp or
    5000-5010/udp): [("tcp", "8123")], each once. On uCore the role's step gives them to firewalld."""
    out = []
    for raw in host.cfg.get("open_ports") or []:
        p = _port(raw)
        if p and p not in out:
            out.append(p)
    return out


def port_problems(value):
    """What is wrong with an `open_ports` setting: [sentence]."""
    if not isinstance(value or [], list):
        return ["open_ports must be a list, like [8123/tcp, 5000-5010/udp] (got %r)" % (value,)]
    return ["open_ports: %r is no port: like 8123/tcp, or 5000-5010/udp for several" % (x,) for x in value or [] if _port(x) is None]


def ssh_port(host):
    return int((host.admin or {}).get("ssh_port") or 22)


class Renderer(modmod.Renderer):
    """kiwi-modules' renderer, which also notes the module each opened port is for (bundle.port_modules): the
    firewall names it beside the port."""
    _OPEN = re.compile(r"^modules/([^/]+)/module\.yaml network\.open_ports$")

    def render(self, spec):
        self._owners = {}
        b = super().render(spec)
        b.port_modules = dict(self._owners)
        return b

    def add_host_names(self, spec, base, services):
        super().add_host_names(spec, base, services)
        # The control node (its spare too) needs the order even when the runtime names only its own resolver.
        control = services.get("%s-control" % base["container_prefix"])
        asked = spec.name_servers
        if control and len(asked) > 1 and asked[0] not in base["master_ips"] and not base.get("dns_container_ip"):
            control["environment"].append("KIWI_SITE_DNS=%s %s" % (spec.hostname, " ".join(asked)))

    def expand(self, s, ctx, what):
        out = super().expand(s, ctx, what)
        m = self._OPEN.match(str(what))
        if m and isinstance(getattr(self, "_owners", None), dict):
            for p in str(out).split():
                self._owners.setdefault(p, m.group(1))
        return out


def _port(text):
    """"80/tcp" or "49152-49200/udp" as ("tcp", "80") or ("udp", "49152-49200"); None for anything else."""
    m = _PORT.match(str(text).strip())
    if not m:
        return None
    lo, hi, proto = int(m.group(1)), int(m.group(2) or m.group(1)), m.group(3)
    if not 0 < lo <= hi <= 65535:
        return None
    return proto, (str(lo) if lo == hi else "%d-%d" % (lo, hi))


def open_ports(host, bundle):
    """What may reach this machine from its networks, and who needs it: [(what, who)] in the order of its rules.
    `what` is "tcp 22", "udp 51820", "udp 49152-49200" or "vrrp"; `who` is "ssh" or the module. SSH at
    admin.ssh_port first (the step adds every port sshd listens on now), then the ports its modules open, as the
    render worked them out (module.yaml network.open_ports; kiwi-stack opens the same list in firewalld and ufw),
    then VRRP for the vip module's keepalived. A machine without a stack (bare) has SSH only."""
    out = [("tcp %d" % ssh_port(host), "ssh")]
    def extra():
        # what its settings open beside its apps' (a service of a person's own), last
        for p in own_ports(host):
            if all("%s %s" % p != o[0] for o in out):
                out.append(("%s %s" % p, "open_ports in its settings"))
        return out
    if bundle is None:
        return extra()
    owners = getattr(bundle, "port_modules", None) or {}
    mods = list(getattr(bundle, "modules", None) or [])
    for raw in getattr(bundle, "ports", None) or []:
        p = _port(raw)
        if p is None:
            continue
        # (80 and 443 without a module's own line: the VPN client's DNAT to the reverse proxy added them)
        who = owners.get(raw) or ("reverse-proxy" if raw in ("80/tcp", "443/tcp") and "reverse-proxy" in mods else "its apps")
        item = ("%s %s" % p, who)
        if item[0] != out[0][0] and all(item[0] != o[0] for o in out):
            out.append(item)
    if "vip" in mods:
        out.append(("vrrp", "vip"))
    if "tang" in mods and _lan(host):
        out.append(("tcp %d" % PEER_PORT, LISTS))
    return extra()


def trusted_interfaces(bundle):
    """The interfaces whose traffic is trusted like the machine's own: its container networks (CONTAINER_IFACES, and
    the bridge names the stack's compose file gives under docker), the mesh module's WireGuard interfaces. What comes
    over the VPN to a node or a master comes through the VPN client's or the WireGuard server's container, so over the
    stack's bridge: the same trust as firewalld's trusted zone on uCore, which holds the stack network and the mesh."""
    out = list(CONTAINER_IFACES)
    compose = getattr(bundle, "compose", None) or {}
    for net in (compose.get("networks") or {}).values():
        name = str(((net or {}).get("driver_opts") or {}).get("com.docker.network.bridge.name") or "")
        if re.match(r"^[A-Za-z0-9_.-]{1,15}$", name) and name not in out:
            out.append(name)
    if "mesh" in (getattr(bundle, "modules", None) or []):
        out.append("kiwi-mesh-*")
    return out


def ssh_guard(bundle):
    """The guard against SSH logins in bulk: where the fail2ban module runs, its own rate limit and bans do it."""
    return "fail2ban" not in (getattr(bundle, "modules", None) or [])


ICMP = "destination-unreachable, echo-request, time-exceeded, parameter-problem"
ICMPV6 = ("destination-unreachable, packet-too-big, time-exceeded, parameter-problem, echo-request, mld-listener-query, "
          "mld-listener-report, mld-listener-done, nd-router-solicit, nd-router-advert, nd-neighbor-solicit, "
          "nd-neighbor-advert, mld2-listener-report")


def _q(text):
    return '"%s"' % str(text).replace('"', "'")[:120]


def ruleset(host, bundle, ssh_ports=None):
    """The nftables file of this machine's firewall: the table `inet kiwi`, replaced in one transaction. `ssh_ports`:
    the SSH ports to show it with; None leaves SSH_PORTS and OWN_PORTS for the step, which adds the ports sshd listens
    on and what listened there before."""
    ports = open_ports(host, bundle)
    guard = ssh_guard(bundle)
    sshp = SSH_PORTS if ssh_ports is None else ", ".join(str(p) for p in sorted({int(p) for p in ssh_ports}))
    L = ["# kiwi-server: what may reach %s (docs/design/debian-baseline.md). Its role writes this at every apply;" % host.hostname,
         "# `firewall: false` in its settings switches it off. Only the input chain: what it forwards is not in it.",
         "table inet kiwi",
         "delete table inet kiwi",
         "table inet kiwi {",
         "    set ssh_ports {",
         "        type inet_service",
         "        elements = { %s }" % sshp,
         "    }"]
    if guard:
        for name, kind in (("ssh_new4", "ipv4_addr"), ("ssh_new6", "ipv6_addr")):
            L += ["    set %s {" % name, "        type %s" % kind, "        size 65535", "        flags dynamic,timeout",
                  "        timeout 2m", "    }"]
    L += ["    chain input {",
          "        type filter hook input priority filter; policy drop;",
          '        iif "lo" accept',
          '        ct state established,related accept comment "answers to what it started"',
          '        icmp type { %s } accept comment "ping, and what keeps connections working"' % ICMP,
          '        icmpv6 type { %s } accept comment "IPv6 needs these"' % ICMPV6,
          '        ip protocol igmp accept comment "multicast on its LAN"',
          '        udp sport 67 udp dport 68 accept comment "its own address (DHCP)"',
          '        ip6 saddr fe80::/10 udp sport 547 udp dport 546 accept comment "its own address (DHCPv6)"',
          '        iifname { %s } accept comment "its containers and its VPN"' % ", ".join(_q(i) for i in trusted_interfaces(bundle))]
    if guard:
        L += ['        tcp dport @ssh_ports ct state new update @ssh_new4 { ip saddr limit rate over %d/minute burst %d packets } '
              'drop comment "SSH: at most %d new connections a minute from one address"' % (SSH_GUARD, SSH_GUARD, SSH_GUARD),
              '        tcp dport @ssh_ports ct state new update @ssh_new6 { ip6 saddr and ffff:ffff:ffff:ffff:: limit rate over '
              '%d/minute burst %d packets } drop comment "SSH: the same for one IPv6 network"' % (SSH_GUARD, SSH_GUARD)]
    L.append('        tcp dport @ssh_ports accept comment "ssh"')
    groups = {}
    for what, who in ports[1:]:
        proto, _sp, port = what.partition(" ")
        if who == LISTS:
            lan = _lan(host)
            L.append("        %s saddr %s tcp dport %s accept comment %s" % ("ip6" if lan.version == 6 else "ip", lan, port, _q(who)))
            continue
        groups.setdefault((who, proto), []).append(port)
    for (who, proto), plist in groups.items():
        if proto == "vrrp":
            # From its own LAN: a pair shares one, and there the other machine may have an address that this file does not know yet
            lan = _lan(host)
            L.append("        %sip protocol 112 accept comment %s" % ("ip saddr %s " % lan if lan and lan.version == 4 else "", _q(who + " (VRRP)")))
            continue
        dport = plist[0] if len(plist) == 1 else "{ %s }" % ", ".join(plist)
        L.append("        %s dport %s accept comment %s" % (proto, dport, _q(who)))
    if ssh_ports is None:
        L.append(OWN_PORTS)
    L += ['        counter comment "dropped: not open here"',
          "    }",
          "}",
          ""]
    return "\n".join(L)


# Keep the original heading so the Debian and Armbian roles change only when their settings do.
# One comment line per value: what it does, and why this value.
SYSCTL = """# kiwi-server: the sysctl baseline of a Debian or Armbian machine (docs/design/debian-baseline.md).
# Its role writes this at every apply. A file of your own later in /etc/sysctl.d (90-…) overrides a value.
# net.ipv4.ip_forward is not here: podman, docker and the gateway set it as they need it.

# Reverse path filter, loose: drops what comes from an address no route leads back to (strict breaks the VPN's and the gateway's paths).
net.ipv4.conf.all.rp_filter = 2
net.ipv4.conf.default.rp_filter = 2
# SYN cookies: a flood of half-open connections does not fill the queue.
net.ipv4.tcp_syncookies = 1
# No answers to broadcast pings: one request cannot make the whole LAN send replies.
net.ipv4.icmp_echo_ignore_broadcasts = 1
# No ICMP redirects taken: nobody on the LAN changes this machine's routes.
net.ipv4.conf.*.accept_redirects = 0
net.ipv6.conf.*.accept_redirects = 0
# No need to check redirects against the list of known gateways: all redirects are refused above.
net.ipv4.conf.*.secure_redirects = 0
# No ICMP redirects sent: a gateway never tells its LAN clients a way around itself, and so around the VPN.
net.ipv4.conf.*.send_redirects = 0
# No source-routed packets: the sender does not choose the way through this machine.
net.ipv4.conf.*.accept_source_route = 0
net.ipv6.conf.*.accept_source_route = 0
# Kernel addresses hidden from users: an exploit has a harder time finding its target.
kernel.kptr_restrict = 1
# The kernel's log for root only.
kernel.dmesg_restrict = 1
# Links, pipes and files in shared folders like /tmp: nobody tricks a program into another user's.
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
fs.protected_fifos = 1
fs.protected_regular = 2
"""


def sysctl_text(host):
    """The same kernel settings on every server, whatever keeps its firewall."""
    return SYSCTL if systems.get(host.target).NAME else ""
