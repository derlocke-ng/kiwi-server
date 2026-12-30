"""A machine's fixed address at home, after it was installed.

An installer writes the address into a machine installed from media. A board starts from an
image and asks the router, and an address changed in the fleet file reached no machine at
all. After an apply the machine is asked what it has; when that is not what the fleet file
says, `kiwi-stack address` on the machine changes it (where systemd-networkd runs the
network: Armbian) and puts the old one back when the new one does not work. It runs
detached, since the connection it was started over goes away with the old address.
"""
import os
import shlex
import subprocess
import time

from . import remote, targets, util
from .util import KiwiError

WAIT = 90       # seconds for the machine to answer at its new address, or again at the old one


def wanted(host):
    """(address/prefix, gateway, [dns]) the fleet file gives the machine, or None (the router decides)."""
    net = host.cfg.get("network") or {}
    if net.get("dhcp", True) or not net.get("address"):
        return None
    address = str(net["address"])
    if "/" not in address:
        address += "/24"
    gateway = str(net.get("gateway") or "")
    # its name servers: the fleet file's, else the router, as the install media have it. Without any, a machine
    # whose fixed address replaced the cloud image's settings resolved no name (gateb in the lab, 7 Dec 2026)
    dns = [str(d) for d in net.get("dns") or []] or ([gateway] if gateway else [])
    return address, gateway, dns


def _known_as(old, new, port):
    """The key on record for the machine at `old` is its key at `new` too: the same machine,
    told a moment ago to take that address."""
    known = remote.KNOWN_HOSTS
    if not known or not os.path.isfile(known):
        return
    name = lambda a: a if int(port) == 22 else "[%s]:%d" % (a, int(port))     # noqa: E731
    found = subprocess.run(["ssh-keygen", "-F", name(old), "-f", known], capture_output=True, text=True).stdout
    keys = [" ".join(x.split()[1:3]) for x in found.splitlines() if x and not x.startswith("#")]
    if not keys:        # on record for the plain address, as ssh keeps it after a port moved
        found = subprocess.run(["ssh-keygen", "-F", old, "-f", known], capture_output=True, text=True).stdout
        keys = [" ".join(x.split()[1:3]) for x in found.splitlines() if x and not x.startswith("#")]
    subprocess.run(["ssh-keygen", "-R", name(new), "-f", known], capture_output=True)
    if os.path.isfile(known + ".old"):
        os.remove(known + ".old")
    with open(known, "a") as fh:
        for key in keys:
            fh.write("%s %s\n" % (name(new), key))


# what the machine has: its addresses, its default routes' gateways, and the name servers in the profile that kiwi-server
# or its install media wrote (nobody else's: a machine whose name servers are set elsewhere is not measured by them)
LOOK = ("ip -o -4 addr show scope global | awk '{print $4}'; ip -4 route show default | awk '$2 == \"via\" {print \"via \" $3}'; "
        "sed -n 's/^DNS=/dns /p' /etc/systemd/network/05-kiwi-lan.network 2>/dev/null; "
        "nmcli -g ipv4.dns connection show kiwi-static 2>/dev/null | tr ',' '\\n' | sed -n 's/^ *\\([0-9.]\\+\\) *$/dns \\1/p'; true")


def _look(tgt):
    """([addresses], [gateways], [name servers]) of the machine now (LOOK)."""
    has, via, dns = [], [], []
    for line in remote.run(tgt, LOOK).decode().splitlines():
        kind, _, rest = line.strip().partition(" ")
        (via if kind == "via" else dns if kind == "dns" else has).append(rest or kind)
    return [x for x in has if x], via, dns


def _differs(want, has, via, own):
    """What is another with the same address: "its gateway is X, not Y" and so on, or "". The address alone was compared,
    so a new router in the fleet file reached no machine, and nothing said so (the outside review of 20 Dec 2026, L3)."""
    address, gateway, dns = want
    out = []
    if address not in has:
        out.append("its address is %s, not %s" % (next(a for a in has if a.split("/")[0] == address.split("/")[0]), address))
    if gateway and via and gateway not in via:
        out.append("its gateway is %s, not %s" % (", ".join(via), gateway))
    if own and dns and sorted(set(own)) != sorted(set(dns)):
        out.append("its name servers are %s, not %s" % (", ".join(own), ", ".join(dns)))
    return "; ".join(out)


def _reason(tgt):
    """Why kiwi-stack put back what the machine had, from its journal; "" when it does not say."""
    try:
        out = remote.run(tgt, "journalctl -u kiwi-address -n 5 --no-pager -o cat 2>/dev/null").decode()
        return next((x.replace("kiwi-stack: ", "") for x in reversed(out.splitlines()) if "kiwi-stack:" in x), "")
    except KiwiError:
        return ""


def _settle_rest(host, tgt, want, differs, say, warn, wait, sleep):
    """The same address, but another gateway, prefix or name servers than the fleet file says: set, looked at, and what
    does not work is put back by the machine itself (kiwi-stack address)."""
    address, gateway, dns = want
    if not gateway:
        return
    try:
        remote.run(tgt, "/usr/local/bin/kiwi-stack address")
    except KiwiError as e:
        why = str(e).splitlines()[-1].split("kiwi-stack: ")[-1]
        warn("%s: %s. %s" % (host.name, differs, why[:1].upper() + why[1:]))
        return
    say("%s: %s: set as the fleet file says" % (host.name, differs))
    remote.run(tgt, "systemctl reset-failed kiwi-address 2>/dev/null; systemd-run --collect --quiet --unit=kiwi-address "
                    "/usr/local/bin/kiwi-stack address %s" % " ".join(shlex.quote(x) for x in [address, gateway] + dns))
    end = time.time() + wait
    while time.time() < end:
        sleep(3)
        try:
            if not _differs(want, *_look(tgt)):
                say("%s: it has them now" % host.name)
                return
        except (KiwiError, StopIteration):
            pass                # (away for a moment while its card is set anew)
    why = _reason(tgt)
    warn("%s did not take them%s" % (host.name, ": " + why if why else ": look at its network (%s)" % differs))


def before_self_apply(host, tgt):
    """A detached role cannot confirm its own change over a new SSH connection."""
    want = wanted(host)
    if want and hasattr(targets.get(host.target), "settle_address"):
        return settle(host, tgt), None
    return tgt, want if want and want[1] else None


def settle(host, tgt, say=util.say, warn=util.warn, wait=WAIT, sleep=time.sleep):
    """The machine at the address the fleet file gives it, with its gateway and name servers. Returns where it answers
    from now on."""
    want = wanted(host)
    if not want:
        return tgt
    settle_address = getattr(targets.get(getattr(host, "target", "")), "settle_address", None)
    if settle_address:
        return settle_address(host, tgt, say, warn, wait, sleep)
    address, gateway, dns = want
    ip = address.split("/")[0]
    try:
        has, via, own = _look(tgt)
    except KiwiError:
        return tgt
    if any(a.split("/")[0] == ip for a in has):
        differs = _differs(want, has, via, own)
        if differs:
            _settle_rest(host, tgt, want, differs, say, warn, wait, sleep)
        return tgt
    was = remote.address_of(tgt)
    if not gateway:
        warn("%s has %s and the fleet file says %s: it needs network.gateway (the default gateway) to change it"
             % (host.name, ", ".join(has) or "no address", address))
        return tgt
    try:
        remote.run(tgt, "/usr/local/bin/kiwi-stack address")       # can this machine change it?
    except KiwiError as e:
        why = str(e).splitlines()[-1].split("kiwi-stack: ")[-1]
        warn("%s has %s and the fleet file says %s. %s" % (host.name, ", ".join(has) or "no address", address,
                                                             why[0].upper() + why[1:] if why else ""))
        return tgt
    say("%s: its LAN address becomes %s (it has %s)" % (host.name, address, ", ".join(has)))
    cmd = "/usr/local/bin/kiwi-stack address %s" % " ".join(shlex.quote(x) for x in [address, gateway] + dns)
    remote.run(tgt, "systemctl reset-failed kiwi-address 2>/dev/null; systemd-run --collect --quiet --unit=kiwi-address %s" % cmd)
    port = remote.port_of(tgt)
    new = remote.with_port("%s@%s" % (host.admin["user"], ip), port)
    end = time.time() + wait
    while time.time() < end:
        sleep(3)
        if remote._answers(ip, port):
            _known_as(was, ip, port)
            if remote.run_ok(new):
                say("%s: it answers at %s now" % (host.name, ip))
                return new
    # not there: the machine put back what it had, and says why
    why = _reason(tgt)
    warn("%s did not take %s%s" % (host.name, address, ": " + why if why else
                                   " and is unreachable at %s too: look at it" % was))
    return tgt
