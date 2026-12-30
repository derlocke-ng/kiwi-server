#!/usr/bin/python3
"""The installed helper. A temporary file in /run shadows the profile in /etc until SSH confirms it."""
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

import yaml


NAME = "90-kiwi.yaml"
ETC = Path("/etc/netplan")
RUN = Path("/run/netplan")
PROGRAM = "/usr/local/sbin/kiwi-netplan"


def run(*cmd):
    return subprocess.check_output(cmd, text=True, timeout=30).strip()


def write(path, network):
    body = yaml.safe_dump({"network": network}, sort_keys=False).encode()
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        f.write(b"# kiwi-server " + hashlib.sha256(body).hexdigest().encode() + b"\n" + body)
        f.flush()
        os.fsync(f.fileno())
    os.replace(f.name, path)


def read(path):
    head, _, body = path.read_bytes().partition(b"\n")
    if path.is_symlink() or head != b"# kiwi-server " + hashlib.sha256(body).hexdigest().encode():
        raise SystemExit("Kiwi left the edited network profile alone.")
    return yaml.safe_load(body)["network"]


def install(target):
    folder = target / "etc/netplan"
    folder.mkdir(mode=0o755, exist_ok=True)
    for p in folder.glob("*.yaml"):
        if p.name not in ("00-installer-config.yaml", "50-cloud-init.yaml") or p.is_symlink():
            raise SystemExit("Another Netplan profile is already present.")
        p.rename(p.with_suffix(".installer"))
    write(folder / NAME, yaml.safe_load(Path("/run/kiwi-netplan.yaml").read_text()))


def cmdline(network):
    iface, = network["ethernets"]
    link = network["ethernets"][iface]
    if link["dhcp4"]:
        return "rd.neednet=1 ip=%s:dhcp" % iface
    addr = ipaddress.IPv4Interface(link["addresses"][0])
    via = ipaddress.IPv4Address(link["routes"][0]["via"])
    dns = "".join(":" + ip for ip in link["nameservers"]["addresses"] if ipaddress.ip_address(ip).version == 4)
    return "rd.neednet=1 ip=%s::%s:%s::%s:none%s" % (addr.ip, via, addr.netmask, iface, dns)


def active(network):
    iface, = network["ethernets"]
    link = network["ethernets"][iface]
    addr = link["addresses"][0]
    via = link["routes"][0]["via"]
    return (any(addr in line.split() for line in run("ip", "-o", "-4", "addr", "show", "dev", iface).splitlines())
            and via in run("ip", "-4", "route", "show", "default", "dev", iface).split())


def busy(network):
    iface, = network["ethernets"]
    ip = network["ethernets"][iface]["addresses"][0].split("/")[0]
    if " " + ip + "/" in run("ip", "-o", "-4", "addr", "show", "dev", iface):
        return False
    return subprocess.run(["ping", "-I", iface, "-c1", "-W1", ip], stdout=subprocess.DEVNULL).returncode == 0


def revert(token):
    ticket = RUN / ".kiwi-ticket"
    if ticket.exists() and ticket.read_text() == token:
        (RUN / NAME).unlink(missing_ok=True)
        run("netplan", "apply")
        ticket.unlink()


def stage(network, token, detach=False):
    current = read(ETC / NAME)
    iface, = current["ethernets"]
    links = network["ethernets"]
    if "kiwi-auto" in links:
        links[iface] = links.pop("kiwi-auto")
    if list(links) != [iface] or list(ETC.glob("*.yaml")) != [ETC / NAME] or any(RUN.glob("*.yaml")):
        raise SystemExit("Check the network card and its other profiles first.")
    if (ETC.parent / "systemd/network/05-kiwi-lan.network").exists():
        raise SystemExit("Another networkd profile controls this address.")
    if network == current and active(current):
        return "unchanged"
    if busy(network):
        raise SystemExit("Another machine already answers at this address.")
    if detach:
        run("systemd-run", "--quiet", "--collect", "--unit=kiwi-address", PROGRAM, "stage", token, json.dumps(network))
        return "trial"
    # Arm an independent unit before touching the network. A reboot also drops the trial.
    RUN.mkdir(mode=0o755, exist_ok=True)
    run("systemd-run", "--quiet", "--collect", "--on-active=75s", PROGRAM, "revert", token)
    (RUN / ".kiwi-ticket").write_text(token)
    try:
        write(RUN / NAME, network)
        run("netplan", "generate")
        run("netplan", "apply")
    except BaseException:
        revert(token)
        raise
    return "trial"


def confirm(token):
    ticket = RUN / ".kiwi-ticket"
    candidate = read(RUN / NAME)
    if ticket.read_text() != token or not active(candidate):
        raise SystemExit("The new address or gateway is missing.")
    read(ETC / NAME)           # stop if someone edited the file during the trial
    write(ETC / NAME, candidate)
    (RUN / NAME).unlink()
    ticket.unlink()
    if Path("/usr/local/sbin/kiwi-dracut").is_file():
        run("systemd-run", "--quiet", "--collect", "/usr/local/sbin/kiwi-dracut", "all")
    return "confirmed"


if __name__ == "__main__":
    os.umask(0o077)
    if sys.argv[1] == "boot":
        print(cmdline(read(ETC / NAME)))
        sys.exit(0)
    verb, arg = sys.argv[1:3]
    with open("/run/kiwi-netplan.lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if verb == "install":
            install(Path(arg))
        elif verb in ("stage", "start"):
            print(stage(json.loads(sys.argv[3]), arg, detach=verb == "start"))
        elif verb == "confirm":
            print(confirm(arg))
        elif verb == "revert":
            revert(arg)
