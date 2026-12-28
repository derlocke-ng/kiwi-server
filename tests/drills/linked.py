"""The two linked network drills use the same masters, names and device settings as kiwi-server."""
import os
import re
import sys

import yaml

import drill
from kiwiserver import cli, config, federation, util


def allowed(fleet, hosts):
    path = os.path.join(fleet.dir, "drills.yaml")
    names = (yaml.safe_load(util.read_text(path)) or {}).get("allowed") if os.path.isfile(path) else []
    for name in sorted(hosts):
        if name not in fleet.hosts:
            sys.exit("drill: no machine %s in %s" % (name, fleet.path))
        # apply and enrolment also update a master's standbys
        for n in [name] + [s.name for s in fleet.standbys(name)]:
            if not isinstance(names, list) or n not in names:
                sys.exit("drill: %s is not in %s" % (n, path))


def networks(args):
    a, b = config.Fleet.load(args.a), config.Fleet.load(args.b)
    if not a.masters() or not b.masters():
        sys.exit("drill: each network needs a master")
    if hasattr(args, "master") and not args.master and len(b.masters()) != 1:
        sys.exit("drill: choose B's master with --master")
    gate = getattr(args, "master", None) or b.masters()[0].name
    if gate not in [h.name for h in b.masters()]:
        sys.exit("drill: %s is not a master in use in %s" % (gate, b.path))
    allowed(b, {gate})

    def partner(here, there):
        mesh = there.mesh_of(there.masters()[0])
        found = [(n, p) for n, p in federation.partners(here.dir).items() if p["mesh"] == mesh]
        if len(found) != 1:
            sys.exit("drill: expected one linked network with VPN subnet %s in %s" % (mesh, here.dir))
        return found[0]
    # The device asks for A as B sees it. The status check asks about B as A knows it.
    domain = federation.seen(partner(b, a)[1])[1] or a.masters()[0].domain
    return a, b, gate, partner(a, b)[0], domain


def enrol(b, gate, name, group=None, ssh=None):
    stem = cli.conf_stem(b, b.hosts[gate], name)
    device = b.resolve_path("secrets/devices/%s.conf" % stem)
    cmd = ["enroll", b.path, name, "--master", gate]
    if ssh:
        cmd += ["--ssh", ssh]
    if os.path.isfile(device):
        cmd.append("--reuse-peer")       # --group would give the device a new address on each run
    elif group:
        cmd += ["--group", group]
    rc, out = drill.kiwi(*cmd, timeout=300)
    if rc != 0:
        sys.exit("drill: enroll failed: %s" % " ".join(out[-2:]))
    conf = util.read_text(device)
    addr = re.search(r"^\s*Address\s*=\s*([0-9.]+)", conf, re.M)
    dns = re.search(r"^\s*DNS\s*=\s*([0-9.]+)", conf, re.M)
    if not addr:
        sys.exit("drill: no VPN address in %s" % device)
    return device, addr.group(1), dns.group(1) if dns else cli.master_address(b, b.hosts[gate])
