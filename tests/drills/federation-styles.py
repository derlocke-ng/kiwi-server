#!/usr/bin/env python3
"""Federation, each way of sharing: what a partner's client reaches for each `share` and `from`.

Network A shares, network B is the partner. One client of B (the device `drill-fed-group` in
B's group `devices`, made once, fetched after) runs here in a gluetun container. For each style
A's federation.yaml gets that style's `share` and `from`, A's master (and a node whose rules
change) is applied, and the client tries what should open and what should stay shut:

  1. one service, the partner's whole mesh       4. one service, a group of theirs it is not in
  2. one service, the client's own address       5. a whole node
  3. one service, one of their groups            6. one port of a node
  then: an address of theirs that is not the client's: shut

A's federation.yaml is put back and applied at the end, also after a failure.

    tests/drills/federation-styles.py ~/kiwi/fleet.yaml ~/kiwi-2/fleet.yaml \\
        --service cloud.papaya --unshared vault.papaya --node lychee --port papaya:22

List the machines to apply and B's master, including standbys, in each network's drills.yaml. Needs podman with /dev/net/tun.
Applies A's master and the nodes named: not while another apply runs on them.
"""
import argparse
import ipaddress
import os
import re
import subprocess
import sys
import tempfile
import time

import yaml

from drill import kiwi, say
from kiwiserver import federation, util
from linked import allowed, enrol, networks

p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
p.add_argument("a", help="the sharing network's fleet file")
p.add_argument("b", help="the partner network's fleet file")
p.add_argument("--service", required=True, help="a service of A, e.g. cloud.papaya")
p.add_argument("--unshared", required=True, help="another name on the same node, e.g. vault.papaya")
p.add_argument("--node", required=True, help="a node of A to share whole, e.g. lychee")
p.add_argument("--port", required=True, help="a node's port to share, e.g. papaya:22")
p.add_argument("--only", help="the styles to run, e.g. 1,5")
args = p.parse_args()
here = os.path.dirname(os.path.abspath(__file__))
a, b, master_b, partner, domain_a = networks(args)
master_a = a.masters()[0].name
node_port, _, port = args.port.partition(":")
only = {int(x) for x in args.only.split(",")} if args.only else set(range(1, 8))
hosts = {master_a}
if only & {1, 2, 3, 4, 7}:
    hosts.add(args.service.split(".")[-1])
if 5 in only:
    hosts.add(args.node)
if 6 in only:
    hosts.add(node_port)
allowed(a, hosts)
fed_path = os.path.join(a.dir, federation.FILE)
original = current = util.read_bytes(fed_path)
mode = os.stat(fed_path).st_mode & 0o777
# Only the group ranges are needed. Linking again would also change B and sign new certificates.
groups = (b.hosts[master_b].role_settings_raw.get("vpn-server") or {}).get("groups") or {}
ranges = {n: g["subnet"] for n, g in groups.items() if (g or {}).get("subnet")}
device, mine, dns_b = enrol(b, master_b, "drill-fed-group", "devices")
if "devices" not in ranges or ipaddress.ip_address(mine) not in ipaddress.ip_network(ranges["devices"], strict=False):
    sys.exit("drill: drill-fed-group at %s is outside B's group devices" % mine)
say("the client: %s in %s's group devices" % (mine, os.path.basename(b.dir)))
other = mine.rsplit(".", 1)[0] + "." + str(int(mine.rsplit(".", 1)[1]) % 250 + 3)

STYLES = [
    ("one service, their whole mesh", [args.service], [],
     [("open", args.service), ("403", args.unshared), ("shut", args.node)]),
    ("one service, the client's own address", [args.service], [mine], [("open", args.service), ("shut", args.node)]),
    ("one service, their group devices", [args.service], ["devices"], [("open", args.service)]),
    ("one service, their group guests (the client is not in it)", [args.service], ["guests"], [("shut", args.service)]),
    ("a whole node", [args.node], [], [("port", args.node, 443), ("port", args.node, 22), ("shut", args.service)]),
    ("one port of a node", [args.port], [], [("port", node_port, int(port)), ("shut", args.service)]),
    ("one service, another address of theirs", [args.service], [other], [("shut", args.service)]),
]


def unchanged():
    if util.read_bytes(fed_path) != current:
        sys.exit("drill: %s changed during the drill. The original is in %s." % (fed_path, backup))


def write_style(share, frm):
    global current
    data = yaml.safe_load(original)
    data[partner]["groups"] = ranges
    data[partner]["share"], data[partner]["from"] = share, frm
    federation.checked(fed_path, data)
    text = federation.dump(data).encode()
    unchanged()
    util.write_bytes(fed_path, text, mode)
    current = text


def apply(hosts):
    for h in hosts:
        if h != master_a:
            r = subprocess.run([sys.executable, os.path.join(here, "nginx-check.py"), args.a, h], capture_output=True, text=True,
                               env=dict(os.environ, KIWI_SERVER=os.path.join(here, "..", "..", "bin", "kiwi-server")))
            if r.returncode or "0 of" not in r.stdout:
                raise SystemExit("drill: nginx-check refused %s: %s" % (h, r.stdout.strip().splitlines()[-2:]))
        applied.add(h)          # an apply that fails can have changed its machine, a refused nginx check cannot
        rc, out = kiwi("apply", args.a, h, timeout=1200)
        if rc != 0:
            raise SystemExit("drill: apply %s: %s" % (h, " ".join(out[-3:])))


name = "kiwi-drill-fedstyles-%d" % os.getpid()


def run(*c, timeout=25):
    try:
        r = subprocess.run(["podman", "exec", name] + list(c), capture_output=True, text=True, timeout=timeout)
        return r.returncode, r.stdout + r.stderr
    except subprocess.TimeoutExpired:
        return 124, ""


def resolve(host):
    _rc, o = run("nslookup", "%s.%s" % (host, domain_a), dns_b)
    found = [x for x in re.findall(r"Address:\s*([0-9.]+)$", o, re.M) if x != dns_b]
    return found[0] if found else ""


def https(host):
    ip = resolve(host)
    if not ip:
        return "no name"
    run("sh", "-c", "grep -q ' %s.%s$' /etc/hosts || echo '%s %s.%s' >> /etc/hosts" % (host, domain_a, ip, host, domain_a))
    _rc, o = run("wget", "-S", "--no-check-certificate", "-T", "8", "-O", "/dev/null", "https://%s.%s/" % (host, domain_a), timeout=20)
    m = re.search(r"HTTP/[0-9.]+ ([0-9]{3})", o)
    return m.group(1) if m else "no answer"


def tcp(host, port):
    ip = resolve(host) or resolve(host.split(".")[-1])
    rc, _o = run("nc", "-z", "-w", "6", ip or "0.0.0.0", str(port), timeout=15)
    return rc == 0


results, applied = [], set()
started = False
# Beside the file itself: a control node's link into RAM must not leave a plain copy on disk.
fd, backup = tempfile.mkstemp(prefix=".federation-", dir=os.path.dirname(os.path.realpath(fed_path)))
os.close(fd)
util.write_bytes(backup, original, 0o600)
say("the original of %s is in %s" % (fed_path, backup))
try:
    subprocess.run(["podman", "run", "-d", "--name", name, "--security-opt", "label=disable", "--cap-add", "NET_ADMIN",
                    "--device", "/dev/net/tun", "-e", "VPN_SERVICE_PROVIDER=custom", "-e", "VPN_TYPE=wireguard",
                    "-e", "WIREGUARD_IMPLEMENTATION=userspace", "-e", "DOT=off",
                    "-v", "%s:/gluetun/wireguard/wg0.conf:ro" % device, "docker.io/qmcgaw/gluetun:v3"],
                   check=True, capture_output=True)
    started = True
    for _ in range(36):
        if "Public IP address is" in subprocess.run(["podman", "logs", name], capture_output=True, text=True).stdout:
            break
        time.sleep(5)
    nodes_now = set()
    for i, (title, share, frm, checks) in enumerate(STYLES, 1):
        if i not in only:
            continue
        say("style %d: %s (share %s, from %s)" % (i, title, share, frm or "their whole mesh"))
        write_style(share, frm)
        # the master always; a node when what is shared of it changes (its nginx rules)
        nodes = {e.split(":")[0].split(".")[-1] for e in share}
        apply([master_a] + sorted((nodes | nodes_now) - {master_a}))
        nodes_now = nodes
        time.sleep(20)          # the link and the client's handshake after the master's restart
        for c in checks:
            if c[0] == "open":
                st = https(c[1]); ok = st not in ("no answer", "no name", "403")
            elif c[0] == "403":
                st = https(c[1]); ok = st == "403"
            elif c[0] == "shut":
                st = "open" if tcp(c[1], 443) else "shut"; ok = st == "shut"
            else:
                st = "open" if tcp(c[1], c[2]) else "shut"; ok = st == "open"
            what = "%s %s%s" % (c[0], c[1], ":%d" % c[2] if c[0] == "port" else "")
            results.append(("%d %s" % (i, what), ok, st))
            say("  %s %s (%s)" % ("ok    " if ok else "FAILED", what, st))
finally:
    try:
        if started:
            subprocess.run(["podman", "rm", "-f", name], capture_output=True)
    finally:
        unchanged()
        if current != original:
            util.write_bytes(fed_path, original, mode)
        if applied:
            restore = [master_a] + sorted(applied - {master_a})
            say("federation.yaml as before; applying %s again" % ", ".join(restore))
            failed = []
            for h in restore:         # one machine away must not leave the others with the drill's settings
                try:
                    apply([h])
                except (SystemExit, Exception) as e:
                    failed.append("Could not put %s back. %s" % (h, e))
            if failed:
                if sys.exc_info()[1] is not None:
                    failed.insert(0, str(sys.exc_info()[1]))
                sys.exit("\n".join(failed))
        os.unlink(backup)
bad = [r for r in results if not r[1]]
say("%d of %d checks passed" % (len(results) - len(bad), len(results)))
sys.exit(1 if bad or not results else 0)
