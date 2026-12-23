#!/usr/bin/env python3
"""One address per machine, on a test network that was set up for it (docs/design/one-address.md).

Two masters in use and two nodes with the mesh app at one site. It looks, then breaks things for seconds:

1. each node has one VPN address, on both masters' interfaces; a name answers that address at the first
   master, at the second and wherever the node asks;
2. the two nodes are neighbours: each reaches the other through kiwi-mesh-site, in under 5 ms;
3. the LAN stops passing the direct connection for 12 seconds (a firewall rule on one node): a ping every
   0.2 s goes on through a master after at most 3 s, and directly again afterwards;
4. with the direct connection still cut, the first master's VPN server stops for 40 seconds: the ping goes
   on through the second after at most 5 s; then the second one's stops: nothing is lost;
5. the other node's boot name is in the zone at its boot address, and refuses a machine that may not unlock.

    tests/drills/one-address.py ~/kiwi2/fleet.yaml crumble crumble-b kumquat nashi

About two minutes. It restarts nothing but the masters' VPN servers, one after the other. Not run on
machines yet when it was written (22 December 2026): the same is proven in namespaces by kiwi-modules'
tests/netns/one-address.sh and one-address-master.sh.
"""
import ipaddress
import re
import sys
import time

from drill import say, setup

args, fleet, m = setup(__doc__.splitlines()[0], roles=("first", "second", "node", "other"))
first, second, x, y = m["first"], m["second"], m["node"], m["other"]
failed = []


def check(ok, text):
    say(("ok    " if ok else "FAIL  ") + text)
    if not ok:
        failed.append(text)


def vpn(machine):
    """Its VPN addresses, by interface: {kiwi-mesh-a: 10.8.0.5, ...}."""
    out = machine.out("ip -4 -o addr show | awk '$2 ~ /^kiwi-mesh-/ {print $2, $4}'")
    return {w[0]: w[1].split("/")[0] for w in (ln.split() for ln in out.splitlines()) if len(w) == 2}


def way(machine, address):
    return (re.search(r" dev (\S+)", machine.out("ip -4 -o route get %s" % address)) or [None, ""])[1]


def asked(machine, server, name):
    """What `server` answers `machine` for `name` (getent cannot name a server: the shell's own UDP is not there either,
    so dig or nslookup, whichever the machine has)."""
    out = machine.out("if command -v dig >/dev/null; then dig +short +time=3 +tries=1 @%s %s; else nslookup %s %s | awk '/^Address/ && NR > 2 {print $NF}'; fi"
                      % (server, name, name, server), 30)
    return sorted(x for x in out.split() if re.fullmatch(r"[0-9.]+", x))


class Ping:
    """A ping every 0.2 s from one machine, in the background there; its longest silence afterwards."""

    def __init__(self, machine, target, seconds):
        self.machine, self.log = machine, "/run/kiwi-drill-ping.%d" % int(time.time() * 1000)
        machine.run("nohup ping -D -O -i 0.2 -w %d %s > %s 2>&1 &" % (seconds, target, self.log), 20)
        self.until = time.time() + seconds + 2

    def silence(self):
        time.sleep(max(0, self.until - time.time()))
        out = self.machine.out("cat %s; rm -f %s" % (self.log, self.log), 30)
        worst = run = 0
        for line in out.splitlines():
            if "no answer yet" in line:
                run += 1
                worst = max(worst, run)
            elif "bytes from" in line:
                run = 0
        got = len(re.findall(r"bytes from", out))
        return round(worst * 0.2, 1), got


# ---- 1 one address, one answer
domain = str(x.host.domain or "")
ax, ay = vpn(x), vpn(y)
one_x, one_y = ax.get("kiwi-mesh-a", ""), ay.get("kiwi-mesh-a", "")
check(bool(one_x) and ax.get("kiwi-mesh-b") == one_x, "%s has one VPN address on both masters' interfaces: %s" % (x.name, ax))
check(bool(one_y) and ay.get("kiwi-mesh-b") == one_y, "%s too: %s" % (y.name, ay))
from kiwiserver import cli  # noqa: E402
masters = {s["name"]: s["address"] for s in cli.masters_seen(fleet)}
for master in (first, second):
    got = asked(x, masters.get(master.name, ""), "%s.%s" % (y.name, domain))
    check(got == [one_y], "%s asked for %s at %s (%s): %s" % (x.name, y.name, master.name, masters.get(master.name), got))
got = x.out("getent ahostsv4 %s.%s | awk '{print $1}' | sort -u" % (y.name, domain)).split()
check(got == [one_y], "%s's own resolver: %s" % (x.name, got))

# ---- 2 neighbours
check(way(x, one_y) == "kiwi-mesh-site", "%s reaches %s through %s" % (x.name, y.name, way(x, one_y)))
check(way(y, one_x) == "kiwi-mesh-site", "%s reaches %s through %s" % (y.name, x.name, way(y, one_x)))
rtt = re.search(r"= [0-9.]+/([0-9.]+)/", x.out("ping -c 5 -i 0.2 -q %s" % one_y))
check(bool(rtt) and float(rtt.group(1)) < 5, "%s to %s: %s ms" % (x.name, y.name, rtt.group(1) if rtt else "no answer"))
check("%s direct" % y.name in x.out("cat /run/kiwi-mesh/site"), "%s says so for its report" % x.name)
if failed:
    sys.exit("drill: the two nodes are not neighbours at one address: nothing was broken. %d failed" % len(failed))

# ---- 3 the LAN stops passing the direct connection
CUT = "nft add table inet kiwi_drill; nft 'add chain inet kiwi_drill in { type filter hook input priority -10; }'; " \
      "nft add rule inet kiwi_drill in udp dport 51830 drop"
BACK = "nft delete table inet kiwi_drill"
try:
    ping = Ping(x, one_y, 30)
    time.sleep(4)
    x.run(CUT)
    time.sleep(6)
    through = way(x, one_y)
    time.sleep(6)
    x.run(BACK)
    time.sleep(8)
    silent, got = ping.silence()
    check(through.startswith("kiwi-mesh-") and through != "kiwi-mesh-site", "the direct connection cut: %s reaches %s through %s" % (x.name, y.name, through))
    check(silent <= 3.0 and got > 60, "its ping's longest silence: %.1f s (%d answers)" % (silent, got))
    check(way(x, one_y) == "kiwi-mesh-site", "passing again: directly (%s)" % way(x, one_y))

    # ---- 4 either master away, while the two nodes go through the masters
    x.run(CUT)
    time.sleep(5)
    for master, limit in ((first, 5.0), (second, 1.0)):
        ping = Ping(x, one_y, 60)
        time.sleep(5)
        say("stopping %s's VPN server for 40 s" % master.name)
        master.run("systemctl stop km-vpn-server.service", 120)
        time.sleep(40)
        master.run("systemctl start km-vpn-server.service", 120)
        silent, got = ping.silence()
        check(silent <= limit and got > 150, "%s's VPN server away for 40 s: the ping's longest silence %.1f s (%d answers)"
              % (master.name, silent, got))
        time.sleep(15)          # (the machines take it back after three answers)
finally:
    x.run(BACK)

# ---- 5 the boot name
from kiwiserver import bootrelay  # noqa: E402
boot, name = bootrelay.boot_address(y.host), bootrelay.boot_name(y.host)
if boot:
    got = asked(x, masters.get(first.name, ""), name)
    check(got == [boot], "%s at %s: %s" % (name, first.name, got))
    check(ipaddress.ip_address(boot) in bootrelay.boot_range(fleet), "%s is in the boot range %s" % (boot, bootrelay.boot_range(fleet)))
    rc, out = x.run("timeout 5 bash -c 'exec 3<>/dev/tcp/%s/22' 2>&1" % boot, 20)
    check(rc != 0 and "refused" in out.lower(), "%s refuses %s, which may not unlock: %s" % (name, x.name, out.splitlines()[-1:] or rc))
else:
    say("-     %s has no boot name (its boot system takes no LUKS password over SSH)" % y.name)
say("%d failed" % len(failed) if failed else "all ok")
sys.exit(1 if failed else 0)
