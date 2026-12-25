#!/usr/bin/env python3
"""Two masters in use and their own maintenance windows (turns.py, docs/design/two-masters.md), on this computer's kernel: throwaway
network namespaces in a user namespace, no root, nothing of this computer's own network touched. There is no control node.

    gate (10.8.0.1) ==wg-masters== gate-b (10.8.0.2)      real WireGuard, kiwi-modules' masters.sh as it is rendered
        \\                          /
         machine m (10.8.0.5), a tunnel to each, asks both twice a second

What runs on each master is what kiwi-server renders for it: the reboot of its window (window-restart.sh) and master-turn.sh. dnsmasq
stands in for its Pi-hole, a script for podman, another for systemctl: "reboot" ends the master's programs and its
interfaces for some seconds, then starts them again as a boot does.

    python3 tests/drills/master-windows-netns.py [--home CHECKOUT] [--rounds 3] [--without] [CASE ...]
    cases: both, job, away, longaway, cut, comesback

One PASS or FAIL line for each check; `both` has an update waiting on both masters in the same window, and
fails with --without, where the masters do not ask each other.
"""
import argparse
import contextlib
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
from unittest import mock

ap = argparse.ArgumentParser()
ap.add_argument("--home", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
ap.add_argument("--rounds", type=int, default=3)
ap.add_argument("--keep", action="store_true")
ap.add_argument("--without", action="store_true", help="the window's script as it was before the masters asked each other: `both` has to fail")
ap.add_argument("cases", nargs="*")
opts = ap.parse_args()
home = os.path.abspath(opts.home)
if os.environ.get("KIWI_NETNS_INNER") != "1":
    # once more, inside a user namespace with its own mounts, network and processes: root there, nobody here; all of it ends with this
    inner = subprocess.Popen(["unshare", "-rnm", "--propagation", "private", "--pid", "--fork", "--kill-child", "--mount-proc", sys.executable] + sys.argv,
                             env=dict(os.environ, KIWI_NETNS_INNER="1"))
    signal.signal(signal.SIGTERM, lambda *a: inner.kill())          # (ended from outside: unshare takes everything with it)
    sys.exit(inner.wait())
sys.path.insert(0, os.path.join(home, "lib"))
os.environ["KIWI_SERVER_HOME"] = home
import jinja2  # noqa: E402
import yaml  # noqa: E402
from kiwiserver import config, targets, turns  # noqa: E402

work = tempfile.mkdtemp(prefix="kiwi-windows-")
fails, T0 = 0, time.time()
ADDR = {"gate": "10.8.0.1", "gate-b": "10.8.0.2"}
NET = {"gate": "203.0.113.1", "gate-b": "203.0.113.2", "m": "203.0.113.5"}


def check(ok, what):
    global fails
    print("%s %4.0f s  %s" % ("PASS" if ok else "FAIL", time.time() - T0, what), flush=True)
    fails += 0 if ok else 1


def sh(cmd, ns=None, ok=True):
    r = subprocess.run((["ip", "netns", "exec", ns] if ns else []) + ["bash", "-c", cmd], capture_output=True, text=True)
    if ok and r.returncode:
        raise SystemExit("%s: %s\n%s%s" % (ns or "here", cmd, r.stdout, r.stderr))
    return r.stdout.strip()


def put(path, text, mode=0o644):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        fh.write(text)
    os.chmod(path, mode)


KEY = {n: sh("wg genkey") for n in ("gate", "gate-b", "m")}
PUB = {n: sh("wg pubkey <<< '%s'" % k) for n, k in KEY.items()}
PSK = sh("wg genpsk")

put(work + "/fleet.yaml", yaml.safe_dump({
    "defaults": {"target": "debian", "role": "bare", "domain": "kiwi", "timezone": "UTC", "disk": "/dev/sda",
                 "admin": {"user": "core", "ssh_keys": ["ssh-ed25519 AAAA drill"]}},
    "hosts": {"gate": {"role": "master", "master": {}}, "gate-b": {"role": "master", "master": {"mesh_subnet": "10.9.0.0/16"}}}}))
fleet = config.Fleet.load(work + "/fleet.yaml")
with open(os.path.join(home, "modules", "vpn-server", "masters.sh.j2")) as fh:
    MASTERS_SH = jinja2.Environment(trim_blocks=True, lstrip_blocks=True).from_string(fh.read())

put(work + "/bin/busybox", textwrap.dedent('''\
    #!%s
    # nc -lk -p PORT -s ADDRESS -e cat FILE, as busybox has it
    import socket, sys
    a = sys.argv
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((a[a.index("-s") + 1], int(a[a.index("-p") + 1]))); s.listen(8)
    while True:
        c, _ = s.accept()
        try:
            c.sendall(open(a[-1], "rb").read())
        except OSError:
            pass
        c.close()
    ''' % sys.executable), 0o755)
# (a "container" is this master's namespace, with its own /etc/wireguard and /dev/shm)
put(work + "/bin/podman", textwrap.dedent('''\
    #!/bin/bash
    w=%s/$DRILL_M
    [ -e "$w/up" ] || exit 125
    case $1 in
    inspect) echo x ;;
    ps) printf 'km-vpn-server\\nkm-pihole\\n' ;;
    exec) shift; [ "$1" != -i ] || shift; shift
          exec unshare -m bash -c 'mount --bind "$1/wg" /etc/wireguard && mount --bind "$1/shm" /dev/shm; shift; exec "$@"' _ "$w" "$@" ;;
    esac
    ''' % work), 0o755)
put(work + "/bin/systemctl", textwrap.dedent('''\
    #!/bin/bash
    w=%s/$DRILL_M
    case "$1" in
    show) echo "{ OnCalendar=Sun *-*-* $(cat "$w/begin"):00 ; next_elapse=x }" ;;
    reboot) echo "$(date +%%s.%%N)" > "$w/reboot" ;;
    esac
    ''' % work), 0o755)
put(work + "/bin/systemd-run", "#!/bin/bash\nexit 0\n", 0o755)
put(work + "/bin/busctl", "#!/bin/bash\nexit 0\n", 0o755)
put(work + "/bin/rpm-ostree", "#!/bin/bash\nexit 1\n", 0o755)
os.environ["PATH"] = work + "/bin:" + os.environ["PATH"]


def here(text, m):
    """A script of the master, in its folder instead of /run and /var/lib."""
    w = os.path.join(work, m)
    for a in ("/var/lib/kiwi-server", "/run/kiwi-server", "/run/reboot-required", "/proc/sys/kernel/random/boot_id"):
        text = text.replace(a, w + a)
    return text


class Master:
    def __init__(self, name, other):
        self.name, self.other, self.w = name, other, os.path.join(work, name)
        self.procs, self.downs, self.boots, self.takes, self.after = [], [], 0, 12, True
        w, host = self.w, fleet.hosts[name]
        for d in ("wg", "shm", "docker/km-pihole/names", "docker/km-vpn-server", "run/kiwi-server", "var/lib/kiwi-server"):
            os.makedirs(os.path.join(w, d))
        put(w + "/stack.env", "STACK_DIR=%s/docker\nSTACK_PREFIX=km\nSTACK_RUNTIME=podman\n" % w)
        conf = "name %s\naddress %s\nendpoint %s:51823\nkey %s\npsk %s\n" % (other, ADDR[other], NET[other], PUB[other], PSK)
        put(w + "/docker/km-vpn-server/masters.conf", conf)
        put(w + "/wg/masters.conf", conf)
        put(w + "/wg/masters.sh", MASTERS_SH.render(server_ip=ADDR[name], mesh_subnet="10.8.0.0/16", phones_subnet="", masters_port=51823,
                                                    wg_mtu=1380, has_vpn_client=False))
        put(w + "/wg/home.sh", "")
        put(w + turns.PATH, here(turns.script(host), name), 0o755)
        with mock.patch.object(turns, "other", lambda h: None) if opts.without else contextlib.nullcontext():
            put(w + targets.WINDOW_SCRIPT, here(targets.window_restart_sh(host), name), 0o755)
        self.env = dict(os.environ, DRILL_M=name, KIWI_STACK_ENV=w + "/stack.env")

    def start(self):
        n, w = self.name, self.w
        self.boots += 1
        put(w + "/proc/sys/kernel/random/boot_id", "%s-boot-%d\n" % (n, self.boots))
        self.turn("done", "boot")
        sh("""ip link add wg0 type wireguard; wg set wg0 private-key <(echo '%s') listen-port 51820 peer '%s' allowed-ips 10.8.0.5/32 \
              peer "$(wg genkey | wg pubkey)" allowed-ips 10.8.0.77/32
              ip addr add %s/16 dev wg0; ip link set wg0 mtu 1380 up; ip route replace 10.8.0.0/16 dev wg0 table 204; rm -rf %s/shm/*""" % (KEY[n], PUB["m"], ADDR[n], w), n)
        put(w + "/up", "")
        self.procs = [
            subprocess.Popen(["ip", "netns", "exec", n, "podman", "exec", "km-vpn-server", "bash", "-c",
                              "until bash /etc/wireguard/masters.sh; do sleep 1; done"], env=self.env, start_new_session=True,
                             stdout=open(w + "/masters.log", "a"), stderr=subprocess.STDOUT),
            subprocess.Popen(["ip", "netns", "exec", n, "dnsmasq", "--no-daemon", "--conf-file=/dev/null", "--no-resolv", "--no-hosts", "--user=root",
                              "--pid-file=", "--local=/kiwi/", "--local-ttl=30", "--host-record=pi.hole,%s" % ADDR[n],
                              "--hostsdir=%s/docker/km-pihole/names" % w], env=self.env, start_new_session=True,
                             stdout=open(w + "/dns.log", "a"), stderr=subprocess.STDOUT)]

    def stop(self):
        if os.path.exists(self.w + "/up"):
            os.remove(self.w + "/up")
        for p in self.procs:
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            p.wait()
        self.procs = []
        sh("ip link del wg-masters; ip link del wg0", self.name, ok=False)

    def turn(self, *words):
        return subprocess.run(["ip", "netns", "exec", self.name, "bash", self.w + turns.PATH] + list(words), env=self.env,
                              capture_output=True, text=True)

    def window(self, minutes_ago=0):
        """Its window's timer: an update waits for a reboot."""
        put(self.w + "/run/reboot-required", "")
        put(self.w + "/begin", time.strftime("%H:%M", time.localtime(time.time() - 60 * minutes_ago)))
        self.job = subprocess.Popen(["ip", "netns", "exec", self.name, "sh", self.w + targets.WINDOW_SCRIPT, "x"], env=self.env,
                                    stdout=open(self.w + "/window.log", "w"), stderr=subprocess.STDOUT, start_new_session=True)

    def said(self):
        with open(self.w + "/window.log") as fh:
            return fh.read().strip()

    def claimed(self):
        try:
            with open(self.w + "/docker/km-pihole/names/turn.hosts") as fh:
                return "192.0.2.1" in fh.read()
        except OSError:
            return False

    def since(self, how, ago):
        """What masters.sh noted of the link: it was so since then."""
        put(self.w + "/wg/masters.state", "%s %d 51823 %s\n" % (how, time.time() - ago, self.other))


# what runs here ends in `systemctl reboot`: this computer's own systemd is out of reach (no /run, no bus), and the stand-ins lie over the
# programs themselves, so that no other PATH finds them (reboot and shutdown are links to systemctl)
sh("mount -t tmpfs none /run && mkdir -p /run/netns")
for x in ("systemctl", "systemd-run", "busctl", "podman", "rpm-ostree"):
    real = shutil.which(x, path="/usr/bin:/usr/sbin:/bin:/sbin")
    if real:
        sh("mount --bind %s/bin/%s %s" % (work, x, os.path.realpath(real)))
for x in ("systemctl", "reboot", "shutdown", "poweroff", "halt"):
    real = shutil.which(x, path="/usr/bin:/usr/sbin:/bin:/sbin")
    if real and "w=%s/$DRILL_M" % work not in open(real, errors="replace").read(300):
        sys.exit("%s is still this computer's own: nothing was tried" % real)
if [x for x in ("/run/dbus", "/run/systemd") if os.path.exists(x)]:
    sys.exit("this computer's systemd is in reach: nothing was tried")
for x in ("DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR"):
    os.environ.pop(x, None)
sh("ip link add inet type bridge && ip link set inet up && ip link set lo up")
for n in NET:
    sh("ip netns add %s && ip -n %s link set lo up && ip link add v-%s type veth peer name eth0 netns %s && ip link set v-%s master inet up"
       % (n, n, n, n, n))
    sh("ip addr add %s/24 dev eth0; ip link set eth0 up; ip route add default via 203.0.113.254; "
       "echo 2 > /proc/sys/net/ipv4/conf/all/rp_filter; echo 0 > /proc/sys/net/ipv4/icmp_ratelimit" % NET[n], n)
# (start.sh's marks: a question that came over the link is answered over it, one that came on wg0 on wg0)
for n, o in (("gate", "gate-b"), ("gate-b", "gate")):
    sh("""link=0xc10000/0xff0000 wg0=0xc20000/0xff0000
          iptables -t mangle -A PREROUTING -i wg-masters -m conntrack --ctdir ORIGINAL -j CONNMARK --set-xmark $link
          iptables -t mangle -A PREROUTING -i wg0 -d 10.8.0.0/16 -m conntrack --ctdir ORIGINAL -j CONNMARK --set-xmark $wg0
          for hook in PREROUTING OUTPUT; do for m in $link $wg0; do
              iptables -t mangle -A $hook -m conntrack --ctdir REPLY -m connmark --mark $m -j MARK --set-xmark $m || exit 1
          done; done
          iptables -t mangle -A OUTPUT -d %s -p tcp --dport 51825 -j MARK --set-xmark $link
          ip rule add pref 80 fwmark $link table 203; ip rule add pref 81 fwmark $wg0 table 204""" % ADDR[o], n)
for n, dev in (("gate", "to-a"), ("gate-b", "to-b")):
    sh("ip link add dev %s type wireguard; wg set %s private-key <(echo '%s') peer '%s' endpoint %s:51820 allowed-ips %s/32 persistent-keepalive 25; "
       "ip addr add 10.8.0.5/32 dev %s; ip link set %s mtu 1380 up; ip route add %s/32 dev %s src 10.8.0.5"
       % (dev, dev, KEY["m"], PUB[n], NET[n], ADDR[n], dev, dev, ADDR[n], dev), "m")
gate, gateb = Master("gate", "gate-b"), Master("gate-b", "gate")
both = [gate, gateb]
running = True


def reboots(m):
    """What `systemctl reboot` leads to: the master goes down, and comes back when it is one that does (after)."""
    while running:
        if os.path.exists(m.w + "/reboot"):
            os.remove(m.w + "/reboot")
            if os.path.exists(m.w + "/run/reboot-required"):
                os.remove(m.w + "/run/reboot-required")
            m.downs.append([time.time(), None])
            m.stop()
            time.sleep(m.takes)
            if m.after:
                m.start()
                m.downs[-1][1] = time.time()
        time.sleep(0.1)


seen = []           # (when, gate answers the machine, gate-b does)


def machine():
    while running:
        got = [subprocess.Popen(["ip", "netns", "exec", "m", "ping", "-c1", "-W1", ADDR[n]], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
               for n in ("gate", "gate-b")]
        at = time.time()
        seen.append((at, got[0].wait() == 0, got[1].wait() == 0))
        time.sleep(max(0, 0.5 - (time.time() - at)))


def without(since):
    """The longest time after `since` in which the machine reached neither master."""
    worst, begun = 0, None
    for at, a, b in [x for x in seen if x[0] >= since]:
        if a or b:
            begun = None
        else:
            begun = begun or at
            worst = max(worst, at - begun)
    return worst


def until(what, seconds, words):
    end = time.time() + seconds
    while time.time() < end:
        if what():
            return True
        time.sleep(0.5)
    print("     (waited %d s for: %s)" % (seconds, words), flush=True)
    return False


def settled():
    """Both carry the machine again."""
    return until(lambda: gate.procs and gateb.procs and len(seen) > 4 and all(x[1] and x[2] for x in seen[-4:])
                 and all(sh("cat %s/wg/masters.state" % m.w, ok=False).startswith("up ") for m in both), 200,
                 "both masters carry the machine")


def apart(downs):
    (a0, a1), (b0, b1) = sorted(downs)
    return b0 - a1


def case_both():
    for i in range(opts.rounds):
        settled()
        began = time.time()
        gate.downs, gateb.downs = [], []
        first, second = (gate, gateb) if i % 3 != 1 else (gateb, gate)
        first.window()
        time.sleep(0 if i % 3 == 0 else 0.7)
        second.window()
        done = until(lambda: all(m.downs and m.downs[-1][1] for m in both), 420, "both rebooted")
        check(done, "both, round %d: both masters rebooted in the window" % (i + 1))
        if not done:
            print("     gate said: %s\n     gate-b said: %s" % (gate.said(), gateb.said()))
            continue
        settled()
        check(apart([gate.downs[0], gateb.downs[0]]) > 0, "both, round %d: never at once: %s went %.0f s after %s was up again" % (
            i + 1, max(both, key=lambda m: m.downs[0][0]).name, apart([gate.downs[0], gateb.downs[0]]), min(both, key=lambda m: m.downs[0][0]).name))
        check(without(began) < 3, "both, round %d: the machine was never without a master (%.1f s at most)" % (i + 1, without(began)))
        check(not gate.claimed() and not gateb.claimed(), "both, round %d: no word of a turn is left" % (i + 1))


def case_job():
    """A job of the control node works on gate-b: gate's own window waits."""
    settled()
    gate.downs = []
    r = gateb.turn("claim", "90")
    check(r.returncode == 0 and gateb.claimed(), "job: gate-b says that a job works on it")
    gate.window()
    time.sleep(40)
    check(not gate.downs, "job: gate waits meanwhile: %s" % gate.said().replace("\n", "; "))
    gateb.turn("done")
    check(until(lambda: gate.downs and gate.downs[-1][1], 60, "gate rebooted"), "job: gate reboots once the job is done")


def direct(m, seconds):
    """Its turn asked for with a window that ends then."""
    w = [x for x in turns.script(fleet.hosts[m.name]).splitlines() if x.startswith("other=")][0]
    last = int(re.search(r"last=(\d+)", w).group(1))
    began = time.time()
    r = m.turn("restart", str(int(began + seconds + last * 60)))
    return r.returncode, r.stdout.strip().splitlines()[-1] if r.stdout.strip() else "", time.time() - began


def case_away():
    """gate-b went down an hour ago (its own update broke it): gate stays up."""
    settled()
    gateb.stop()
    time.sleep(8)
    gate.since("down", 3600)
    rc, said, took = direct(gate, 30)
    check(rc == 1 and "gate-b does not answer" in said and 25 < took < 60, "away: gate waits until the end of its window, and stays up: %r after %.0f s" % (said, took))
    check(not gate.claimed(), "away: and takes its word back")
    gateb.start()
    settled()


def case_longaway():
    """gate-b is away for three days: gate goes at the end of its window."""
    settled()
    gateb.stop()
    time.sleep(8)
    gate.since("down", 3 * 86400)
    rc, said, took = direct(gate, 30)
    check(rc == 0 and "for two days or longer" in said and took >= 25, "longaway: gate reboots at the end of its window: %r after %.0f s" % (said, took))
    gate.turn("done")
    gateb.start()
    settled()


def case_cut():
    """The link between the two is broken for weeks (a closed port), both run: they do not go at the same moment."""
    settled()
    for n in ("gate", "gate-b"):
        sh("iptables -I INPUT -p udp --dport 51823 -j DROP; iptables -I OUTPUT -p udp --dport 51823 -j DROP", n)
    for m in both:
        until(lambda: "down" in sh("cat %s/wg/masters.state" % m.w, ok=False), 240, "%s notes that the link is down" % m.name)
        m.since("down", 9 * 86400)
    lasts = [int(re.search(r"last=(\d+)", turns.script(fleet.hosts[m.name])).group(1)) for m in both]
    got = {}
    ts = [threading.Thread(target=lambda m=m: got.__setitem__(m.name, direct(m, 20))) for m in both]
    [t.start() for t in ts]
    [t.join() for t in ts]
    check(all(x[0] == 0 for x in got.values()) and abs(lasts[0] - lasts[1]) >= turns.APART,
          "cut: both get their update, %d minutes apart (%s)" % (abs(lasts[0] - lasts[1]), got))
    for m in both:
        m.turn("done")
        sh("iptables -D INPUT -p udp --dport 51823 -j DROP; iptables -D OUTPUT -p udp --dport 51823 -j DROP", m.name)
    settled()


def case_comesback():
    """gate reboots in its window and does not come back: gate-b, whose window is the same, stays up."""
    settled()
    began = time.time()
    gate.downs, gateb.downs, gate.after = [], [], False
    gate.window()
    until(lambda: gate.downs, 60, "gate went down")
    rc, said, took = direct(gateb, 45)
    check(rc == 1 and "gate does not answer" in said, "comesback: gate-b stays up while gate is not back: %r" % said)
    check(without(began) < 3, "comesback: the machine always had a master (%.1f s at most without)" % without(began))
    gate.after = True
    gate.start()
    settled()


CASES = {"both": case_both, "job": case_job, "away": case_away, "longaway": case_longaway, "comesback": case_comesback, "cut": case_cut}
try:
    for m in both:
        m.start()
    threads = [threading.Thread(target=reboots, args=(m,), daemon=True) for m in both] + [threading.Thread(target=machine, daemon=True)]
    [t.start() for t in threads]
    check(settled(), "both masters are up, linked, and carry the machine")
    for c in opts.cases or CASES:
        CASES[c]()
finally:
    running = False
    if fails:
        for m in both:
            print("---- %s\n%s" % (m.name, sh("tail -n 12 %s/masters.log %s/dns.log %s/window.log" % (m.w, m.w, m.w), ok=False)))
    for m in both:
        m.stop()
    if not opts.keep:
        shutil.rmtree(work, ignore_errors=True)
print("%d wrong" % fails)
sys.exit(1 if fails else 0)
