#!/usr/bin/env python3
"""A phone joins as Kiwi does it (backlog 543): `enroll --public-key` puts its key on both masters, and the phone switches to
it the moment that returns. How long until each master's running VPN server has the key, until the phone's handshake is
answered, and until data comes back through each master, also from a machine that one of them reaches only over the link
between the two (masters.sh).

The made-up network and its machinery are one-address-netns.py's: kiwi-server enrolls and renders, the kernel's WireGuard
carries it. Here each master's VPN server runs as its container does (vpn-server's run.sh, which loads a changed wg0.conf),
and `enroll` reaches the masters through stand-ins for ssh, sudo and podman that run its scripts there: the push of the new
wg0.conf is the real one. nashi reaches only the first master (gate); gate-b reaches it over the link. It needs root, so it
runs on a Linux VM, in namespaces of its own that are gone when it ends:

    tests/drills/enrol-netns.py root@ADDRESS        or NETNS_VM=root@ADDRESS

NETNS_SSH: the ssh command with its options, as in one-address-netns.py.
"""
import importlib.util
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("one_address_netns", os.path.join(HERE, "one-address-netns.py"))
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
at, say, same, under, until, SRC = base.at, base.say, base.same, base.under, base.until, base.SRC

# ssh USER@HOST... 'sudo sh -c SCRIPT': SCRIPT for that master, as root on its host; anything else (the jump host's look
# whether a port is open) answers yes. A master that is off ($KIWI_DRILL_DIR/off-NAME): a look takes 2 s and fails, as a TCP
# connect does, and a login 15 s (ssh's ConnectTimeout). Each call into ssh.log: when it began and ended, and for whom
SSH = r"""#!/bin/bash
cmd=${*: -1}; to=${*: -2:1}
case $cmd in
  "sudo sh -c "*) ;;
  *) for f in "$KIWI_DRILL_DIR"/off-*; do [ -e "$f" ] || continue
       for a in $(cat "$f"); do case $cmd in *"/$a/"*) sleep 2; exit 1 ;; esac; done; done
     exit 0 ;;
esac
h=${to#*@}; h=${h%%:*}; h=${h%%.*}
[ ! -e "$KIWI_DRILL_DIR/off-$h" ] || { sleep 15; echo "ssh: connect to host $h port 22: Connection timed out" >&2; exit 255; }
case " $KIWI_DRILL_MASTERS " in *" $h "*) ;; *) echo "no way to $to in this drill" >&2; exit 255 ;; esac
began=$EPOCHREALTIME
KIWI_DRILL_MASTER=$h bash -c "$cmd"; rc=$?
echo "$began $EPOCHREALTIME $h $rc" >> "$KIWI_DRILL_DIR/ssh.log"
exit $rc
"""
SUDO = '#!/bin/bash\nexec "$@"\n'
# podman exec NAME CMD, kill --signal SIG NAME, ps: the master's VPN server container is run.sh's namespaces
PODMAN = r"""#!/bin/bash
pid=$(cat "$KIWI_DRILL_DIR/$KIWI_DRILL_MASTER.pid")
case $1 in
  exec) shift; while [ "${1#-}" != "$1" ]; do shift; done; shift
        exec nsenter --net=/run/netns/"$KIWI_DRILL_MASTER" --mount=/proc/$pid/ns/mnt "$@" ;;
  kill) shift; sig=TERM; while [ $# -gt 1 ]; do case $1 in --signal|-s) sig=$2; shift 2 ;; *) shift ;; esac; done
        exec kill -s "$sig" "$pid" ;;
  ps) echo km-vpn-server ;;
esac
exit 0
"""


class Enrol(base.Drill):
    PHONE_AT_START = False
    RUN_SH = True

    def __init__(self):
        super().__init__()
        self.put("bin/ssh", SSH, 0o755)
        self.put("bin/sudo", SUDO, 0o755)
        self.put("bin/podman", PODMAN, 0o755)

    def env(self):
        return dict(os.environ, PATH=self.bin + ":" + os.environ["PATH"], HOME=self.w, PYTHONDONTWRITEBYTECODE="1",
                    KIWI_SERVER_HOME=SRC, KIWI_SSH_JUMP="drill", KIWI_DRILL_DIR=self.w, KIWI_DRILL_MASTERS=" ".join(base.MASTERS))

    def has(self, n, key):
        return key in at(n, "wg show wg0 peers 2>/dev/null", check=False).split()

    def join(self, phone, first):
        """A phone with its own key: enrolled, then up at once with the VPN subnet to `first`, as Kiwi switches. {what: seconds
        after enroll returned}."""
        private = subprocess.run(["wg", "genkey"], capture_output=True, text=True, check=True).stdout.strip()
        public = subprocess.run(["wg", "pubkey"], input=private, capture_output=True, text=True, check=True).stdout.strip()
        seen, stop = {}, threading.Event()

        def watch():
            while not stop.is_set():
                for n in base.MASTERS:
                    if n not in seen and self.has(n, public):
                        seen[n] = time.time()
                time.sleep(0.05)
        w = threading.Thread(target=watch, daemon=True)
        w.start()
        began = time.time()
        r = subprocess.run(["bash", os.path.join(SRC, "bin/kiwi-server"), "enroll", os.path.join(self.net, "fleet.yaml"), phone,
                            "--group", "family", "--split", "--public-key", public, "--porcelain"], capture_output=True, text=True, env=self.env())
        back = time.time()
        if r.returncode:
            raise SystemExit("enroll %s: %s" % (phone, (r.stdout + r.stderr)[-2500:]))
        out = {"enroll took": round(back - began, 1)}
        try:
            self.ready = json.loads(r.stdout.strip().splitlines()[-1])["ready"]
        except (ValueError, IndexError, KeyError):
            self.ready = None
        conf = open(os.path.join(self.net, "secrets/devices/%s.conf" % phone)).read()
        self.address[phone] = re.search(r"^Address = ([0-9.]+)", conf, re.M).group(1)
        conf = re.sub(r"^PrivateKey =.*$", "PrivateKey = " + private, conf, flags=re.M)
        self.put("%s.conf" % phone, re.sub(r"^DNS = .*\n", "", conf, flags=re.M))
        ns = phone
        base.sh("ip netns add %s" % ns)
        at(ns, "ip link set lo up")
        self.plug(ns, "inet", "203.0.113.%d" % (60 + len(self.address)), "lan")
        at(ns, "ip link add wg0 type wireguard; wg setconf wg0 <(wg-quick strip %s/%s.conf); ip addr add %s/16 dev wg0; "
               "ip link set wg0 mtu 1280 up; ip route add 10.9.0.0/16 dev wg0"
               % (self.w, phone, self.address[phone]))
        self.carries_for(ns, conf, first)
        up = time.time()
        out["up after"] = round(up - back, 1)
        lime, nashi = self.address["lime"], self.address["nashi"]
        answer = lambda a: at(ns, "ping -c 1 -W 1 -q %s" % a, check=False).find(" 0% packet loss") >= 0     # noqa: E731
        out["lime answers through %s" % first] = round(up + self.took(lambda: answer(lime)) - back, 1)
        out["nashi answers through %s" % first] = round(time.time() + self.took(lambda: answer(nashi)) - back, 1)
        other = next(n for n in base.MASTERS if n != first)
        if not os.path.exists(os.path.join(self.w, "off-" + other)):
            self.carries_for(ns, conf, other)
            moved = time.time()
            out["lime answers through %s" % other] = round(moved + self.took(lambda: answer(lime)) - back, 1)
            out["nashi answers through %s" % other] = round(time.time() + self.took(lambda: answer(nashi)) - back, 1)
        stop.set()
        w.join()
        for n in base.MASTERS:
            out["%s has the key" % n] = round(seen[n] - back, 1) if n in seen else None
        return out

    @staticmethod
    def took(fn, seconds=40):
        """Seconds until fn() is true; 99 when it was not within `seconds`."""
        t = until(fn, seconds)
        return 99 if t is None else t

    def carries_for(self, ns, conf, master):
        keys = re.findall(r"^PublicKey = (\S+)", conf, re.M)
        ranges = [["10.8.0.0/16"], []] if master == "gate" else [[], ["10.8.0.0/16"]]
        for k, r in zip(keys, ranges):
            at(ns, "wg set wg0 peer %s allowed-ips '%s'" % (k, ",".join(r)))


ON_VM = base.ON_VM.replace("tests/drills/one-address-netns.py", "tests/drills/enrol-netns.py")


def main():
    vm = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("NETNS_VM")
    if os.environ.get("KIWI_NETNS") != "1":
        if not vm:
            raise SystemExit(__doc__)
        ssh = shlex.split(os.environ.get("NETNS_SSH") or "ssh -o BatchMode=yes")
        tar = subprocess.Popen(["tar", "--exclude=./.git", "--exclude=__pycache__", "-cz", "-C", SRC, "."], stdout=subprocess.PIPE)
        r = subprocess.run(ssh + [vm, "bash -c " + shlex.quote(ON_VM)], stdin=tar.stdout)
        tar.stdout.close()
        return r.returncode or tar.wait()
    d = Enrol()
    print("== 1 the network, each master's VPN server as run.sh runs it; nashi reaches gate only")
    d.network()
    d.lines()
    for n in base.START:
        d.machine(n)
    at("nashi", "iptables-nft -A OUTPUT -p udp -d %s -j DROP" % base.MASTERS["gate-b"])
    for n in base.START:
        d.serve(n)
    nashi = d.address["nashi"]
    under(until(lambda: "wg-masters" in at("gate-b", "ip -o route get %s" % nashi, check=False), 60), 60,
          "gate-b reaches nashi over the link after, s")
    for phone, first in (("annas-phone", "gate"), ("bens-phone", "gate-b")):
        print("== 2 %s joins and goes to %s first, then to the other one" % (phone, first))
        got = d.join(phone, first)
        for k, v in got.items():
            print("      %-34s %s" % (k, v))
        for n in base.MASTERS:
            under(got["%s has the key" % n], 0.05, "%s: its VPN server has the key, s after enroll returned" % n)
        for k, v in got.items():
            if "answers" in k:
                under(v, 3, "%s: %s, s after enroll returned" % (phone, k))
        same(d.ready, {"gate": True, "gate-b": True}, "%s: enroll says each master has the key" % phone)
    print("== 3 gate-b is off; carols-phone joins and goes to gate")
    d.link("h2", "down")
    d.put("off-gate-b", "gate-b gate-b.home %s 10.8.0.2\n" % base.MASTERS["gate-b"])     # (its addresses: each look there fails)
    got = d.join("carols-phone", "gate")
    for k, v in got.items():
        print("      %-34s %s" % (k, v))
    under(got["enroll took"], 8, "carols-phone: enroll, with gate-b off, s")
    same(d.ready, {"gate": True, "gate-b": False}, "carols-phone: enroll says which master has the key")
    under(got["gate has the key"], 0.05, "gate: its VPN server has the key, s after enroll returned")
    under(got["lime answers through gate"], 3, "carols-phone: lime answers through gate, s after enroll returned")
    with open(os.path.join(d.w, "ssh.log")) as f:
        print("      the scripts on the masters, s each:", " ".join("%s %.2f" % (x.split()[2], float(x.split()[1]) - float(x.split()[0]))
                                                              for x in f if x.strip()))
    print("-- %s" % ("all as the design says" if not base.bad else "%d wrong" % base.bad))
    if base.bad:
        for n in base.MASTERS:
            print("---- %s's VPN server" % n)
            print(open(os.path.join(d.w, n + "-vpn.log")).read()[-1500:])
    else:
        shutil.rmtree(d.w, ignore_errors=True)
    return 1 if base.bad else 0


if __name__ == "__main__":
    sys.exit(main())
