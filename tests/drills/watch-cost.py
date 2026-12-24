#!/usr/bin/env python3
"""What the watch of a managed desktop costs while nothing changes (kiwi-client-watch.service, clientagent.py): the CPU time of
everything it starts, from the container's own cgroup, and how often it starts which program.

    podman run --rm --network none -v TREE:/src:ro -v FOLDER-WITH-PYYAML:/py:ro -e PYTHONPATH=/py --entrypoint python3 IMAGE \\
        /src/tests/drills/watch-cost.py [--seconds 60] [--state full|one|split|gateway|direct|direct-one|away]

IMAGE has bash, ping, nmcli, systemctl, ip, curl, openssl. The answers are those of tests/test_auto_connect.py's stand-ins, and each
stand-in runs the real program first, so that its start is counted. Not counted: what a program does beyond its start (nmcli's
talk with NetworkManager, curl's TLS). No machine, no network, nothing outside the container.

States: `full` two masters, full tunnel; `one` one master; `split`; `gateway`: on a LAN that was checked, the gateway carries the
Internet; `direct`: there, and two nodes of that site are reached over the LAN (test_home_lan.py), nothing sent to them;
`direct-one`: the same with one master; `away`: no master answers (no link)."""
import argparse
import collections
import os
import signal
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import test_auto_connect as lab  # noqa: E402
try:
    import test_home_lan as home  # noqa: E402
except ImportError:         # (a tree from before it, to compare with)
    home = None

# the real program's start, for the stand-ins that only answer
REAL = {"ping": 'case " $* " in *" -I "*) /usr/bin/ping -n -q -c 1 -W 1 127.0.0.1 >/dev/null 2>&1 ;; esac',
        "nmcli": '[ "$1" = monitor ] && exec /usr/bin/sleep infinity\n/usr/bin/nmcli -t connection show >/dev/null 2>&1',
        "systemctl": "/usr/bin/systemctl show -p InvocationID --value x.service >/dev/null 2>&1",
        "ip": "/usr/bin/ip -4 route >/dev/null 2>&1",
        "wg": "/usr/bin/wg --version >/dev/null 2>&1", "nft": "/usr/bin/nft --version >/dev/null 2>&1",
        "curl": "/usr/bin/curl -sS https://127.0.0.1:1 >/dev/null 2>&1",
        "kiwi-killswitch": "/usr/bin/python3 -c pass",
        "busctl": "/usr/bin/sleep 8; echo 'Path=/eu/kiwinetwork/KillSwitch  Member=Changed'; exec /usr/bin/sleep infinity"}
COUNTED = ("cat awk sed grep cut tr head tail date stat sha256sum rm mv chmod mkdir id base64 find flock printf sleep logger timeout od cmp").split()


def cpu():
    with open("/sys/fs/cgroup/cpu.stat") as f:
        return int(dict(line.split() for line in f)["usage_usec"]) / 1000


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seconds", type=int, default=60)
    ap.add_argument("--settle", type=int, default=75, help="before it is measured: its whole looks after the start are over")
    ap.add_argument("--state", default="full", choices=("full", "one", "split", "gateway", "direct", "direct-one", "away"))
    ap.add_argument("--count", action="store_true", help="also which programs it starts (a wrapper for each: its CPU time then counts too)")
    a = ap.parse_args()

    class Case(home.AtHome if a.state.startswith("direct") else lab.Harness):
        two = not a.state.endswith("one")

        def runTest(self):
            for name, first in REAL.items():
                if not self.there("bin/" + name):
                    continue
                body = self.read("bin/" + name).split("\n", 1)
                self.w("bin/" + name, "%s\n%s\n%s" % (body[0], first, body[1]), 0o755)
            os.remove(os.path.join(self.t, "bin/sleep"))
            os.remove(os.path.join(self.t, "bin/date"))
            path = os.path.join(self.t, "bin/kiwi-client-agent")        # (its own clock, not the tests')
            self.w("bin/kiwi-client-agent", self.read(path).replace("NOW=$(date +%s)", "printf -v NOW '%(%s)T' -1"), 0o755)
            self.w("sys/route", "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n"
                                "enp1s0\t00000000\t1E004F0A\t0003\t0\t0\t100\t00000000\t0\t0\t0\n")
            self.w("sys/arp", "IP address HW type Flags HW address Mask Device\n10.79.0.30 0x1 0x2 52:54:00:04:d7:23 * enp1s0\n")
            self.apply()
            self.w("active", "kiwi-home\nkiwi-home-b\n" if self.two else "kiwi-home\n")
            if a.state == "split":
                self.w("ks-status", lab.FULL.replace("= full", "= network"))
            if a.state == "gateway" or a.state.startswith("direct"):
                self.trusts()
                self.at_home()
            if a.state == "away":
                self.w("silent", "10.10.0.1\n10.11.0.2\n")
            if a.count:
                for name in COUNTED + ["ping", "nmcli", "systemctl", "ip", "curl", "wg", "nft", "kiwi-killswitch"]:
                    path = os.path.join(self.t, "bin", name)
                    if os.path.exists(path):
                        os.rename(path, path + ".is")
                    real = path + ".is" if os.path.exists(path + ".is") else "/usr/bin/" + name
                    self.w("bin/" + name, "#!/bin/bash\necho %s >> %s/started\nexec %s \"$@\"\n" % (name, self.t, real), 0o755)
            p = subprocess.Popen([os.path.join(self.t, "bin/kiwi-client-agent"), "watch"], env=self.env(), start_new_session=True)
            time.sleep(a.settle)
            self.w("started", "")
            t0, c0 = time.monotonic(), cpu()
            time.sleep(a.seconds)
            took, used = time.monotonic() - t0, cpu() - c0
            started = collections.Counter(self.read("started").split())
            if p.poll() is not None:
                raise SystemExit("the watch ended")
            os.killpg(p.pid, signal.SIGKILL)
            p.wait()
            if a.state.startswith("direct") and "allowed-ips 10.8.0.5/32" not in self.read("wg"):
                raise SystemExit("no node was reached directly")
            print("%s: %.0f ms CPU in %.0f s = %.2f %% of a core; exit %s" % (
                a.state, used, took, used / took / 10, (self.read("state/exit") or "a").strip()))
            if a.count:
                print("   started: %d (%s)" % (sum(started.values()), ", ".join("%s %d" % x for x in started.most_common())))
            sys.stdout.flush()

    result = lab.unittest.TextTestRunner(verbosity=0, stream=open(os.devnull, "w")).run(Case())
    for _case, text in result.errors + result.failures:
        print(text)
    return not result.wasSuccessful()


if __name__ == "__main__":
    sys.exit(main())
