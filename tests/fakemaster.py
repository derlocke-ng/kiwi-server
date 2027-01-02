"""A master's VPN server for a test: a folder with its wg0.conf and a container runtime that runs wg0 from it. The real scripts of
kiwiserver.wgplain run against it, in sh."""
import os
import re
import subprocess
from unittest import mock

from kiwiserver import wgconf
from kiwiserver.util import KiwiError

_RUNTIME = r"""#!/bin/sh
T=@T@
echo "$*" >> "$T/calls"
[ ! -e "$T/broken" ] || exit 1
load() { sed -n 's/^# PublicKey = //p' "$T/km-vpn-server/wg0.conf" > "$T/key"; sha256sum < "$T/km-vpn-server/wg0.conf" | cut -c1-64 > "$T/loaded"
         sed -n 's/^PublicKey = //p' "$T/km-vpn-server/wg0.conf" > "$T/peers"; }
case $1 in
  ps) [ -e "$T/off" ] || echo km-vpn-server ;;
  load) [ -e "$T/stuck" ] || load ;;
  inspect) [ ! -e "$T/off" ] || { echo 0; exit 0; }      # the process of run.sh, which loads at USR1: here one for this question alone
    rm -f "$T/pid"
    sh -c 'trap "$0 load; exit 0" USR1; echo $$ > "$1/pid.new"; mv "$1/pid.new" "$1/pid"; n=0; while [ $n -lt 50 ]; do sleep 0.1; n=$((n + 1)); done' \
        "$0" "$T" > /dev/null 2>&1 &
    while [ ! -e "$T/pid" ]; do sleep 0.02; done; cat "$T/pid" ;;
  exec) [ ! -e "$T/off" ] || exit 1
    case "$*" in *public-key) cat "$T/key" ;; *peers) cat "$T/peers" ;; *kiwi-wg0.loaded) cat "$T/loaded" ;; esac ;;
esac
"""


class FakeMaster:
    """`run` stands in for remote.run. `lost`: how many scripts from now on do their work, and their answer does not come back;
    `away`: it does not answer at all. Marks in its folder: off (its VPN server does not run), stuck (it loads nothing), broken
    (its container runtime says nothing)."""

    def __init__(self, folder, conf=b""):
        self.dir, self.lost, self.away, self.scripts = str(folder), 0, False, []
        os.makedirs(os.path.join(self.dir, "km-vpn-server"), exist_ok=True)
        self.runtime = os.path.join(self.dir, "runtime")
        with open(self.runtime, "w") as fh:
            fh.write(_RUNTIME.replace("@T@", self.dir))
        os.chmod(self.runtime, 0o755)
        if conf:
            with open(self.conf, "wb") as fh:
                fh.write(conf)
            subprocess.run([self.runtime, "load"], check=True)

    @property
    def conf(self):
        return os.path.join(self.dir, "km-vpn-server", "wg0.conf")

    def mark(self, name, on=True):
        path = os.path.join(self.dir, name)
        if on:
            open(path, "w").close()
        elif os.path.exists(path):
            os.remove(path)

    def text(self):
        with open(self.conf) as fh:
            return fh.read()

    def keys(self):
        """(the key it runs with, the one its file has)"""
        with open(os.path.join(self.dir, "key")) as fh:
            running = fh.read().strip()
        return running, wgconf.public_key(re.search(r"(?m)^PrivateKey = (\S+)$", self.text()).group(1))

    def run(self, tgt, script, data=None, runner=None, **kw):
        if self.away:
            raise KiwiError("%s did not answer" % tgt)
        self.scripts.append(script)
        r = subprocess.run(["sh", "-c", script], input=data or b"", capture_output=True, env=dict(os.environ, STACK_RUNTIME=self.runtime))
        if self.lost:
            self.lost -= 1
            raise KiwiError("%s: the connection ended" % tgt)
        if r.returncode:
            raise KiwiError("%s: %s" % (tgt, r.stderr.decode().strip() or "it failed"))
        return r.stdout


def there(test, fleet, *names):
    """{name: its FakeMaster}: these masters run with what the network's data say; remote.run reaches them as root@NAME."""
    from kiwiserver import remote, wgplain
    out = {}
    for n in names:
        h = fleet.hosts[n]
        h.role_settings = dict(h.role_settings or {}, docker_dir=os.path.join(os.path.dirname(fleet.path), "there-" + n))
        wgplain.write_confs(fleet, h)
        with open(wgplain.conf_path(fleet, n), "rb") as fh:
            out[n] = FakeMaster(h.role_settings["docker_dir"], fh.read())
    run = mock.patch.object(remote, "run", lambda tgt, script, data=None, runner=None, **kw: out[tgt.split("@")[-1]].run(tgt, script, data))
    run.start()
    test.addCleanup(run.stop)
    return out


def at(h):
    return "root@" + h.name
