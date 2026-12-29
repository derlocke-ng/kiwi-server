"""A provider without a drive and the servers at its addresses, for tests/test_reinstall*.py: its API answers from here, and `ssh` is a
program in front of PATH that checks host keys as OpenSSH does and notes everything that reaches a server."""
import json
import os
import re
import subprocess
import sys
from unittest import mock

from kiwiserver import cli, config, install, providers, reinstall, util

KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIexample"
NUM = "ab" * 32

SSH = r'''#!/usr/bin/env python3
import json, os, sys
world = os.environ["KIWI_TEST_WORLD"]
opts, rest, words = {}, [], sys.argv[1:]
while words:
    w = words.pop(0)
    if rest:
        rest.append(w)
    elif w == "-o":
        k, _, v = words.pop(0).partition("=")
        opts.setdefault(k, v)
    elif w in ("-i", "-p", "-L", "-R", "-O"):
        words.pop(0)
    elif not w.startswith("-"):
        rest.append(w)
address = rest[0].rpartition("@")[2]
try:
    server = json.load(open(os.path.join(world, address)))
except OSError:
    sys.exit(255)
name, known = opts.get("HostKeyAlias", address), opts["UserKnownHostsFile"]
lines = [ln.split() for ln in open(known)] if os.path.exists(known) else []
mine = {ln[1]: ln[2] for ln in lines if len(ln) > 2 and ln[0] == name}
offered = dict(k.split() for k in server["keys"])
kind = next((k for k in offered if k in mine), next(iter(offered)))
if kind in mine and mine[kind] != offered[kind]:
    sys.stderr.write("REMOTE HOST IDENTIFICATION HAS CHANGED!\nHost key verification failed.\n")
    sys.exit(255)
if kind not in mine:
    if opts.get("StrictHostKeyChecking") != "accept-new":
        sys.stderr.write("Host key verification failed.\n")
        sys.exit(255)
    with open(known, "a") as f:
        f.write("%s %s %s\n" % (name, kind, offered[kind]))
command = " ".join(rest[1:])
data = sys.stdin.buffer.read()
with open(os.path.join(world, "sent"), "a") as f:
    f.write(json.dumps([address, command, data.decode(errors="replace")]) + "\n")
if "/run/kiwi-proof" in command and command.startswith("cat"):
    print(server["proof"])
    print("\n".join(k + " root@it" for k in server["keys"]))
elif "/proc/meminfo" in command:
    print(server.get("look", ""))
elif "stat -c" in command:
    print(len(data))
elif command.startswith("bash -s"):
    print("started")
elif server.get("answers"):
    print(next((a for word, a in server["answers"] if word in command), ""))
'''


def keys(folder, name):
    """Three SSH host keys as a server has them."""
    out = []
    for kind in ("ed25519", "ecdsa", "rsa"):
        path = os.path.join(folder, name + "." + kind)
        subprocess.run(["ssh-keygen", "-q", "-t", kind, "-N", "", "-f", path], check=True)
        out.append(" ".join(util.read_text(path + ".pub").split()[:2]))
    return out


LOOK = "arch x86_64\nmemory 3900\ndisk /dev/sda 99999999999\nfree 9000\nkexec yes\ndhcp yes"


class World:
    """`at`, the server that answers there; `api`, what the provider says of server 7."""
    def __init__(self, case, provider="hetzner", target="coreos", more="", wg_host="vpn.example.test"):
        self.d = case.enterContext(__import__("tempfile").TemporaryDirectory())
        self.answers, self.path = os.path.join(self.d, "world"), os.path.join(self.d, "fleet.yaml")
        os.makedirs(self.answers)
        os.makedirs(os.path.join(self.d, "bin"))
        util.write_text(os.path.join(self.d, "bin", "ssh"), SSH.replace("#!/usr/bin/env python3", "#!" + sys.executable), 0o755)
        util.write_text(self.path, """defaults: { domain: example.test, admin: { user: core, ssh_keys: ["%s"] } }
hosts:
  gate:
    role: master
    target: %s
    disk: auto
    vps: { provider: %s, server: "7" }%s
    master:
      vpn-server: { wg_host: %s }
      dns: { pihole_password: p }
      vpn-client: { wireguard_private_key: k, wireguard_addresses: 10.66.1.2/32, server_countries: Germany }
  spare: { role: bare, target: debian }
""" % (KEY, target, provider, more, wg_host))
        util.write_text(os.path.join(self.d, "secrets", "%s.token" % provider), json.dumps({"login": {"token": "stand-in"}}), 0o600)
        self.address, self.asked, self.power, self.fails = "5.75.128.7", [], "on", {}
        self.server = {"id": "7", "name": "west", "addresses": [self.address], "state": "on", "arch": "AMD64", "memory_mb": 4096,
                       "disks": [{"name": "primary", "size_gb": 40, "key": "7"}], "raw": {}}
        self.old, self.stock, self.own, self.other = (keys(self.d, n) for n in ("old", "stock", "own", "other"))
        case.enterContext(mock.patch.dict(os.environ, PATH=os.path.join(self.d, "bin") + ":" + os.environ["PATH"], KIWI_TEST_WORLD=self.answers,
                                          XDG_RUNTIME_DIR=self.d, KIWI_SSH_REUSE="0"))
        case.enterContext(mock.patch.object(providers.Plugin, "_ask", lambda p, do, _made=None, **args: self.ask(do, _made, **args)))
        case.enterContext(mock.patch.object(reinstall.time, "sleep"))

    @property
    def host(self):
        return config.Fleet.load(self.path).hosts["gate"]

    def at(self, address, keys, number="", **more):
        proof = "\n".join("%s %s" % (k.split()[0], reinstall.sealed(number, *k.split())) for k in keys) if number else ""
        util.write_text(os.path.join(self.answers, address), json.dumps(dict(more, keys=keys, proof=proof)))

    def ask(self, do, made, **args):
        self.asked.append(do)
        if do in self.fails:
            raise util.KiwiError(self.fails[do])
        if do in ("find", "server"):
            return dict(self.server, state=self.power)
        if do == "state":
            if self.power == "installing":      # the installer in RAM: its next look finds the server switched off
                self.power = "off"
            return self.power
        if do == "reinstall":
            self.at(self.address, self.stock, re.search(r"^prove ([0-9a-f]{64})$", args["start"]["cloud-init"], re.M)[1], look=LOOK)
            if made:
                made("volume 4711")
            self.power = "installing"
        if do == "power" and args["on"]:
            self.power = "on"
            self.at(self.address, self.own, reinstall.record(self.host)["number"])
        return None

    def media(self):
        """Install media as `build` leaves them, without a build."""
        from kiwiserver import luks
        h = self.host
        reinstall.make_number(h)
        if luks.opens_itself_once(h):
            luks.install_key(h)
        iso = os.path.join(self.d, "output", "gate", "gate.iso")
        for end, text in (("", "iso"), (".bare", "bare"), (".id", os.urandom(4).hex())):
            util.write_text(iso + end, text)
        install.made(h, iso)

    def run(self, *argv):
        """(exit status, everything it said)."""
        import contextlib
        import io
        said = io.StringIO()
        with contextlib.redirect_stdout(said), contextlib.redirect_stderr(said):
            try:
                rc = cli.main([a.replace("NET", self.path) for a in argv])
            except SystemExit as e:
                rc = e.code
        return rc, said.getvalue()

    def sent(self, clear=True):
        path = os.path.join(self.answers, "sent")
        out = [json.loads(ln) for ln in util.read_text(path).splitlines()] if os.path.exists(path) else []
        if clear and out:
            os.remove(path)
        return out
