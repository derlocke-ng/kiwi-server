"""A standby master made a second master in use (docs/design/two-masters.md, backlog 60): `kiwi-server masters`,
masters.in_use, the second master's settings and its range for phones, the first master's VPN server state taken off it,
and the control node's POST /api/masters."""
import argparse
import base64
import contextlib
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import time
import types
import unittest
import urllib.error
import urllib.parse
import urllib.request
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

import yaml  # noqa: E402

from test_kiwiserver import KEY, Base, StoreBase, _have_web, have, serve_app, write  # noqa: E402
from kiwiserver import careful, cli, config, facts, machineagent, masters, pieces, rotate, setup as setupmod, ui, unlock, util, wgplain  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402


def wg_key(n):
    """A WireGuard public key's form (44 letters and digits ending in =)."""
    return base64.b64encode(bytes([n]) * 32).decode()


# a network on 10.10, its groups and Tor's allow list in the defaults (as the first run writes them), the master crumble
# with its standby master crumble-b at the hoster, and a node; the comments are the person's
FLEET = """# the test network: this comment stays
defaults:
  target: ucore
  role: bare
  domain: kiwi
  timezone: Europe/Berlin
  disk: /dev/sda
  admin: {user: core, password: pw, ssh_keys: ["%s"]}
  master:
    mesh_subnet: 10.10.0.0/16
    vpn-server:
      server_ip: 10.10.0.1
      wg_subnet: 10.10.0.0/24
      wg_default_address: 10.10.0.x
      groups:
        devices: {subnet: 10.10.3.0/24, reach: [all], admin: true}
        family: {subnet: 10.10.5.0/24, reach: [apps]}
    tor: {socks_policy_accept: 10.10.0.0/16}
  node: {mesh_subnet: 10.10.0.0/16, master_ip: 10.10.0.1}
hosts:
  crumble:
    role: master          # the first master
    target: debian
    master:
      vpn-client: {wireguard_private_key: k, wireguard_addresses: 10.66.1.2/32, server_countries: Germany}
      vpn-server: {wg_host: vpn.example.org, public_ip: 198.51.100.7}
      dns: {pihole_password: p}
    standby:
      crumble-b:          # the second machine at the hoster
        target: debian
        endpoint: 45.0.0.8
%s
  # the nodes
  papaya:
    role: node
    node: {preset: minimal, vpn-client: {wireguard_config: secrets/wg.conf}, vpn_ip: 10.10.0.9}
""" % (KEY, "%s")


class TestMasters(Base):
    def setUp(self):
        super().setUp()
        self.enterContext(mock.patch.object(setupmod, "meshes_in_use", lambda home=None: set()))     # (no other network here)

    def network(self, more_standby="", text=None):
        path = os.path.join(self.tmp, "fleet.yaml")
        write(path, text if text is not None else FLEET % more_standby)
        return config.Fleet.load(path)

    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        quiet = util.QUIET
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                rc = cli.main(list(args))
            except SystemExit as e:
                rc = e.code
            finally:
                util.QUIET = quiet
        return rc, out.getvalue(), err.getvalue()

    def resolved(self, f, name):
        return cli._master_of(f, self.roles, self.ms, name)

    # ---- what is asked through a master after its apply (backlog 363) ---------------------------------------------------
    def test_the_other_masters_own_sites_are_not_asked_through_a_master(self):
        """They come over the link between the masters, which is down until both have a new seed: an apply of one must not fail
        by it. Each master is asked for its own; one master alone for all."""
        f = self.network()
        r = cli.Renderer(f, self.roles, os.path.join(self.tmp, "out"), None, self.ms)
        every = careful.network_names(r)
        self.assertTrue([n for n in every if ".crumble." in n], every)
        self.assertEqual(careful.names_through(r, f, f.hosts["crumble"]), every)
        masters.in_use(f, "crumble-b")
        f = config.Fleet.load(f.path)
        r = cli.Renderer(f, self.roles, os.path.join(self.tmp, "out"), None, self.ms)
        every = careful.network_names(r)
        through = {n: careful.names_through(r, f, f.hosts[n]) for n in ("crumble", "crumble-b")}
        for me, other in (("crumble", "crumble-b"), ("crumble-b", "crumble")):
            self.assertTrue([n for n in through[me] if ".%s." % me in n], through[me])
            self.assertEqual([n for n in through[me] if ".%s." % other in n], [], me)
            self.assertEqual([n for n in every if ".papaya." in n], [n for n in through[me] if ".papaya." in n])
        self.assertEqual(sorted(set(through["crumble"]) | set(through["crumble-b"])), every)

    # ---- a machine that reaches one of them only (backlog 358) ----------------------------------------------------------
    def test_a_machine_that_reaches_one_master_only_says_which(self):
        """Its mesh app writes which master does not answer there (kiwi-modules' mesh.sh), its look reads that, and its row
        names the master: only one that answers elsewhere, and only once it has lasted longer than a master's restart."""
        state = os.path.join(self.tmp, "site")
        part = facts.SCRIPT[facts.SCRIPT.index("sed -n 's/^away "):].split("# its runbook went back")[0]

        def look(text):
            write(state, text)
            r = subprocess.run(["bash", "-c", "kv() { printf '%s=%s\\n' \"$1\" \"$2\"; }\n" + part], capture_output=True, text=True,
                               env=dict(os.environ, KIWI_MESH_STATE=state))
            self.assertEqual((r.returncode, r.stderr), (0, ""))
            return r.stdout
        now = int(time.time())
        said = look("away 10.10.0.2 %d\nport 51830\nfig direct\n" % (now - 3600))
        self.assertRegex(said, r"^master_away=10\.10\.0\.2 36\d\d\n$")
        for text in ("port 51830\nfig direct\n", "away 10.10.0.2 soon\n", "away $(id) 5\n"):
            self.assertEqual(look(text), "", text)
        self.assertNotIn("masters_away", facts.parse("master_away=nonsense 5\nmaster_away=10.10.0.2 -5\n"))

        f = self.network()
        masters.in_use(f, "crumble-b")
        lines = "applied=2026-12-18T10:00:00\nos=Debian\nclock=yes\n"
        asked = []

        def status(line, up=True):
            def answering(h):
                asked.append(h.name)
                return "core@" + h.name if h.name == "papaya" or up else None
            with mock.patch.object(cli.remote, "answering", answering), \
                    mock.patch.object(cli.remote, "run", lambda *a, **k: (facts.MARK + "\n" + lines + line).encode()):
                rc, out, err = self.run_cli("status", f.path, "papaya", "--porcelain")
            self.assertEqual(rc, 0, err)
            return json.loads(out)["hosts"][0]
        got = status("master_away=10.10.0.2 86400\n")
        self.assertEqual([(p["key"], p["title"], p["line"], p["level"]) for p in got["problems"]],
                         [("master-away", "crumble-b unreachable", "The VPN goes through crumble", "warn")])
        self.assertRegex(got["problems"][0]["text"], r"^no answer from the master crumble-b since \d\d \w+ \d\d:\d\d: its VPN goes through crumble$")
        self.assertEqual((got["state"], [x["name"] for x in got["facts"]["masters_away"]]), ("warn", ["crumble-b"]))
        got = status("master_away=10.10.0.1 86400\n")               # the other way round
        self.assertEqual(got["problems"][0]["title"], "crumble unreachable")
        del asked[:]
        for line, up in (("master_away=10.10.0.2 86400\n", False),     # down for everyone: said in its own row
                         ("master_away=10.10.0.2 60\n", True),         # it restarts
                         ("master_away=10.10.0.9 86400\n", True), ("", True)):
            got = status(line, up)
            self.assertEqual((got["problems"], got["state"], got["facts"].get("masters_away")), ([], "ok", None), line)
        self.assertEqual(asked.count("crumble-b"), 1)               # asked only when a machine says so

    def test_a_master_at_a_lan_address_is_said_as_the_cause(self):
        """A second master whose VPN server is its LAN address (its standby address at home, backlog 476): a machine at
        another site reaches it through the first master only. Its row says that at once and without a time (a few seconds in
        which it answered are no news), with what to do; validate names it once, on that master, and refuses nothing."""
        f = self.network(text=(FLEET % "").replace("endpoint: 45.0.0.8", "endpoint: 192.168.2.70"))
        masters.in_use(f, "crumble-b")
        f = config.Fleet.load(f.path)
        self.assertEqual((cli.lan_endpoint(f.hosts["crumble-b"]), cli.lan_endpoint(f.hosts["crumble"])), (("192.168.2.70", 51820), ("", 0)))
        for h in f.hosts.values():
            cli.warn_master_at_lan(h)
        self.assertEqual([len(f.hosts[n].warnings) for n in ("crumble", "papaya")], [0, 0])
        said = [w for w in f.hosts["crumble-b"].warnings if "LAN address" in w]
        self.assertEqual(len(said), 1, f.hosts["crumble-b"].warnings)
        self.assertIn("192.168.2.70 (vpn-server.wg_host) is a LAN address: machines at other sites", said[0])
        self.assertIn("only through crumble", said[0])
        self.assertIn("forward UDP 51820 on the router to 192.168.2.70. The machines at its own site go on dialling it at 192.168.2.70", said[0])
        self.assertNotIn("hairpin", said[0].lower())
        lines = "applied=2026-12-18T10:00:00\nos=Debian\nclock=yes\n"
        with mock.patch.object(cli.remote, "answering", lambda h: "core@" + h.name), \
                mock.patch.object(cli.remote, "run", lambda *a, **k: (facts.MARK + "\n" + lines + "master_away=10.10.0.2 20\n").encode()):
            rc, out, err = self.run_cli("status", f.path, "papaya", "--porcelain")
        self.assertEqual(rc, 0, err)
        got = json.loads(out)["hosts"][0]["problems"]
        self.assertEqual([(p["key"], p["title"], p["line"], p["level"]) for p in got],
                         [("master-away", "Only through crumble", "192.168.2.70 is a LAN address", "warn")])
        self.assertEqual(got[0]["text"], "crumble-b is reached through crumble only: its address 192.168.2.70 is a LAN address this "
                                         "machine's site cannot reach. With crumble off, this machine is cut off from the VPN")
        self.assertEqual(got[0]["hint"], "Give crumble-b an address the Internet reaches, with UDP 51820 forwarded to it.")
        self.assertNotRegex(got[0]["text"], r"\d\d:\d\d")

    # ---- the link between the two (backlog 363) -------------------------------------------------------------------------
    def of_link(self, f, name):
        """What the render gives the VPN server of master `name` about the other one: (other_master, other_master_psk)."""
        host = f.hosts[name]
        cli.Renderer(f, self.roles, os.path.join(self.tmp, "out"), None, self.ms).prepare(host)
        vs = host.module_settings["vpn-server"]
        return vs.get("other_master") or None, vs.get("other_master_psk") or None

    def test_two_masters_in_use_know_each_other(self):
        f = self.network()
        self.assertEqual(self.of_link(f, "crumble"), (None, None))                      # one master and a standby: no link
        masters.in_use(f, "crumble-b")
        f = config.Fleet.load(f.path)
        keys = {"crumble": wg_key(1), "crumble-b": wg_key(2)}
        write(f.resolve_path("secrets/wg-easy/crumble.json"), json.dumps({"server": {"privateKey": "P", "publicKey": keys["crumble"], "address": "10.10.0.1"}, "clients": {}}))
        self.assertEqual(self.of_link(f, "crumble"), (None, None))                      # the second one made no key yet
        write(f.resolve_path("secrets/wg-easy/crumble-b.json"), json.dumps({"server": {"privateKey": "Q", "publicKey": keys["crumble-b"], "address": "10.10.0.2"}, "clients": {}}))
        f = config.Fleet.load(f.path)
        (a, psk), (b, same) = self.of_link(f, "crumble"), self.of_link(f, "crumble-b")
        self.assertEqual((a["name"], a["address"], a["public_key"], a["next_key"]), ("crumble-b", "10.10.0.2", keys["crumble-b"], ""))
        self.assertEqual((b["name"], b["address"], b["public_key"], b["next_key"]), ("crumble", "10.10.0.1", keys["crumble"], ""))
        self.assertTrue(a["endpoint"].endswith(":51823") and b["endpoint"].endswith(":51823"), (a, b))
        self.assertRegex(psk, r"^[A-Za-z0-9+/]{43}=$")
        self.assertEqual(psk, same)
        self.assertNotIn(psk, util.read_text(f.path))
        # while the other one's key is rotated: both of its keys
        new = "B" * 42 + "A="
        with mock.patch.object(rotate, "wireguard_under_way", lambda fleet: {"crumble-b": {"old": keys["crumble-b"], "new": new}}):
            f = config.Fleet.load(f.path)
            self.assertEqual((self.of_link(f, "crumble")[0]["next_key"], self.of_link(f, "crumble-b")[0]["next_key"]), (new, ""))

    def test_a_master_without_the_link_says_so(self):
        """The VPN server notes when the link is down (kiwi-modules' masters.sh): the master's row says so after five minutes,
        with the port, and only when the other one answers."""
        part = facts.SCRIPT[facts.SCRIPT.index("    sed -n 's/^down "):].split("\nfi\n")[0]
        os.makedirs(os.path.join(self.tmp, "km-vpn-server"))

        def look(text):
            write(os.path.join(self.tmp, "km-vpn-server", "masters.state"), text)
            r = subprocess.run(["bash", "-c", "kv() { printf '%s=%s\\n' \"$1\" \"$2\"; }\n" + part], capture_output=True, text=True,
                               env=dict(os.environ, STACK_DIR=self.tmp, STACK_PREFIX="km"))
            self.assertEqual((r.returncode, r.stderr), (0, ""))
            return r.stdout
        self.assertRegex(look("down %d 51823 crumble-b\n" % (time.time() - 3600)), r"^masters_link=36\d\d 51823 crumble-b\n$")
        for text in ("up 1766000000 51823 crumble-b\n", "down soon 51823 crumble-b\n", "down 5 51823 $(id)\n", ""):
            self.assertEqual(look(text), "", text)
        self.assertNotIn("masters_link", facts.parse("masters_link=5 x crumble-b\nmasters_link=nonsense\n"))
        f = self.network()
        masters.in_use(f, "crumble-b")

        def status(line, up=True):
            with mock.patch.object(cli.remote, "answering", lambda h: "core@" + h.name if h.name == "crumble" or up else None), \
                    mock.patch.object(cli.remote, "run", lambda *a, **k: (facts.MARK + "\napplied=2026-12-18T10:00:00\nos=Debian\nclock=yes\n" + line).encode()):
                rc, out, err = self.run_cli("status", f.path, "crumble", "--porcelain")
            self.assertEqual(rc, 0, err)
            return [p for p in json.loads(out)["hosts"][0]["problems"] if p["key"] == "master-link"]
        got = status("masters_link=86400 51823 crumble-b\n")
        self.assertEqual([(p["title"], p["line"], p["level"]) for p in got], [("Master link down", "UDP 51823 has to be open here or at crumble-b", "warn")])
        self.assertRegex(got[0]["text"], r"^no link to the master crumble-b since \d\d \w+ \d\d:\d\d: UDP 51823 has to be open at one of the two masters$")
        for line, up in (("masters_link=60 51823 crumble-b\n", True), ("masters_link=86400 51823 crumble-b\n", False),
                         ("masters_link=86400 51823 papaya\n", True), ("", True)):
            self.assertEqual(status(line, up), [], line)

    def test_a_master_whose_firewall_was_refused_says_so(self):
        """The VPN server notes what it keeps closed because its rules were refused (kiwi-modules' start.sh): the master's row says so."""
        part = facts.SCRIPT[facts.SCRIPT.index("    sed -n 's/^closed "):].split("\nfi\n")[0]
        os.makedirs(os.path.join(self.tmp, "km-vpn-server"))

        def look(text):
            write(os.path.join(self.tmp, "km-vpn-server", "firewall.state"), text)
            r = subprocess.run(["bash", "-c", "kv() { printf '%s=%s\\n' \"$1\" \"$2\"; }\n" + part], capture_output=True, text=True,
                               env=dict(os.environ, STACK_DIR=self.tmp, STACK_PREFIX="km"))
            self.assertEqual((r.returncode, r.stderr), (0, ""))
            return r.stdout
        ago = time.time() - 3600
        self.assertRegex(look("closed %d\n" % ago), r"^vpn_firewall=36\d\d closed\n$")
        self.assertRegex(look("open %d groups=guests,family wg-fed\n" % ago), r"^vpn_firewall=36\d\d groups=guests,family wg-fed\n$")
        self.assertRegex(look("open %d without=mss,log\n" % ago), r"^vpn_firewall=36\d\d without=mss,log\n$")
        for text in ("open %d\n" % ago, "starting 5\n", "closed soon\n", "open 5 $(id)\n", ""):
            self.assertEqual(look(text), "", text)

        def lines(line):
            f = facts.parse(line)
            return [(p["level"], p["title"], p["line"]) for p in facts.assess(f)[1] if p["key"] == "vpn-firewall"]
        self.assertEqual(lines("vpn_firewall=60 closed\n"), [("bad", "VPN closed", "Only names, the control node for admins and SSH work")])
        self.assertEqual(lines("vpn_firewall=60 groups=guests wg-masters\n"),
                         [("bad", "VPN partly closed", "Closed: the group guests, the link to the other master")])
        self.assertEqual(lines("vpn_firewall=60 groups=all\n"), [("bad", "VPN partly closed", "Closed: all VPN groups")])
        self.assertEqual(lines("vpn_firewall=60 without=mss,internet\n"), [("warn", "VPN rules left out", "Left out: mss, internet")])
        self.assertEqual([x[1] for x in lines("vpn_firewall=60 wg-fed without=log\n")], ["VPN partly closed", "VPN rules left out"])
        self.assertEqual(lines("vpn_firewall=x closed\n") + lines(""), [])

    # ---- the change -------------------------------------------------------------------------------------------------
    def test_a_standby_master_becomes_the_second_master_in_use(self):
        f = self.network()
        self.assertEqual([m.name for m in f.masters()], ["crumble"])
        self.assertEqual(f.hosts["crumble-b"].standby_of, "crumble")
        before = util.read_text(f.path)
        done = masters.in_use(f, "crumble-b")
        self.assertEqual((done["first"], done["subnet"], done["first_subnet"], done["wg_host"], done["comments_kept"]),
                         ("crumble", "10.11.0.0/16", "10.10.0.0/16", "45.0.0.8", True))
        text = util.read_text(f.path)
        for line in before.splitlines():                    # every comment stays, the standby's own goes with its block
            if "#" in line and "second machine" not in line:
                self.assertIn(line.split("#", 1)[1], text)
        g = config.Fleet.load(f.path)
        b, a = g.hosts["crumble-b"], g.hosts["crumble"]
        self.assertIsNone(b.standby_of)
        self.assertEqual((b.role, b.hostname, g.standbys("crumble")), ("master", "crumble-b.kiwi", []))
        self.assertNotIn("standby", g.raw["hosts"]["crumble"])
        self.assertEqual(list(g.raw["hosts"]).index("crumble-b"), list(g.raw["hosts"]).index("crumble") + 1)   # beside its first
        self.assertEqual([m.name for m in g.masters()], ["crumble", "crumble-b"])
        self.assertEqual((g.mesh_of(a), g.mesh_of(b)), ("10.10.0.0/16", "10.11.0.0/16"))
        self.assertEqual(g.errors, [])
        # its own: the endpoint the standby had, never the first master's address or listen address
        own = g.raw["hosts"]["crumble-b"]["master"]
        self.assertEqual(own["vpn-server"]["wg_host"], "45.0.0.8")
        self.assertNotIn("public_ip", own["vpn-server"])
        self.assertNotIn("at_home", own)                                    # at the hoster: Tor as before
        self.assertEqual(own["vpn-client"], g.raw["hosts"]["crumble"]["master"]["vpn-client"])     # the rest as it ran
        # one VPN subnet for both (docs/design/one-address.md): its VPN server's peers and groups are the network's; its own
        # address is the one after the first master's, and its own range is the one it translates for phones
        self.resolved(g, "crumble")
        self.resolved(g, "crumble-b")
        vs, va = b.module_settings["vpn-server"], a.module_settings["vpn-server"]
        self.assertEqual((vs["server_ip"], vs["wg_subnet"], vs["wg_default_address"]), ("10.10.0.2", "10.10.0.0/24", "10.10.0.x"))
        self.assertEqual(vs["phones_subnet"], "10.11.0.0/16")
        self.assertEqual(va["phones_subnet"], "")                                    # the first master translates nothing
        self.assertEqual(b.role_settings["mesh_subnet"], "10.10.0.0/16")             # its stack's VPN subnet: the network's
        # its own address is written down, the first free one after the first master's: not taken along from the first,
        # and it does not move when a machine or a device comes or goes
        self.assertEqual(g.raw["hosts"]["crumble-b"]["master"]["vpn-server"]["server_ip"], "10.10.0.2")
        self.assertEqual({n: x["subnet"] for n, x in vs["groups"].items()}, {"devices": "10.10.3.0/24", "family": "10.10.5.0/24"})
        self.assertEqual({n: x["subnet"] for n, x in va["groups"].items()}, {"devices": "10.10.3.0/24", "family": "10.10.5.0/24"})
        self.assertEqual((vs["wg_host"], va["wg_host"], va["server_ip"]), ("45.0.0.8", "vpn.example.org", "10.10.0.1"))
        self.assertEqual((b.module_settings["tor"]["socks_policy_accept"], a.module_settings["tor"]["socks_policy_accept"]),
                         ("10.10.0.0/16", "10.10.0.0/16"))             # (a phone it translates for still comes from its one address)
        self.assertEqual([(x["name"], x["mesh"], x["address"]) for x in cli.masters_seen(g)],
                         [("crumble", "10.10.0.0/16", "10.10.0.1"), ("crumble-b", "10.11.0.0/16", "10.10.0.2")])
        # its own VPN server keys: its copy is its own, no longer the first master's
        self.assertNotEqual(wgplain.owner(b), wgplain.owner(a))
        # validate: no error; it warns only about what two masters need (here: nothing)
        rc, out, err = self.run_cli("validate", f.path, "--porcelain")
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(json.loads(out).get("errors") or [], [])

    def test_the_vpn_subnet_is_the_next_free_one(self):
        f = self.network()
        self.assertEqual(masters.free_subnet(f, "10.10.0.0/16"), "10.11.0.0/16")
        # a node's LAN in 10.11, another network on this computer on 10.12: 10.13
        text = FLEET.replace("node: {preset: minimal,", "network: {dhcp: false, address: 10.11.0.20/16, gateway: 10.11.0.1}\n"
                                                         "    node: {preset: minimal,") % ""
        g = self.network(text=text)
        with mock.patch.object(setupmod, "meshes_in_use", lambda home=None: {12}):
            self.assertEqual(masters.free_subnet(g, "10.10.0.0/16"), "10.13.0.0/16")
            self.assertEqual(masters.in_use(g, "crumble-b")["subnet"], "10.13.0.0/16")
        # past the last one it starts again at 10.10 (below sit 10.8 and the routers')
        self.assertEqual(masters.free_subnet(f, "10.250.0.0/16"), "10.11.0.0/16")
        self.assertEqual(masters.free_subnet(f, "10.8.0.0/16"), "10.9.0.0/16")

    def test_a_vpn_subnet_given_is_checked(self):
        f = self.network()
        for bad, said in (("10.10.128.0/17", "a private /16"), ("10.10.0.0/16", r"overlaps the VPN group devices \(10.10.3.0/24\)"),
                          ("10.11.0.1/16", "is not a VPN subnet"), ("8.8.0.0/16", "a private /16"), ("nonsense", "is not a VPN subnet")):
            with self.assertRaisesRegex(KiwiError, said):
                masters.in_use(f, "crumble-b", bad)
        self.assertEqual(masters.in_use(f, "crumble-b", "10.42.0.0/16")["subnet"], "10.42.0.0/16")
        self.assertEqual(config.Fleet.load(f.path).mesh_of(config.Fleet.load(f.path).hosts["crumble-b"]), "10.42.0.0/16")

    def test_what_is_refused(self):
        f = self.network("      crumble-c: {target: debian, network: {dhcp: true}}\n")
        before = util.read_text(f.path)
        for name, said in (("lychee", "there is no machine called lychee"),
                           ("papaya", "papaya is no standby master"),
                           ("crumble", "crumble is a master in use already"),
                           ("crumble-c", "crumble-c has no address of its own")):
            with self.assertRaisesRegex(KiwiError, said):
                masters.in_use(f, name)
        self.assertEqual(util.read_text(f.path), before)                # nothing written
        masters.in_use(f, "crumble-b")
        g = config.Fleet.load(f.path)
        self.assertEqual(g.hosts["crumble-c"].standby_of, "crumble")      # the first master's other standby master stays
        g.hosts["crumble-c"].standby_endpoint = "45.0.0.9"
        with self.assertRaisesRegex(KiwiError, r"2 masters in use already \(crumble, crumble-b\), the most"):
            masters.in_use(g, "crumble-c")

    def test_the_first_master_stays_the_first(self):
        """The first master is the one on the network's own VPN subnet (Fleet.masters): its machines' configs are NAME.conf.
        One whose VPN subnet is written in its own block only would sort after a second master whose name comes first."""
        text = (FLEET % "").replace("  master:\n    mesh_subnet: 10.10.0.0/16\n", "  master:\n").replace(
            "      dns: {pihole_password: p}\n", "      dns: {pihole_password: p}\n      mesh_subnet: 10.10.0.0/16\n").replace(
            "crumble-b:", "apricot:")
        f = self.network(text=text)
        before = util.read_text(f.path)
        with self.assertRaisesRegex(KiwiError, r"crumble's VPN subnet is in its own block: put it into the defaults first "
                                               r"\(defaults.master.mesh_subnet: 10.10.0.0/16\)"):
            masters.in_use(f, "apricot")
        self.assertEqual(util.read_text(f.path), before)

    def test_at_home_it_runs_what_it_ran_as_a_standby_master(self):
        """A standby master at home runs no Tor and not its master's ring (Fleet._add_standby): as a master in use it
        keeps it so, and its VPN server answers at its own address."""
        text = (FLEET % "").replace("      dns: {pihole_password: p}\n",
                                    "      dns: {pihole_password: p}\n      modules: [vpn-client, vpn-server, dns, tor, reverse-proxy, tang]\n"
                                    "      tang: {rings: {away: '7501'}}\n").replace(
            "        endpoint: 45.0.0.8\n", "        network: {dhcp: false, address: 192.168.7.70/24, gateway: 192.168.7.1}\n")
        f = self.network(text=text)
        sb = f.hosts["crumble-b"]
        masters.in_use(f, "crumble-b")
        g = config.Fleet.load(f.path)
        own = g.raw["hosts"]["crumble-b"]["master"]
        self.assertEqual(own["modules"], sb.role_settings_raw["modules"])
        self.assertNotIn("tor", own["modules"])
        self.assertNotIn("tang", own["modules"])
        self.assertTrue(own["at_home"])
        self.assertNotIn("tang", own)
        self.assertEqual(own["vpn-server"]["wg_host"], "192.168.7.70")
        self.assertIn("tor", g.raw["hosts"]["crumble"]["master"]["modules"])      # the first master as it was
        self.assertEqual(g.errors, [])

    def test_the_first_masters_own_groups_go_to_the_defaults(self):
        """VPN groups in the first master's own block: with two masters they belong in the defaults, so both have them
        (Fleet._groups_on_one); the change moves them there, as `access` does with its next change."""
        text = (FLEET % "").replace("      vpn-server: {wg_host: vpn.example.org, public_ip: 198.51.100.7}\n",
                                    "      vpn-server:\n        wg_host: vpn.example.org\n"
                                    "        groups:\n          kids: {subnet: 10.10.7.0/24, reach: [apps]}\n")
        f = self.network(text=text)
        done = masters.in_use(f, "crumble-b")
        self.assertTrue(done["groups_moved"])
        g = config.Fleet.load(f.path)
        self.assertEqual(g.raw["defaults"]["master"]["vpn-server"]["groups"], {"kids": {"subnet": "10.10.7.0/24", "reach": ["apps"]}})
        self.assertNotIn("groups", g.raw["hosts"]["crumble"]["master"]["vpn-server"])
        self.assertNotIn("groups", g.raw["hosts"]["crumble-b"]["master"]["vpn-server"])
        self.assertEqual([w for w in g.warnings if "VPN groups of its own" in w], [])
        self.assertEqual(g.errors, [])
        self.assertIn("this comment stays", util.read_text(f.path))
        self.resolved(g, "crumble-b")
        self.assertEqual(g.hosts["crumble-b"].module_settings["vpn-server"]["groups"]["kids"]["subnet"], "10.10.7.0/24")

    def test_the_groups_of_single_devices_go_along(self):
        """vpn-server.member_of beside the groups (backlog 685): on one master only, a device in no group would reach everything over
        the other."""
        text = (FLEET % "").replace("      vpn-server: {wg_host: vpn.example.org, public_ip: 198.51.100.7}\n",
                                    "      vpn-server:\n        wg_host: vpn.example.org\n"
                                    "        groups:\n          kids: {subnet: 10.10.7.0/24, reach: [apps]}\n"
                                    "        member_of:\n          tablet: [kids]\n          old: []\n")
        f = self.network(text=text)
        masters.in_use(f, "crumble-b")
        g = config.Fleet.load(f.path)
        self.assertEqual(g.raw["defaults"]["master"]["vpn-server"]["member_of"], {"tablet": ["kids"], "old": []})
        for name in ("crumble", "crumble-b"):
            self.assertNotIn("member_of", g.raw["hosts"][name]["master"]["vpn-server"])
            self.resolved(g, name)
            self.assertEqual(g.hosts[name].module_settings["vpn-server"]["member_of"], {"tablet": ["kids"], "old": []})
        self.assertEqual(g.errors, [])
        self.assertIn("this comment stays", util.read_text(f.path))

    def test_a_layout_the_text_edit_does_not_follow_is_written_anew(self):
        f = self.network(text=(FLEET % "").replace("    standby:\n      crumble-b:          # the second machine at the hoster\n"
                                                   "        target: debian\n        endpoint: 45.0.0.8\n",
                                                   "    standby: {crumble-b: {target: debian, endpoint: 45.0.0.8}, "
                                                   "crumble-c: {target: debian, endpoint: 45.0.0.9}}\n"))
        done = masters.in_use(f, "crumble-b")
        self.assertFalse(done["comments_kept"])
        g = config.Fleet.load(f.path)
        self.assertEqual(([m.name for m in g.masters()], g.hosts["crumble-c"].standby_of), (["crumble", "crumble-b"], "crumble"))

    # ---- the command ------------------------------------------------------------------------------------------------
    def test_the_command_lists_and_changes(self):
        f = self.network()
        rc, out, err = self.run_cli("masters", f.path, "--porcelain")
        self.assertEqual(rc, 0, err)
        got = json.loads(out)
        self.assertEqual([(x["name"], x["mesh"], x["address"]) for x in got["masters"]], [("crumble", "10.10.0.0/16", "10.10.0.1")])
        self.assertEqual(got["standbys"], [{"name": "crumble-b", "standby_of": "crumble", "endpoint": "45.0.0.8"}])
        rc, out, err = self.run_cli("masters", f.path)
        self.assertEqual(rc, 0, err)
        self.assertIn("crumble-b", out)
        self.assertIn("--in-use", out)
        rc, _out, err = self.run_cli("masters", f.path, "crumble-b")       # a name alone changes nothing
        self.assertEqual(rc, 1)
        self.assertIn("--in-use makes crumble-b a second master in use", err)
        write(os.path.join(self.tmp, "secrets", "devices", "anna.conf"), "[Interface]\nAddress = 10.10.5.2/24\n")
        rc, out, err = self.run_cli("masters", f.path, "crumble-b", "--in-use", "--porcelain")
        self.assertEqual(rc, 0, err)
        rep = json.loads(out)
        self.assertEqual((rep["name"], rep["subnet"], rep["address"], rep["wg_host"]), ("crumble-b", "10.11.0.0/16", "10.10.0.2", "45.0.0.8"))
        self.assertEqual(rep["places"], {"machines": ["papaya"], "desktops": [], "devices": ["anna"]})
        self.assertEqual(rep["mesh"], ["papaya"])
        rc, out, err = self.run_cli("masters", f.path, "--porcelain")
        self.assertEqual([(x["name"], x["mesh"], x["address"]) for x in json.loads(out)["masters"]],
                         [("crumble", "10.10.0.0/16", "10.10.0.1"), ("crumble-b", "10.11.0.0/16", "10.10.0.2")])
        self.assertEqual(json.loads(out)["standbys"], [])
        # a machine with a place on the second master is not named again
        write(os.path.join(self.tmp, "secrets", "papaya.kiwi@crumble-b.conf"), "[Interface]\nAddress = 10.11.0.9/24\n")
        self.assertEqual(masters.places_wanted(config.Fleet.load(f.path), config.Fleet.load(f.path).hosts["crumble-b"])["machines"], [])

    def test_a_dry_run_says_the_same_and_changes_nothing(self):
        f = self.network()
        write(os.path.join(self.tmp, "secrets", "devices", "anna.conf"), "[Interface]\nAddress = 10.10.5.2/24\n")
        seen = lambda: {p: util.read_bytes(p) for d, _s, fs in os.walk(self.tmp) for p in (os.path.join(d, x) for x in fs)}   # noqa: E731
        before = seen()
        rc, out, err = self.run_cli("masters", f.path, "crumble-b", "--in-use", "--dry-run", "--porcelain")
        self.assertEqual(rc, 0, err)
        would = json.loads(out)
        rc, out, err = self.run_cli("masters", f.path, "crumble-b", "--in-use", "--dry-run")
        self.assertEqual(rc, 0, err)
        self.assertIn("nothing is changed", out)
        self.assertNotIn("now, no longer", out)
        self.assertEqual({p: b for p, b in seen().items() if before.get(p) != b}, {})
        self.assertEqual([m.name for m in config.Fleet.load(f.path).masters()], ["crumble"])
        # what cannot be is refused as it would be for real, and written nowhere
        for bad in (["papaya", "--in-use", "--dry-run"], ["crumble-b", "--in-use", "--dry-run", "--vpn-subnet=10.10.0.0/16"],
                    ["crumble-b", "--dry-run"]):
            rc, _out, err = self.run_cli("masters", f.path, *bad)
            self.assertNotEqual(rc, 0, bad)
        self.assertEqual({p: b for p, b in seen().items() if before.get(p) != b}, {})
        rc, out, err = self.run_cli("masters", f.path, "crumble-b", "--in-use", "--porcelain")
        self.assertEqual(json.loads(out), would)
        self.assertFalse(would["standby_left"])
        now, then = ui.master_rows(would)
        self.assertEqual([r["title"] for r in now[:5]], ["Second master", "No standby master", "Public endpoint", "VPN address", "Phone range"])
        self.assertEqual([r["title"] for r in then], ["Apply crumble-b", "Apply crumble", "Give addresses", "Apply the nodes", "New QR codes"])
        self.assertIn("1 machine, 1 device", then[2]["sub"])

    def test_the_command_says_what_comes_next(self):
        f = self.network()
        rc, out, err = self.run_cli("masters", f.path, "crumble-b", "--in-use")
        self.assertEqual(rc, 0, err)
        self.assertIn("crumble-b: a master in use beside crumble now, no longer its standby master", out)
        self.assertIn("range for phones 10.11.0.0/16 (the VPN subnet: 10.10.0.0/16), VPN address 10.10.0.2, public endpoint 45.0.0.8", out)
        self.assertIn("1. kiwi-server apply %s crumble-b" % util.typed_path(f.path), out)
        self.assertIn("masters %s crumble-b --places (papaya (machines))" % util.typed_path(f.path), out)
        self.assertIn("papaya: on the VPN of crumble only. Give it the `mesh` app instead of `vpn-client`", out)
        rc, _out, err = self.run_cli("masters", f.path, "crumble-b", "--in-use")
        self.assertEqual(rc, 1)
        self.assertIn("crumble-b is a master in use already", err)

    def test_the_control_node_is_warned_in_validates_words(self):
        text = (FLEET % "").replace("node: {preset: minimal,", "node: {modules: [vpn-client, reverse-proxy, control],")
        f = self.network(text=text)
        rc, out, err = self.run_cli("masters", f.path, "crumble-b", "--in-use", "--porcelain")
        self.assertEqual(rc, 0, err)
        warned = {w["machine"]: w["text"] for w in json.loads(out)["warnings"]}
        self.assertEqual(sorted(warned), ["crumble-b", "papaya"])           # (crumble-b: the provider's key, below)
        what, fix = config.control_on_one_words("crumble", ["crumble-b"])
        self.assertIn(what, warned["papaya"])

    def test_the_second_master_is_told_to_get_a_provider_key_of_its_own(self):
        """It starts with the first one's settings, the key at the VPN provider too (backlog 204 c). Said before it is put in use and
        by validate after it, until it has another one; nothing is refused, and OpenVPN has a login, no key."""
        f = self.network()
        said = "it uses the VPN provider key of crumble. Give it a key of its own or take its VPN client out"
        rc, out, err = self.run_cli("masters", f.path, "crumble-b", "--in-use", "--dry-run", "--porcelain")
        self.assertEqual(rc, 0, err)
        rows = ui.master_rows(json.loads(out))[0]
        self.assertTrue([r for r in rows if r["title"] == "crumble-b" and r["sub"].startswith(said)], rows)
        self.assertEqual(self.run_cli("masters", f.path, "crumble-b", "--in-use")[0], 0)

        def validated():
            rc, out, err = self.run_cli("validate", f.path)
            self.assertEqual(rc, 0, err)
            return out + err
        self.assertEqual(validated().count(said), 1)
        self.assertIn("crumble-b: " + said, validated())
        text = util.read_text(f.path)
        at = text.index("wireguard_private_key: k", text.index("crumble-b:"))
        write(f.path, text[:at] + "wireguard_private_key: another" + text[at + len("wireguard_private_key: k"):])
        self.assertNotIn("VPN provider key", validated())

    # ---- the Tang port forwards (backlog 204) ----------------------------------------------------------------------------
    def test_both_masters_pass_the_same_tang_port_forwards_on(self):
        """vpn-server.unlock_relay names VPN addresses. Every machine has one, the same on both masters (docs/design/one-address.md),
        so the ones worked out and the ones written by hand lead from the second master to the same Tang server; none lies in the
        second one's range for phones, where no machine has an address."""
        write(os.path.join(self.tmp, "secrets", "luks", "nashi.key"), "thediskkey\n")
        text = (FLEET % "").replace("vpn-server: {wg_host: vpn.example.org,", "vpn-server: {unlock_relay: {'7999': '10.10.0.9:7501'}, "
                                    "wg_host: vpn.example.org,").replace(
            "    node: {preset: minimal, vpn-client: {wireguard_config: secrets/wg.conf}, vpn_ip: 10.10.0.9}\n",
            "    network: {dhcp: false, address: 192.168.7.9/24, gateway: 192.168.7.1}\n"
            "    node: {modules: [vpn-client, reverse-proxy, tang], vpn-client: {wireguard_config: secrets/wg.conf}, vpn_ip: 10.10.0.9}\n"
            "  nashi:\n    role: node\n    target: debian\n    network: {dhcp: true, site: friend}\n    debian: {encrypt: true}\n"
            "    unlock: {rings: [infra]}\n"
            "    node: {preset: minimal, vpn-client: {wireguard_config: secrets/wg.conf}, vpn_ip: 10.10.0.10}\n")
        f = self.network(text=text)
        write(os.path.join(self.tmp, "secrets", "wg.conf"), "[Interface]\nPrivateKey = %s\nAddress = 10.10.0.9/24\n\n[Peer]\nPublicKey = %s\n"
              "AllowedIPs = 0.0.0.0/0\nEndpoint = 198.51.100.7:51820\n" % (wg_key(5), wg_key(6)))
        masters.in_use(f, "crumble-b")
        f, roles, ms = cli.load(argparse.Namespace(fleet=f.path, roles_dir=None))
        r = cli.Renderer(f, roles, os.path.join(self.tmp, "out"), None, ms)
        got = {}
        for name in ("crumble", "crumble-b"):
            r.bundle(f.hosts[name], r.prepare(f.hosts[name]))
            got[name] = f.hosts[name].module_settings["vpn-server"]["unlock_relay"]
        self.assertEqual(got["crumble"], {str(unlock.relay_port("infra")): "10.10.0.9:7500", "7999": "10.10.0.9:7501"})
        self.assertEqual(got["crumble-b"], got["crumble"])

    def test_a_standby_in_use_gets_its_own_key_and_the_first_master_keeps_its_peers(self):
        f = self.network()
        a = cli._master_of(f, self.roles, self.ms, "crumble")
        first = wgplain.Peers(f, a)
        phone = first.create("phone")
        masters.in_use(f, "crumble-b")
        g = config.Fleet.load(f.path)
        a, b = [cli._master_of(g, self.roles, self.ms, n) for n in ("crumble", "crumble-b")]
        self.assertEqual(wgplain.Peers(g, a).client("phone"), phone)
        self.assertNotEqual(first.state["server"]["privateKey"], wgplain.Peers(g, b).state["server"]["privateKey"])
        self.assertNotIn(first.state["server"]["privateKey"], util.read_text(wgplain.conf_path(g, b.name)))

    def test_every_machine_device_and_desktop_gets_a_place_on_the_second_master(self):
        """--places (backlog 60): what was a step after --in-use, done by the control node: each one without a place on
        the second master gets one there, with the key it has on the first."""
        f = self.network()
        self.assertEqual(masters.in_use(f, "crumble-b")["name"], "crumble-b")
        f = config.Fleet.load(f.path)
        for h in f.masters():
            cli._master_of(f, self.roles, self.ms, h.name)
        first = f.hosts["crumble"]
        peers = wgplain.Peers(f, first)
        peers.create("papaya.kiwi")                                    # (a machine is on it by its hostname)
        phone = peers.create("anna-phone")
        os.makedirs(os.path.join(self.tmp, "secrets", "devices"), exist_ok=True)
        write(os.path.join(self.tmp, "secrets", "devices", "anna-phone.conf"), "[Interface]\nAddress = %s/32\n" % phone["address"])
        with mock.patch.object(wgplain, "push_all", lambda *a, **k: []), \
                mock.patch.object(wgplain, "push", lambda *a, **k: False):
            rc, out, err = self.run_cli("masters", f.path, "crumble-b", "--places", "--porcelain")
        self.assertEqual(rc, 0, err + out)
        got = json.loads(out[out.index("{"):])
        self.assertEqual((sorted(got["done"]), got["failed"]), (["anna-phone", "papaya"], []))
        second = {c["name"]: c for c in json.loads(util.read_text(wgplain.state_path(f, "crumble-b")))["clients"].values()}
        first = {c["name"]: c for c in json.loads(util.read_text(wgplain.state_path(f, "crumble")))["clients"].values()}
        self.assertEqual(sorted(second), sorted(first), (sorted(second), sorted(first)))
        self.assertEqual(second["anna-phone"]["publicKey"], first["anna-phone"]["publicKey"])     # a phone: one key on both
        # each at its one address, the same on both masters (docs/design/one-address.md)
        self.assertEqual({n: c["address"] for n, c in second.items()}, {n: c["address"] for n, c in first.items()})
        # asked again: nobody is left without a place
        f = config.Fleet.load(f.path)
        self.assertEqual(masters.places_wanted(f, f.hosts["crumble-b"]), {"machines": [], "desktops": [], "devices": []})
        # what is refused
        rc, _out, err = self.run_cli("masters", f.path, "crumble-b", "--places", "--in-use")
        self.assertNotEqual(rc, 0)

    # ---- the VPN peers each master still has ---------------------------------------------------------------------------
    def test_running_peers_come_from_two_public_lists_or_neither(self):
        a, b = wg_key(3), wg_key(4)
        now = int(time.time())
        script = """rt=runtime
runtime() {
    case "$*" in
        "exec mine-vpn-server wg show wg0 latest-handshakes") printf '%s 0\\n%s %s\\n' "$A" "$B" "$NOW" ;;
        "exec mine-vpn-server wg show wg0 allowed-ips") printf '%s 10.10.0.4/32 10.10.0.5/32\\n%s (none)\\n' "$B" "$A"; return "$FAIL" ;;
        *) echo secret; return 1 ;;
    esac
}
""" + facts.VPN_PEERS
        def report(fail):
            return subprocess.check_output(["sh", "-c", script], text=True,
                                           env=dict(os.environ, STACK_PREFIX="mine", A=a, B=b, NOW=str(now), FAIL=str(fail)))
        text = report(0)
        self.assertNotIn("secret", text)
        self.assertEqual(facts.parse(text)["peers"], {"total": 2, "recent": 1})
        self.assertEqual(facts.parse(text)["vpn_peers"], [{"key": a, "address": "", "handshake": 0},
                                                        {"key": b, "address": "10.10.0.4", "handshake": now}])
        for bad in (report(1), text.replace(a, b, 1), text.replace(a, "oops"), text.replace("/32", "/99"), text.replace(str(now), "bad")):
            self.assertIn("VPN peer check failed", facts.parse(bad)["vpn_error"], bad)
        self.assertEqual(facts.parse("peers=0 0\n")["vpn_peers"], [])

    def test_running_keys_of_every_owner_and_both_rotations_are_known(self):
        _, path = self.two(more=lambda t: t.replace("wireguard_private_key: k,", "wireguard_private_key: " + wg_key(23) + ",") + "clients:\n  desk1: {}\n")
        f = config.Fleet.load(path)
        write(f.resolve_path("federation.yaml"), yaml.safe_dump({
            "pear": {"endpoint": "vpn.pear.example", "public_key": wg_key(3), "mesh": "10.30.0.0/16", "exit": True}}))
        first, second = f.masters()
        second.role_settings_raw["vpn-server"]["other_master"] = {"name": "other", "public_key": wg_key(4), "next_key": wg_key(5)}
        first.role_settings_raw["vpn-client"]["wireguard_public_key"] = wg_key(6)
        peers = wgplain.Peers(f, first)
        peers.next_key("papaya.kiwi", wg_key(7))
        write(f.resolve_path("secrets/devices/clara@crumble-b.pub"), wg_key(8))
        write(f.resolve_path("secrets/devices/neil.conf"), "[Interface]\n# PublicKey = %s\nPrivateKey =\n" % wg_key(9))
        write(f.resolve_path("secrets/rotation.json"), json.dumps({"wireguard": {second.name: {"new": wg_key(10), "old": wg_key(11)}},
              "machine_key": {"pending": {"papaya": {"at": {first.name: {"old": wg_key(13), "new": wg_key(14)}}}}}}))
        write(f.resolve_path("control/phone-codes.json"), json.dumps({"clara-join": {"until": time.time() + 120}}))
        for name in ("desk1", "join-papaya", "join-desk1", "clara-join", "crumble-b.kiwi", "pear"):
            peers.create(name)
        keys = [wg_key(i) for i in range(3, 15) if i != 12]
        for m in f.masters():
            state = wgplain.Peers(f, m).state
            keys += [state["server"]["publicKey"]] + [p["publicKey"] for p in state["clients"].values()]
        gone = peers.create("gone")["publicKey"]        # a copy here too, no owner
        said = [{"key": k, "address": "10.10.0.9", "handshake": 0} for k in sorted(set(keys)) + [gone, wg_key(12)]]
        self.assertCountEqual(masters.unknown_running(f, first.name, said), said[-2:])
        self.assertEqual(masters.unknown_running(f, "papaya", said), [])
        self.assertEqual(masters.unknown_running(f, second.name, said[:-2]), [])

    def test_no_running_peer_is_called_unknown_with_an_incomplete_list(self):
        _, path = self.two(more=lambda t: t.replace("wireguard_private_key: k,", "wireguard_private_key: " + wg_key(23) + ","))
        f = config.Fleet.load(path)
        said = [{"key": wg_key(9), "address": "", "handshake": 0}]
        def unknown():
            return masters.unknown_running(f, "crumble", said)
        self.assertEqual(unknown(), said)
        for file, bad in (("secrets/wg-easy/crumble-b.json", "{"), ("secrets/wg-easy/crumble.json", '{"clients":{"one": null}}'),
                          ("secrets/devices/anna.conf", "broken"), ("secrets/devices/anna.pub", "bad"),
                          ("secrets/rotation.json", "{"), ("federation.yaml", "bad: [")):
            p = f.resolve_path(file)
            had = util.read_text(p) if os.path.isfile(p) else None
            write(p, bad)
            with self.subTest(file=file), self.assertRaisesRegex(KiwiError, "VPN peer check failed"):
                unknown()
            if had is not None:
                write(p, had)
            else:
                os.remove(p)
        with mock.patch.object(os, "listdir", side_effect=PermissionError()), self.assertRaisesRegex(KiwiError, "VPN peer check failed"):
            unknown()
        os.remove(wgplain.state_path(f, "crumble-b"))
        with self.assertRaisesRegex(KiwiError, "crumble-b"):
            unknown()

    def test_validate_names_a_removed_machine_only_on_the_master_that_kept_it(self):
        _before, path = self.two()
        f = config.Fleet.load(path)
        first = wgplain.Peers(f, f.hosts["crumble"])
        first.delete(first.client("papaya.kiwi")["id"])
        data = yaml.safe_load(util.read_text(path))
        del data["hosts"]["papaya"]                  # its old configs are still here, even the second master's
        write(path, yaml.safe_dump(data, sort_keys=False))
        f = config.Fleet.load(path)
        had = self.secrets()
        self.assertEqual(masters.unknown_peers(f, "crumble"), [])
        self.assertEqual(masters.unknown_peers(f, "crumble-b"), ["papaya.kiwi"])
        rc, out, err = self.run_cli("validate", path, "--porcelain")
        self.assertEqual(rc, 0, out + err)
        self.assertEqual([w for w in json.loads(out)["warnings"] if "VPN peer" in w],
                         ["crumble-b: papaya.kiwi is a VPN peer that belongs to nothing in the network"])
        self.assertEqual(self.secrets(), had)

    def test_the_machines_desktops_devices_and_linked_networks_are_known(self):
        _before, path = self.two("crumble-b", more=lambda t: t + "clients:\n  desk1: {}\n")
        write(os.path.join(self.tmp, "federation.yaml"), yaml.safe_dump({
            "pear": {"endpoint": "vpn.pear.example", "public_key": wg_key(3), "mesh": "10.30.0.0/16"},
            "fig": {"endpoint": "vpn.fig.example", "public_key": wg_key(4), "mesh": "10.40.0.0/16", "exit": True}}))
        f = config.Fleet.load(path)
        for m in f.masters():
            peers = wgplain.Peers(f, m)
            for name in ("desk1", "pear", "fig"):   # the desktop is known even before it gets its config
                peers.create(name)
            if m.name == "crumble-b":               # a device added on the second master alone
                phone = peers.create("clara")
                write(f.resolve_path("secrets/devices/clara@crumble-b.conf"), peers.configuration(phone["id"]))
            self.assertEqual(masters.unknown_peers(f, m.name), [], m.name)

    def test_the_masters_their_link_and_the_one_time_peers_are_left_out(self):
        _before, path = self.two(more=lambda t: t + "clients:\n  desk1: {}\n")
        f = config.Fleet.load(path)
        link, _psk = self.of_link(f, "crumble")
        peers = wgplain.Peers(f, f.hosts["crumble"])
        write(f.resolve_path("control/phone-codes.json"), json.dumps({"clara-join": {"until": time.time() + 120}}))
        for name in ("crumble", link["name"], "crumble.kiwi", "crumble-b.kiwi", "join-papaya", "join-desk1", "clara-join", "gone"):
            peers.create(name)
        self.assertEqual(masters.unknown_peers(f, "crumble"), ["gone"])

    def test_two_keys_during_a_rotation_belong_to_one_peer(self):
        _before, path = self.two()
        f = config.Fleet.load(path)
        peers = wgplain.Peers(f, f.hosts["crumble"])
        peers.next_key("papaya.kiwi", wg_key(5))
        self.assertIn("# Next = ", self.secret("wg-easy/crumble.conf"))
        self.resolved(f, "crumble-b")
        rotate.wireguard(f, "crumble-b", say=lambda text: None)
        self.assertEqual(self.of_link(f, "crumble")[0]["next_key"], rotate.wireguard_under_way(f)["crumble-b"]["new"])
        for m in f.masters():
            self.assertEqual(masters.unknown_peers(f, m.name), [], m.name)

    # ---- the way back (backlog 204) ---------------------------------------------------------------------------------------
    EVERY = ("papaya.kiwi", "anna", "bert")

    def two(self, exit="", more=None):
        """Two masters in use, papaya, the phones anna (group family) and bert (group devices) on both; `exit`: family's. The
        network's file as it was with the standby master, and as it is. Each master runs what its settings say (runs)."""
        text = (FLEET % "").replace("node: {preset: minimal, vpn-client: {wireguard_config: secrets/wg.conf}, vpn_ip: 10.10.0.9}",
                                    "node: {preset: minimal}")
        f = self.network(text=text)
        before = yaml.safe_load(util.read_text(f.path))
        masters.in_use(f, "crumble-b")
        if exit:
            util.write_text(f.path, util.read_text(f.path).replace("reach: [apps]}", "reach: [apps], exit: %s}" % exit))
        if more:
            util.write_text(f.path, more(util.read_text(f.path)))
        with self.no_push():
            for words in (["enroll", f.path, "papaya"], ["enroll", f.path, "anna", "--group", "family"],
                          ["enroll", f.path, "bert", "--group", "devices"]):
                rc, out, err = self.run_cli(*words)
                self.assertEqual(rc, 0, out + err)
        self.runs(f.path, "crumble", "crumble-b")
        return before, f.path

    @contextlib.contextmanager
    def no_push(self):
        with mock.patch.object(wgplain, "push_all", lambda *a, **k: []), mock.patch.object(wgplain, "push", lambda *a, **k: False):
            yield

    def clients(self, master):
        path = os.path.join(self.tmp, "secrets/wg-easy/%s.json" % master)
        return {c["name"]: c for c in json.loads(util.read_text(path))["clients"].values()} if os.path.isfile(path) else {}

    def secret(self, name):
        return util.read_text(os.path.join(self.tmp, "secrets", name))

    def secrets(self):
        """Every file of the network's data: {path: text}."""
        out = {}
        for d, _dirs, files in os.walk(os.path.join(self.tmp, "secrets")):
            out.update({os.path.relpath(os.path.join(d, x), self.tmp): util.read_text(os.path.join(d, x)) for x in files
                        if x.endswith((".conf", ".json", ".pub", ".key", ".exit"))})
        return out

    def runs(self, path, *names):
        """These machines were applied: each runs what the network's data says of it now."""
        f, roles, ms = cli.load(argparse.Namespace(fleet=path, roles_dir=None))
        r = cli.Renderer(f, roles, os.path.join(self.tmp, "out"), None, ms)
        for n in names:
            cli.record_rendered(f, n, r.script(f.hosts[n])[0])

    def files(self, path, name):
        """{path: text} of the stack's folder a machine gets with its bundle."""
        f, roles, ms = cli.load(argparse.Namespace(fleet=path, roles_dir=None))
        made, out = cli.Renderer(f, roles, os.path.join(self.tmp, "out"), None, ms).pieces(f.hosts[name]), {}
        for kind in ("plain", "secret"):
            with tarfile.open(fileobj=io.BytesIO(made[kind])) as t:
                out.update({m.name: t.extractfile(m).read().decode(errors="replace") for m in t.getmembers() if m.isfile()})
        return out

    @contextlib.contextmanager
    def hearing(self, crumble=EVERY, second=(), away=(), up=86400, bad=""):
        """What the masters say when they are asked: who shook hands with each, just now or {name: seconds ago}; `away`: the ones that
        do not answer, `up`: how long the second one listens, `bad`: what does not run on the first one. Yields who was asked."""
        ages = {"crumble": crumble, "crumble-b": second}
        said, asked = {}, []
        for m, who in ages.items():
            who = who if isinstance(who, dict) else {n: 20 for n in who}
            said[m] = "up %d\n" % (up if m == "crumble-b" else 86400) + "".join(
                "peer %s %s\n" % (c["publicKey"], who.get(n, "-")) for n, c in self.clients(m).items()) + "peer %s 5\n" % wg_key(9)

        def run(tgt, script, *a, **k):
            name = tgt.split("@")[1]
            asked.append(name)
            if script == careful.SHOOK_SCRIPT:
                return said[name].encode()
            self.assertEqual(name, "crumble")           # (whether it carries the network; nothing is changed there)
            self.assertTrue(script.endswith((careful.TURN_SCRIPT, careful.BACK_SCRIPT)), script)
            return ("bad%s\nstarted x\nshook 0\n" % (" " + bad if bad else "")).encode()
        with mock.patch.object(cli.remote, "answering", lambda h: None if h.name in away else "core@" + h.name), \
                mock.patch.object(cli.remote, "reach", lambda h, *a: "core@" + h.name), mock.patch.object(cli.remote, "run", run):
            yield asked

    def back(self, path, *more):
        rc, out, err = self.run_cli("masters", path, "crumble-b", "--standby", "--porcelain", *more)
        return (rc, json.loads(out) if rc == 0 else err)

    def looks(self, path, *more):
        """What --standby would do now: (stage, {machine: what it waits for})."""
        rc, rep = self.back(path, "--dry-run", *more)
        self.assertEqual(rc, 0, rep)
        return rep["stage"], {x["machine"]: x["text"] for x in rep["blocked"]}

    def alone(self, path):
        """The way back up to the change itself: the mark, and the first master applied without the link."""
        with self.hearing(self.EVERY, self.EVERY):
            rc, rep = self.back(path)
            self.assertEqual((rc, rep if rc else rep["stage"]), (0, "first"))
        self.runs(path, "crumble")

    def test_a_second_master_becomes_a_standby_master_again(self):
        before, path = self.two()
        first, second = self.secret("wg-easy/crumble.json"), self.secret("wg-easy/crumble-b.json")
        self.assertEqual(self.secret("devices/anna.conf").count("[Peer]"), 2)
        was, had = util.read_text(path), self.secrets()
        told = lambda rep: {k: v for k, v in rep.items() if k not in ("proven", "of")}       # noqa: E731
        with self.hearing(self.EVERY, self.EVERY):
            rc, rep = self.back(path, "--dry-run")                      # what it says beforehand, and nothing done
            self.assertEqual((rc, util.read_text(path), self.secrets()), (0, was, had))
            self.assertEqual(self.back(path), (0, told(rep)))           # the same as what it then does
        self.assertEqual((rep["stage"], rep["first"], rep["endpoint"], rep["groups"], rep["devices"], rep["configs"], rep["waiting"],
                          rep["kept"], rep["goes"], rep["blocked"], rep["comments_kept"]),
                         ("first", "crumble", "45.0.0.8", [], [], ["anna", "bert"], [], [], [], [], True))
        self.assertEqual(rep["places"], {"machines": ["papaya"], "desktops": [], "devices": ["anna", "bert"]})
        # it is marked, and stays a master in use with every key and peer it had: its own settings are as before
        f = config.Fleet.load(path)
        self.assertEqual(([m.name for m in f.masters()], f.going_back().name, f.errors, self.secrets()), (["crumble", "crumble-b"], "crumble-b", [], had))
        self.runs(path, "crumble")
        with self.hearing(self.EVERY, self.EVERY):
            rc, rep = self.back(path)
        self.assertEqual((rc, rep["stage"], rep["comments_kept"]), (0, "standby", True), rep)
        f = config.Fleet.load(path)
        self.assertEqual(yaml.safe_load(util.read_text(path)), before)              # the network's file says what it said before
        for line in FLEET.splitlines():
            if "#" in line and "second machine" not in line:
                self.assertIn(line.split("#", 1)[1], util.read_text(path))
        self.assertEqual(([m.name for m in f.masters()], f.hosts["crumble-b"].standby_of, f.errors), (["crumble"], "crumble", []))
        self.assertEqual((self.secret("wg-easy/crumble.json"), self.secret("wg-easy/crumble-b.json")), (first, second))
        self.assertEqual(self.secret("wg-easy/crumble-b.conf"), self.secret("wg-easy/crumble.conf"))   # its next apply brings it these
        server = json.loads(first)["server"]["publicKey"]
        for n in ("anna", "bert"):
            conf = self.secret("devices/%s.conf" % n)
            self.assertEqual((re.findall("PublicKey = (.*)", conf), re.findall("DNS = (.*)", conf)), ([server], ["10.10.0.1"]))
            self.assertIn("AllowedIPs = 0.0.0.0/0", conf)
            self.assertIn("Address = %s/16" % self.clients("crumble")[n]["address"], conf)       # its one address stays
        # its own keys are known until it was applied, then nothing of its time as a master of its own is left
        with self.hearing():
            self.assertEqual(self.looks(path), ("rest", {"crumble-b": "its apply comes first: it runs with its own keys until then"}))
            self.runs(path, "crumble-b")
            self.assertEqual(self.back(path)[1]["stage"], "rest")
        self.assertEqual([n for n in self.secrets() if "@" in n or n.endswith("crumble-b.json")], [])
        rc, err = self.back(path)
        self.assertEqual((rc, "crumble-b is a standby master already, of crumble" in err), (1, True), err)

    def test_it_keeps_its_keys_until_the_first_master_carries_the_network_alone(self):
        """The one gate: what is rendered, pushed or cut follows the network's file, and that has it as a master in use until the
        first one runs its newest settings, those without the link, and is well."""
        _before, path = self.two()
        ours, theirs = (json.loads(self.secret("wg-easy/%s.json" % m))["server"]["privateKey"] for m in ("crumble", "crumble-b"))

        def gets():
            """Which master's key is in what each one would get now (its bundle, its next apply), and in what a push brings it."""
            f, out = config.Fleet.load(path), {}
            for name in ("crumble", "crumble-b"):
                conf = next(t for n, t in self.files(path, name).items() if n.endswith("vpn-server/wg0.conf"))
                self.assertEqual(conf, util.read_text(wgplain.conf_path(f, name)))
                out[name] = [m for m, k in (("crumble", ours), ("crumble-b", theirs)) if k in conf]
            return out, bool(self.of_link(f, "crumble")[0]), bool(self.of_link(f, "crumble-b")[0])
        self.assertEqual(gets(), ({"crumble": ["crumble"], "crumble-b": ["crumble-b"]}, True, True))
        with self.hearing(self.EVERY, self.EVERY):
            self.assertEqual(self.back(path)[0], 0)
        self.assertEqual(gets(), ({"crumble": ["crumble"], "crumble-b": ["crumble-b"]}, False, True))      # the first one alone, the second as it was
        was, had = util.read_text(path), self.secrets()

        def not_now(said, *more, **hearing):
            with self.hearing(self.EVERY, self.EVERY, **hearing):
                self.assertIn(said, self.looks(path)[1]["crumble"])
                for words in ((), ("--anyway",)):               # (nobody's word replaces a master that carries the network)
                    rc, err = self.back(path, *words)
                    self.assertEqual((rc, said in err), (1, True), err)
            self.assertEqual((util.read_text(path), self.secrets()), (was, had))
        not_now("its apply comes first")
        f = config.Fleet.load(path)                             # its agent says that its role failed (Control._note_role_failed)
        cli.change_state(f, lambda st: (st["rendered"].update(crumble="failed"), st.setdefault("role_failed", {}).update(crumble="x")))
        not_now("its last apply failed")
        cli.change_state(f, lambda st: st.pop("role_failed"))
        self.runs(path, "crumble")
        with mock.patch.object(cli.Renderer, "script", mock.Mock(side_effect=KiwiError("crumble: no such setting"))):
            not_now("its settings: crumble: no such setting")   # (what cannot be compared is no yes)
        not_now("its VPN server is not up", bad="vpn-server:down")
        not_now("does not answer", away=("crumble",))
        with self.no_push():                                    # a device added meanwhile: it has a place on both
            self.assertEqual(self.run_cli("enroll", path, "carla", "--group", "devices")[0], 0)
        self.assertIn("carla", self.clients("crumble-b"))
        was, had = util.read_text(path), self.secrets()
        with self.hearing(self.EVERY, self.EVERY):
            self.assertEqual(self.back(path)[0], 0)
        self.assertEqual(gets(), ({"crumble": ["crumble"], "crumble-b": ["crumble"]}, False, False))

    def test_the_change_itself_leaves_the_first_masters_vpn_server_alone(self):
        """It ran without the link before: nothing by which its VPN server restarts is another by the change after which the
        second one gives up its keys."""
        _before, path = self.two()

        self.alone(path)
        was = {k: v for k, v in self.files(path, "crumble").items() if "vpn-server/" in k}
        self.assertTrue([k for k in was if k.endswith("/start.sh")] and [k for k in was if k.endswith("/wg0.conf")], sorted(was))
        with self.hearing(self.EVERY, self.EVERY):
            self.assertEqual(self.back(path)[1]["stage"], "standby")
        now = {k: v for k, v in self.files(path, "crumble").items() if "vpn-server/" in k}
        # (the second one's own pages in the groups' rules, their second copy and what holds when neither loads: all three are
        # loaded as it runs, and the rules from before stay where they do not load)
        self.assertEqual({k for k in set(was) | set(now) if was.get(k) != now.get(k)},
                         {"km-vpn-server/" + x for x in ("groups.rules", "groups.spare", "groups.minimum")})

    def test_a_phone_keeps_its_internet_until_it_has_its_new_config(self):
        """A plain WireGuard app knows the config it scanned. While that one sends its Internet to the second master, that one stays."""
        _before, path = self.two(exit="crumble-b")
        second = self.secret("wg-easy/crumble-b.json")
        self.assertIn("45.0.0.8", self.secret("devices/anna.conf").split("[Peer]")[1])         # (its Internet's way)
        with self.hearing(self.EVERY, self.EVERY):
            rc, rep = self.back(path)
        self.assertEqual((rc, rep["stage"], rep["groups"], rep["devices"], rep["configs"]), (0, "devices", ["family"], ["anna"], ["bert"]))
        f = config.Fleet.load(path)
        self.assertEqual([m.name for m in f.masters()], ["crumble", "crumble-b"])       # in use, with every key and peer it had
        self.assertEqual(self.secret("wg-easy/crumble-b.json"), second)
        self.assertNotIn("exit", f.vpn_groups()["family"])
        self.assertTrue(self.of_link(f, "crumble")[0])                  # the link stays: only the second one hears the phone's Internet
        conf = self.secret("devices/anna.conf")
        self.assertEqual((conf.count("[Peer]"), "vpn.example.org" in conf, "AllowedIPs = 0.0.0.0/0" in conf, re.findall("DNS = (.*)", conf)),
                         (1, True, True, ["10.10.0.1"]))
        self.runs(path, "crumble")
        # a handshake alone shows nothing: a phone shakes hands with every peer of its config. Only when the second master has not
        # heard it for ten minutes while the first one did has it another config
        was, had = util.read_text(path), self.secrets()
        waits = "nothing shows yet that it uses its new WireGuard config, without crumble-b"
        for hearing in (dict(crumble=self.EVERY, second=("papaya.kiwi", "anna")), dict(crumble=self.EVERY, second={"anna": 500}),
                        dict(crumble={"anna": 3000}, second={"anna": 3100}),                    # (off since then)
                        dict(crumble=("papaya.kiwi", "bert")),                                  # nobody hears it
                        dict(crumble=self.EVERY, up=300)):                                      # the second one was started anew
            with self.hearing(**hearing):
                self.assertEqual(self.looks(path), ("first", {"anna": waits}), hearing)
                rc, err = self.back(path)
            self.assertEqual((rc, "anna: " + waits in err), (1, True), err)
            self.assertEqual((util.read_text(path), self.secrets()), (was, had))
        for hearing in (dict(second={"anna": 700}), dict(crumble={"anna": 3000}, second={"anna": 9000}), {}):
            with self.hearing(**hearing):
                self.assertEqual(self.looks(path), ("first", {}), hearing)
        # taken back here: its config names both again, the first master first; the phone still has the one from before
        self.assertEqual(self.run_cli("masters", path, "crumble-b", "--in-use")[0], 0)
        self.assertIsNone(config.Fleet.load(path).going_back())
        with self.no_push():
            rc, out, err = self.run_cli("masters", path, "crumble-b", "--places", "--porcelain")
        self.assertEqual((rc, json.loads(out)["done"]), (0, ["anna"]), err)
        self.assertEqual(self.secret("devices/anna.conf").count("[Peer]"), 2)
        with self.hearing(self.EVERY, self.EVERY):
            self.assertEqual(self.back(path)[1]["devices"], ["anna"])
            self.assertEqual(self.looks(path), ("first", {"anna": waits}))
        # it scanned the new one: shown once, that is remembered, and the first master goes on without the link
        with self.hearing(self.EVERY, ("papaya.kiwi", "bert")):
            self.assertEqual(self.back(path)[1]["stage"], "first")
        self.assertIsNone(self.of_link(config.Fleet.load(path), "crumble")[0])
        self.runs(path, "crumble")
        with self.hearing(("papaya.kiwi", "bert"), ()):         # (off now)
            self.assertEqual(self.back(path)[1]["stage"], "standby")

    def test_a_phone_that_had_the_exit_of_its_group_before_is_named(self):
        """The exit goes to the first master by Access: the config kept here names it first, the phone has the one from before."""
        _before, path = self.two(exit="crumble-b")
        with self.no_push():
            rc, out, err = self.run_cli("access", path, "family", "--exit", "crumble")
        self.assertEqual(rc, 0, out + err)
        self.assertIn("vpn.example.org", self.secret("devices/anna.conf").split("[Peer]")[1])
        with self.hearing(self.EVERY, self.EVERY):
            rc, rep = self.back(path)
            self.assertEqual((rc, rep["stage"], rep["devices"]), (0, "devices", ["anna"]))
            self.assertEqual(list(self.looks(path)[1]), ["anna"])
        with self.hearing(self.EVERY, self.EVERY), self.no_push():
            rc, rep = self.back(path, "--anyway")               # a person's word
            self.assertEqual((rc, rep["stage"], [n for n in self.secrets() if n.endswith(".exit")]), (0, "first", []))
        # the note goes with the device, and with its key
        util.write_text(os.path.join(self.tmp, "secrets/devices/anna@crumble-b.exit"), "")
        with self.no_push():
            self.assertEqual(self.run_cli("enroll", path, "anna", "--remove")[0], 0)
        self.assertEqual([n for n in self.secrets() if "anna" in n], [])

    def test_a_split_tunnel_stays_one(self):
        _before, path = self.two(exit="crumble-b")
        with self.no_push():
            self.assertEqual(self.run_cli("enroll", path, "emil", "--group", "family", "--split")[0], 0)
        self.assertNotIn("0.0.0.0/0", self.secret("devices/emil.conf"))
        with self.hearing(self.EVERY, self.EVERY):
            self.assertEqual(self.back(path)[1]["devices"], ["anna", "emil"])
        with self.no_push():
            self.assertEqual(self.run_cli("masters", path, "crumble-b", "--places")[0], 0)
        text = self.secret("devices/emil.conf")
        self.assertEqual((text.count("[Peer]"), "0.0.0.0/0" in text), (2, False), text)
        self.assertIn("0.0.0.0/0", self.secret("devices/anna.conf"))

    def test_nobody_is_left_without_a_master(self):
        _before, path = self.two()
        self.runs(path, "crumble")
        for marked in (False, True):                    # before the first master goes on without the link, and before the change itself
            was, had = util.read_text(path), self.secrets()
            for hearing, who, said in ((dict(crumble=("anna", "bert"), second=("papaya.kiwi", "anna")), "papaya", "only crumble-b hears it, crumble does not"),
                                       (dict(away=("crumble",)), "crumble", "it does not answer: nobody would carry the VPN"),
                                       (dict(away=("crumble-b",)), "crumble-b", "it does not answer: who still goes through it is not known")):
                with self.hearing(**hearing):
                    self.assertEqual(self.looks(path)[1], {who: said})
                    rc, err = self.back(path)
                self.assertEqual((rc, "%s: %s" % (who, said) in err), (1, True), err)
                self.assertEqual((util.read_text(path), self.secrets()), (was, had))
            with self.hearing(away=("crumble-b",)):             # a person's word: it is lost, say
                self.assertEqual(self.back(path, "--anyway")[0], 0)
            self.runs(path, "crumble")
        self.assertEqual(config.Fleet.load(path).hosts["crumble-b"].standby_of, "crumble")

    def test_an_address_given_by_hand_is_the_first_masters_only(self):
        """Both masters' configs went to the one address: the second one's key onto the first machine, and its peers in place of the others."""
        _before, path = self.two()
        for words in (("dora", "--group", "devices"), ("dora", "--remove")):
            went = []
            with self.subTest(words=words), mock.patch.object(cli.wgplain, "push_all", lambda fleet, m, ssh=None, **_k: went.append((m.name, ssh)) or []):
                self.assertEqual(self.run_cli("enroll", path, *words, "--ssh", "core@198.51.100.7")[0], 0)
                self.assertEqual(went, [("crumble", "core@198.51.100.7"), ("crumble-b", None)])

    def test_a_cut_reaches_the_second_master_until_it_changed_over(self):
        """Its VPN server runs with its own keys and peers until its next apply: a device that is cut off or removed goes there too, by
        the key it has there (a desktop has one of its own on each master), or it is said that it did not."""
        _before, path = self.two(more=lambda t: t + "clients:\n  desk1: {}\n")
        with self.no_push():
            self.assertEqual(self.run_cli("enroll", path, "desk1", "--group", "devices")[0], 0)
        f = config.Fleet.load(path)
        ours, theirs = (cli.device_public_key(f, "desk1", m) for m in f.masters())
        self.assertNotEqual(ours, theirs)
        self.runs(path, "crumble-b")
        self.alone(path)
        with self.hearing(self.EVERY, self.EVERY):
            self.assertEqual(self.back(path)[1]["stage"], "standby")
        f, away, asked = config.Fleet.load(path), set(), []

        def run(tgt, script, *a, **k):
            asked.append((tgt, theirs in script))
            if tgt in away:
                raise KiwiError("%s does not answer" % tgt)
            return b""
        with mock.patch.object(cli.remote, "reach", lambda h, *a: h.name), mock.patch.object(cli.remote, "run", run), self.no_push():
            self.assertEqual(cli.device_cut(f, "desk1"), {"crumble": True, "crumble-b": True})
            self.assertIn(("crumble-b", True), asked)
            away.add("crumble-b")
            self.assertEqual(cli.device_cut(f, "desk1"), {"crumble": True, "crumble-b": False})     # (offboarding: Still on the VPN)
            rc, _out, err = self.run_cli("enroll", path, "desk1", "--remove")
            self.assertEqual((rc, "crumble-b did not answer: its VPN server takes desk1 until its next apply" in err), (0, True), err)
            away.clear()
            del asked[:]
            anna = self.clients("crumble-b")["anna"]["publicKey"]
            rc, _out, err = self.run_cli("enroll", path, "anna", "--remove")
            self.assertEqual((rc, "crumble-b" in err, asked), (0, False, [("crumble-b", False)]), err)
        self.assertEqual(([n for n in self.secrets() if "anna" in n or "desk1" in n], sorted(self.clients("crumble-b"))), ([], ["bert", "papaya.kiwi"]))
        self.assertTrue(anna)
        self.runs(path, "crumble-b")                    # it changed over: nothing of before is asked any more
        with self.hearing():
            self.assertEqual(self.back(path)[1]["stage"], "rest")
        with mock.patch.object(cli.remote, "reach", lambda h, *a: h.name), mock.patch.object(cli.remote, "run", run):
            self.assertEqual(cli.device_cut(config.Fleet.load(path), "bert"), {"crumble": True})

    def test_a_removed_second_master_leaves_no_key_behind(self):
        """Backlog 649: secrets/wg-easy/NAME.json and NAME@MASTER.conf stayed, and a new master of that name took the removed one's key."""
        _before, path = self.two()
        f = config.Fleet.load(path)
        write(wgplain.conf_path(f, "crumble-b"), "x")
        mine = [cli.accounts_file(f, "crumble-b", "cloud"), cli.accounts_file(f, "crumble-b", "control-page")]
        other = cli.accounts_file(f, "crumble-b-old", "cloud")
        for p, client in zip(mine + [other], ("cloud-crumble-b", "control-page-crumble-b", "cloud-crumble-b-old")):
            write(p, json.dumps(dict(client=client, secret="test")))
        self.assertTrue([n for n in self.secrets() if n.endswith("@crumble-b.conf")])
        self.assertIn(2, [t.count("[Peer]") for t in [util.read_text(p) for _n, p in masters.device_files(f)]])
        with mock.patch.object(cli.remote, "answering", return_value=None), mock.patch.object(cli.remote, "reach", side_effect=KiwiError("away")), \
                self.no_push():
            rc, _out, err = self.run_cli("remove", path, "crumble-b", "--yes")
        self.assertEqual(rc, 0, err)
        f = config.Fleet.load(path)
        self.assertEqual([m.name for m in f.masters()], ["crumble"])
        self.assertEqual([n for n in self.secrets() if "crumble-b" in n and "old" not in n and "removed" not in n], [])
        self.assertEqual([os.path.exists(p) for p in mine + [other]], [False, False, True])
        self.assertEqual({util.read_text(p).count("[Peer]") for _n, p in masters.device_files(f)}, {1})
        self.assertIn("anna", self.clients("crumble"))

    def test_an_apply_ends_it(self):
        """`apply` of the first master brings its standby master along: once that runs as one, its own keys of before go."""
        _before, path = self.two()
        self.alone(path)
        with self.hearing(self.EVERY, self.EVERY):
            self.assertEqual(self.back(path)[1]["stage"], "standby")
        f = config.Fleet.load(path)
        self.assertEqual([h.name for h in masters.changing(f)], ["crumble-b"])
        masters.applied(f, ["crumble"])                 # (its role failed: not among them)
        self.assertEqual(len(masters.changing(f)), 1)
        masters.applied(f, ["crumble", "crumble-b"])
        self.assertEqual(([n for n in self.secrets() if "@" in n], masters.changing(f)), ([], []))

    def test_cut_off_anywhere_it_goes_on_or_is_taken_back(self):
        """A power cut before each change of a file, at every step: the first master's peers and keys are whole, each phone's config
        has it, the same command ends where an uncut one ends, and --in-use takes it back with the keys the second one runs with."""
        class Cut(Exception):
            pass
        _before, path = self.two(exit="crumble-b")
        state = os.path.join(self.tmp, ".kiwi-state.json")

        def all_files():
            return dict(self.secrets(), **{"fleet.yaml": util.read_text(path), ".kiwi-state.json": util.read_text(state)})

        def put(files):
            for n in self.secrets():
                os.remove(os.path.join(self.tmp, n))
            for n, text in files.items():
                write(os.path.join(self.tmp, n), text)

        def step(cut=-1):
            """--standby once, cut off before change number `cut`: its stage, None when it was cut."""
            left = [cut]

            def counted(real):
                def fn(*a, **k):
                    if left[0] == 0:
                        raise Cut
                    left[0] -= 1
                    return real(*a, **k)
                return fn
            f, roles, ms = cli.load(argparse.Namespace(fleet=path, roles_dir=None))
            with self.hearing(self.EVERY, ("papaya.kiwi", "bert")), mock.patch.object(masters.util, "write_text", counted(util.write_text)), \
                    mock.patch.object(masters.os, "remove", counted(os.remove)):
                try:
                    return masters.stand_by(f, roles, ms, "crumble-b")["stage"]
                except Cut:
                    return None
        ends, begins, stages = [], [all_files()], ["devices", "first", "standby", "rest"]
        for stage in stages:
            self.assertEqual(step(), stage)
            ends.append({n: t for n, t in all_files().items() if n != ".kiwi-state.json"})
            self.runs(path, "crumble", "crumble-b") if stage != "rest" else None
            begins.append(all_files())
        first, theirs = begins[0]["secrets/wg-easy/crumble.json"], json.loads(begins[0]["secrets/wg-easy/crumble-b.json"])["server"]
        for stage, begin, end in zip(stages, begins, ends):
            cuts = 0
            while True:
                put(begin)
                if step(cuts) is not None:
                    break
                cuts += 1
                self.assertEqual(self.secret("wg-easy/crumble.json"), first)
                for n in ("anna", "bert"):
                    self.assertIn("vpn.example.org", self.secret("devices/%s.conf" % n))
                f, here = config.Fleet.load(path), all_files()
                if stage != "rest":             # what it runs with is known the whole time
                    self.assertEqual(json.loads(self.secret("wg-easy/crumble-b.json"))["server"], theirs)
                for _ in range(3):              # the same command again
                    if {n: t for n, t in all_files().items() if n != ".kiwi-state.json"} == end:
                        break
                    with contextlib.suppress(util.NamedError):      # (the file has it, the rest of that step is done, then: its apply)
                        step()
                    self.runs(path, "crumble") if stage != "rest" else None
                self.assertEqual({n: t for n, t in all_files().items() if n != ".kiwi-state.json"}, end, (stage, cuts))
                put(here)
                if f.going_back() is not None or f.hosts["crumble-b"].standby_of:       # taken back
                    masters.in_use(f, "crumble-b")
                    with self.no_push():
                        rc, out, err = self.run_cli("masters", path, "crumble-b", "--places", "--porcelain")
                    self.assertEqual(rc, 0, err)
                    f = config.Fleet.load(path)
                    self.assertEqual(([m.name for m in f.masters()], f.going_back()), (["crumble", "crumble-b"], None))
                    for n in ("anna", "bert"):
                        self.assertEqual(self.secret("devices/%s.conf" % n).count("[Peer]"), 2)
                    if stage != "rest":
                        self.assertEqual(json.loads(self.secret("wg-easy/crumble-b.json"))["server"], theirs)
                        self.assertIn(theirs["privateKey"], self.secret("wg-easy/crumble-b.conf"))
            self.assertGreater(cuts, 1 if stage != "first" else 0, stage)

    def test_a_power_cut_between_the_secret_store_and_the_networks_file(self):
        """The control node saves the secret store at the end of the command and the network's file after it (Control.save_fleet). Cut
        off in between, the file is the one from before each step, with the secrets of after it: the second master keeps the keys it
        runs with, never new ones, and the same command goes on."""
        _before, path = self.two(exit="crumble-b")
        theirs = json.loads(self.secret("wg-easy/crumble-b.json"))["server"]
        stages = []
        while stages[-1:] != ["standby"]:
            before = util.read_text(path)
            with self.hearing(self.EVERY, ("papaya.kiwi", "bert")):
                stage = self.back(path)[1]["stage"]
            stages.append(stage)
            after, had = util.read_text(path), self.secrets()
            util.write_text(path, before)
            self.assertEqual(json.loads(self.secret("wg-easy/crumble-b.json"))["server"], theirs, stage)
            conf = next(t for n, t in self.files(path, "crumble-b").items() if n.endswith("vpn-server/wg0.conf"))
            self.assertIn(theirs["privateKey"], conf, stage)                                # (what its next bundle has)
            self.runs(path, "crumble")
            with self.hearing(self.EVERY, ("papaya.kiwi", "bert")):
                for _ in range(3):
                    if util.read_text(path) == after:
                        break
                    self.back(path)
                    self.runs(path, "crumble")
            self.assertEqual(util.read_text(path), after, stage)
            for name in ("wg-easy/crumble.json", "wg-easy/crumble-b.json", "devices/anna.conf", "devices/bert.conf"):
                self.assertEqual(self.secret(name), had["secrets/" + name], (stage, name))
        self.assertEqual((stages[0], config.Fleet.load(path).hosts["crumble-b"].standby_of), ("devices", "crumble"))

    def test_what_it_keeps_of_its_own_is_said(self):
        """A key of its own at the VPN provider stays with it; its VPN server's settings are its first master's again."""
        def more(text):
            at = text.index("wireguard_private_key: k", text.index("crumble-b:"))
            text = text[:at] + "wireguard_private_key: another" + text[at + len("wireguard_private_key: k"):]
            return text.replace("wg_host: 45.0.0.8", "wg_host: 45.0.0.8, wg_port: 51822")
        _before, path = self.two(more=more)
        for _ in range(2):              # (said beforehand, and with the change itself)
            with self.hearing():
                rc, out, err = self.run_cli("masters", path, "crumble-b", "--standby")
            self.assertEqual(rc, 0, err)
            self.assertIn("it keeps of its own: vpn-client.wireguard_private_key", out)
            self.assertIn("crumble has its own instead of: vpn-server.wg_port", out)
            self.assertNotIn("another", out)
            self.runs(path, "crumble")
        block = config.Fleet.load(path).raw["hosts"]["crumble"]["standby"]["crumble-b"]
        self.assertEqual(block, {"target": "debian", "endpoint": "45.0.0.8", "master": {"vpn-client": {"wireguard_private_key": "another"}}})

    def test_the_way_back_is_refused_where_it_cannot_be(self):
        def refused(path, said, name="crumble-b"):
            was = util.read_text(path)
            rc, out, err = self.run_cli("masters", path, name, "--standby", "--dry-run")
            self.assertEqual((rc, said in err, util.read_text(path)), (1, True, was), out + err)
        f = self.network()
        refused(f.path, "crumble-b is a standby master already")
        refused(f.path, "crumble is the network's only master in use", "crumble")
        refused(f.path, "papaya is no master in use", "papaya")
        refused(f.path, "there is no machine called lychee", "lychee")
        _before, path = self.two()
        refused(path, "crumble is the network's first master", "crumble")
        # a device that only the second master knows
        state = json.loads(self.secret("wg-easy/crumble-b.json"))
        state["clients"]["x"] = dict(self.clients("crumble-b")["anna"], name="carla", address="10.10.5.9", publicKey=wg_key(3))
        write(os.path.join(self.tmp, "secrets/wg-easy/crumble-b.json"), json.dumps(state))
        refused(path, "carla: on the VPN of crumble-b only")
        for words in (["--standby"], ["crumble-b", "--standby", "--in-use"], ["crumble-b", "--standby", "--places"], ["crumble-b", "--anyway"]):
            self.assertEqual(self.run_cli("masters", path, *words)[0], 1, words)

    def test_a_tang_server_that_unlocks_a_machine_is_moved_first(self):
        text = (FLEET % "") + "    target: debian\n    debian: {encrypt: true}\n    unlock: {rings: [away]}\n"
        f = self.network(text=text)
        masters.in_use(f, "crumble-b")
        util.write_text(f.path, util.read_text(f.path).replace("mesh_subnet: 10.11.0.0/16", "mesh_subnet: 10.11.0.0/16\n"
                        "      modules: [vpn-client, vpn-server, dns, reverse-proxy, tang]\n      tang: {rings: {away: '7501'}}"))
        rc, _out, err = self.run_cli("masters", f.path, "crumble-b", "--standby", "--dry-run")
        self.assertEqual((rc, "crumble-b runs the Tang server away" in err, "papaya would wait for the LUKS password" in err), (1, True, True), err)
        # one that only a desktop uses
        with_desk = util.read_text(f.path).replace("    unlock: {rings: [away]}\n", "") + "clients:\n  desk1: {managed: true, unlock: {rings: [away]}}\n  desk2: {}\n"
        util.write_text(f.path, with_desk)
        rc, _out, err = self.run_cli("masters", f.path, "crumble-b", "--standby", "--dry-run")
        self.assertEqual((rc, "crumble-b runs the Tang server away, and a standby master runs none: desk1 would wait for the LUKS password at boot" in err), (1, True), err)

    def test_what_a_master_is_asked(self):
        """The scripts themselves, with a made-up podman and wg: who uses which master, and a cut on one that changes over."""
        d = os.path.join(self.tmp, "bin")
        for name, text in (("podman", 'case $1 in ps) cat "$D/ps" ;; exec) shift; [ "$1" = -i ] && shift; shift; echo "$*" >> "$D/ran"; exec "$@" ;; esac'),
                           ("wg", 'case "$*" in "show wg0 latest-handshakes") cat "$D/shakes" ;; *remove) [ -e "$D/up" ] ;; esac')):
            write(os.path.join(d, name), "#!/bin/sh\n%s\n" % text)
            os.chmod(os.path.join(d, name), 0o755)
        write(os.path.join(self.tmp, "ps"), "km-pihole\nkm-vpn-server\n")
        write(os.path.join(self.tmp, "shakes"), "%s\t%d\n%s\t0\n" % (wg_key(1), time.time() - 700, wg_key(2)))
        env = dict(os.environ, PATH=d + ":" + os.environ["PATH"], D=self.tmp, KIWI_STACK_ENV="/nonexistent", STACK_DIR=self.tmp)

        def run(tgt, script, *a, **k):
            r = subprocess.run(["sh", "-c", script], capture_output=True, text=True, env=env, stdin=subprocess.DEVNULL)
            if r.returncode:
                raise KiwiError(r.stderr or "it failed")
            return r.stdout.encode()
        up, peers = careful.shook(None, "x", run)
        self.assertGreaterEqual(up, 0)                      # (this container's own start)
        self.assertEqual((sorted(peers), peers[wg_key(2)]), (sorted([wg_key(1), wg_key(2)]), None))
        self.assertTrue(699 <= peers[wg_key(1)] <= 705, peers)
        write(os.path.join(self.tmp, "ps"), "km-pihole\n")          # no VPN server there
        self.assertIsNone(careful.shook(None, "x", run))
        self.assertIsNone(careful.shook(None, "x", mock.Mock(side_effect=KiwiError("no answer"))))
        # the cut: where the VPN server runs it has to take it; where none runs, nobody is taken
        f = self.network()
        write(f.resolve_path("secrets/wg-easy/crumble-b.json"), json.dumps({"server": {}, "clients": {"a": {"name": "anna", "publicKey": wg_key(1)}}}))
        with mock.patch.object(cli.remote, "reach", lambda h: h.name):
            self.assertTrue(cli.cut_left(f, f.hosts["crumble-b"], "anna", run))
            write(os.path.join(self.tmp, "ps"), "km-pihole\nkm-vpn-server\n")
            self.assertFalse(cli.cut_left(f, f.hosts["crumble-b"], "anna", run))
            write(os.path.join(self.tmp, "up"), "")
            self.assertTrue(cli.cut_left(f, f.hosts["crumble-b"], "anna", run))
            self.assertIn("wg set wg0 peer %s remove" % wg_key(1), util.read_text(os.path.join(self.tmp, "ran")))
            self.assertTrue(cli.cut_left(f, f.hosts["crumble-b"], "anna", run, undo=True))

    def test_one_master_and_its_standby_are_as_before(self):
        f = self.network()
        b = f.hosts["crumble-b"]
        a = cli._master_of(f, self.roles, self.ms, "crumble")
        phone = wgplain.Peers(f, a).create("phone")
        self.assertEqual(wgplain.Peers(f, b).client("phone"), phone)
        self.assertEqual(util.read_text(wgplain.conf_path(f, b.name)), util.read_text(wgplain.conf_path(f, a.name)))


# the control node runs `masters` and what the page's first run and a standby master need for real; any other command says
# what it was asked and does nothing (no machine is reached from a test)
KIWI = ("import sys\nif sys.argv[1:2] in (['list'], ['masters'], ['roles'], ['targets']):\n"
        "    sys.path.insert(0, %r)\n    from kiwiserver import cli, remote\n"
        # (the way back asks both masters who goes through them: they answer, nobody does, and each runs what the network says of it)
        "    if '--standby' in sys.argv:\n        remote.answering = remote.reach = lambda h, *a: 'core@' + h.name\n"
        "        remote.run = lambda *a, **k: b'up 86400\\nbad\\nstarted x\\nshook 0\\n'\n"
        "        from kiwiserver import masters\n        masters._not_newest = lambda *a: ''\n"
        "    sys.exit(cli.main(sys.argv[1:]))\n"
        "print('ran', *sys.argv[1:])\n" % os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))


@unittest.skipUnless(have("age") and have("age-keygen") and _have_web(), "age, fastapi or uvicorn not installed")
class TestMastersApi(StoreBase):
    """POST /api/masters: Kiwi's way to `kiwi-server masters NETWORK NAME --in-use` on the control node."""
    PW = "a long enough password"
    FORM = {"master_where": "vps", "master_address": "203.0.113.7", "exit": "direct", "lan_subnet": "192.168.1.0/24",
            "lan_gateway": "192.168.1.1", "nodes.0.preset": "cloud", "nodes.0.address": "192.168.1.30"}

    def setUp(self):
        super().setUp()
        from kiwiserver import control as controlmod, web
        self.dir = os.path.join(self.tmp, "node")
        os.makedirs(self.dir)
        self.c = controlmod.Control(os.path.join(self.dir, "fleet.yaml"), run_dir=os.path.join(self.tmp, "ram"),
                                    kiwi_cmd=[sys.executable, "-c", KIWI])
        self.server, port = serve_app(self, web.make_app(self.c), log_level="error")
        self.url = "http://127.0.0.1:%d" % port
        self.enterContext(mock.patch.object(self.c, "controller", lambda t: "phone" if t == "tok" else None))

        class Stay(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **kw):
                return None
        form = dict(self.FORM, password=self.PW, again=self.PW, code=self.c.setup_code())
        req = urllib.request.Request(self.url + "/setup", data=urllib.parse.urlencode(form).encode())
        with mock.patch("kiwiserver.setup.free_mesh", lambda *a, **k: "10.141.0.0/16"):
            try:
                urllib.request.build_opener(Stay).open(req).close()
            except urllib.error.HTTPError as e:
                e.close()
        self.c.fleet_info(fresh=True)

    def call(self, body, token="tok"):
        h = {"Content-Type": "application/json"}
        if token:
            h["Authorization"] = "Bearer " + token
        req = urllib.request.Request(self.url + "/api/masters", data=json.dumps(body).encode(), method="POST", headers=h)
        try:
            with urllib.request.urlopen(req) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            with e:
                return e.code, json.loads(e.read())

    def fleet_file(self):
        return yaml.safe_load(util.read_text(os.path.realpath(self.c.fleet_path)))

    def test_a_standby_master_becomes_a_master_in_use(self):
        first = next(n for n, h in self.fleet_file()["hosts"].items() if h.get("role") == "master")
        name = self.c.add_standby("45.0.0.8")
        self.assertEqual(self.call({"name": name, "in_use": True}, token=None)[0], 401)
        self.assertEqual(self.call({"name": name, "in_use": True}, token="nope")[0], 401)
        for body in ({"name": name}, {"name": name, "in_use": "yes"}, {"in_use": True}, {"name": name, "in_use": True, "vpn_subnet": 7}):
            self.assertEqual(self.call(body)[0], 400, body)
        st, out = self.call({"name": "lychee", "in_use": True})
        self.assertEqual((st, out["error"]), (400, "there is no machine called lychee"))
        st, out = self.call({"name": name, "in_use": True, "vpn_subnet": "10.141.0.0/16"})
        self.assertEqual(st, 400, out)
        self.assertIn("overlaps", out["error"])
        self.assertIn("standby", self.fleet_file()["hosts"][first])                 # nothing written
        with mock.patch("kiwiserver.ui.first_away", lambda net, n: first if n == name else ""):     # it carries the VPN now
            st, out = self.call({"name": name, "in_use": True, "vpn_subnet": "10.142.0.0/16"})
        self.assertEqual((st, out["error"]), (409, "%s is away and %s carries the VPN: bring %s back first" % (first, name, first)))
        self.assertIn("standby", self.fleet_file()["hosts"][first])
        st, out = self.call({"name": name, "in_use": True, "vpn_subnet": "10.142.0.0/16"})
        self.assertEqual(st, 200, out)
        self.assertEqual((out["name"], out["first"], out["subnet"], out["first_subnet"], out["wg_host"], out["address"]),
                         (name, first, "10.142.0.0/16", "10.141.0.0/16", "45.0.0.8", "10.141.0.2"))
        self.assertEqual(sorted(out["places"]), ["desktops", "devices", "machines"])
        data = self.fleet_file()
        self.assertNotIn("standby", data["hosts"][first])
        self.assertEqual((data["hosts"][name]["role"], data["hosts"][name]["master"]["mesh_subnet"]), ("master", "10.142.0.0/16"))
        self.assertEqual([(e["user"], e["what"], e.get("hosts")) for e in self.c.audit_tail(1)],
                         [("phone", "a standby master made a second master in use", [name])])
        self.assertEqual([m["name"] for m in self.c.fleet_info()["masters"]], [first, name])       # the page reads it anew
        st, out = self.call({"name": name, "in_use": True})
        self.assertEqual((st, out["error"]), (400, "%s is a master in use already" % name))
        # everything onto it: one that cannot get a place (no master reached here) is said, the others go on
        with mock.patch.object(self.c, "audit", lambda *a, **k: None):
            st, out = self.call({"name": name, "places": True})
        self.assertEqual(st, 200, out)
        self.assertEqual(sorted(out), ["done", "failed"])
        self.assertEqual(self.call({"name": "lychee", "places": True})[0], 400)
        # and back (backlog 204): not while somebody goes through it alone, and the network's file is as it was
        self.assertEqual(next(h for h in self.c.fleet_info()["hosts"] if h["name"] == name)["second_of"], first)
        seen = self.c.standby_preview(name)
        with mock.patch.object(self.c, "standby_preview", lambda n: dict(seen, blocked=[{"machine": "papaya", "text": "only %s hears it" % name, "must": False}])):
            st, out = self.call({"name": name, "standby": True})
        self.assertEqual((st, out["error"]), (409, "Not now: papaya: only %s hears it" % name))
        self.assertNotIn("becomes_standby", self.fleet_file()["hosts"][name])
        self.assertEqual(self.call({"name": first, "standby": True})[0], 400)
        self.assertEqual(self.call({"name": name, "standby": True}, token=None)[0], 401)
        st, out = self.call({"name": name, "standby": True})
        self.assertEqual((st, out.get("stage"), out.get("first"), out.get("endpoint")), (200, "first", first, "45.0.0.8"), out)
        self.assertIs(self.fleet_file()["hosts"][name]["becomes_standby"], True)
        self.assertTrue(next(h for h in self.c.fleet_info()["hosts"] if h["name"] == name)["going_back"])
        # the control node takes the next step once nothing waits for it, and says until then what does
        waits = [{"machine": first, "text": "its apply comes first", "must": True}]
        real, asked = self.c._master_standby, []

        def ask(name, *more, said=None):
            asked.append((more, self.c.lock._alone))
            return dict(real(name, *more, said=said), blocked=waits) if more == ("--dry-run",) else real(name, *more, said=said)
        with mock.patch.object(self.c, "_master_standby", ask):
            self.assertIsNone(self.c.standby_tick(now=1000))
            self.assertEqual((self.c.standby_waits(name)["blocked"], self.c.standby_waits(first)), (waits, None))
            self.assertIsNone(self.c.standby_tick(now=1000 + self.c.STANDBY_TICK - 1))
            self.assertEqual(asked, [(("--dry-run",), False)])                              # (asked once, nothing done)
        # the masters are asked without the lock, minutes long where one does not answer; what changed meanwhile is looked at again
        del asked[:]

        def ask(name, *more, said=None):
            asked.append((more, self.c.lock._alone))
            got = real(name, *more, said=said)
            return dict(got, of="before") if len(asked) == 1 else got
        with mock.patch.object(self.c, "_master_standby", ask):
            with self.c.lock.machines([first]):                     # (a job runs: the timer does not wait for it)
                self.assertIsNone(self.c.standby_tick(now=2000))
            del asked[:]
            self.assertEqual(self.c.master_standby(name)["stage"], "standby")
        self.assertEqual(asked, [(("--dry-run",), False), (("--asked",), True)] * 2)
        self.assertFalse(self.c.lock._alone)
        self.assertIsNone(self.c.standby_waits(name))
        data = self.fleet_file()
        self.assertNotIn(name, data["hosts"])
        self.assertEqual(data["hosts"][first]["standby"][name]["endpoint"], "45.0.0.8")
        self.assertEqual((self.c.audit_tail(1)[0]["what"], self.c.fleet_info()["masters"][1:]), ("a second master in use made a standby master again", []))

    def test_the_page_shows_what_changes_and_asks_once(self):
        """A standby master's Use as master…: its place changes nothing; its button puts it in use, once."""
        first = next(n for n, h in self.fleet_file()["hosts"].items() if h.get("role") == "master")
        name = self.c.add_standby("45.0.0.8")
        self.c.fleet_info(fresh=True)
        browser = urllib.request.build_opener(urllib.request.HTTPCookieProcessor())

        def ask(path, form=None):
            with browser.open(self.url + path, None if form is None else urllib.parse.urlencode(form).encode(), timeout=60) as r:
                return r.geturl(), r.read().decode()
        with mock.patch.dict(os.environ, {"KIWI_UI": "shared"}), mock.patch.object(self.c, "look", lambda *a, **k: None):
            self.assertIn("/login", ask("/hosts/%s/master" % name)[1])          # (not without a login)
            ask("/login", {"password": self.PW})
            self.assertIn("/hosts/%s/master" % name, ask("/hosts/%s" % name)[1])
            self.assertNotIn("/hosts/%s/master" % first, ask("/hosts/%s" % first)[1])
            before = self.fleet_file()
            body = ask("/hosts/%s/master" % name)[1]
            for said in ("What changes", "45.0.0.8", "No standby master", "Apply %s" % name, "Use as standby is the way back"):
                self.assertIn(said, body)
            self.assertIn("is no standby master", ask("/hosts/%s/master" % next(n for n, h in before["hosts"].items() if h["role"] == "node"))[1])
            self.assertEqual(self.fleet_file(), before)
            tok = re.search(r'name="csrf" value="([^"]+)"', body).group(1)
            ask("/hosts/%s/master" % name, {"csrf": "wrong"})
            self.assertEqual(self.fleet_file(), before)
            # its first master is away: this one carries the network with its keys, and stays its standby master
            with mock.patch.object(self.c, "status", lambda: {"hosts": [{"host": first, "state": "down", "ok": False}]}):
                self.assertNotIn("Use as master…", ask("/hosts/%s/master" % name)[1])
                self.assertIn("%s is away" % first, ask("/hosts/%s/master" % name, {"csrf": tok})[1])
            self.assertEqual(self.fleet_file(), before)
            _where, body = ask("/hosts/%s/master" % name, {"csrf": tok})
            self.assertIn("%s is a master beside %s now" % (name, first), body)
            data = self.fleet_file()
            self.assertEqual((data["hosts"][name]["role"], "standby" in data["hosts"][first]), ("master", False))
            self.assertIn("in use already", ask("/hosts/%s/master" % name, {"csrf": tok})[1])      # pressed twice
            self.assertEqual(self.fleet_file(), data)
            # its way back, the same way: its place says what changes and changes nothing, its button does it once
            where = "/hosts/%s/master/standby" % name
            self.assertIn(where, ask("/hosts/%s" % name)[1])
            self.assertNotIn("/hosts/%s/master/standby" % first, ask("/hosts/%s" % first)[1])
            body = ask(where)[1]
            for said in ("What changes", "%s goes on alone" % first, "%s stays in use" % name, "45.0.0.8", "Apply %s" % first):
                self.assertIn(said, body)
            ask(where, {"csrf": "wrong"})
            self.assertEqual(self.fleet_file(), data)
            self.assertIn("%s becomes the standby master of %s: apply %s next" % (name, first, first), ask(where, {"csrf": tok})[1])
            self.assertIn("Becomes a standby", ask("/hosts/%s" % name)[1])
            self.assertIn("It stays beside %s" % first, ask("/hosts/%s/master" % name)[1])     # taken back
            self.assertIn("%s stays a master beside %s" % (name, first), ask("/hosts/%s/master" % name, {"csrf": tok})[1])
            self.assertEqual(self.fleet_file(), data)
            ask(where, {"csrf": tok})
            self.assertIn("%s is the standby master of %s again" % (name, first), ask(where, {"csrf": tok})[1])
            self.assertNotIn(name, self.fleet_file()["hosts"])
            self.assertIn("its keys of before are gone", ask(where, {"csrf": tok})[1])      # (it had its own from the change on)
            self.assertIn("is a standby master already", ask(where, {"csrf": tok})[1])



class NoPlaceYet(unittest.TestCase):
    def test_an_app_says_which_step_is_missing(self):
        """Apply all right after a second master came into use: "kumquat is not installed yet", of a machine that runs."""
        from kiwiserver import roles as rolesmod
        host = types.SimpleNamespace(name="kumquat")
        for missing, says in (("mesh.config_b", "Give addresses"), ("mesh.config_a", "is not installed yet"), ("vpn-client.wireguard_config", "is not installed yet")):
            with self.subTest(missing=missing), mock.patch.object(rolesmod.riseup, "settle"), \
                    mock.patch.object(rolesmod._resolver, "resolve_settings", side_effect=KiwiError("node.%s: file not found" % missing)), \
                    self.assertRaises(util.NamedError) as e:
                rolesmod.resolve_settings(None, host)
            self.assertIn(says, e.exception.page)
            self.assertIn("file not found", e.exception.cli)


class FirstOwnFile(Base):
    network, run_cli = TestMasters.network, TestMasters.run_cli

    def test_its_first_pieces_have_its_own_vpn_file(self):
        """kiwi2, 24 Dec 2026: the second master's agent installed pieces made right after the change, with the VPN file it had
        as a standby master. Its VPN server came up with the first master's address, and the link between the two stayed down."""
        f = self.network()
        cli._master_of(f, self.roles, self.ms, "crumble")
        wgplain.Peers(f, f.hosts["crumble"]).create("phone")
        wgplain.write_confs(f, f.hosts["crumble"])
        theirs = util.read_text(wgplain.conf_path(f, "crumble-b"))
        self.assertIn("Address = 10.10.0.1/24", theirs)
        masters.in_use(f, "crumble-b")
        self.assertNotEqual(util.read_text(wgplain.conf_path(f, "crumble-b")), theirs)
        for left in (False, True):              # the change itself writes it; and the pieces, where the old one is there still
            if left:
                util.write_text(wgplain.conf_path(f, "crumble-b"), theirs)
                os.remove(wgplain.state_path(f, "crumble-b"))
            rc, out, err = self.run_cli("pieces", f.path, "crumble-b", "--out", os.path.join(self.tmp, "pieces%d" % left))
            self.assertEqual(rc, 0, out + err)
            key = json.loads(util.read_text(wgplain.state_path(f, "crumble-b")))["server"]["privateKey"]
            g = config.Fleet.load(f.path)
            with open(os.path.join(self.tmp, "pieces%d" % left, "crumble-b", "secret"), "rb") as fh:
                data = pieces.unseal(machineagent.key(g, g.hosts["crumble-b"]), fh.read())
            with tarfile.open(fileobj=io.BytesIO(data)) as t:
                conf = next(t.extractfile(m).read().decode() for m in t.getmembers() if m.name.endswith("vpn-server/wg0.conf"))
            with self.subTest(left=left):
                self.assertIn("Address = 10.10.0.2/24", conf)
                self.assertIn(key, conf)
                self.assertEqual(util.read_text(wgplain.conf_path(f, "crumble-b")), conf)


if __name__ == "__main__":
    unittest.main()
