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
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

import yaml  # noqa: E402

from test_kiwiserver import KEY, Base, StoreBase, _have_web, have, serve_app, write  # noqa: E402
from kiwiserver import backup, careful, cli, config, facts, masters, rotate, setup as setupmod, ui, unlock, util  # noqa: E402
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
      vpn-server: {wg_host: vpn.example.org, wg_password: w, public_ip: 198.51.100.7}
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
        self.assertNotEqual(backup._wireguard_copy(b), backup._wireguard_copy(a))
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
        text = (FLEET % "").replace("      vpn-server: {wg_host: vpn.example.org, wg_password: w, public_ip: 198.51.100.7}\n",
                                    "      vpn-server:\n        wg_host: vpn.example.org\n        wg_password: w\n"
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

    # ---- its first apply: the first master's VPN server state off it --------------------------------------------------
    def test_its_first_apply_takes_the_first_masters_wireguard_state_off_it(self):
        f = self.network()
        masters.in_use(f, "crumble-b")
        g = config.Fleet.load(f.path)
        a, b = g.hosts["crumble"], g.hosts["crumble-b"]
        for h in (a, b):
            self.resolved(g, h.name)
            h.module_settings["vpn-server"]["wg_easy"] = True       # (plain WireGuard keeps no state there)
        state = {"server": {"privateKey": "PRIV", "publicKey": wg_key(1), "address": "10.10.0.1"}, "clients": {}}
        write(g.resolve_path("secrets/wg-easy/crumble.json"), json.dumps(state))
        self.assertEqual(backup.other_masters_keys(b), [wg_key(1)])
        self.assertEqual(backup.other_masters_keys(a), [])              # (no copy of crumble-b's yet)
        sent = []

        def runner(out):
            def run(argv, input=None, capture_output=True):
                sent.append((argv[-1], input))
                return subprocess.CompletedProcess(argv, 0, out, b"")
            return run
        self.assertFalse(backup.put_back_wireguard(b, "core@b", runner=runner(b"foreign\n")))
        script = sent[-1][0]
        self.assertIn("grep -qF -- %s" % wg_key(1), script)
        self.assertIn("rm -f /home/user/docker/km-vpn-server/wg0.json", script)
        self.assertNotIn("PRIV", script)
        # its own copy, once there: the foreign state goes first, then its own comes back
        own = dict(state, server=dict(state["server"], privateKey="MINE", publicKey=wg_key(2)))
        write(g.resolve_path("secrets/wg-easy/crumble-b.json"), json.dumps(own))
        self.assertTrue(backup.put_back_wireguard(b, "core@b", runner=runner(b"foreign\nrestored\n")))
        self.assertLess(sent[-1][0].index("rm -f"), sent[-1][0].index("echo present"))
        self.assertEqual(json.loads(sent[-1][1])["server"]["privateKey"], "MINE")
        self.assertEqual(backup.other_masters_keys(a), [wg_key(2)])
        # never another master's keys kept as its own
        os.remove(g.resolve_path("secrets/wg-easy/crumble-b.json"))
        self.assertFalse(backup.keep_wireguard(b, "core@b", runner=runner(json.dumps(state).encode())))
        self.assertFalse(os.path.exists(g.resolve_path("secrets/wg-easy/crumble-b.json")))
        self.assertTrue(backup.keep_wireguard(b, "core@b", runner=runner(json.dumps(own).encode())))

    def test_every_machine_device_and_desktop_gets_a_place_on_the_second_master(self):
        """--places (backlog 60): what was a step after --in-use, done by the control node: each one without a place on
        the second master gets one there, with the key it has on the first."""
        from kiwiserver import wgplain
        text = (FLEET % "").replace("    tor: {socks_policy_accept: 10.10.0.0/16}",
                                    "      wg_easy: false\n    tor: {socks_policy_accept: 10.10.0.0/16}", 1)
        f = self.network(text=text)
        self.assertEqual(masters.in_use(f, "crumble-b")["name"], "crumble-b")
        f = config.Fleet.load(f.path)
        for h in f.masters():
            cli._master_of(f, self.roles, self.ms, h.name)
        first = f.hosts["crumble"]
        self.assertTrue(wgplain.plain(first))
        peers = wgplain.Peers(f, first)
        peers.create("papaya.kiwi")                                    # (a machine is on it by its hostname)
        phone = peers.create("anna-phone")
        os.makedirs(os.path.join(self.tmp, "secrets", "devices"), exist_ok=True)
        write(os.path.join(self.tmp, "secrets", "devices", "anna-phone.conf"), "[Interface]\nAddress = %s/32\n" % phone["address"])
        with mock.patch.object(wgplain, "push_all", lambda *a, **k: None), \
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

    def test_one_master_and_its_standby_are_as_before(self):
        f = self.network()
        b = f.hosts["crumble-b"]
        write(f.resolve_path("secrets/wg-easy/crumble.json"), json.dumps({"server": {"privateKey": "P", "publicKey": wg_key(1)},
                                                                            "clients": {}}))
        self.assertEqual((backup.other_masters_keys(b), backup.other_masters_keys(f.hosts["crumble"])), ([], []))


# the control node runs `masters` and what the page's first run and a standby master need for real; any other command says
# what it was asked and does nothing (no machine is reached from a test)
KIWI = ("import sys\nif sys.argv[1:2] in (['list'], ['masters'], ['roles'], ['targets']):\n"
        "    sys.path.insert(0, %r)\n    from kiwiserver import cli\n    sys.exit(cli.main(sys.argv[1:]))\n"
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
            for said in ("What changes", "45.0.0.8", "No standby master", "Apply %s" % name, "There is no button for the way back"):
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


if __name__ == "__main__":
    unittest.main()
