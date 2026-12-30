"""Direct connections at one site (docs/design/one-address.md; near.py): the control node names each machine the machines
that report from the same site, each with its WireGuard public key, the pair's pre-shared key, its one VPN address and
where it listens in the LAN now; the machine's agent takes them, sealed as its secrets are, and keeps them where the
mesh app reads them. kiwi-modules' tests/netns/one-address.sh proves what the mesh app does with them."""
import base64
import hashlib
import hmac
import os
import subprocess
import sys
import time
import unittest
import urllib.error
import urllib.request
from unittest import mock

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
sys.path.insert(0, HERE)
import desktop_keys  # noqa: E402
from test_orders import REPLY  # noqa: E402
from test_kiwiserver import Base, WebBase, _have_web, have, write  # noqa: E402

from kiwiserver import cli, clientagent, config, control as controlmod, facts, machineagent as agent, near, offboard, pieces, roles, util, wgconf  # noqa: E402


def read(path):
    with open(path) as f:
        return f.read()


def key_of(name):
    """A WireGuard private key for a made-up machine: never one of a real one."""
    return base64.b64encode((name.encode() * 32)[:32]).decode()


def report(place="", here="", port=51830, lan="", ways=()):
    lines = ["now=1", "luks=1"] + (["place=" + place] if place else []) + (["here=" + here] if here else [])
    if port:
        lines.append("kiwi-engine site %d %s" % (port, lan))
    return "".join(x + "\n" for x in lines + ["kiwi-engine near %s %s" % w for w in ways])


HOME, OFFICE = "a" * 16, "b" * 16


class AtSite(Base):
    """A made-up network with two sites, and its control node."""
    def setUp(self):
        super().setUp()
        write(os.path.join(self.tmp, "secrets", "seed"), "S" * 32)
        self.reports = os.path.join(self.tmp, "ram", "reports")
        self.at = {"lime": "10.8.0.5", "nashi": "10.8.0.6", "kumquat": "10.8.0.7", "papaya": "10.8.0.30", "guest": "10.8.1.9"}

    def network(self, groups=None, lan_groups=None, vpn=None):
        """A master; lime, nashi and kumquat at home on DHCP, papaya at the office, guest in a VPN group. Each machine's
        WireGuard config as the master issued it. `vpn`: more of the master's vpn-server settings."""
        vs = dict({"wg_host": "vpn.example.org"}, **({"groups": groups} if groups else {}), **(vpn or {}))
        hosts = {"gate": {"role": "master", "network": {"dhcp": True},
                          "master": self.master(**({"vpn-server": vs} if groups or vpn else {}))}}
        for name, ip in self.at.items():
            hosts[name] = {"role": "node", "network": {"dhcp": True},
                           "node": {"modules": ["mesh", "reverse-proxy"], "mesh": {"config_a": "secrets/%s.kiwi.conf" % name}}}
            write(os.path.join(self.tmp, "secrets", name + ".kiwi.conf"),
                  "[Interface]\nPrivateKey = %s\nAddress = %s/24\n\n[Peer]\nPublicKey = %s\nEndpoint = vpn.example.org:51820\n"
                  % (key_of(name), ip, wgconf.public_key(key_of("gate"))))
        d = self.base_defaults(master={"mesh_subnet": "10.8.0.0/16"}, **({"lan": {"groups": lan_groups}} if lan_groups else {}))
        return config.Fleet.load(self.fleet({"defaults": d, "hosts": hosts}).path)

    def told(self, **reports):
        return {n: near.said(r) for n, r in reports.items()}

    def names(self, lines):
        return [x.split()[0] for x in lines]

    # ---- the control node ---------------------------------------------------------------------------------------------
    def control(self, f, clock=time.time):
        c = controlmod.Control(f.path, kiwi_cmd=["false"], clock=clock, run_dir=os.path.join(self.tmp, "ram"))
        locked = mock.patch.object(controlmod.Control, "locked", lambda _self: False)
        locked.start()
        self.addCleanup(locked.stop)
        self.reports = c.reports_dir
        return c

    def reported(self, **reports):
        for name, text in reports.items():
            write(os.path.join(self.reports, name + ".txt"), text)


class TestNeighbours(AtSite):
    def test_a_report_says_where_a_machine_listens_and_how_it_reaches_its_neighbours(self):
        got = near.said(report(HOME, "c" * 16, 51830, "192.168.1.20", [("nashi", "direct"), ("kumquat", "master")]))
        self.assertEqual(got, {"port": 51830, "lan": "192.168.1.20", "place": HOME, "here": "c" * 16,
                               "ways": {"nashi": "direct", "kumquat": "master"}, "address": ""})
        # no port: its mesh app listens for nobody (an older one, direct connections off, no mesh app)
        self.assertIsNone(near.said(report(HOME, port=0))["port"])
        # an address that is none of a LAN, a port of the system, a way nobody knows: left out
        for line in ("kiwi-engine site 51830 203.0.113.9", "kiwi-engine site 51830 127.0.0.1", "kiwi-engine site 22 192.168.1.20",
                     "kiwi-engine site 51830 192.168.1.20;x", "kiwi-engine site x 192.168.1.20", "kiwi-engine site 51830 169.254.1.1"):
            self.assertIsNone(near.said(line + "\n")["port"], line)
        self.assertEqual(near.said("kiwi-engine near nashi sideways\nkiwi-engine near ../x direct\n")["ways"], {})
        self.assertEqual(near.said(b"place=" + HOME.encode() + b"\n")["place"], HOME)
        self.assertEqual(near.said("place=not-a-sum\n")["place"], "")
        # the same lines in what the page reads of a report, and as notes under the machine
        f = facts.parse(report(HOME, lan="192.168.1.20", ways=[("nashi", "direct"), ("kumquat", "master")]))
        self.assertEqual(f["near"], {"nashi": "direct", "kumquat": "master"})
        self.assertEqual(pieces.said(report(HOME, lan="192.168.1.20", ways=[("nashi", "direct")]))["near"], {"nashi": "direct"})
        self.assertNotIn("near", facts.parse("now=1\n"))

    def test_machines_that_report_from_one_site_are_neighbours(self):
        f = self.network()
        told = self.told(lime=report(HOME, lan="192.168.1.20"), nashi=report(HOME, lan="192.168.1.21"),
                         kumquat=report(HOME, lan="192.168.1.77", port=51999), papaya=report(OFFICE, lan="192.168.2.30"),
                         gate=report("f" * 16, lan="192.168.1.2"))
        lines = near.neighbours(f, told, "lime")
        self.assertEqual(self.names(lines), ["kumquat", "nashi"])                # not papaya (another site), never a master
        name, public, shared, vpn, lan = lines[1].split()
        self.assertEqual((public, vpn, lan), (wgconf.public_key(key_of("nashi")), "10.8.0.6", "192.168.1.21:51830"))
        self.assertTrue(lines[0].endswith(" 10.8.0.7 192.168.1.77:51999"))       # the address and port it reports now
        # the pair's pre-shared key: the same on both sides, another one for every pair, as WireGuard writes a key
        back = dict((x.split()[0], x.split()[2]) for x in near.neighbours(f, told, "nashi"))
        self.assertEqual(back["lime"], shared)
        self.assertNotEqual(back["kumquat"], shared)
        self.assertTrue(wgconf.is_public_key(shared))                            # (44 characters, base64 of 32 bytes)
        self.assertEqual(near.neighbours(f, told, "papaya"), [])                 # alone at its site
        self.assertEqual(near.neighbours(f, told, "gate"), [])
        self.assertEqual(near.neighbours(f, told, "nobody"), [])
        # a machine whose router is another machine of the network stands where that one stands (a gateway node)
        behind = dict(told, papaya=near.said(report("e" * 16, lan="192.168.9.30")),
                      lime=near.said(report(HOME, "e" * 16, lan="192.168.1.20")))
        self.assertEqual(self.names(near.neighbours(f, behind, "papaya")), ["kumquat", "lime", "nashi"])
        # who names no port, who reports no place, who is not on the VPN yet: no neighbour, and has none
        for change in (report(HOME, port=0), report("", lan="192.168.1.21")):
            less = dict(told, nashi=near.said(change))
            self.assertEqual(self.names(near.neighbours(f, less, "lime")), ["kumquat"])
            self.assertEqual(near.neighbours(f, less, "nashi"), [])
        os.remove(os.path.join(self.tmp, "secrets", "nashi.kiwi.conf"))
        self.assertEqual(self.names(near.neighbours(f, told, "lime")), ["kumquat"])
        self.assertEqual(near.neighbours(f, told, "nashi"), [])
        # the piece and its checksum; none: "-"
        text = near.text(lines)
        self.assertEqual(text.count("\n"), 2)
        self.assertEqual(near.total(text), pieces.checksum(text.encode()))
        self.assertEqual(near.total(""), "-")

    def test_a_machine_whose_key_was_made_on_it_stays_a_neighbour(self):
        """After `rotate machine-key` its config names the public half only (wgconf.with_own_key): the others get that one."""
        f = self.network()
        told = self.told(lime=report(HOME, lan="192.168.1.20"), nashi=report(HOME, lan="192.168.1.21"))
        before, own = near.neighbours(f, told, "nashi"), near.neighbours(f, told, "lime")
        path, new = f.resolve_path("secrets/lime.kiwi.conf"), wgconf.public_key(key_of("lime-2"))
        with open(path) as fh:
            text = wgconf.with_own_key(fh.read(), new, key_of("shared"))
        self.assertEqual(wgconf.private_key(text) or "", "")
        write(path, text)
        self.assertEqual(near.neighbours(f, told, "nashi"), [before[0].replace(wgconf.public_key(key_of("lime")), new)])
        self.assertEqual(near.neighbours(f, told, "lime"), own)

    def test_no_direct_connection_where_the_access_rules_forbid_the_pair(self):
        """A machine whose group is given less than the whole of the other one: the masters' rules keep that group to
        what it was given, and on a direct connection they would not see it."""
        told = self.told(lime=report(HOME, lan="192.168.1.20"), nashi=report(HOME, lan="192.168.1.21"),
                         guest=report(HOME, lan="192.168.1.50"), kumquat=report(HOME, lan="192.168.20.7"))

        def pairs(f, groups=None, lan_groups=None):
            return {n: self.names(near.neighbours(f, told, n, groups, lan_groups)) for n in ("lime", "nashi", "guest", "kumquat")}
        f = self.network()
        everyone = pairs(f)
        self.assertEqual(everyone["guest"], ["kumquat", "lime", "nashi"])
        for reach, want in ((["all"], ["kumquat", "lime", "nashi"]), (["nodes"], ["kumquat", "lime", "nashi"]),
                            (["lime"], ["lime"]), (["lime.kiwi", "nashi"], ["lime", "nashi"]),
                            (["cloud.lime", "nashi:22", "apps"], []), ([], [])):
            got = pairs(f, {"guests": {"subnet": "10.8.1.0/24", "reach": reach}})
            self.assertEqual(got["guest"], want, reach)
            self.assertEqual("guest" in got["lime"], "lime" in want, reach)      # the same from the other side
            self.assertEqual(got["nashi"], [n for n in everyone["nashi"] if n != "guest" or "nashi" in want], reach)
        # a port the master would have refused is never reached around it: a group given one port of a machine has no direct
        # connection to it, so everything it sends still passes the master's firewall
        self.assertEqual(pairs(f, {"guests": {"subnet": "10.8.1.0/24", "reach": ["lime:22"]}})["guest"], [])
        self.assertNotIn("guest", pairs(f, {"guests": {"subnet": "10.8.1.0/24", "reach": ["lime:22"]}})["lime"])
        # a group that may not reach other peers: the master drops its pings, so nothing of it goes around the master
        self.assertEqual(pairs(f, {"guests": {"subnet": "10.8.1.0/24", "reach": ["all"], "peers": False}})["guest"], [])
        # a group of the local network: by the LAN address a machine reports
        got = pairs(f, None, {"iot": {"subnet": "192.168.20.0/24", "reach": ["cloud.lime"]}})
        self.assertEqual(got["kumquat"], [])
        self.assertEqual(got["lime"], ["guest", "nashi"])
        self.assertEqual(pairs(f, None, {"iot": {"subnet": "192.168.20.0/24", "reach": ["nashi"]}})["kumquat"], ["nashi"])

    def test_a_machine_in_one_of_the_modules_own_groups_is_nobodys_neighbour(self):
        """guest has an address of the module's own group guests, which the network's file does not name."""
        c = self.control(self.network())
        self.reported(lime=report(HOME, lan="192.168.1.20"), nashi=report(HOME, lan="192.168.1.21"), guest=report(HOME, lan="192.168.1.50"))
        self.assertEqual([x.split()[0] for x in c.near_text("lime").splitlines()], ["nashi"])
        self.assertEqual(c.near_text("guest"), "")

    @unittest.skipUnless(have("openssl"), "openssl not installed")
    def test_the_control_node_names_them_signed_and_sealed(self):
        f = self.network(groups={"guests": {"subnet": "10.8.1.0/24", "reach": ["cloud.lime"]}})
        c = self.control(f)
        self.reported(lime=report(HOME, lan="192.168.1.20"), nashi=report(HOME, lan="192.168.1.21"),
                      guest=report(HOME, lan="192.168.1.50"), papaya=report(OFFICE, lan="192.168.2.30"),
                      kumquat=report(HOME, port=0))
        key = agent.key(f, f.hosts["lime"])
        kind, total, at, sign = c.near_line("lime").split(" ")
        text = c.near_text("lime")
        self.assertEqual([x.split()[0] for x in text.splitlines()], ["nashi"])   # (guest: its group reaches a service only)
        self.assertEqual((kind, total), ("near", pieces.checksum(text.encode())))
        self.assertEqual(sign, near.signature(key, "lime", total, int(at)))
        self.assertNotEqual(sign, near.signature(agent.key(f, f.hosts["nashi"]), "lime", total, int(at)))
        self.assertNotEqual(sign, pieces.names_signature(key, "lime", total, int(at)))           # no other line passes for it
        # alone at its site, or with nobody it may reach directly: told so ("-"), and it drops what it had
        self.assertEqual(c.near_line("papaya").split(" ")[1], "-")
        self.assertEqual(c.near_line("guest").split(" ")[1], "-")
        # a machine whose mesh app listens for nobody: none either (a master at its site would be named to it); one that does
        # not report, no such machine: nothing is said
        self.assertEqual(c.near_line("kumquat").split(" ")[1], "-")
        for name in ("gate", "nobody"):
            self.assertIsNone(c.near_line(name), name)
        # fetched as a piece: a signed request; sealed with the machine's key, signed, and the checksum the line named
        when = str(int(time.time()))
        got, why = c.piece("lime", when, pieces.request_signature(key, "lime", when, "near"), "near")
        self.assertIsNone(why)
        blob, blob_sign = got
        self.assertEqual(blob_sign, pieces.signature(key, blob))
        self.assertNotIn(b"nashi", blob)
        self.assertEqual(pieces.unseal(key, blob).decode(), text)
        # another machine's report in between does not change it under the checksum the line named
        self.reported(kumquat=report(HOME, lan="192.168.1.77"))
        self.assertEqual(pieces.unseal(key, c.piece("lime", when, pieces.request_signature(key, "lime", when, "near"), "near")[0][0]).decode(), text)
        self.assertEqual(sorted(x.split()[0] for x in c.near_text("lime").splitlines()), ["kumquat", "nashi"])   # the next line has it
        # nobody else's request, and nothing for a machine with none
        other = agent.key(f, f.hosts["nashi"])
        self.assertEqual(c.piece("lime", when, pieces.request_signature(other, "lime", when, "near"), "near"), (None, "the signature is not this machine's"))
        pk = agent.key(f, f.hosts["papaya"])
        self.assertEqual(c.piece("papaya", when, pieces.request_signature(pk, "papaya", when, "near"), "near")[1], "no neighbours for this machine now")
        # where its secrets do not go, its neighbours do not go either: a disk in the clear that nobody accepted
        self.reported(lime=report(HOME, lan="192.168.1.20").replace("luks=1", "luks=none"))
        c.near_line("lime")
        got, why = c.piece("lime", when, pieces.request_signature(key, "lime", when, "near"), "near")
        self.assertIsNone(got)
        self.assertIn("not encrypted", why)
        # a machine that has not reported for a while is nobody's neighbour
        late = time.time() + agent.FRESH + 60
        c2 = self.control(f, clock=lambda: late)
        self.assertIsNone(c2.near_line("lime"))


class TestAMasterAtTheSite(AtSite):
    """Backlog 476: a master at home behind the router is dialled at its public endpoint from everywhere else, and at its LAN
    address by the machines of its own site. The site is the one its report gives (the router's sum), its LAN address its own
    report's `lan`; nothing to set."""
    def setUp(self):
        super().setUp()
        self.f = self.network()

    def lines(self, name, f=None, **reports):
        f = f or self.f
        return near.masters_here(f, self.told(**reports), name, cli.masters_seen(f))

    def test_a_machine_of_the_masters_site_is_told_its_lan_endpoint(self):
        gate, lime = report(HOME, port=0) + "lan=192.168.1.2\n", report(HOME, lan="192.168.1.20")
        address = cli.masters_seen(self.f)[0]["address"]
        self.assertEqual(self.lines("lime", gate=gate, lime=lime), ["@master %s 192.168.1.2:51820" % address])
        # elsewhere, by another router: nothing, whatever its LAN's addresses are
        self.assertEqual(self.lines("papaya", gate=gate, papaya=report(OFFICE, lan="192.168.1.30")), [])
        # the master itself, and a master that says no LAN address or a public one, or whose report is not fresh: nothing
        self.assertEqual(self.lines("gate", gate=gate, lime=lime), [])
        self.assertEqual(self.lines("lime", gate=report(HOME, port=0), lime=lime), [])
        self.assertEqual(self.lines("lime", gate=report(HOME, port=0) + "lan=203.0.113.5\n", lime=lime), [])
        self.assertEqual(self.lines("lime", lime=lime), [])

    def test_its_port_and_none_where_the_lan_address_is_its_endpoint_already(self):
        gate, lime = report(HOME, port=0) + "lan=192.168.1.2\n", report(HOME, lan="192.168.1.20")
        for vs, want in (({"wg_port": 41820}, "192.168.1.2:41820"), ({"wg_host": "192.168.1.2"}, None),
                         ({"public_ip": "198.51.100.7"}, None), ({"public_ip": "192.168.1.2"}, "192.168.1.2:51820")):
            f = self.network(vpn=vs)
            got = self.lines("lime", f, gate=gate, lime=lime)
            self.assertEqual([x.split()[-1] for x in got], [want] if want else [], vs)

    @unittest.skipUnless(have("openssl"), "openssl not installed")
    def test_a_machine_without_direct_connections_is_told_it_alone(self):
        """A mesh app that listens for nobody has no neighbours, but dials a master at its site in the LAN all the same."""
        c = self.control(self.f)
        self.reported(gate=report(HOME, port=0) + "lan=192.168.1.2\n", lime=report(HOME, port=0), nashi=report(HOME, lan="192.168.1.21"),
                      papaya=report(OFFICE, port=0))
        self.assertEqual(c.near_line("lime").split(" ")[0], "near")
        self.assertEqual([x.split()[0] for x in c.near_text("lime").splitlines()], ["@master"])
        # elsewhere: none, said as none, so that a machine that was told one drops it (it moved, or the master did)
        self.assertEqual(c.near_line("papaya").split(" ")[1], "-")
        self.reported(lime=report(OFFICE, port=0))
        self.assertEqual(c.near_line("lime").split(" ")[1], "-")
        self.reported(lime=report(HOME, port=0), gate=report(HOME, port=0))
        self.assertEqual(c.near_line("lime").split(" ")[1], "-")       # (the master says no LAN address any more)

    def test_the_piece_names_it_before_the_neighbours(self):
        c = self.control(self.f)
        self.reported(gate=report(HOME, port=0) + "lan=192.168.1.2\n", lime=report(HOME, lan="192.168.1.20"),
                      nashi=report(HOME, lan="192.168.1.21"))
        lines = c.near_text("lime").splitlines()
        self.assertTrue(lines[0].startswith("@master ") and lines[0].endswith(" 192.168.1.2:51820"), lines)
        self.assertEqual([x.split()[0] for x in lines[1:]], ["nashi"])


class AtHome(AtSite):
    def with_desk(self, groups=None, lan_groups=None, block=None, at="10.8.6.2", gateways=("kumquat", "papaya"), **desks):
        f = self.network(groups=groups, lan_groups=lan_groups)
        data = yaml.safe_load(read(f.path))
        data["clients"] = dict({"desk": block or {}}, **desks)
        for name in gateways:
            data["hosts"][name]["node"]["modules"] = ["mesh", "gateway"]
        data["hosts"]["kumquat"]["network"] = {"dhcp": False, "address": "192.168.1.77/24", "gateway": "192.168.1.1"}
        write(f.path, yaml.safe_dump(data, sort_keys=False))
        for name, ip in (("desk", at), ("other", "10.8.6.3")):
            write(os.path.join(self.tmp, "secrets", "devices", name + ".conf"),
                  "[Interface]\nPrivateKey = %s\nAddress = %s/32\n\n[Peer]\nPublicKey = %s\nEndpoint = vpn.example.org:51820\n"
                  "AllowedIPs = 10.8.0.0/16\n" % (key_of("pc-" + name), ip, wgconf.public_key(key_of("gate"))))
        c = self.control(config.Fleet.load(f.path))
        self.reported(lime=report(HOME, lan="192.168.1.20"), nashi=report(HOME, lan="192.168.1.21"),
                      kumquat=report(HOME, lan="192.168.1.77"), papaya=report(OFFICE, lan="192.168.2.30"))
        self.says(c)
        return c

    def says(self, c, name="desk", home="kumquat", agent=near.HOME_AGENT, near_on=True, age=0):
        path = clientagent.report_path(c.reports_dir, name)
        write(path, "hostname x\n%s%sagent %s\n" % ("home %s\n" % home if home else "", "near on\n" if near_on else "", agent))
        os.utime(path, (time.time() - age,) * 2)

    def lines(self, c, node, start=""):
        return [x for x in c.near_text(node).splitlines() if x.startswith(start)]

    def told_to(self, c, node):
        """The desktops that are a node's own peers."""
        return [x.split()[0] for x in c.near_text(node).splitlines() if not x.startswith("-A ") and x.split()[4] == "-"]

    def nodes_of(self, c, name="desk"):
        """(the gateway nodes, its direct peers) it is told."""
        got = [x.split() for x in c._client_near(name).splitlines()]
        return [x[0] for x in got if len(x) == 6], [x[0] for x in got if len(x) == 5]


class TestAtHome(AtHome):
    """A PC at home (docs/design/pc-at-home.md; backlog 389): a gateway node carries it, by its group's rules and a ticket for each
    master; the nodes at that site that its group is given whole are its direct peers."""

    def test_both_ends_are_told_the_same_pair(self):
        c = self.with_desk()
        lines = {x.split()[0]: x.split() for x in c._client_near("desk").splitlines()}
        self.assertEqual(self.nodes_of(c), (["kumquat", "papaya"], ["lime", "nashi"]))      # (every gateway node, papaya at the office too)
        self.assertEqual(lines["kumquat"][1:2] + lines["kumquat"][3:], [wgconf.public_key(key_of("kumquat")), "10.8.0.7", "192.168.1.77:51830", "192.168.1.1"])
        self.assertEqual(lines["papaya"][5], "-")               # (on DHCP: the network's file knows no router)
        mine = self.lines(c, "lime", "desk ")
        self.assertEqual(mine, ["desk %s %s 10.8.6.2 -" % (wgconf.public_key(key_of("pc-desk")), lines["lime"][2])])
        self.assertEqual(self.lines(c, "kumquat", "desk "), ["desk %s %s 10.8.6.2 - full -" % (wgconf.public_key(key_of("pc-desk")), lines["kumquat"][2])])
        self.assertEqual(len({x[2] for x in lines.values()}), 4)                            # another key for every pair
        self.assertEqual(self.told_to(c, "papaya"), ["desk"])                               # (it may come there at any time)
        self.assertEqual(self.told_to(c, "gate"), [])

    def test_the_nodes_it_reaches_directly_are_those_where_it_is(self):
        c = self.with_desk()
        for change, direct in (({"home": ""}, []), ({"home": "papaya"}, []), ({"home": "lime"}, []), ({"home": "nobody"}, []), ({}, ["lime", "nashi"])):
            self.says(c, **change)
            self.assertEqual(self.nodes_of(c), (["kumquat", "papaya"], direct), change)
            self.assertEqual((self.told_to(c, "lime"), self.told_to(c, "kumquat")), (["desk"] if direct else [], ["desk"]), change)
        self.says(c, age=near.DESK_FRESH + 60)                  # (long gone: the gateway nodes know it still)
        self.assertEqual((self.told_to(c, "lime"), self.told_to(c, "kumquat"), self.told_to(c, "papaya")), ([], ["desk"], ["desk"]))
        for change in ({"near_on": False}, {"agent": near.HOME_AGENT - 1}):
            self.says(c, **change)
            self.assertEqual((self.nodes_of(c), self.told_to(c, "lime"), self.told_to(c, "kumquat")), (([], []), [], []), change)
            self.assertEqual((c._client_tickets("desk"), self.lines(c, "kumquat", "-A ")), ([], []))

    def test_auto_connect_off_is_off_at_both_ends(self):
        for block, there in (({"kind": "managed"}, False), ({"kind": "managed", "tunnel_choice": True}, True), ({}, True)):
            c = self.with_desk(block=dict(block, auto_connect=False))
            # (its report says that it uses it: its person's own choice, where they have one, else a report from before)
            self.assertEqual((self.nodes_of(c)[0], self.told_to(c, "kumquat"), bool(c._client_tickets("desk"))),
                             (["kumquat", "papaya"], ["desk"], True) if there else ([], [], False), block)
        c = self.with_desk(block={"kind": "managed", "tunnel": "off"})          # (no VPN at all)
        self.assertEqual((self.nodes_of(c), self.told_to(c, "kumquat")), (([], []), []))

    def test_its_internet_goes_through_the_node_with_a_full_tunnel_only(self):
        for block, want in (({}, "full"), ({"kind": "managed"}, "full"), ({"kind": "managed", "tunnel": "split"}, "split"),
                            ({"kind": "managed", "tunnel": "split", "tunnel_choice": True}, "full")):
            self.assertEqual(self.lines(self.with_desk(block=block), "kumquat", "desk ")[0].split()[5], want, block)

    def test_a_group_given_less_goes_through_the_gateway_node_alone(self):
        def ends(**kw):
            c = self.with_desk(**kw)
            direct = self.nodes_of(c)[1]
            self.assertEqual([n for n in ("lime", "nashi") if self.told_to(c, n)], direct, kw)
            # the others take the PC's address from the gateway node, and that one hands it on to exactly those
            at = {"lime": "10.8.0.5", "nashi": "10.8.0.6"}
            come = [n for n in at if self.lines(c, n, "kumquat ") and self.lines(c, n, "kumquat ")[0].split()[5:] == ["10.8.6.2"]]
            self.assertEqual(come, [n for n in at if n not in direct], kw)
            self.assertEqual(self.lines(c, "kumquat", "desk ")[0].split()[6], ",".join(at[n] for n in come) or "-", kw)
            return direct
        staff = lambda **g: {"staff": dict({"subnet": "10.8.6.0/24"}, **g)}         # noqa: E731
        self.assertEqual(ends(groups=staff()), ["lime", "nashi"])                   # (nothing said: everything)
        self.assertEqual(ends(groups=staff(reach=["nodes"])), ["lime", "nashi"])
        self.assertEqual(ends(groups=staff(reach=["lime"])), ["lime"])
        for less in ({"reach": ["lime:443"]}, {"reach": ["apps"]}, {"reach": []}, {"reach": ["all"], "peers": False}, {"reach": ["192.168.1.20"]}):
            self.assertEqual(ends(groups=staff(**less)), [], less)
        # in two groups, the narrower one counts; another group's limits are not this desktop's
        self.assertEqual(ends(groups=dict(staff(), one={"subnet": "10.8.6.2/32", "reach": []})), [])
        self.assertEqual(ends(groups=dict(staff(), one={"subnet": "10.8.7.0/24", "reach": []})), ["lime", "nashi"])
        # the older setting for devices that reach no other peer
        self.assertEqual(near.may_desk(near.vpn_groups([{"isolated_subnet": "10.8.6.0/24"}]), None, "10.8.6.2", None, "10.8.0.5", "192.168.1.20"), False)
        # and a second master's own group
        self.assertEqual(list(near.vpn_groups([{"groups": {"a": {"reach": []}}}, {"groups": {"a": {}}}])), ["0/a", "1/a"])

    def test_one_gateway_node_of_a_site_hands_pcs_to_the_nodes_there(self):
        """WireGuard takes an address from one peer: with two gateway nodes the first by name has it, the other one goes through a master."""
        c = self.with_desk(groups={"staff": {"subnet": "10.8.6.0/24", "reach": ["apps"]}}, gateways=("kumquat", "nashi", "papaya"))
        self.assertEqual(self.lines(c, "lime", "kumquat ")[0].split()[5:], ["10.8.6.2"])
        self.assertEqual(self.lines(c, "lime", "nashi ")[0].split()[5:], [])
        self.assertEqual(self.lines(c, "nashi", "kumquat ")[0].split()[5:], [])             # (a gateway node has every PC as its own peer)
        self.assertEqual([self.lines(c, n, "desk ")[0].split()[6] for n in ("kumquat", "nashi", "papaya")], ["10.8.0.5", "-", "-"])

    def test_the_gateway_node_has_the_masters_own_rules(self):
        c = self.with_desk(groups={"staff": {"subnet": "10.8.6.0/24", "reach": ["lime:443"], "peers": False, "internet": False}})
        got = self.lines(c, "kumquat", "-A ")
        self.assertEqual(got[:4], ["-A -d 10.8.0.7 -p udp --dport 53 -j RETURN", "-A -d 10.8.0.7 -p tcp --dport 53 -j RETURN",
                                   "-A -d 10.8.0.7 -p icmp --icmp-type echo-request -j RETURN", "-A -d 10.8.0.1 -j RETURN"])
        for want in ("-A -s 10.8.6.0/24 -d 10.8.0.5 -p tcp --dport 443 -j RETURN", "-A -s 10.8.6.0/24 -d 10.8.0.0/16 -j DROP",
                     "-A -s 10.8.6.0/24 ! -d 10.8.0.0/16 -j DROP"):
            self.assertIn(want, got)
        self.assertLess(got.index("-A -s 10.8.6.0/24 -d 10.8.0.5 -p tcp --dport 443 -j RETURN"), got.index("-A -s 10.8.6.0/24 -d 10.8.0.0/16 -j DROP"))
        self.assertEqual([x for x in got if "eth0" in x or "ACCEPT" in x or "KIWI" in x], [])
        self.assertEqual(self.lines(c, "lime", "-A "), [])
        # a rule nobody here understands: no gateway node carries a PC, and no master is given a ticket
        with self.assertRaisesRegex(controlmod.KiwiError, "cannot keep to"):
            near.carried_rules("-A KIWI_GROUPS_FWD -s 10.8.6.0/24 -j LOG\n", ["10.8.0.1"])
        with mock.patch.object(near, "carried_rules", side_effect=controlmod.KiwiError("x")), mock.patch.object(controlmod.util, "warn"):
            c2 = self.with_desk(groups={"staff": {"subnet": "10.8.6.0/24", "reach": ["lime:443"]}})
            self.assertEqual((self.told_to(c2, "kumquat"), self.lines(c2, "kumquat", "-A "), c2._client_tickets("desk")), ([], [], []))
            self.assertEqual(self.lines(c2, "lime", "kumquat ")[0].split()[5:], [])

    def test_a_gateway_node_that_is_silent_stays_named(self):
        """Off for a while, it was on no desktop's list any more, which then found it again a minute and more after it was back."""
        def named(c):
            lines = [x.split() for x in c._client_near("desk").splitlines()]
            return {x[0]: x[4] for x in lines if len(x) == 6}

        def in_tickets(c):
            return {a for x in c._client_tickets("desk") for a in x.split()[4].split(",")}
        c = self.with_desk()
        everyone = named(c)
        self.assertEqual(everyone, {"kumquat": "192.168.1.77:51830", "papaya": "192.168.2.30:51830"})
        self.assertEqual(in_tickets(c), {"10.8.0.7", "10.8.0.30"})
        for name in ("kumquat", "papaya"):                      # both off, and their last reports old
            os.utime(os.path.join(self.reports, name + ".txt"), (time.time() - 4000,) * 2)
        self.assertEqual((named(c), in_tickets(c)), (everyone, {"10.8.0.7", "10.8.0.30"}))
        # the control node started again meanwhile: by the address in the network's data; one on DHCP waits for its report
        c2 = self.control(config.Fleet.load(c.fleet_path))
        self.assertEqual((named(c2), in_tickets(c2)), ({"kumquat": "192.168.1.77:51830"}, {"10.8.0.7"}))
        # it hands nobody to the machines: what is silent is no neighbour
        self.assertNotIn("kumquat", [x.split()[0] for x in c2.near_text("lime").splitlines()])

    def test_a_ticket_for_each_master_and_site(self):
        c = self.with_desk()
        fleet = config.Fleet.load(c.fleet_path)
        got = [x.split() for x in c._client_tickets("desk")]
        self.assertEqual([x[:3] + x[4:5] for x in got], [["home", "10.8.0.1", "10.8.6.2", "10.8.0.7"], ["home", "10.8.0.1", "10.8.6.2", "10.8.0.30"]])
        until = int(got[0][3])
        self.assertTrue(3500 < until - time.time() <= 3600)
        key = near.home_key(fleet, "gate")
        self.assertRegex(key, "^[A-Za-z0-9]{64}$")
        said = "kiwi-home\n10.8.0.1\n10.8.6.2\n%d\n10.8.0.7" % until
        self.assertEqual(got[0][5], hmac.new(key.encode(), said.encode(), hashlib.sha256).hexdigest())
        # a second master: its own key, and asked in its range for phones
        two = near.tickets(fleet, near.fresh(c.reports_dir, time.time(), list(fleet.hosts)), "desk", 1766620800,
                           [{"name": "gate", "address": "10.8.0.1", "dns": "10.8.0.1"}, {"name": "lime", "address": "10.8.0.2", "dns": "10.9.0.2"}])
        self.assertEqual([x.split()[1] for x in two], ["10.8.0.1", "10.8.0.1", "10.9.0.2", "10.9.0.2"])
        self.assertEqual({x.split()[3] for x in two}, {"1766624400"})
        self.assertEqual(len({x.split()[5] for x in two}), 4)
        self.assertEqual(near.tickets(fleet, {}, "desk", 1766620800, [{"name": "gate", "address": "10.8.0.1", "dns": ""}]), [])      # (no gateway node reports)

    def test_the_masters_check_them_with_their_own_key(self):
        c = self.with_desk()
        fleet = config.Fleet.load(c.fleet_path)
        with mock.patch.object(controlmod.util, "warn"):
            r = cli.Renderer(fleet, roles.discover(), None, None, cli.modset(fleet))
            r.prepare(fleet.hosts["gate"])
        self.assertEqual(fleet.hosts["gate"].module_settings["vpn-server"]["home_key"], near.home_key(fleet, "gate"))
        c = self.with_desk(gateways=())                         # a network without a gateway node: no key, and no ticket
        fleet = config.Fleet.load(c.fleet_path)
        r = cli.Renderer(fleet, roles.discover(), None, None, cli.modset(fleet))
        r.prepare(fleet.hosts["gate"])
        self.assertFalse(fleet.hosts["gate"].module_settings["vpn-server"].get("home_key"))
        self.assertEqual((c._client_tickets("desk"), self.nodes_of(c)), ([], ([], [])))

    def test_a_masters_settings_that_cannot_be_read_mean_no_way_through_a_node(self):
        c = self.with_desk()
        fails = mock.patch.object(roles, "resolve_settings", side_effect=controlmod.KiwiError("vpn-server: no such setting"))
        with fails, mock.patch.object(controlmod.util, "warn") as warned:
            self.assertEqual((self.nodes_of(c), c.near_text("lime"), c._client_tickets("desk")), (([], []), "", []))     # (nor its neighbours there)
            self.assertEqual(c.near_line("lime").split(" ")[1], "-")
        self.assertIn("VPN groups cannot be read", warned.call_args_list[0][0][0])
        self.assertEqual((self.nodes_of(c)[1], self.told_to(c, "lime")), (["lime", "nashi"], ["desk"]))     # (not kept)

    def test_a_desktop_with_groups_of_its_own_goes_by_them(self):
        """vpn-server.member_of (backlog 685): direct connections by the groups it is named in, not by its address: in none, or in one
        that gives no machine whole, it has no node of its own, and none in a group that blocks something."""
        groups = {"all": {"subnet": "10.8.6.0/24", "reach": ["all"], "admin": True}, "few": {"subnet": "10.8.7.0/24", "reach": ["apps"]},
                  "careful": {"subnet": "10.8.8.0/24", "reach": [], "block": ["lime"]}}
        for mine, direct in ((None, ["lime", "nashi"]), ([], []), (["few"], []), (["few", "all"], ["lime", "nashi"]), (["all", "careful"], [])):
            c = self.with_desk(groups=groups)
            if mine is not None:
                data = yaml.safe_load(read(c.fleet_path))
                data["hosts"]["gate"]["master"]["vpn-server"]["member_of"] = {"desk": mine}
                write(c.fleet_path, yaml.safe_dump(data, sort_keys=False))
                c._gen += 1
            self.assertEqual(self.nodes_of(c)[1], direct, mine)
            self.assertEqual(self.told_to(c, "lime"), ["desk"] if "lime" in direct else [], mine)

    def test_a_change_between_the_report_and_the_fetch(self):
        c = self.with_desk()
        key = c._agent_keys()["lime"]
        when = str(int(time.time()))
        def fetch():
            got, why = c.piece("lime", when, pieces.request_signature(key, "lime", when, "near"), "near")
            self.assertIsNone(why)
            return pieces.unseal(key, got[0]).decode()
        with mock.patch.object(c, "_client_profile", return_value=(b"", "x")), mock.patch.object(c, "_client_asks", return_value=("k", None)), \
                mock.patch.object(c, "_signed_for", side_effect=lambda key, what, name, body: (body, "signed")):
            c.near_line("lime")
            c.client_answer("desk", "", b"")
            self.assertIn("desk ", fetch())
            self.assertTrue(c.client_near("desk", when, "", "")[0])
            with mock.patch.object(c, "_leaving", return_value={"desk"}):
                self.assertIsNone(c.client_near("desk", when, "", "")[0])
                self.assertNotIn("desk ", fetch())
            data = yaml.safe_load(read(c.fleet_path))
            data["clients"]["desk"].update(kind="managed", auto_connect=False)
            write(c.fleet_path, yaml.safe_dump(data))
            self.assertIsNone(c.client_near("desk", when, "", "")[0])
            self.assertNotIn("desk ", fetch())

    def test_a_changed_list_waits_for_the_next_report(self):
        c = self.with_desk()
        with mock.patch.object(c, "_client_profile", return_value=(b"", "x")), mock.patch.object(c, "_client_asks", return_value=("k", None)), \
                mock.patch.object(c, "_signed_for", side_effect=lambda key, what, name, body: (body, "signed")), \
                mock.patch.object(c, "_client_near", return_value="one\n") as nodes:
            self.assertIn("near " + near.total("one\n"), c.client_answer("desk", "", b""))
            c._gen += 1
            nodes.return_value = "two\n"
            self.assertIsNone(c.client_near("desk", "", "", "")[0])
            self.assertIn("near " + near.total("two\n"), c.client_answer("desk", "", b""))
            self.assertEqual(c.client_near("desk", "", "", "")[0], b"two\n")

    def test_a_removal_ends_it(self):
        c = self.with_desk()
        self.assertEqual((self.nodes_of(c)[1], self.told_to(c, "kumquat")), (["lime", "nashi"], ["desk"]))
        for state, there in (("waiting", False), ("failed", False), ("ok", False), ("skipped", True)):
            with mock.patch.object(offboard.Offboarding, "under_way", lambda _s, name=None: [{"name": "anna", "steps": [{"key": "device:desk", "state": state}]}]):
                self.assertEqual((bool(self.told_to(c, "lime")), bool(self.told_to(c, "kumquat")), bool(c._client_tickets("desk"))), (there,) * 3, state)
        data = yaml.safe_load(read(c.fleet_path))
        del data["clients"]["desk"]
        write(c.fleet_path, yaml.safe_dump(data, sort_keys=False))
        c2 = self.control(config.Fleet.load(c.fleet_path))
        self.assertEqual((self.nodes_of(c2), self.told_to(c2, "lime"), self.told_to(c2, "kumquat")), (([], []), [], []))

    def test_an_address_in_the_second_masters_range_goes_with_it(self):
        self.assertEqual(near._parallel("10.8.0.5", "10.8.0.0/16", "10.9.0.0/16"), "10.9.0.5")
        for mesh, phones in (("10.8.0.0/16", "10.8.0.0/16"), ("10.8.0.0/16", ""), ("10.8.0.0/16", "10.9.0.0/24"), ("10.7.0.0/16", "10.9.0.0/16")):
            self.assertEqual(near._parallel("10.8.0.5", mesh, phones), "", (mesh, phones))

    @unittest.skipUnless(have("openssl"), "openssl not installed")
    def test_the_desktop_is_told_with_its_report_and_fetches_it_signed(self):
        c = self.with_desk()
        pem = os.path.join(self.tmp, "desk.pem")
        write(pem, desktop_keys.pair()[0])
        ready = c._answers_ready(config.Fleet.load(c.fleet_path))
        with mock.patch.object(c, "_client_profile", lambda _n: (b"", "0" * 64)), \
                mock.patch.object(c, "_client_keys", lambda: {"desk": {"public": desktop_keys.pair()[1], "answers": ready}}):
            lines = c.client_answer("desk", "", b"")
            text = c._client_near("desk")
            self.assertIn("near " + pieces.checksum(text.encode()), lines)
            h = desktop_keys.headers(pem, "near", "desk", int(time.time()), c.answers.half())
            asked = (h["X-Kiwi-Time"], h["X-Kiwi-Answers"], h["X-Kiwi-Sign"])
            body, sign = c.client_near("desk", *asked)
            self.assertEqual(body.decode(), text)
            self.assertTrue(clientagent.signed(c.answers.half(), clientagent.answer_text("near", "desk", body), sign))
            # a request for something else, or signed by nobody: nothing. Elsewhere: told that there is none
            wrong = desktop_keys.headers(pem, "profile", "desk", int(time.time()), c.answers.half())
            self.assertIsNone(c.client_near("desk", wrong["X-Kiwi-Time"], wrong["X-Kiwi-Answers"], wrong["X-Kiwi-Sign"])[0])
            self.says(c, near_on=False)
            self.assertIn("near -", c.client_answer("desk", "", b""))
            self.assertEqual(c.client_near("desk", *asked), (None, "no node at its site"))

    def test_a_report_from_a_node_counts_at_once(self):
        """The agent reports as soon as a gateway node carries it. Ten seconds after another report that was dropped, and the PC heard
        of the nodes a minute later (lab, 23 Dec 2026)."""
        c = self.with_desk()
        self.says(c, home="")
        away = read(clientagent.report_path(c.reports_dir, "desk"))
        with mock.patch.object(c, "_client_asks", lambda *_a: ("key", None)), mock.patch.object(c, "_has_new"), mock.patch.object(c, "_desk_joined"):
            self.assertIsNone(c.client_report("desk", "", "", "", away.encode()))
            self.assertEqual(self.nodes_of(c)[1], [])
            self.assertIsNone(c.client_report("desk", "", "", "", (away + "home kumquat\n").encode()))
            self.assertEqual(self.nodes_of(c)[1], ["lime", "nashi"])
            self.assertIsNone(c.client_report("desk", "", "", "", away.encode()))
            self.assertEqual(self.nodes_of(c)[1], [])
            # the same place: the ten seconds hold
            self.assertIsNone(c.client_report("desk", "", "", "", (away + "uptime 7\n").encode()))
            self.assertNotIn("uptime 7", read(clientagent.report_path(c.reports_dir, "desk")))


PIXEL = wgconf.public_key(key_of("pixel"))


class Asker:
    """A phone's side of GET /api/device/near as the Kiwi app has it: written from the protocol's words, not with near.py's functions."""
    def __init__(self, shared, public=PIXEL):
        self.shared, self.public = base64.b64decode(shared), public
        self.key = hmac.new(self.shared, b"kiwi-near", hashlib.sha256).digest()

    def headers(self, when=None, nonce="0123456789abcdef" * 2, **other):
        when = str(int(time.time()) if when is None else when)
        said = "kiwi-near-ask\n%s\n%s\n%s" % (self.public, when, nonce)
        return dict({"X-Kiwi-Key": self.public, "X-Kiwi-Time": when, "X-Kiwi-Nonce": nonce,
                     "X-Kiwi-Sign": hmac.new(self.key, said.encode(), hashlib.sha256).hexdigest()}, **other)

    def signed(self, nonce, body):
        return hmac.new(self.key, ("kiwi-near-answer\n%s\n%s" % (nonce, hashlib.sha256(body).hexdigest())).encode(), hashlib.sha256).hexdigest()

    def pair(self, node_public):
        return base64.b64encode(hmac.new(self.shared, ("kiwi-near-psk\n" + node_public).encode(), hashlib.sha256).digest()).decode()


class TestPhoneAtHome(AtHome):
    """A phone at home (docs/design/pc-at-home.md, Other devices): it asks for the gateway nodes, signed with a pre-shared key of its own
    WireGuard config, and goes by them from then on, without a direct peer."""
    A, B = (base64.b64encode(bytes([n]) * 32).decode() for n in (7, 8))     # the pre-shared keys of its two peers

    def with_phone(self, split=False, address="10.8.6.9/16", tunnel_choice=None, two=True, **kw):
        """with_desk's network with a second master, and the phone pixel, whose WireGuard key was made on it."""
        c = self.with_desk(**kw)
        data = yaml.safe_load(read(c.fleet_path))
        if two:
            data["hosts"]["gate-b"] = {"role": "master", "network": {"dhcp": True}, "master": self.master(
                mesh_subnet="10.9.0.0/16", **{"vpn-server": {"wg_host": "vpn-b.example.org"}})}
        write(c.fleet_path, yaml.safe_dump(data, sort_keys=False))
        self.phone(split, address)
        write(os.path.join(self.tmp, "secrets", "devices", "pixel.pub"), PIXEL + "\n")
        c = self.control(config.Fleet.load(c.fleet_path))
        os.makedirs(c.dir, exist_ok=True)
        if tunnel_choice is not None:
            c._whose = lambda: {"controllers": {"pixel": {"device": {"name": "pixel", "tunnel_choice": tunnel_choice}}}}
        return c

    def phone(self, split=False, address="10.8.6.9/16", a=None):
        write(os.path.join(self.tmp, "secrets", "devices", "pixel.conf"),
              "[Interface]\nPrivateKey =\nAddress = %s\nDNS = 10.8.254.53\n\n"
              "[Peer]\nPublicKey = %s\nPresharedKey = %s\nAllowedIPs = %s\nEndpoint = vpn.example.org:51820\n\n"
              "[Peer]\nPublicKey = %s\nPresharedKey = %s\nAllowedIPs = 10.9.0.0/16\nEndpoint = vpn-b.example.org:51820\n"
              % (address, wgconf.public_key(key_of("gate")), a or self.A, "10.8.0.0/16" if split else "0.0.0.0/0, ::/0",
                 wgconf.public_key(key_of("gate-b")), self.B))

    def asks(self, c, shared=None, **kw):
        """(body, its signature) or (None, why)."""
        h = Asker(shared or self.A).headers(**kw)
        return c.device_near(*(h["X-Kiwi-" + k] for k in ("Key", "Time", "Nonce", "Sign")), address="10.8.6.9")

    def test_it_is_told_the_gateway_nodes_and_its_tickets_signed(self):
        c = self.with_phone()
        fleet = config.Fleet.load(c.fleet_path)
        for shared in (self.A, self.B):             # (with either pre-shared key: the answer is signed with the same one)
            phone = Asker(shared)
            body, sign = self.asks(c, shared, nonce="ab" * 16)
            self.assertEqual(sign, phone.signed("ab" * 16, body))
            lines = [x.split() for x in body.decode().splitlines()]
            self.assertEqual([x for x in lines if x[0] != "home"],
                             [["kumquat", wgconf.public_key(key_of("kumquat")), "-", "10.8.0.7,10.9.0.7", "192.168.1.77:51830", "192.168.1.1"],
                              ["papaya", wgconf.public_key(key_of("papaya")), "-", "10.8.0.30,10.9.0.30", "192.168.2.30:51830", "-"]])
            tickets = [x for x in lines if x[0] == "home"]
            self.assertEqual([x[1:3] + x[4:5] for x in tickets],
                             [["10.8.0.1", "10.8.6.9", "10.8.0.7"], ["10.8.0.1", "10.8.6.9", "10.8.0.30"],
                              ["10.9.0.2", "10.8.6.9", "10.8.0.7"], ["10.9.0.2", "10.8.6.9", "10.8.0.30"]])
            _h, _ask, pc, until, over, signed = tickets[2]
            self.assertEqual(signed, hmac.new(near.home_key(fleet, "gate-b").encode(), ("kiwi-home\n10.8.0.2\n%s\n%s\n%s" % (pc, until, over)).encode(),
                                              hashlib.sha256).hexdigest())
            # no key of the phone's or of a pair is in it
            for key in (self.A, self.B, phone.pair(lines[0][1])):
                self.assertNotIn(key, body.decode())

    def test_both_sides_work_out_the_pairs_key(self):
        c = self.with_phone()
        self.assertNotIn("pixel", self.told_to(c, "kumquat"))               # (it did not ask yet)
        node = wgconf.public_key(key_of("kumquat"))
        for shared in (self.A, self.B, self.A):                             # the one that signed the latest question
            self.asks(c, shared)
            self.assertEqual(self.lines(c, "kumquat", "pixel ")[0].split()[:6], ["pixel", PIXEL, Asker(shared).pair(node), "10.8.6.9", "-", "full"])
        self.assertNotEqual(self.lines(c, "papaya", "pixel ")[0].split()[2], Asker(self.A).pair(node))      # another one for every node
        # nothing of it but names, public keys and times is on the disk
        kept = read(os.path.join(c.dir, c.PHONES))
        self.assertEqual(sorted(yaml.safe_load(kept)["pixel"]), ["by", "key", "near"])
        self.assertEqual((yaml.safe_load(kept)["pixel"]["by"], yaml.safe_load(kept)["pixel"]["key"]), ("gate", PIXEL))
        # its config given again with another pre-shared key: the pair follows it, as the phone does
        other = base64.b64encode(b"x" * 32).decode()
        self.phone(a=other)
        self.assertEqual(self.lines(c, "kumquat", "pixel ")[0].split()[2], Asker(other).pair(node))

    def test_a_phone_with_its_config_of_before_is_answered(self):
        """While the second master becomes a standby master (masters.stand_by), the config kept here names the first one alone. The phone
        signs with the key of the one it scanned, whose first peer is the second master, until it has the new one."""
        c = self.with_phone()
        one = os.path.join(self.tmp, "secrets", "devices", "pixel.conf")
        head, first, second = read(one).split("[Peer]")
        write(one, head + "[Peer]" + first)
        write(one.replace(".conf", "@gate-b.conf"), head + "[Peer]" + second)
        self.assertEqual(self.asks(c, self.B), (None, "refused"))               # (nothing says that it may still have that one)
        write(one.replace(".conf", "@gate-b.exit"), "")
        c = self.control(config.Fleet.load(c.fleet_path))
        body, sign = self.asks(c, self.B, nonce="ab" * 16)
        self.assertEqual(sign, Asker(self.B).signed("ab" * 16, body))
        node = wgconf.public_key(key_of("kumquat"))
        self.assertEqual(self.lines(c, "kumquat", "pixel ")[0].split()[2], Asker(self.B).pair(node))
        self.assertEqual(self.asks(c, base64.b64encode(b"z" * 32).decode()), (None, "refused"))
        self.assertIsNotNone(self.asks(c, self.A)[0])                           # it scanned the new one
        os.remove(one.replace(".conf", "@gate-b.exit"))                         # and that was seen: the key of before is nobody's
        self.assertEqual(self.asks(c, self.B), (None, "refused"))
        self.assertEqual(self.lines(c, "kumquat", "pixel ")[0].split()[2], Asker(self.A).pair(node))

    def test_what_the_masters_were_told_of_it_stays(self):
        c = self.with_phone()
        util.write_text(c._phones_path(), "{}")             # (known, not lost: nobody else counts)
        c.note_phone("pixel", [{"new": "K"}])
        self.asks(c)
        self.assertEqual(c.kiwi_phones(), {"pixel": ["K"]})
        c.note_phone("pixel", [{"new": "L"}])
        self.assertEqual((c.kiwi_phones(), self.told_to(c, "kumquat")), ({"pixel": ["K", "L"]}, ["desk", "pixel"]))

    def test_a_wrong_or_an_old_question_is_refused_and_marks_nothing(self):
        c = self.with_phone()
        good, now = Asker(self.A), int(time.time())
        desk = read(os.path.join(self.tmp, "secrets", "devices", "desk.conf")).replace("Endpoint", "PresharedKey = %s\nEndpoint" % self.A)
        for name, text in (("desk", desk), ("pixel-join", desk.replace(key_of("pc-desk"), key_of("one-time")))):
            write(os.path.join(self.tmp, "secrets", "devices", name + ".conf"), text)
        cases = {"another key's": Asker(base64.b64encode(b"z" * 32).decode()).headers(),
                 "a device nobody knows": Asker(self.A, wgconf.public_key(key_of("nobody"))).headers(),
                 "a desktop": Asker(self.A, wgconf.public_key(key_of("pc-desk"))).headers(),
                 "a phone's one-time place": Asker(self.A, wgconf.public_key(key_of("one-time"))).headers(),
                 "too old": good.headers(when=now - near.ASK_SKEW - 5), "too new": good.headers(when=now + near.ASK_SKEW + 5),
                 "another time than signed": dict(good.headers(when=now), **{"X-Kiwi-Time": str(now + 1)}),
                 "another nonce than signed": dict(good.headers(), **{"X-Kiwi-Nonce": "f" * 32}),
                 "nothing": {}, "a short nonce, signed": good.headers(nonce="ab"), "a nonce in capitals, signed": good.headers(nonce="AB" * 16),
                 "a time with a sign, signed": good.headers(when="+%d" % now)}
        for header, values in (("Key", ("", "x", PIXEL + "\n")), ("Time", ("", "now", "-1", "1e9", "%d\n" % now)), ("Nonce", ("", "ab", "g" * 32)),
                               ("Sign", ("", "0" * 64, good.headers()["X-Kiwi-Sign"].upper(), "\u00e9" * 64))):
            for v in values:
                cases["%s %r" % (header, v)] = dict(good.headers(), **{"X-Kiwi-" + header: v})
        c.PHONE_ASKS = 1000
        for what, h in cases.items():
            self.assertEqual(c.device_near(*(h.get("X-Kiwi-" + k, "") for k in ("Key", "Time", "Nonce", "Sign"))), (None, "refused"), what)
        self.assertFalse(os.path.exists(os.path.join(c.dir, c.PHONES)))
        self.assertIsNotNone(self.asks(c, when=now - near.ASK_SKEW + 20)[0])            # (within five minutes)

    def test_a_removed_device_is_refused_and_gone_at_once(self):
        c = self.with_phone()
        self.assertIsNotNone(self.asks(c)[0])
        self.assertEqual(self.told_to(c, "kumquat"), ["desk", "pixel"])
        for state, there in (("waiting", False), ("failed", False), ("ok", False), ("skipped", True)):          # being offboarded
            with mock.patch.object(offboard.Offboarding, "under_way", lambda _s, name=None: [{"name": "anna", "steps": [{"key": "device:pixel", "state": state}]}]):
                self.assertEqual(("pixel" in self.told_to(c, "kumquat"), self.asks(c)[0] is not None), (there, there), state)
        for end in ("conf", "pub"):
            os.remove(os.path.join(self.tmp, "secrets", "devices", "pixel." + end))
        self.assertEqual((self.told_to(c, "kumquat"), self.asks(c)), (["desk"], (None, "refused")))
        # another one of its name later: it did not ask
        self.phone()
        write(os.path.join(self.tmp, "secrets", "devices", "pixel.pub"), wgconf.public_key(key_of("pixel-2")) + "\n")
        self.assertEqual(self.told_to(c, "kumquat"), ["desk"])

    def test_one_device_that_cannot_be_read_takes_nobody_else_away(self):
        c = self.with_phone()
        self.asks(c)
        write(os.path.join(self.tmp, "secrets", "devices", "broken.conf"), "[Interface]\nPrivateKey = x\nAddress = 10.8.6.20/16\n")
        c._phone_put("broken", near=time.time(), key="", by="gate")
        with mock.patch.object(controlmod.util, "warn") as warned:
            self.assertEqual(self.told_to(c, "kumquat"), ["desk", "pixel"])
            self.assertIsNotNone(self.asks(c)[0])
        self.assertIn("broken", str(warned.call_args_list))

    def test_a_closed_store(self):
        c = self.with_phone()
        with mock.patch.object(controlmod.Control, "locked", lambda _self: True):
            self.assertEqual(self.asks(c), (None, "closed"))

    def test_so_many_questions_from_one_address(self):
        c = self.with_phone()
        self.assertEqual([self.asks(c)[1] for _ in range(c.PHONE_ASKS + 2)][-3:].count("many"), 2)
        h = Asker(self.A).headers()
        self.assertIsNotNone(c.device_near(h["X-Kiwi-Key"], h["X-Kiwi-Time"], h["X-Kiwi-Nonce"], h["X-Kiwi-Sign"], address="10.8.6.10")[0])

    def test_it_goes_by_the_nodes_for_twelve_hours_after_a_question(self):
        c = self.with_phone()
        self.asks(c)
        now = time.time()
        for later, there in ((near.DESK_FRESH - 60, True), (near.DESK_FRESH + 60, False)):
            c._phone_put("pixel", near=now - later)
            self.assertEqual("pixel" in self.told_to(c, "kumquat"), there, later)

    def test_split_or_full_as_a_desktop(self):
        for split, choice, want in ((False, None, "full"), (True, None, "split"), (True, False, "split"), (True, True, "full")):
            c = self.with_phone(split=split, tunnel_choice=choice)
            self.asks(c)
            self.assertEqual(self.lines(c, "kumquat", "pixel ")[0].split()[5], want, (split, choice))

    def test_one_with_an_address_for_each_master_stays_with_them(self):
        for address in ("10.8.6.9/32, 10.9.6.9/32", "10.9.6.9/32"):
            c = self.with_phone(address=address)
            body, sign = self.asks(c, nonce="ab" * 16)
            self.assertEqual((body, sign), (b"", Asker(self.A).signed("ab" * 16, b"")), address)        # (nothing for it, and that signed)
            self.assertEqual(self.told_to(c, "kumquat"), ["desk"])

    def test_nothing_for_it_without_a_gateway_node_or_the_groups_rules(self):
        c = self.with_phone(gateways=())
        self.assertEqual(self.asks(c, nonce="ab" * 16), (b"", Asker(self.A).signed("ab" * 16, b"")))
        c = self.with_phone()
        with mock.patch.object(near, "carried_rules", side_effect=controlmod.KiwiError("x")), mock.patch.object(controlmod.util, "warn"):
            self.assertEqual((self.asks(c)[0], self.told_to(c, "kumquat")), (b"", []))

    def test_every_node_at_the_site_takes_it_from_the_gateway_node(self):
        """Also one that its group is given whole, which a PC has as its own peer: a phone's tunnel has the gateway node alone."""
        staff = lambda **g: {"staff": dict({"subnet": "10.8.6.0/24"}, **g)}         # noqa: E731
        for groups in (None, staff(), staff(reach=["lime"]), staff(reach=[], peers=False)):
            c = self.with_phone(groups=groups)
            self.asks(c)
            whole = [n for n in ("lime", "nashi") if self.told_to(c, n)]
            self.assertEqual(whole, ["lime", "nashi"] if groups in (None, staff()) else ["lime"] if groups == staff(reach=["lime"]) else [], groups)
            for n in ("lime", "nashi"):
                self.assertEqual(self.lines(c, n, "pixel "), [], (groups, n))                    # no peer of its own
                come = self.lines(c, n, "kumquat ")[0].split()[5].split(",")
                self.assertEqual(come, (["10.8.6.2"] if n not in whole else []) + ["10.8.6.9"], (groups, n))     # (the PC only where it is none)
            self.assertEqual(self.lines(c, "kumquat", "pixel ")[0].split()[6], "10.8.0.5,10.8.0.6", groups)
            self.assertEqual(self.lines(c, "papaya", "pixel ")[0].split()[6], "-")               # (no other node at that site)


@unittest.skipUnless(have("age") and have("age-keygen") and _have_web(), "age, fastapi or uvicorn not installed")
class TestPhoneAsksOverHttp(WebBase):
    """GET /api/device/near as a phone sends it: no login, every refusal the same, a closed store said apart."""
    def near(self, headers):
        try:
            with urllib.request.urlopen(urllib.request.Request(self.url + "/api/device/near", headers=headers), timeout=20) as r:
                return r.status, r.read(), r.headers
        except urllib.error.HTTPError as e:
            with e:
                return e.code, e.read(), e.headers

    def test_what_it_gets(self):
        phone = Asker(TestPhoneAtHome.A)
        self.assertEqual(self.near(phone.headers())[0], 503)                    # (the store is closed: the node just started)
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        refused = {self.near(h)[:2] for h in ({}, phone.headers(), phone.headers(when=1766000000), dict(phone.headers(), **{"X-Kiwi-Sign": "0" * 64}))}
        self.assertEqual(refused, {(403, b'{"error":"refused"}')})
        body = b"kumquat KEY - 10.8.0.7 192.168.1.77:51830 -\nhome 10.8.0.1 10.8.6.9 1766620800 10.8.0.7 5f0c\n"
        for answer in (body, b""):
            asked = []
            with mock.patch.object(self.c, "device_near", lambda *a, address: asked.append((a, address)) or (answer, "5160")):
                status, got, headers = self.near(phone.headers())
            self.assertEqual((status, got, headers["X-Kiwi-Sign"], headers["Cache-Control"]), (200, answer, "5160", "no-store"))
            self.assertTrue(headers["Content-Type"].startswith("text/plain"))
            h = phone.headers()
            self.assertEqual((asked[0][0][0], asked[0][0][2], asked[0][1]), (PIXEL, h["X-Kiwi-Nonce"], "127.0.0.1"))
        with mock.patch.object(self.c, "device_near", lambda *a, address: (None, "many")):
            self.assertEqual(self.near(phone.headers())[0], 429)


CURL = r"""
# a stand-in control node: the report gets the answer in %(t)s/answer; the near piece what %(t)s/near holds
url="${@: -1}"; echo "$url" >> %(t)s/asked
o=; h=; while [ $# -gt 0 ]; do case $1 in -o) o=$2; shift ;; -D) h=$2; shift ;; --data-binary) cp "${2#@}" %(t)s/report ;; esac; shift; done
case $url in
    */api/report) cp %(t)s/answer "$o" 2>/dev/null || : > "$o"; printf 200 ;;
    */api/pieces/near)
        if [ -f %(t)s/near ]; then cp %(t)s/near "$o"; printf 'HTTP/1.1 200 OK\r\nX-Kiwi-Sign: %%s\r\n\r\n' "$(cat %(t)s/near.sign)" > "$h"; printf 200
        else echo '{"error": "no neighbours"}' > "$o"; : > "$h"; printf 403; fi ;;
    *) : > "$o"; : > "$h"; printf 404 ;;
esac
"""


@unittest.skipUnless(have("openssl") and have("sha256sum"), "openssl or sha256sum not installed")
class TestAgentTakesItsNeighbours(unittest.TestCase):
    """The real agent script against a stand-in control node (curl)."""
    KEY = "a-machine-key-of-the-test"
    TEXT = "nashi %s %s 10.8.0.6 192.168.1.21:51830\n" % ("K" * 43 + "=", "P" * 43 + "=")

    def setUp(self):
        import shutil
        import tempfile
        self.t = t = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, t, True)
        for d in ("agent", "state", "bin", "etc", "run"):
            os.makedirs(os.path.join(t, d))
        write(os.path.join(t, "agent/conf"), "URL=https://control.test\nNAME=lime\n")
        write(os.path.join(t, "agent/key"), self.KEY)
        write(os.path.join(t, "agent/ca.pem"), "")
        write(os.path.join(t, "agent/facts.sh"), "echo facts of lime\n")
        stubs = {"curl": CURL, "logger": 'echo "logger $*" >> %(t)s/logged\n', "flock": 'exit 0\n',
                 "ip": 'case "$*" in "-4 route show default table main") echo "default via 192.168.1.1 dev enp3s0 proto dhcp src 192.168.1.20 metric 100" ;;\n'
                       '    "-4 -o addr show dev enp3s0 scope global") echo "2: enp3s0    inet 192.168.1.20/24 brd 192.168.1.255 scope global dynamic enp3s0" ;;\nesac\n'}
        for name, body in stubs.items():
            write(os.path.join(t, "bin", name), "#!/bin/bash\n" + (REPLY if name == "curl" else "") + body % {"t": t})
            os.chmod(os.path.join(t, "bin", name), 0o755)
        self.agent = os.path.join(t, "bin", "kiwi-agent")
        write(self.agent, agent.SCRIPT.replace("/etc/kiwi-server/agent", t + "/agent").replace("/var/lib/kiwi-server/agent", t + "/state")
              .replace("/etc/kiwi-server/stack.env", t + "/etc/stack.env"))
        os.chmod(self.agent, 0o755)
        self.eng = os.path.join(t, "engine")
        self.peers = os.path.join(self.eng, "site", "peers")

    def line(self, total, at=None, key=None):
        at = int(time.time()) if at is None else at
        return "near %s %d %s" % (total, at, near.signature(key or self.KEY, "lime", total, at))

    def serve(self, text, key=None):
        blob = pieces.seal(key or self.KEY, text.encode())
        with open(os.path.join(self.t, "near"), "wb") as fh:
            fh.write(blob)
        write(os.path.join(self.t, "near.sign"), pieces.signature(self.KEY, blob))

    def run_agent(self, *answer):
        write(os.path.join(self.t, "answer"), "".join(x + "\n" for x in answer))
        for f in ("logged", "asked"):
            if os.path.exists(os.path.join(self.t, f)):
                os.remove(os.path.join(self.t, f))
        r = subprocess.run([self.agent], env=dict(os.environ, PATH=self.t + "/bin:" + os.environ["PATH"], KIWI_AGENT_RUN=self.t + "/run",
                                                  KIWI_ENGINE_DIR=self.eng, KIWI_STACK_BIN=self.t + "/bin/no-kiwi-stack",
                                                  KIWI_PENDING_FILE=self.t + "/restart-pending", KIWI_MESH_STATE=self.t + "/run/site"),
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)

    def read(self, name):
        try:
            with open(os.path.join(self.t, name)) as fh:
                return fh.read()
        except OSError:
            return ""

    def kept(self):
        try:
            with open(self.peers) as fh:
                return fh.read()
        except OSError:
            return None

    def fetched(self):
        return [x for x in self.read("asked").split() if x.endswith("/api/pieces/near")]

    def test_it_takes_checks_and_keeps_them(self):
        total = pieces.checksum(self.TEXT.encode())
        self.serve(self.TEXT)
        self.run_agent(self.line(total))
        self.assertEqual(self.kept(), self.TEXT)
        self.assertEqual(len(self.fetched()), 1)
        self.assertEqual(os.stat(self.peers).st_mode & 0o777, 0o600)                 # (it holds pre-shared keys)
        self.assertEqual(os.stat(os.path.dirname(self.peers)).st_mode & 0o777, 0o700)
        self.assertEqual(os.listdir(os.path.dirname(self.peers)), ["peers"])         # (nothing of the fetch left beside it)
        self.assertIn("takes its neighbours at this site (1)", self.read("logged"))
        # the same again: it has them, nothing is fetched
        self.run_agent(self.line(total))
        self.assertEqual(self.fetched(), [])
        # other ones: fetched and put in their place
        more = self.TEXT + "kumquat %s %s 10.8.0.7 192.168.1.77:51830\n" % ("Q" * 43 + "=", "R" * 43 + "=")
        self.serve(more)
        self.run_agent(self.line(pieces.checksum(more.encode())))
        self.assertEqual(self.kept(), more)
        # not the ones the line named (another checksum), sealed for another machine, not signed: the ones it has stay
        for change in (lambda: self.serve(self.TEXT), lambda: self.serve(more + "x\n", key="another-key"),
                       lambda: write(os.path.join(self.t, "near.sign"), "0" * 64)):
            change()
            self.run_agent(self.line(pieces.checksum((more + "x\n").encode())))
            self.assertEqual(self.kept(), more)
            self.assertEqual(os.listdir(os.path.dirname(self.peers)), ["peers"])
            self.assertIn("its neighbours did not come", self.read("logged"))
        # a line nobody signed, one signed with another key, an old one: left
        now = int(time.time())
        for line, said in (("near %s %d %s" % ("-", now, "0" * 64), True), (self.line("-", key="another-key"), True),
                           (self.line("-", at=now - 2000), False)):
            self.run_agent(line)
            self.assertEqual(self.kept(), more, line)
            self.assertEqual("its neighbours are not signed by the control node" in self.read("logged"), said, line)
        # none any more: the file goes, and the mesh app's interface with it
        self.run_agent(self.line("-"))
        self.assertIsNone(self.kept())
        self.assertIn("no neighbour at its site any more", self.read("logged"))
        self.run_agent(self.line("-"))
        self.assertNotIn("no neighbour", self.read("logged"))                        # said once

    def test_it_reports_where_the_machines_at_its_site_reach_it(self):
        self.run_agent()
        sent = self.read("report")
        self.assertIn("kiwi-engine agent 13\n", sent)
        self.assertNotIn("kiwi-engine site", sent)                                    # no mesh app that listens: nothing said
        write(os.path.join(self.t, "run/site"), "port 51830\nkumquat master\nnashi direct\nnot a line of it\n../x direct\n")
        self.run_agent()
        sent = self.read("report")
        self.assertIn("kiwi-engine site 51830 192.168.1.20\n", sent)                  # the address it has in its LAN now
        self.assertIn("kiwi-engine near kumquat master\nkiwi-engine near nashi direct\n", sent)
        self.assertNotIn("../x", sent)
        self.assertEqual(near.said(sent)["ways"], {"kumquat": "master", "nashi": "direct"})

    def test_a_pc_that_lost_its_rights_is_out_before_an_order_or_an_apply(self):
        """Both take minutes, and the line that takes the PC away counts for fifteen (review of 24 Dec 2026)."""
        write(self.peers, "desk %s %s 10.8.6.2 -\n" % ("K" * 43 + "=", "P" * 43 + "="))
        stack = os.path.join(self.t, "bin/no-kiwi-stack")
        write(stack, "#!/bin/bash\n[ -e %s ] && echo there >> %s/when || echo gone >> %s/when\n" % (self.peers, self.t, self.t))
        os.chmod(stack, 0o755)
        at = int(time.time())
        text = "order\nlime\nab-1\nheld\n-\n%d" % at
        self.run_agent("order ab-1 held - %d %s" % (at, hmac.new(self.KEY.encode(), text.encode(), hashlib.sha256).hexdigest()), self.line("-"))
        self.assertEqual(set(self.read("when").split()), {"gone"})
        self.assertIsNone(self.kept())

    def test_its_neighbours_stay_when_other_pieces_are_applied(self):
        """The agent keeps the folder it runs and the one before, and removes every other one beside them: not the zone,
        and not its neighbours."""
        self.assertIn('"$plain-$secret"|"$prev"|names|site) ;;', agent.SCRIPT)



class NotInCharge(unittest.TestCase):
    def test_both_questions_go_on_to_the_next_address(self):
        """A control node that is not in charge answers them as an agent's report (421), not a person's program (409 with
        the other one's name, for anybody who asks)."""
        from kiwiserver import charge
        for path in ("/api/client/near", "/api/client/disk", "/api/device/near", "/api/client/report"):
            self.assertTrue(charge.AGENTS.fullmatch(path), path)
        for path in ("/api/device/nearby", "/api/device/near/x", "/api/devices", "/api/status"):
            self.assertFalse(charge.AGENTS.fullmatch(path), path)


if __name__ == "__main__":
    unittest.main()
