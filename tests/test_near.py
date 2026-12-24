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
from unittest import mock

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
sys.path.insert(0, HERE)
import desktop_keys  # noqa: E402
from test_kiwiserver import Base, have, write  # noqa: E402

from kiwiserver import clientagent, config, control as controlmod, facts, machineagent as agent, near, offboard, pieces, wgeasy  # noqa: E402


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

    def network(self, groups=None, lan_groups=None):
        """A master; lime, nashi and kumquat at home on DHCP, papaya at the office, guest in a VPN group. Each machine's
        WireGuard config as the master issued it."""
        hosts = {"gate": {"role": "master", "network": {"dhcp": True},
                          "master": self.master(**({"vpn-server": {"wg_host": "vpn.example.org", "wg_password": "w", "groups": groups}}
                                                   if groups else {}))}}
        for name, ip in self.at.items():
            hosts[name] = {"role": "node", "network": {"dhcp": True},
                           "node": {"modules": ["mesh", "reverse-proxy"], "mesh": {"config_a": "secrets/%s.kiwi.conf" % name}}}
            write(os.path.join(self.tmp, "secrets", name + ".kiwi.conf"),
                  "[Interface]\nPrivateKey = %s\nAddress = %s/24\n\n[Peer]\nPublicKey = %s\nEndpoint = vpn.example.org:51820\n"
                  % (key_of(name), ip, wgeasy.public_key(key_of("gate"))))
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
                               "ways": {"nashi": "direct", "kumquat": "master"}})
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
        self.assertEqual((public, vpn, lan), (wgeasy.public_key(key_of("nashi")), "10.8.0.6", "192.168.1.21:51830"))
        self.assertTrue(lines[0].endswith(" 10.8.0.7 192.168.1.77:51999"))       # the address and port it reports now
        # the pair's pre-shared key: the same on both sides, another one for every pair, as WireGuard writes a key
        back = dict((x.split()[0], x.split()[2]) for x in near.neighbours(f, told, "nashi"))
        self.assertEqual(back["lime"], shared)
        self.assertNotEqual(back["kumquat"], shared)
        self.assertTrue(wgeasy.is_public_key(shared))                            # (44 characters, base64 of 32 bytes)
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
        """After `rotate machine-key` its config names the public half only (wgeasy.with_own_key): the others get that one."""
        f = self.network()
        told = self.told(lime=report(HOME, lan="192.168.1.20"), nashi=report(HOME, lan="192.168.1.21"))
        before, own = near.neighbours(f, told, "nashi"), near.neighbours(f, told, "lime")
        path, new = f.resolve_path("secrets/lime.kiwi.conf"), wgeasy.public_key(key_of("lime-2"))
        with open(path) as fh:
            text = wgeasy.with_own_key(fh.read(), new, key_of("shared"))
        self.assertEqual(wgeasy.private_key(text) or "", "")
        write(path, text)
        self.assertEqual(near.neighbours(f, told, "nashi"), [before[0].replace(wgeasy.public_key(key_of("lime")), new)])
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
        # a machine whose mesh app listens for nobody, one that does not report, no such machine: nothing is said
        for name in ("kumquat", "gate", "nobody"):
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


class TestAtHome(AtSite):
    """A desktop on a LAN its agent checked (docs/design/one-address.md, "A PC at home"; backlog 389): it is told the nodes
    there, and they are told it; only where the masters let everything of the pair through."""

    def with_desk(self, groups=None, lan_groups=None, block=None, at="10.8.6.2", **desks):
        f = self.network(groups=groups, lan_groups=lan_groups)
        data = yaml.safe_load(read(f.path))
        data["clients"] = dict({"desk": block or {}}, **desks)
        write(f.path, yaml.safe_dump(data, sort_keys=False))
        for name, ip in (("desk", at), ("other", "10.8.6.3")):
            write(os.path.join(self.tmp, "secrets", "devices", name + ".conf"),
                  "[Interface]\nPrivateKey = %s\nAddress = %s/32\n\n[Peer]\nPublicKey = %s\nEndpoint = vpn.example.org:51820\n"
                  "AllowedIPs = 10.8.0.0/16\n" % (key_of("pc-" + name), ip, wgeasy.public_key(key_of("gate"))))
        c = self.control(config.Fleet.load(f.path))
        self.reported(lime=report(HOME, lan="192.168.1.20"), nashi=report(HOME, lan="192.168.1.21"),
                      papaya=report(OFFICE, lan="192.168.2.30"))
        self.says(c)
        return c

    def says(self, c, name="desk", place=HOME, agent=near.NEAR_AGENT, near_on=True, age=0):
        path = clientagent.report_path(c.reports_dir, name)
        write(path, "hostname x\n%s%sagent %s\n" % ("place %s\n" % place if place else "", "near on\n" if near_on else "", agent))
        os.utime(path, (time.time() - age,) * 2)

    def told_to(self, c, node):
        """The desktops a node is told."""
        return [x.split()[0] for x in c.near_text(node).splitlines() if x.endswith(" -")]

    def nodes_of(self, c, name="desk"):
        return [x.split()[0] for x in c._client_near(name).splitlines() if not x.startswith("at ")]

    def test_both_ends_are_told_the_same_pair(self):
        c = self.with_desk()
        lines = c._client_near("desk").splitlines()
        self.assertEqual(lines[0], "at " + HOME)
        self.assertEqual([x.split()[0] for x in lines[1:]], ["lime", "nashi"])          # (papaya stands at the office)
        _n, public, psk, vpn, lan = lines[1].split()
        self.assertEqual((public, vpn, lan), (wgeasy.public_key(key_of("lime")), "10.8.0.5", "192.168.1.20:51830"))
        mine = [x for x in c.near_text("lime").splitlines() if x.startswith("desk ")]
        self.assertEqual(mine, ["desk %s %s 10.8.6.2 -" % (wgeasy.public_key(key_of("pc-desk")), psk)])
        self.assertNotEqual(psk, lines[2].split()[2])                                   # another key for every pair
        self.assertNotIn("-", [x.split()[4] for x in c.near_text("lime").splitlines() if x.startswith("nashi ")])
        self.assertEqual(self.told_to(c, "papaya"), [])

    def test_only_on_a_lan_it_checked_and_only_as_long(self):
        c = self.with_desk()
        for change in ({"near_on": False}, {"place": ""}, {"place": "c" * 16}, {"agent": near.NEAR_AGENT - 1}, {"age": near.DESK_FRESH + 60}):
            self.says(c, **change)
            self.assertEqual((self.nodes_of(c), self.told_to(c, "lime")), ([], []), change)
        self.says(c, age=near.DESK_FRESH - 60)                  # (one that slept at home is direct at once)
        self.assertEqual((self.nodes_of(c), self.told_to(c, "lime")), (["lime", "nashi"], ["desk"]))
        self.says(c, place=OFFICE)                              # another site of the network: the nodes there
        self.assertEqual((self.nodes_of(c), self.told_to(c, "lime"), self.told_to(c, "papaya")), (["papaya"], [], ["desk"]))

    def test_auto_connect_off_is_off_at_both_ends(self):
        for block, there in (({"kind": "managed"}, False), ({"kind": "managed", "tunnel_choice": True}, True), ({}, True)):
            c = self.with_desk(block=dict(block, auto_connect=False))
            # (its report says that it uses it: its person's own choice, where they have one, else a report from before)
            self.assertEqual((self.nodes_of(c), self.told_to(c, "lime")), (["lime", "nashi"], ["desk"]) if there else ([], []), block)
            self.says(c, near_on=False)
            self.assertEqual((self.nodes_of(c), self.told_to(c, "lime")), ([], []), block)

    def test_a_group_given_less_than_everything_gets_none(self):
        """The masters' rules would not see what goes over the LAN: fail closed."""
        def ends(**kw):
            c = self.with_desk(**kw)
            got = self.nodes_of(c)
            self.assertEqual([n for n in ("lime", "nashi") if self.told_to(c, n)], got, kw)
            return got
        staff = lambda **g: {"staff": dict({"subnet": "10.8.6.0/24"}, **g)}         # noqa: E731
        self.assertEqual(ends(groups=staff()), ["lime", "nashi"])                   # (nothing said: everything)
        self.assertEqual(ends(groups=staff(reach=["nodes"])), ["lime", "nashi"])
        self.assertEqual(ends(groups=staff(reach=["lime"])), ["lime"])
        for less in ({"reach": ["lime:443"]}, {"reach": ["apps"]}, {"reach": []}, {"reach": ["all"], "peers": False}, {"reach": ["192.168.1.20"]}):
            self.assertEqual(ends(groups=staff(**less)), [], less)
        # in two groups, the narrower one counts; another group's limits are not this desktop's
        self.assertEqual(ends(groups=dict(staff(), one={"subnet": "10.8.6.2/32", "reach": []})), [])
        self.assertEqual(ends(groups=dict(staff(), one={"subnet": "10.8.7.0/24", "reach": []})), ["lime", "nashi"])
        # the node's side: a node in a group of its own that may not reach everything, by its VPN or its LAN address
        self.assertEqual(ends(groups=dict(staff(), dmz={"subnet": "10.8.0.5/32", "reach": ["nashi"]})), ["nashi"])
        self.assertEqual(ends(lan_groups={"iot": {"subnet": "192.168.1.21/32", "reach": ["apps"]}}), ["lime"])
        # what cannot be read is no permission
        self.assertEqual(ends(groups=staff(subnet="10.8.6.0/ab", reach=["apps"])), [])
        # the older setting for devices that reach no other peer
        self.assertEqual(near.may_desk(near.vpn_groups([{"isolated_subnet": "10.8.6.0/24"}]), None, "10.8.6.2", None, "10.8.0.5", "192.168.1.20"), False)
        # and a second master's own group
        self.assertEqual(list(near.vpn_groups([{"groups": {"a": {"reach": []}}}, {"groups": {"a": {}}}])), ["0/a", "1/a"])

    def test_a_network_that_names_no_groups_has_the_modules_own(self):
        """The network's file names VPN groups only after the first change on Access rules. Until then the masters are set up with
        the module's own: guests (no other peers), pentest (nothing) and family (apps) get no direct connection."""
        for at, want in (("10.8.1.2", []), ("10.8.2.2", []), ("10.8.5.2", []), ("10.8.3.2", ["lime", "nashi"]), ("10.8.6.2", ["lime", "nashi"])):
            c = self.with_desk(at=at)
            self.assertEqual((self.nodes_of(c), self.told_to(c, "lime")), (want, ["desk"] if want else []), at)

    def test_a_masters_settings_that_cannot_be_read_mean_no_direct_way(self):
        from kiwiserver import roles
        c = self.with_desk()
        fails = mock.patch.object(roles, "resolve_settings", side_effect=controlmod.KiwiError("vpn-server: no such setting"))
        with fails, mock.patch.object(controlmod.util, "warn") as warned:
            self.assertEqual((self.nodes_of(c), c.near_text("lime")), ([], ""))          # (nor its neighbours there)
            self.assertEqual(c.near_line("lime").split(" ")[1], "-")
        self.assertIn("VPN groups cannot be read", warned.call_args[0][0])
        self.assertEqual((self.nodes_of(c), self.told_to(c, "lime")), (["lime", "nashi"], ["desk"]))     # (not kept)

    def test_a_removal_ends_it(self):
        c = self.with_desk()
        self.assertEqual((self.nodes_of(c), self.told_to(c, "lime")), (["lime", "nashi"], ["desk"]))
        for state, there in (("waiting", False), ("failed", False), ("ok", False), ("skipped", True)):
            with mock.patch.object(offboard.Offboarding, "under_way", lambda _s, name=None: [{"name": "anna", "steps": [{"key": "device:desk", "state": state}]}]):
                self.assertEqual(bool(self.told_to(c, "lime")), there, state)
        data = yaml.safe_load(read(c.fleet_path))
        del data["clients"]["desk"]
        write(c.fleet_path, yaml.safe_dump(data, sort_keys=False))
        c2 = self.control(config.Fleet.load(c.fleet_path))
        self.assertEqual((self.nodes_of(c2), self.told_to(c2, "lime")), ([], []))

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

    def test_a_report_from_another_lan_counts_at_once(self):
        """The agent reports as soon as it checked a LAN. Ten seconds after another report that was dropped, and the PC heard
        of the nodes a minute later (lab, 23 Dec 2026)."""
        c = self.with_desk()
        self.says(c, near_on=False)
        self.assertEqual(self.nodes_of(c), [])
        home = read(clientagent.report_path(c.reports_dir, "desk"))
        with mock.patch.object(c, "_client_asks", lambda *_a: ("key", None)), mock.patch.object(c, "_has_new"), mock.patch.object(c, "_desk_joined"):
            self.assertIsNone(c.client_report("desk", "", "", "", home.encode()))
            self.assertIsNone(c.client_report("desk", "", "", "", (home + "near on\n").encode()))
            self.assertEqual(self.nodes_of(c), ["lime", "nashi"])
            self.assertIsNone(c.client_report("desk", "", "", "", home.encode()))
            self.assertEqual(self.nodes_of(c), [])
            # the same LAN: the ten seconds hold
            self.assertIsNone(c.client_report("desk", "", "", "", (home + "uptime 7\n").encode()))
            self.assertNotIn("uptime 7", read(clientagent.report_path(c.reports_dir, "desk")))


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
            write(os.path.join(t, "bin", name), "#!/bin/bash\n" + body % {"t": t})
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
        self.assertIn("kiwi-engine agent 10\n", sent)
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


if __name__ == "__main__":
    unittest.main()
