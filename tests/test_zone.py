"""The network's names as one file, the zone (lib/kiwiserver/zone.py, docs/design/names.md; engine step 3): what
is in it for one and for two masters, who takes it, the signed line that offers it, how a master's or a gateway's
agent takes it and keeps it, and how their Pi-holes answer from it once the agent holds one (backlog 4, PR 5: the
records out of their render, kiwi-stack's view instead). view() below is the reference for that view."""
import argparse
import contextlib
import copy
import io
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import time
import unittest
from unittest import mock

import yaml

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_orders import REPLY  # noqa: E402
from test_kiwiserver import Base, apart, have, write  # noqa: E402

from kiwiserver import atrest, cli, config, control as controlmod, machineagent as agent, pieces, remote, roles as rolesmod, util, zone  # noqa: E402

LIB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "roles", "common", "lib.sh")
PARTNER = {"endpoint": "198.51.100.9", "public_key": "cGFydG5lci1wdWJsaWMta2V5LW5vdC1yZWFsLTAwMDA9", "mesh": "10.10.0.0/16",
           "domain": "internal", "dns": "10.10.0.1", "share": ["cloud.sh3"], "from": []}


def rows(text):
    """{(kind, name): [fields after the name]} of a zone, and its header."""
    lines = text.splitlines()
    return lines[0].split("\t"), {tuple(x.split("\t")[:2]): x.split("\t")[2:] for x in lines[1:]}


def names_file(bundle):
    """[(address, name)] of a machine's names files as its Pi-hole reads them today (fleet.hosts.j2, moving.hosts.j2)."""
    out = []
    for rel in ("%s-pihole/names/kiwi.hosts" % bundle.prefix, cli.MOVING_FILE % bundle.prefix):
        text = bundle.files.get(rel, ("",))[0]
        out += [tuple(x.split()) for x in (text if isinstance(text, str) else text.decode()).splitlines()
                if x.strip() and not x.startswith("#")]
    return sorted(out)


def view(text, me=""):
    """A server's answers from the zone, as kiwi-stack works them out: every name at its one address, the first column;
    with `me` the column of that master (a second master's range for phones). One address for a name: its last line's."""
    head, recs = rows(text)
    col = head[3:].index(me) if me in head[3:] else 0
    return sorted((f[3 + col], name) for (kind, name), f in recs.items() if kind == "A")


class HostsDirs:
    """dnsmasq's `hostsdir` as Pi-hole's FTL carries it (pi-hole/FTL src/dnsmasq/inotify.c and cache.c, Dec 2026), for the
    Pi-hole of a test: every file of a watched folder has an index of its own (dyndir_addhosts); a name at an address that
    a hosts file gave already is not kept again (add_hosts_entry: "Remove duplicates in hosts files"); an event for a file
    (IN_CLOSE_WRITE, IN_MOVED_TO, IN_DELETE; a name with a dot in front is skipped) drops what that file gave
    (cache_remove_uid) and, unless it went, reads it again. The events are the kernel's (inotify), in the order the writes
    made them; a file is read as it is when they are taken (`take`, after each step)."""
    MASK = 0x8 | 0x80 | 0x200       # IN_CLOSE_WRITE | IN_MOVED_TO | IN_DELETE

    def __init__(self, *folders):
        import ctypes
        self.libc = ctypes.CDLL(None, use_errno=True)
        self.fd = self.libc.inotify_init1(os.O_NONBLOCK)
        if self.fd < 0:
            raise unittest.SkipTest("no inotify here")
        self.folders, self.index, self.cache = {}, {}, []           # wd: folder; path: index; [(name, address, index)]
        for d in folders:
            self.folders[self.libc.inotify_add_watch(self.fd, d.encode(), self.MASK)] = d
            for n in sorted(os.listdir(d)):
                if not n.startswith(".") and os.path.isfile(os.path.join(d, n)):
                    self.read(os.path.join(d, n))

    def close(self):
        os.close(self.fd)

    def read(self, path):
        i = self.index.setdefault(path, len(self.index) + 1)
        for line in util.read_text(path).splitlines():
            f = line.split("#", 1)[0].split()
            for name in f[1:]:
                if not any(c[0] == name and c[1] == f[0] for c in self.cache):
                    self.cache.append((name, f[0], i))

    def take(self):
        import struct
        try:
            data = os.read(self.fd, 1 << 16)
        except BlockingIOError:
            return
        at = 0
        while at < len(data):
            wd, mask, _cookie, n = struct.unpack_from("iIII", data, at)
            name = data[at + 16:at + 16 + n].rstrip(b"\0").decode()
            at += 16 + n
            if not name or name.startswith(".") or name.endswith("~"):
                continue
            path = os.path.join(self.folders[wd], name)
            i = self.index.setdefault(path, len(self.index) + 1)
            self.cache = [c for c in self.cache if c[2] != i]
            if not mask & 0x200 and os.path.isfile(path):
                self.read(path)

    def answers(self):
        return sorted({(c[1], c[0]) for c in self.cache})


class TestZone(Base):
    def setUp(self):
        super().setUp()
        write(os.path.join(self.tmp, "secrets", "seed"), "S" * 32)
        write(os.path.join(self.tmp, "federation.yaml"), yaml.safe_dump({"other": PARTNER}))
        for stem, addr in (("papaya.kiwi", "10.8.0.30"), ("papaya.kiwi@gate-b", "10.9.0.30"),
                           ("m1.kiwi", "10.8.0.6"), ("m1.kiwi@gate-b", "10.9.0.6")):
            write(os.path.join(self.tmp, "secrets", stem + ".conf"), "[Interface]\nAddress = %s/24\n" % addr)

    def network(self, two=False):
        """A master (two: and a second one in use), a site's gateway with records of its own, a node at another site
        whose vault is kept ready on lychee, and Jabber at home under a public name (its ports at the mesh address only)."""
        def node(ip, mods, **more):
            return dict({"vpn_ip": ip, "vpn-client": {"wireguard_config": "secrets/wg.conf"}, "modules": mods}, **more)
        hosts = {
            "gate": {"role": "master", "network": {"dhcp": True}, "master": self.master()},
            "m1": {"role": "node", "network": {"address": "192.168.1.6/24"},
                   "node": self.node_gw(dns={"pihole_password": "p",
                                             "extra_records": {"nas.kiwi": "192.168.1.50", "printer.lan": "192.168.1.51"}})},
            "papaya": {"role": "node", "network": {"address": "192.168.2.30/24", "site": "office"}, "keep_ready": {"vault": "lychee"},
                       "node": node("10.8.0.30", ["vpn-client", "reverse-proxy", "vault"])},
            "lychee": {"role": "node", "network": {"dhcp": True}, "node": node("10.8.0.61", ["vpn-client", "reverse-proxy"])},
            "quince": {"role": "node", "network": {"address": "192.168.1.40/24"},
                       "node": node("10.8.0.40", ["vpn-client", "reverse-proxy", "xmpp"],
                                    **{"reverse-proxy": {"public": True}, "xmpp": {"xmpp_domain": "chat.example.org"}})}}
        if two:
            hosts["gate-b"] = {"role": "master", "network": {"dhcp": True}, "master": self.master(mesh_subnet="10.9.0.0/16")}
        d = self.base_defaults(network={"dhcp": False, "gateway": "192.168.1.1"}, master={"mesh_subnet": "10.8.0.0/16"})
        f = self.fleet({"defaults": d, "hosts": hosts})
        return config.Fleet.load(f.path)

    def renderer(self, f):
        return cli.Renderer(f, self.roles, os.path.join(self.tmp, "out"), None, self.ms)

    def test_one_master(self):
        f = self.network()
        r = self.renderer(f)
        text = zone.make(f, self.roles, self.ms, r)
        head, recs = rows(text)
        self.assertEqual(head, ["kiwi-zone", "1", "kiwi", "gate"])
        self.assertEqual(recs[("A", "m1.kiwi")], ["-", "-", "-", "10.8.0.6"])        # one address; no LAN address, no site
        self.assertEqual(recs[("A", "pihole.m1.kiwi")], ["-", "-", "-", "10.8.0.6"])
        self.assertEqual(recs[("A", "papaya.kiwi")], ["-", "-", "-", "10.8.0.30"])
        self.assertEqual(recs[("A", "gate.kiwi")], ["-", "-", "-", "10.8.0.1"])                     # a master: no LAN address
        self.assertEqual(recs[("A", "lychee.kiwi")], ["-", "-", "-", "10.8.0.61"])                  # DHCP: none known
        self.assertEqual(recs[("A", "quince.kiwi")], ["-", "-", "-", "10.8.0.40"])
        self.assertEqual(recs[("A", "jabber.quince.kiwi")], ["-", "-", "mesh-only", "10.8.0.40"])
        self.assertEqual(recs[("A", "vault.papaya.kiwi")], ["-", "-", "moving", "10.8.0.30"])
        self.assertEqual(recs[("A", "nas.kiwi")], ["-", "-", "extra", "192.168.1.50"])
        self.assertEqual(recs[("TXT", "_kiwi-master.kiwi")], ["-", "-", "-", '"gate.kiwi"'])
        self.assertEqual(recs[("TXT", "10-10-0-0-16._kiwi-share.kiwi")], ["-", "-", "-", '"cloud.sh3"'])
        # a public name is the Internet's, at home and on the VPN too; a record outside the network's domain is that
        # Pi-hole's own
        self.assertNotIn("chat.example.org", text)
        self.assertNotIn("printer.lan", text)
        self.assertTrue(all(n == "kiwi" or n.endswith(".kiwi") for _k, n in recs))
        # every line as many fields; sorted; the same network makes the same text
        self.assertEqual({len(x.split("\t")) for x in text.splitlines()[1:]}, {6})
        self.assertEqual(text.splitlines()[1:], sorted(text.splitlines()[1:]))
        self.assertEqual(zone.make(config.Fleet.load(f.path), self.roles, self.ms), text)
        self.assertNotIn("S" * 32, text)
        # it holds what a Pi-hole's records hold: the same on the master and on the site's gateway
        self.assertEqual(view(text), sorted(names_file(r.script(f.hosts["gate"])[1]) + [("192.168.1.50", "nas.kiwi")]))
        self.assertEqual(view(text), sorted(x for x in names_file(r.script(f.hosts["m1"])[1]) if x[1] != "printer.lan"))

    def test_two_masters(self):
        """docs/design/one-address.md: each name at its one address, and at its place in the second master's range for
        phones with the plain WireGuard app (records_for_master), which only that master answers."""
        f = self.network(two=True)
        r = self.renderer(f)
        text = zone.make(f, self.roles, self.ms, r)
        head, recs = rows(text)
        self.assertEqual(head, ["kiwi-zone", "1", "kiwi", "gate", "gate-b"])
        self.assertEqual(recs[("A", "papaya.kiwi")], ["-", "-", "-", "10.8.0.30", "10.9.0.30"])
        self.assertEqual(recs[("A", "vault.papaya.kiwi")], ["-", "-", "moving", "10.8.0.30", "10.9.0.30"])
        self.assertEqual(recs[("A", "m1.kiwi")], ["-", "-", "-", "10.8.0.6", "10.9.0.6"])
        self.assertEqual(recs[("A", "lychee.kiwi")], ["-", "-", "-", "10.8.0.61", "10.9.0.61"])       # the same place there
        self.assertEqual(recs[("A", "nas.kiwi")], ["-", "-", "extra", "192.168.1.50", "192.168.1.50"])
        self.assertEqual(recs[("TXT", "_kiwi-master.kiwi")], ["-", "-", "-", '"gate.kiwi"', '"gate-b.kiwi"'])
        records = r.dns_records()
        for i, m in enumerate(("gate", "gate-b")):
            self.assertEqual(sorted((f2[3 + i], n) for (k, n), f2 in recs.items() if k == "A" and "extra" not in f2[2]),
                             sorted(cli.records_for_master(f, f.hosts[m], records)))
            # its records, while its agent holds no zone yet: the one addresses, on both masters
            self.assertEqual(view(text), sorted(names_file(r.script(f.hosts[m])[1]) + [("192.168.1.50", "nas.kiwi")]))
        # a text only one master has: "-" on the other
        f.hosts["gate-b"].module_settings["vpn-server"]["federation"] = {}
        self.assertEqual(rows(zone.make(f, self.roles, self.ms, r))[1][("TXT", "_kiwi-master.kiwi")], ["-", "-", "-", '"gate.kiwi"', "-"])

    @unittest.skipUnless(have("awk"), "no awk here")
    def test_kiwi_stack_works_out_the_same_view(self):
        """kiwi-stack's view of the zone (its library's ks_names_view, awk on the machine) is view()'s: every name at its
        one address, and a second master's column; for one and for two masters. A name twice in a zone (a machine's and a
        dns.extra_records line): one address, the last line's (backlog 4, 18 Dec 2026)."""
        fn = subprocess.run(["sed", "-n", "/^ks_names_view() {/,/^}/p", LIB], capture_output=True, text=True, check=True).stdout
        self.assertIn("awk", fn)
        path = os.path.join(self.tmp, "zone.tsv")

        def awk(text, master=""):
            write(path, text)
            out = subprocess.run(["bash", "-c", fn + '\nks_names_view "$0" "$1"', path, master],
                                 capture_output=True, text=True, check=True).stdout
            return sorted(tuple(x.split(" ")) for x in out.splitlines())
        for two in (False, True):
            f = self.network(two=two)
            text = zone.make(f, self.roles, self.ms, self.renderer(f))
            self.assertEqual(awk(text), view(text))
            for m in ("gate", "gate-b") if two else ("gate",):
                self.assertEqual(awk(text, m), view(text, m))
        twice = ("kiwi-zone\t1\tkiwi\tgate\nA\tnas.kiwi\t-\t-\textra\t192.168.1.50\n"
                 "A\tnas.kiwi\t-\t-\t-\t10.8.0.9\nA\tz.kiwi\t-\t-\t-\t10.8.0.3\n")
        self.assertEqual(awk(twice, "gate"), [("10.8.0.3", "z.kiwi"), ("10.8.0.9", "nas.kiwi")])
        self.assertEqual(awk(twice, "gate"), view(twice, "gate"))
        with self.assertRaises(subprocess.CalledProcessError):     # another format: no view at all
            awk("kiwi-zone\t2\tkiwi\tgate\nA\tz.kiwi\t-\t-\t-\t10.8.0.3\n", "gate")

    def test_every_machine_with_a_stack_takes_it_and_the_masters_and_the_gateways_answer_from_it(self):
        """Since backlog 4's PR 6 (18 Dec 2026) every machine with a stack fetches the zone: holding one is the sign that
        its render may move it (zone.asks). The servers among them answer from it (zone.takes, zone.view)."""
        f = self.network(two=True)
        self.assertEqual(zone.takers(f, self.roles, self.ms), ["gate", "gate-b", "lychee", "m1", "papaya", "quince"])
        r = self.renderer(f)
        r.scan()
        self.assertEqual(sorted(n for n, h in f.hosts.items() if zone.takes(h, self.roles)), ["gate", "gate-b", "m1"])
        g = self.changed(f, "lychee", role="bare")
        self.assertNotIn("lychee", zone.takers(g, self.roles, self.ms))           # no stack: nothing to move

    def control(self, f, clock=time.time):
        c = controlmod.Control(f.path, kiwi_cmd=["false"], clock=clock, run_dir=os.path.join(self.tmp, "ram"))
        locked = mock.patch.object(controlmod.Control, "locked", lambda _self: False)
        locked.start()
        self.addCleanup(locked.stop)
        return c

    def agent_sig(self, key, text):
        """The agent's own check (machineagent.SCRIPT's sig): an HMAC with its key read from a file (unitsh.HMAC)."""
        from kiwiserver import unitsh
        line = unitsh.HMAC + "\n" + re.search(r"(?m)^sig\(\) \{.*\}", agent.SCRIPT).group(0)
        d = os.path.join(self.tmp, "agent")
        write(os.path.join(d, "key"), key)
        return subprocess.run(["bash", "-c", 'd=%s\n%s\nsig' % (d, line)], input=text, capture_output=True, check=True).stdout.decode().strip()

    def test_the_control_nodes_container_knows_a_machine_added_after_it_started(self):
        """Its hosts file is a copy of the machine's from its start (16 Dec 2026: the Accounts page did not reach the
        server added that evening until the node restarted)."""
        rows = ["kiwi-zone\t1\tinternal\tgate", "A\tcloud.kumquat.internal\t-\t-\t-\t10.8.0.7", "A\tctl.internal\t-\t-\t-\t10.8.0.5",
                "A\tlime.internal\t-\t-\t-\t10.8.0.9", "A\tnashi.internal\t-\t-\t-\t10.8.0.8",
                "TXT\t_kiwi-master.internal\t-\t-\t-\t\"gate\""]
        was = "172.18.0.5\tctl.internal\n127.0.0.1\tlocalhost\n192.168.2.9\tlime.internal lime\n10.8.0.3\tnashi.internal nas\n"
        got = zone.for_hosts("\n".join(rows) + "\n", was, {"172.18.0.5"})
        self.assertEqual(got, "172.18.0.5\tctl.internal\n127.0.0.1\tlocalhost\n192.168.2.9\tlime\n10.8.0.3\tnas\n"
                         + zone.HOSTS_MARK + "\n10.8.0.7\tcloud.kumquat.internal\n10.8.0.9\tlime.internal\n10.8.0.8\tnashi.internal\n")
        self.assertEqual(zone.for_hosts("\n".join(rows) + "\n", got, {"172.18.0.5"}), got)        # the same again
        gone = zone.for_hosts("\n".join(r for r in rows if "nashi" not in r) + "\n", got, {"172.18.0.5"})
        self.assertNotIn("nashi", gone)                                                  # removed: its name goes
        self.assertIn("10.8.0.7\tcloud.kumquat.internal\n", gone)
        self.assertEqual(zone.for_hosts(rows[0] + "\n", "127.0.0.1\tlocalhost\n"), "127.0.0.1\tlocalhost\n")
        # the control node does it once its pieces are made, in its container only
        f = self.network()
        c = self.control(f)
        zone.keep(f, self.roles, self.ms, c.pieces_dir)
        hosts = os.path.join(self.tmp, "hosts")
        write(hosts, "127.0.0.1\tlocalhost\n")
        self.assertIsNone(controlmod.Control.hosts_file)            # a computer's own file is never touched
        c._know_names()
        c.hosts_file = hosts
        inode = os.stat(hosts).st_ino
        c._know_names()
        text = util.read_text(hosts)
        self.assertTrue(text.startswith("127.0.0.1\tlocalhost\n" + zone.HOSTS_MARK + "\n"), text)
        self.assertRegex(text, r"(?m)^10\.\S+\tgate\.")
        self.assertEqual(os.stat(hosts).st_ino, inode)              # written in place: it is mounted there

    @unittest.skipUnless(have("openssl"), "openssl not installed")
    def test_it_is_offered_signed_to_its_takers_only(self):
        f = self.network()
        c = self.control(f)
        self.assertIsNone(c.names_line("gate"))                         # no zone made yet
        total = zone.keep(f, self.roles, self.ms, c.pieces_dir)
        self.assertEqual(pieces.read_names(c.pieces_dir)["takers"], ["gate", "lychee", "m1", "papaya", "quince"])
        line = c.names_line("gate")
        kind, said, at, sign = line.split(" ")
        self.assertEqual((kind, said), ("names", total))
        key = agent.key(f, f.hosts["gate"])
        self.assertEqual(sign, pieces.names_signature(key, "gate", total, int(at)))
        self.assertEqual(sign, self.agent_sig(key, ("names\n%s\n%s\n%s" % ("gate", total, at)).encode()))
        self.assertNotEqual(sign, pieces.names_signature(agent.key(f, f.hosts["m1"]), "gate", total, int(at)))
        for other in ("m1", "papaya", "lychee", "quince"):                # every machine with a stack (PR 6)
            self.assertIsNotNone(c.names_line(other))
        self.assertIsNone(c.names_line("nobody"))
        # fetched as the other pieces are: a signed request, a signed answer, the checksum the line named
        when = str(int(time.time()))
        got, why = c.piece("gate", when, pieces.request_signature(key, "gate", when, "names"), "names")
        self.assertIsNone(why)
        blob, blob_sign = got
        self.assertEqual(pieces.checksum(blob), total)
        self.assertEqual(blob_sign, pieces.signature(key, blob))
        self.assertEqual(blob_sign, self.agent_sig(key, blob))
        self.assertTrue(blob.startswith(b"kiwi-zone\t1\tkiwi\tgate\n"))
        pk = agent.key(f, f.hosts["papaya"])
        self.assertEqual(c.piece("papaya", when, pieces.request_signature(pk, "papaya", when, "names"), "names")[0][0], blob)
        self.assertEqual(c.piece("gate", when, pieces.request_signature(pk, "gate", when, "names"), "names")[1],
                         "the signature is not this machine's")
        # unchanged: the same checksum, the files left alone
        before = os.path.getmtime(os.path.join(c.pieces_dir, pieces.ZONE))
        self.assertEqual(zone.keep(f, self.roles, self.ms, c.pieces_dir), total)
        self.assertEqual(os.path.getmtime(os.path.join(c.pieces_dir, pieces.ZONE)), before)
        g = self.changed(f, "lychee", role="bare")                      # a machine without a stack takes none
        zone.keep(g, self.roles, self.ms, c.pieces_dir)
        lk = agent.key(g, g.hosts["lychee"])
        self.assertIsNone(c.names_line("lychee"))
        self.assertEqual(c.piece("lychee", when, pieces.request_signature(lk, "lychee", when, "names"), "names"),
                         (None, "this machine takes no names"))

    def test_the_pieces_command_makes_it(self):
        f = self.network()
        out = os.path.join(self.tmp, "ram", "pieces")
        with mock.patch.object(cli, "check", lambda *_a, **_k: []), \
                mock.patch.object(cli.Renderer, "pieces", lambda *_a, **_k: None):      # (the machines' own pieces: elsewhere)
            cli.main(["pieces", f.path, "--out", out])
        self.assertEqual(pieces.read_names(out)["sum"], pieces.checksum(pieces.read_zone(out)))
        self.assertEqual(pieces.read_names(out)["takers"], ["gate", "lychee", "m1", "papaya", "quince"])

    # ---- the servers answer from the zone (backlog 4, PR 5; 18 Dec 2026) --------------------------------------------

    def holding(self, *names, said=True):
        """The control node's reports of its agents (KIWI_AGENT_REPORTS): each of `names` holds a zone, or (said=False)
        reports without one."""
        reports = os.path.join(self.tmp, "ram", "reports")
        for n in names:
            write(os.path.join(reports, n + ".txt"), "facts\nkiwi-engine agent 5\n" + ("kiwi-engine names %s\n" % ("ab" * 32) if said else ""))
        return mock.patch.dict(os.environ, {zone.REPORTS: reports})

    def rendered(self, f, name):
        """A machine's role script, its stack and the stack's stack.sh, from a renderer of its own."""
        h = f.hosts[name]
        script, b = self.renderer(f).script(h)
        return script, b, rolesmod.stack_manifest(h, self.roles[h.role], "VERSION", b)

    def changed(self, f, name, **block):
        """The network `f` with `name`'s fleet-file block changed (written where f's file is)."""
        data = copy.deepcopy(f.raw)
        data["hosts"][name].update(block)
        return self.fleet(data)

    def test_a_server_that_holds_the_zone_answers_from_it(self):
        """Its render leaves the network's records out of its Pi-hole's names files (moving.hosts too) and says how it
        answers instead (KS_STACK_NAMES_VIEW, in its role script and its stack.sh); what it answers is what it answered
        before, a name of dns.extra_records under the network's domain on every server now. The TXT records stay in its
        render. A machine whose agent holds no zone renders as before; an apply of the change is the stack's alone (with
        whom it asks, PR 6: tests/test_names_asked.py)."""
        f = self.network()
        text = zone.make(f, self.roles, self.ms, self.renderer(f))
        before = {n: self.rendered(f, n) for n in ("gate", "m1", "papaya")}
        for n, (script, b, sh) in before.items():                       # no reports (an apply from a computer): as before
            self.assertEqual(b.names_view, "")
            self.assertNotIn("\nKS_STACK_NAMES_VIEW=", script + sh)
        with self.holding("gate", "m1"):
            after = {n: self.rendered(f, n) for n in ("gate", "m1", "papaya")}
        script, b, sh = after["gate"]
        self.assertEqual(b.names_view, "master gate")
        self.assertIn("\nKS_STACK_NAMES_VIEW='master gate'\n", script)
        self.assertTrue(sh.endswith("\nKS_STACK_NAMES_VIEW='master gate'\nKS_STACK_NAMES_ASK='kiwi %s -'\n" % b.dns_ip), sh[-200:])
        self.assertEqual(names_file(b), [])
        self.assertNotIn(cli.MOVING_FILE % b.prefix, b.files)
        self.assertIn(cli.MOVING_FILE % b.prefix, before["gate"][1].files)
        self.assertEqual(sorted(set(names_file(b) + view(text, "gate"))),
                         sorted(set(names_file(before["gate"][1]) + [("192.168.1.50", "nas.kiwi")])))
        for _s, x, _sh in (before["gate"], after["gate"]):              # what a linked network asks: still in its render
            env = x.compose["services"]["%s-pihole" % x.prefix]["environment"]
            lines = next(e for e in env if e.startswith("FTLCONF_misc_dnsmasq_lines=")).split("=", 1)[1].split(";")
            self.assertIn("txt-record=_kiwi-master.kiwi,gate.kiwi", lines)
            self.assertIn("txt-record=10-10-0-0-16._kiwi-share.kiwi,cloud.sh3", lines)
        # what changed is the stack's: its names files (and which app they are of), the view, and the moving names' folder
        # that is no longer there
        changed = set(script.splitlines()) ^ set(before["gate"][0].splitlines())
        self.assertEqual({re.sub(r"^(KS_FILES\[[a-z]+/|KS_[A-Z_]+=).*", r"\1", x) for x in changed},
                         {"KS_FILES[stack/", "KS_FILES[quadlet/", "KS_STACK_NAMES_VIEW=", "KS_STACK_FILES=", "KS_STACK_DIRS=", "KS_STACK_LIVE=",
                          "KS_STACK_NAMES_ASK=", "KS_STACK_HOSTS=", "KS_STACK_APPS="})
        # the site's gateway: every name at its one address; its own other records stay
        script, b, sh = after["m1"]
        self.assertEqual(b.names_view, "one")
        self.assertIn("KS_STACK_NAMES_VIEW='one'", sh)
        self.assertEqual(names_file(b), [("192.168.1.50", "nas.kiwi"), ("192.168.1.51", "printer.lan")])
        self.assertEqual(sorted(set(names_file(b) + view(text))), names_file(before["m1"][1]))
        self.assertEqual(after["papaya"], (before["papaya"][0], after["papaya"][1], before["papaya"][2]))
        self.assertEqual(after["papaya"][1].names_view, "")

    def test_a_server_keeps_its_records_until_its_agent_holds_a_zone(self):
        f = self.network()

        def views(f, *names):
            return [self.rendered(f, n)[1].names_view for n in names]
        with self.holding("gate", "m1", said=False):            # reports, without a zone (yet)
            self.assertEqual(views(f, "gate", "m1"), ["", ""])
        with self.holding("gate"):                              # m1 has not reported
            self.assertEqual(views(f, "gate", "m1"), ["master gate", ""])
        with self.holding("gate", "m1"):
            # a Pi-hole without the network's records (dns.fleet_records off): nothing answers them there, as before
            node = dict(f.raw["hosts"]["m1"]["node"])
            node["dns"] = dict(node["dns"], fleet_records=False)
            g = self.changed(f, "m1", node=node)
            self.assertEqual(views(g, "m1"), [""])
            self.assertEqual(names_file(self.rendered(g, "m1")[1]), [("192.168.1.50", "nas.kiwi"), ("192.168.1.51", "printer.lan")])
            # a gateway on DHCP, at any site: the same view, a name has one address everywhere
            self.assertEqual(views(self.changed(f, "m1", network={"dhcp": True}), "m1"), ["one"])
            self.assertEqual(views(self.changed(f, "m1", network={"address": "192.168.1.6/24", "site": "office"}), "m1"), ["one"])

    def mesh_gateway(self):
        """Two masters in use, and the site's gateway m1 with the mesh app: a place on each master."""
        for stem, addr in (("m1.kiwi", "10.8.0.6"), ("m1.kiwi@gate-b", "10.8.0.6")):
            write(os.path.join(self.tmp, "secrets", stem + ".conf"),
                  "[Interface]\nPrivateKey = K%s\nAddress = %s/24\n[Peer]\nPublicKey = P\nAllowedIPs = 0.0.0.0/0\n"
                  "Endpoint = vpn.example.org:51820\n" % (addr, addr))
        f = self.network(two=True)
        return self.changed(f, "m1", node={"modules": ["mesh", "dns", "gateway"], "pub_iface": "eth0", "dns": {"pihole_password": "p"}})

    def test_with_two_masters_every_server_answers_the_one_address(self):
        """docs/design/one-address.md: both masters and a site's gateway answer a name with its one address. The second
        master also holds the name's place in its range for phones (its column of the zone), which kiwi-stack writes
        beside it; its own address is in the network's VPN subnet."""
        f = self.network(two=True)
        with self.holding("gate", "gate-b", "m1"):
            self.assertEqual(self.rendered(f, "gate")[1].names_view, "master gate")
            script, b, sh = self.rendered(f, "gate-b")
            self.assertEqual(b.names_view, "master gate-b")
            self.assertEqual(names_file(b), [])
            self.assertEqual(self.rendered(f, "m1")[1].names_view, "one")
            g = self.mesh_gateway()
            self.assertEqual(self.rendered(g, "m1")[1].names_view, "one")
        text = zone.make(g, self.roles, self.ms, self.renderer(g))
        self.assertEqual(rows(text)[1][("A", "gate-b.kiwi")][3:], ["10.8.0.2", "10.9.0.2"])    # (the one after the first master's)
        self.assertEqual(rows(text)[1][("A", "papaya.kiwi")][3:], ["10.8.0.30", "10.9.0.30"])
        self.assertEqual(cli.master_address(g, g.hosts["gate"]), "10.8.0.1")
        self.assertEqual(cli.master_address(g, g.hosts["gate-b"]), "10.8.0.2")

    def test_the_control_node_makes_the_pieces_again_when_a_server_takes_its_first_zone(self):
        f = self.network()
        c = self.control(f)
        zone.keep(f, self.roles, self.ms, c.pieces_dir)
        with mock.patch.object(c, "publish") as published:
            c._names_seen("m1", {"names": None})        # its first report since the node started: its pieces read it
            c._names_seen("m1", {"names": None})
            self.assertEqual(published.call_count, 0)
            c._pieces_stamp = "made"
            c._names_seen("m1", {"names": "ab" * 32})   # it took its first zone
            self.assertEqual((published.call_count, c._pieces_stamp), (1, None))
            c._names_seen("m1", {"names": "cd" * 32})   # another zone: the same pieces
            self.assertEqual(published.call_count, 1)
            c._names_seen("m1", {"names": None})        # installed anew: the records until it holds one again
            self.assertEqual(published.call_count, 2)
            for said in (None, "ab" * 32, None):        # a machine with a stack moves too (PR 6)
                c._names_seen("papaya", {"names": said})
            self.assertEqual(published.call_count, 4)
            for said in (None, "ab" * 32, None):        # one that takes no zone
                c._names_seen("nobody", {"names": said})
            self.assertEqual(published.call_count, 4)

    def test_controller_keeps_the_same_zone_view_and_resolver_after_sync(self):
        from kiwiserver import controlsync, fleetstate
        f = self.network(two=True)
        other = os.path.join(self.tmp, "node", "fleet.yaml")
        write(other, util.read_text(f.path))
        c = self.control(config.Fleet.load(other))
        write(os.path.join(f.dir, fleetstate.REMOTE), '{"url":"https://control.kiwi"}')
        api = mock.Mock()
        api.call.side_effect = lambda method, path, body: (200, {"state": c.take_state(body["steps"])})
        servers = ("gate", "gate-b", "m1")
        for name in servers:
            c._names_seen(name, {"names": "ab" * 32})
        with mock.patch.dict(os.environ, {zone.REPORTS: c.reports_dir}):
            expected = [self.rendered(f, n)[2] for n in servers]
        self.assertTrue(controlsync.trade_state(f.dir, api))
        for name, stack in zip(servers, expected):
            with self.subTest(name=name):
                self.assertIn("KS_STACK_NAMES_VIEW=", stack)
                self.assertTrue(self.rendered(f, name)[2] == stack, "controller changed the stack for " + name)
        c.take_state([["set", ["zones_held"], []]])
        self.assertNotIn("zones_held", fleetstate.read(c.fleet_dir))
        with self.holding("m1", said=False):           # a local report takes precedence
            self.assertEqual(self.rendered(f, "m1")[1].names_view, "")
        c._names_seen("m1", {"names": None})          # installed again
        self.assertTrue(controlsync.trade_state(f.dir, api))
        self.assertEqual(self.rendered(f, "m1")[1].names_view, "")
        self.assertEqual(self.rendered(f, "gate")[1].names_view, "master gate")
        for name in ("gate", "gate-b"):
            c._names_seen(name, {"names": None})
        self.assertTrue(controlsync.trade_state(f.dir, api))
        self.assertNotIn("zones_held", fleetstate.read(f.dir))
        self.assertEqual(self.rendered(f, "gate")[1].names_view, "")

    def test_who_asks_for_names_outlives_the_control_nodes_restart(self):
        """The reports are in memory: an update right after the control node's own rendered every container without its
        name servers, the next one with them, and each restarted all of them (kiwi2, 22 Dec 2026)."""
        f = self.network()
        c = self.control(f)
        said = "facts\nkiwi-engine agent 5\n"
        for name, names in (("m1", "ab" * 32), ("papaya", None)):
            os.makedirs(c.reports_dir, exist_ok=True)
            write(os.path.join(c.reports_dir, name + ".txt"), said + ("kiwi-engine names %s\n" % names if names else ""))
            c._names_seen(name, {"names": names})
        self.assertEqual([zone.holds(n, c.reports_dir) for n in ("m1", "papaya")], [True, False])
        shutil.rmtree(c.run)                                                    # restarted: its memory is empty
        c = self.control(f)
        self.assertEqual([zone.holds(n, c.reports_dir) for n in ("m1", "papaya", "nobody")], [True, False, False])
        zone.keep(f, self.roles, self.ms, c.pieces_dir)
        with mock.patch.object(c, "publish") as published:
            c._names_seen("m1", {"names": "cd" * 32})                          # as before: nothing is made again
            self.assertEqual(published.call_count, 0)
        write(os.path.join(c.reports_dir, "m1.txt"), said)                     # its report counts, once there is one
        self.assertFalse(zone.holds("m1", c.reports_dir))
        os.remove(os.path.join(c.reports_dir, "m1.txt"))
        with mock.patch.object(c, "publish") as published:
            c._names_seen("m1", {"names": None})                               # installed anew: said, and kept
            self.assertEqual(published.call_count, 1)
        self.assertFalse(zone.holds("m1", c.reports_dir))
        c._names_seen("m1", {"names": "ab" * 32})
        opened = os.path.join(c.dir, "opened.json")
        write(opened, json.dumps({n: {"boot": "b", "how": "tang"} for n in ("m1", "papaya")}))
        c._opened = None
        c._forget_reports(["m1"])                                              # taken out of the network
        self.assertEqual(list(json.loads(open(opened).read())), ["papaya"])    # (it came back with the control node's next start)
        self.assertEqual((zone.holds("m1", c.reports_dir), zone.held(c.dir)), (False, []))

    def test_an_apply_puts_the_zone_where_the_agent_keeps_it(self):
        """zone.PUT, as an apply sends it before the role script: kept as the agent keeps it (zone_take), the one before
        beside it; the same again changes nothing."""
        d = os.path.join(self.tmp, "engine", "names")
        script = zone.PUT.replace(zone.ON_MACHINE, d)
        self.assertNotEqual(script, zone.PUT)

        def put(data):
            subprocess.run(["sh", "-c", script], input=data, capture_output=True, check=True)
        put(self.zone_one)
        self.assertEqual(sorted(os.listdir(d)), ["zone.tsv"])
        self.assertEqual(os.stat(d).st_mode & 0o777, 0o700)
        self.assertEqual(os.stat(os.path.join(d, "zone.tsv")).st_mode & 0o777, 0o600)
        inode = os.stat(os.path.join(d, "zone.tsv")).st_ino
        put(self.zone_one)
        self.assertEqual((sorted(os.listdir(d)), os.stat(os.path.join(d, "zone.tsv")).st_ino), (["zone.tsv"], inode))
        put(self.zone_one + b"A\tz.kiwi\t-\t-\t-\t10.8.0.3\n")
        self.assertEqual(sorted(os.listdir(d)), ["zone.prev.tsv", "zone.tsv"])
        with open(os.path.join(d, "zone.prev.tsv"), "rb") as fh:
            self.assertEqual(fh.read(), self.zone_one)

    zone_one = b"kiwi-zone\t1\tkiwi\tgate\nA\tgate.kiwi\t-\t-\t-\t10.8.0.1\n"

    def test_an_apply_over_ssh_brings_the_zone_before_the_role(self):
        """A RAM master boots with nothing, and its agent fetches only after the role: the apply (its control node's
        watch, with the agents' reports) sends the zone first. Not to a machine whose Pi-hole has the records."""
        f = self.fleet({"defaults": self.base_defaults(), "hosts": {
            "d": {"role": "master", "target": "debian", "master": self.master()}}})
        sent = []

        def fake_run(tgt, script, data=None, runner=None, **kw):
            sent.append((script, data))
            return b"kiwi-disk luks\n" if script == atrest.PROBE else b""

        def apply():
            del sent[:]
            out, err = io.StringIO(), io.StringIO()
            with mock.patch.object(remote, "run", fake_run), mock.patch.object(remote, "run_apart", apart(lambda *a, **k: 0)), \
                    contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = cli.main(["apply", f.path, "d", "--ssh", "core@192.0.2.7"])
            self.assertEqual(rc, 0, err.getvalue())
            role = next(i for i, (s, _d) in enumerate(sent) if "role.sh" in s)
            return [d for s, d in sent[:role] if s == zone.PUT], [s for s, _d in sent[role:] if s == zone.PUT]
        self.assertEqual(apply(), ([], []))
        with self.holding("d"):
            first, later = apply()
        self.assertEqual((len(first), later), (1, []))
        self.assertTrue(first[0].startswith(b"kiwi-zone\t1\tkiwi\td\n"), first[0][:80])
        self.assertEqual(first[0], zone.make(config.Fleet.load(f.path), self.roles, self.ms).encode())
        # on the control node: the zone it serves, the one the agent is offered
        served = os.path.join(self.tmp, "ram", "pieces")
        pieces.keep_names(served, "kiwi-zone\t1\tkiwi\td\nA\td.kiwi\t-\t-\t-\t10.8.0.1\n", ["d"], 1)
        with self.holding("d"):
            self.assertEqual(apply()[0], [pieces.read_zone(served)])

    def test_a_switch_tells_a_server_that_answers_from_the_zone_at_once(self):
        """A part kept ready elsewhere switched over: the servers with the records get their moving file (RELOAD_NAMES),
        one that answers from the zone gets the zone made now and writes its view (RELOAD_ZONE); on the control node that
        zone is served at once too, so its agent fetches no older one."""
        f = self.network()
        served = os.path.join(self.tmp, "ram", "pieces")
        os.makedirs(served)
        sent = []

        def fake_run(tgt, script, data=None, **kw):
            sent.append((tgt, script, data))
            return b"kiwi-told\n"
        args = argparse.Namespace(fleet=f.path, output_dir=os.path.join(self.tmp, "out"))
        with self.holding("gate"), mock.patch.object(remote, "run", fake_run), \
                mock.patch.object(remote, "reach", lambda h, ssh=None: "admin@" + h.name):
            told = cli.point_moving_name(args, "vault.papaya.kiwi")
        self.assertEqual(sorted(told), ["gate", "m1"])
        by = {t: (s, d) for t, s, d in sent}
        self.assertTrue(by["admin@m1"][0].startswith(". /etc/kiwi-server/stack.env"))          # RELOAD_NAMES, as before
        self.assertIn(b"vault.papaya.kiwi", by["admin@m1"][1])
        script, data = by["admin@gate"]
        self.assertEqual(script, cli.RELOAD_ZONE % {"put": zone.PUT, "pihole": "km-pihole"})
        self.assertEqual(data, pieces.read_zone(served))
        self.assertIn(b"\tvault.papaya.kiwi\t", data)
        # a restored network that waits to be published: the zone is made, not served
        os.remove(os.path.join(served, pieces.ZONE))
        write(os.path.join(self.tmp, "control", "restored.json"), "{}")
        del sent[:]
        with self.holding("gate"), mock.patch.object(remote, "run", fake_run), \
                mock.patch.object(remote, "reach", lambda h, ssh=None: "admin@" + h.name):
            cli.point_moving_name(args, "vault.papaya.kiwi")
        self.assertIsNone(pieces.read_zone(served))
        self.assertTrue({t: d for t, _s, d in sent}["admin@gate"].startswith(b"kiwi-zone\t"))

    def kiwi_stack(self, body, env=(), answers=()):
        """bash with kiwi-stack's library; a `ping` that answers for `answers` only and notes whom it was asked for."""
        b = os.path.join(self.tmp, "bin")
        write(os.path.join(b, "ping"), '#!/bin/sh\nfor a; do last=$a; done\necho "$last" >> %s/pinged\n'
                                       'grep -qxF "$last" %s/answers\n' % (self.tmp, self.tmp))
        os.chmod(os.path.join(b, "ping"), 0o755)
        write(os.path.join(self.tmp, "answers"), "".join(a + "\n" for a in answers))
        if os.path.exists(os.path.join(self.tmp, "pinged")):
            os.remove(os.path.join(self.tmp, "pinged"))
        r = subprocess.run(["bash", "-c", '. "$0"\n' + body, LIB], capture_output=True, text=True,
                           env=dict(os.environ, PATH=b + ":" + os.environ["PATH"], **dict(env)))
        pinged = util.read_text(os.path.join(self.tmp, "pinged")).split() if os.path.exists(os.path.join(self.tmp, "pinged")) else []
        return r, pinged

    def answered(self, path):
        """[(address, name)] of a view kiwi-stack wrote, after its first line (what it is)."""
        lines = util.read_text(path).splitlines()
        self.assertTrue(lines[0].startswith("# kiwi-stack names: this machine's view of the network's zone"), lines[0])
        self.assertEqual(lines[1:], sorted(lines[1:]))
        return sorted(tuple(x.split(" ")) for x in lines[1:])

    @unittest.skipUnless(have("awk") and have("bash"), "no awk or bash here")
    def test_kiwi_stack_answers_every_name_at_its_one_address(self):
        f = self.network(two=True)
        text = zone.make(f, self.roles, self.ms, self.renderer(f))
        z, d = os.path.join(self.tmp, "zone.tsv"), os.path.join(self.tmp, "names")
        write(z, text)
        os.makedirs(d)
        out = os.path.join(d, "zone.hosts")
        env = {"Z": z, "D": d}

        def write_view(v, answers=()):
            return self.kiwi_stack('ks_names_write "$V" "$D" "$Z"', dict(env, V=v), answers)
        # a site's gateway and the first master: the one addresses, and nobody is asked whether it answers
        for v in ("one", "master gate"):
            r, pinged = write_view(v)
            self.assertEqual((r.returncode, pinged), (0, []), r.stderr)
            self.assertEqual(self.answered(out), view(text))
        self.assertNotIn(("192.168.1.6", "m1.kiwi"), self.answered(out))                  # no LAN address for a name
        # the second master: both addresses of a name (its dnsmasq answers by the range a question came in on)
        r, pinged = write_view("master gate-b")
        self.assertEqual((r.returncode, pinged), (0, []), r.stderr)
        self.assertEqual(self.answered(out), sorted(set(view(text) + view(text, "gate-b"))))
        self.assertRegex(r.stdout, r"^the network's names: \d+ answered here from the zone, and at their places in gate-b's range for phones\n$")
        self.assertEqual(write_view("master gate-b")[0].stdout, "")                     # the same again: nothing
        # no view: what it wrote goes, and it says so once
        r, _p = write_view("")
        self.assertEqual((r.returncode, r.stdout, os.path.exists(out)), (0, "the network's names: this machine no longer answers from the zone\n", False))
        self.assertEqual(write_view("")[0].stdout, "")
        # one it does not know, no zone, no names folder: it says so and writes nothing
        write_view("master gate")
        was = util.read_text(out)
        for bad in ("master", "master a b", "one more", "gateway home 192.168.1.0/24 gate 10.8.0.1", "other x"):
            r, _p = write_view(bad)
            self.assertEqual(r.returncode, 1, bad)
            self.assertIn("is not one this kiwi-stack knows", r.stderr, bad)
            self.assertEqual(util.read_text(out), was)
        r, _p = self.kiwi_stack('ks_names_write "master gate" "$D" "$Z.gone"', env)
        self.assertEqual(r.returncode, 1)
        self.assertIn("no zone on this machine yet", r.stderr)
        r, _p = self.kiwi_stack('ks_names_write "master gate" "$D/nothing" "$Z"', env)
        self.assertEqual(r.returncode, 1)
        self.assertIn("no names folder of a dns part", r.stderr)
        self.assertEqual(sorted(os.listdir(d)), ["zone.hosts"])                          # (no file of its own left)

    @unittest.skipUnless(have("awk") and have("bash"), "no awk or bash here")
    def test_an_apply_writes_the_view_before_the_records_go_and_drops_it_after_they_are_back(self):
        """ks_stack_unpack: before its files, the view where this machine answers from the zone (for a moment both, the
        same addresses: never none); after them, a view it no longer answers from goes. Never stops an apply."""
        f = self.network()
        text = zone.make(f, self.roles, self.ms, self.renderer(f))
        z = os.path.join(self.tmp, "zone.tsv")
        write(z, text)
        d = os.path.join(self.tmp, "stack", "km-pihole", "names")
        os.makedirs(d)
        out = os.path.join(d, "zone.hosts")
        env = {"KS_STACK_DIR": os.path.join(self.tmp, "stack"), "KS_STACK_PREFIX": "km", "KS_NAMES_ZONE": z}

        def step(phase, v, zone_file=z):
            return self.kiwi_stack("ks_stack_names %s; echo rc=$?" % phase, dict(env, KS_STACK_NAMES_VIEW=v, KS_NAMES_ZONE=zone_file))[0]
        r = step("before", "master gate")
        self.assertIn(":: the network's names: ", r.stdout)
        self.assertTrue(r.stdout.endswith("rc=0\n"))
        self.assertEqual(self.answered(out), view(text, "gate"))
        self.assertEqual(step("after", "master gate").stdout, "rc=0\n")                  # the same: nothing to say
        self.assertEqual(step("before", "").stdout, "rc=0\n")                            # back to the records: kept until
        self.assertTrue(os.path.exists(out))                                            # the files have them again
        r = step("after", "")
        self.assertIn("no longer answers from the zone", r.stdout)
        self.assertFalse(os.path.exists(out))
        self.assertEqual(step("after", "").stdout, "rc=0\n")
        # no zone on the machine yet: nothing before, a warning after; the apply goes on
        self.assertEqual(step("before", "master gate", z + ".gone").stdout, "rc=0\n")
        r = step("after", "master gate", z + ".gone")
        self.assertEqual(r.stdout, "rc=0\n")
        self.assertIn("warning: kiwi-stack: no zone on this machine yet", r.stderr)
        # a machine without a dns part
        env["KS_STACK_PREFIX"] = "kn"
        self.assertEqual((step("before", "").stdout, step("after", "").stdout), ("rc=0\n", "rc=0\n"))

    @unittest.skipUnless(have("awk") and have("bash"), "no awk or bash here")
    def test_the_pihole_answers_every_name_while_an_apply_moves_them(self):
        """The simulated network, 25 Dec 2026 (backlog 523, finding 6): after an apply a master's and the gateway's Pi-hole
        answered none of the network's names ("read zone.hosts - 20 names", "flushed 20 names read from kiwi.hosts", "read
        kiwi.hosts - 0 names") until it restarted. dnsmasq keeps a name two of its files have once, as the first one read
        (HostsDirs): the view written before the names file loses the records, then that file's change took them away. Both
        ways, step by step as an apply goes (ks_stack_unpack): the view before, the names file, the view after."""
        f = self.network()
        text = zone.make(f, self.roles, self.ms, self.renderer(f))
        z = os.path.join(self.tmp, "zone.tsv")
        write(z, text)
        p = os.path.join(self.tmp, "stack", "km-pihole")
        d, moving = os.path.join(p, "names"), os.path.join(p, "moving")
        os.makedirs(d)
        os.makedirs(moving)
        want = view(text, "gate")
        records = "# kiwi-server: the fleet's names\n" + "".join("%s %s\n" % x for x in want)
        env = {"KS_STACK_DIR": os.path.join(self.tmp, "stack"), "KS_STACK_PREFIX": "km", "KS_NAMES_ZONE": z,
               "OWN": "%s:%s" % (subprocess.check_output(["id", "-un"], text=True).strip(), subprocess.check_output(["id", "-gn"], text=True).strip())}
        names = os.path.join(d, "kiwi.hosts")

        def apply(v, body, pihole):
            """The three steps of an apply with the view `v` and the names file `body`; what the Pi-hole answers after each."""
            out = []
            for step in ("ks_stack_names before",
                         'printf %s "$BODY" > "$D/.kiwi.hosts.kiwi-new" && ks_put "$D/.kiwi.hosts.kiwi-new" "$D/kiwi.hosts" 0644 "$OWN"',
                         "ks_stack_names after"):
                r = self.kiwi_stack(step, dict(env, KS_STACK_NAMES_VIEW=v, BODY=body, D=d))[0]
                self.assertEqual(r.returncode, 0, r.stderr)
                pihole.take()
                out.append(pihole.answers())
            return out

        # from the records to the zone's view (its agent holds a zone now)
        write(names, records)
        pihole = HostsDirs(d, moving)
        self.addCleanup(pihole.close)
        self.assertEqual(pihole.answers(), want)
        self.assertEqual(apply("master gate", "# kiwi-server: the fleet's names\n", pihole), [want, want, want])
        self.assertEqual(sorted(os.listdir(d)), ["kiwi.hosts", "zone.hosts"])
        self.assertEqual(self.answered(os.path.join(d, "zone.hosts")), want)
        # the agent's view without a name its names file has too (dns.extra_records under the network's domain): kept
        gone = want[0]
        write(names, "# kiwi-server: the fleet's names\n%s %s\n" % gone)
        pihole.take()
        write(z, "".join(x + "\n" for x in text.splitlines() if x.split("\t")[:2] != ["A", gone[1]]))
        r = self.kiwi_stack('ks_names_write "master gate" "$D" "$KS_NAMES_ZONE"', dict(env, D=d))[0]
        self.assertEqual(r.returncode, 0, r.stderr)
        pihole.take()
        self.assertNotIn(gone, self.answered(os.path.join(d, "zone.hosts")))
        self.assertEqual(pihole.answers(), want)
        write(z, text)
        # and back to the records: an apply from a computer, which has no reports (zone.holds)
        self.assertEqual(apply("", records, pihole), [want, want, want])
        self.assertEqual(sorted(os.listdir(d)), ["kiwi.hosts"])                  # (no file of its own left beside it)

    @unittest.skipUnless(have("awk") and have("bash"), "no awk or bash here")
    def test_the_kiwi_stack_command_writes_the_view_its_stack_says(self):
        """`kiwi-stack names [ZONE]`, as the agent runs it at every report: STACK_NAMES_VIEW of its stack.env."""
        f = self.network()
        text = zone.make(f, self.roles, self.ms, self.renderer(f))
        z = os.path.join(self.tmp, "zone.tsv")
        write(z, text)
        os.makedirs(os.path.join(self.tmp, "stack", "km-pihole", "names"))
        env_file = os.path.join(self.tmp, "stack.env")
        cmd = os.path.join(self.tmp, "kiwi-stack")
        write(cmd, util.read_text(os.path.join(os.path.dirname(LIB), "kiwi-stack")).replace("/etc/kiwi-server/stack.env", env_file))
        out = os.path.join(self.tmp, "stack", "km-pihole", "names", "zone.hosts")
        for v, want in (("master gate", view(text, "gate")), ("", None)):
            write(env_file, 'STACK_DIR=%s\nSTACK_PREFIX=km\nSTACK_RUNTIME=podman\nSTACK_NAMES_VIEW="%s"\n' % (os.path.join(self.tmp, "stack"), v))
            r = subprocess.run(["bash", cmd, "names", z], capture_output=True, text=True, env=dict(os.environ, KIWI_STACK_LIB=LIB))
            self.assertEqual(r.returncode, 0, r.stderr)
            if want is None:
                self.assertFalse(os.path.exists(out))
            else:
                self.assertEqual(self.answered(out), want)


CURL = r"""o=; h=; url=; data=; heads=
while [ $# -gt 0 ]; do
    case $1 in
        -o) o=$2; shift ;;
        -D) h=$2; shift ;;
        -H) heads="$heads$2
"; shift ;;
        --data-binary) data=${2#@}; shift ;;
        -w|--max-time|--cacert|-X|--resolve) shift ;;
        https://*) url=$1 ;;
    esac
    shift
done
echo "$url" >> %(t)s/asked
case $url in
    */api/report) cp "$data" %(t)s/reported; cp %(t)s/answer "$o"; : > "$h"; printf 200 ;;
    */api/pieces/names)
        printf '%%s' "$heads" > %(t)s/names-asked
        if [ -f %(t)s/zone ]; then
            cp %(t)s/zone "$o"; printf 'HTTP/1.1 200 OK\r\nX-Kiwi-Sign: %%s\r\n\r\n' "$(cat %(t)s/zone.sign)" > "$h"; printf 200
        else
            echo '{"error": "no zone yet"}' > "$o"; : > "$h"; printf 404
        fi ;;
    *) : > "$o"; : > "$h"; printf 404 ;;
esac
"""


class TestAgentTakesTheZone(unittest.TestCase):
    """The agent of a master or a site's gateway takes the zone its control node's answer names (engine step 3, PR 4): the
    line checked with its key and its time, the zone fetched as a piece is, checked against the line's checksum, kept
    beside the one before; kiwi-stack is asked for its view (which does nothing until the machine's pieces say so).
    Orders and its pieces' line go on as before. The real agent script against a stand-in control node (curl)."""
    KEY = "a-machine-key-of-the-test"
    ZONE1 = b"kiwi-zone\t1\tkiwi\tgate\nA\tgate.kiwi\t-\t-\t-\t10.8.0.1\n"
    ZONE2 = b"kiwi-zone\t1\tkiwi\tgate\nA\tgate.kiwi\t-\t-\t-\t10.8.0.1\nA\tm1.kiwi\t192.168.1.6\thome\t-\t10.8.0.6\n"

    def setUp(self):
        import shutil
        import tempfile
        self.t = t = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, t, True)
        for d in ("agent", "state", "bin", "etc", "run"):
            os.makedirs(os.path.join(t, d))
        write(os.path.join(t, "agent/conf"), "URL=https://control.test\nNAME=gate\n")
        write(os.path.join(t, "agent/key"), self.KEY)
        write(os.path.join(t, "agent/ca.pem"), "")
        write(os.path.join(t, "agent/facts.sh"), "echo facts of gate\n")
        write(os.path.join(t, "etc/stack.env"), 'STACK_SERVICES="km-pihole"\n')
        stubs = {"curl": CURL,
                 "systemctl": 'echo "systemctl $*" >> %(t)s/said\n',
                 "logger": 'echo "logger $*" >> %(t)s/logged\n',
                 "flock": 'exit 0\n',
                 "kiwi-stack": 'echo "$*" >> %(t)s/views\n[ -f %(t)s/old-stack ] || exit 0\necho "usage: kiwi-stack start|stop"\nexit 1\n'}
        for name, body in stubs.items():
            write(os.path.join(t, "bin", name), "#!/bin/bash\n" + (REPLY if name == "curl" else "") + body % {"t": t})
            os.chmod(os.path.join(t, "bin", name), 0o755)
        self.agent = os.path.join(t, "bin", "kiwi-agent")
        write(self.agent, agent.SCRIPT.replace("/etc/kiwi-server/agent", t + "/agent").replace("/var/lib/kiwi-server/agent", t + "/state")
              .replace("/etc/kiwi-server/stack.env", t + "/etc/stack.env"))
        os.chmod(self.agent, 0o755)
        self.eng = os.path.join(t, "engine")

    def line(self, total, at=None, key=None, name="gate"):
        at = int(time.time()) if at is None else at
        return "names %s %d %s" % (total, at, pieces.names_signature(key or self.KEY, name, total, at))

    def answer(self, *lines):
        write(os.path.join(self.t, "answer"), "".join(x + "\n" for x in lines))

    def serve(self, blob, sign=None):
        with open(os.path.join(self.t, "zone"), "wb") as fh:
            fh.write(blob)
        write(os.path.join(self.t, "zone.sign"), sign or pieces.signature(self.KEY, blob))

    def run_agent(self):
        for f in ("logged", "asked"):
            if os.path.exists(os.path.join(self.t, f)):
                os.remove(os.path.join(self.t, f))
        r = subprocess.run([self.agent], env=dict(os.environ, PATH=self.t + "/bin:" + os.environ["PATH"], KIWI_AGENT_RUN=self.t + "/run",
                                                  KIWI_ENGINE_DIR=self.eng, KIWI_STACK_BIN=self.t + "/bin/kiwi-stack",
                                                  KIWI_PENDING_FILE=self.t + "/restart-pending"),
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)

    def read(self, name, binary=False):
        try:
            with open(os.path.join(self.t, name), "rb" if binary else "r") as fh:
                return fh.read()
        except OSError:
            return b"" if binary else ""

    def kept(self, name="zone.tsv"):
        try:
            with open(os.path.join(self.eng, "names", name), "rb") as fh:
                return fh.read()
        except OSError:
            return None

    def fetched(self):
        return [x for x in self.read("asked").split() if x.endswith("/api/pieces/names")]

    @unittest.skipUnless(have("openssl") and have("sha256sum"), "openssl or sha256sum not installed")
    def test_disk_health_never_costs_the_machine_its_report(self):
        self.answer()
        for size in (50, agent.LIMIT - 1024):
            write(os.path.join(self.t, "agent/facts.sh"), "echo 'disk_health=sda %s'\necho 'applied=yes'\necho 'other=%s'\n"
                  % ("x" * 2048, "y" * size))
            self.run_agent()
            body = self.read("reported")
            self.assertLessEqual(len(body), agent.LIMIT)
            self.assertIn("applied=yes\nother=" + "y" * size, body)
            self.assertEqual("disk_health=sda " in body, size == 50)

    @unittest.skipUnless(have("openssl") and have("sha256sum"), "openssl or sha256sum not installed")
    def test_it_takes_checks_and_keeps_the_zone(self):
        now = int(time.time())
        one, two = pieces.checksum(self.ZONE1), pieces.checksum(self.ZONE2)
        # beside an order and a pieces' line, as the control node answers (orders, want, names): those go on as before
        order = "order o1 restart km-pihole %d %s" % (now, agent.order_signature(self.KEY, "gate", "o1", "restart", "km-pihole", now))
        want = "want %s %s %d now - %s" % ("cd" * 32, "ef" * 32, now, "0" * 64)            # signed by nobody: refused, so read
        self.answer(order, want, self.line(one))
        self.serve(self.ZONE1)
        self.run_agent()
        self.assertIn("systemctl restart km-pihole.service", self.read("said"))           # the order ran
        self.assertIn("the pieces to run are not signed by the control node", self.read("logged"))
        self.assertFalse(os.path.exists(os.path.join(self.eng, "failed")))
        # fetched once, by a request signed for this machine and this kind
        self.assertEqual(len(self.fetched()), 1)
        heads = dict(x.split(": ", 1) for x in self.read("names-asked").splitlines() if ": " in x)
        self.assertEqual(heads["X-Kiwi-Host"], "gate")
        self.assertEqual(heads["X-Kiwi-Sign"], pieces.request_signature(self.KEY, "gate", heads["X-Kiwi-Time"], "names"))
        # kept for root alone; no copy before it; kiwi-stack asked for its view
        self.assertEqual(self.kept(), self.ZONE1)
        self.assertIsNone(self.kept("zone.prev.tsv"))
        self.assertEqual(os.stat(os.path.join(self.eng, "names")).st_mode & 0o777, 0o700)
        self.assertEqual(os.stat(os.path.join(self.eng, "names", "zone.tsv")).st_mode & 0o777, 0o600)
        self.assertEqual(sorted(os.listdir(os.path.join(self.eng, "names"))), ["zone.tsv"])
        took = os.path.join(self.eng, "names", "zone.tsv")
        views = self.read("views").splitlines()                         # (the order's report again, at once: twice)
        self.assertEqual(set(views), {"names " + took})
        self.assertIn("takes the network's names %s" % one, self.read("logged"))
        self.assertIn("kiwi-engine agent 13", self.read("reported").splitlines())
        # the next report says which zone it holds; the same zone is not fetched again. Its view is asked for at every
        # report (a gateway answers in the range of a master that answers now: backlog 4, 18 Dec 2026)
        self.run_agent()
        self.assertEqual(pieces.said(self.read("reported"))["names"], one)
        self.assertEqual(self.fetched(), [])
        self.assertEqual(self.read("views").splitlines(), views + ["names " + took])
        # another zone: taken, the one before kept beside it. A kiwi-stack without the verb (one from before): said once
        self.answer(self.line(two))
        self.serve(self.ZONE2)
        write(os.path.join(self.t, "old-stack"), "")
        self.run_agent()
        self.assertEqual((self.kept(), self.kept("zone.prev.tsv")), (self.ZONE2, self.ZONE1))
        self.assertEqual(self.read("views").splitlines(), views + ["names " + took] * 2)
        said = "kiwi-stack did not write this machine's view of the names: usage: kiwi-stack start|stop"
        self.assertIn(said, self.read("logged"))
        self.run_agent()
        self.assertEqual(pieces.said(self.read("reported"))["names"], two)
        self.assertEqual(len(self.read("views").splitlines()), len(views) + 3)
        self.assertNotIn(said, self.read("logged"))                     # (the same again: not logged every minute)
        os.remove(os.path.join(self.t, "old-stack"))
        self.run_agent()
        write(os.path.join(self.t, "old-stack"), "")
        self.run_agent()
        self.assertIn(said, self.read("logged"))                        # after a view that was written: anew

    @unittest.skipUnless(have("openssl") and have("sha256sum"), "openssl or sha256sum not installed")
    def test_what_it_does_not_take(self):
        now = int(time.time())
        one, three = pieces.checksum(self.ZONE1), pieces.checksum(b"kiwi-zone\t1\tkiwi\tgate\n")
        self.answer(self.line(one))
        self.serve(self.ZONE1)
        self.run_agent()
        self.assertEqual(self.kept(), self.ZONE1)

        def nothing(logged):
            self.assertEqual((self.kept(), self.kept("zone.prev.tsv")), (self.ZONE1, None))
            self.assertEqual(sorted(os.listdir(os.path.join(self.eng, "names"))), ["zone.tsv"])
            self.assertEqual(set(self.read("views").splitlines()), {"names " + os.path.join(self.eng, "names", "zone.tsv")})
            if logged:
                self.assertIn(logged, self.read("logged"))
        # a line not signed with its key, or for another machine: left, not fetched
        for line in (self.line(three, key="another machine's key"), self.line(three, name="m1"),
                     "names %s %d %s" % (three, now, "0" * 64)):
            self.answer(line)
            self.run_agent()
            self.assertEqual(self.fetched(), [])
            nothing("the network's names are not signed by the control node: left")
        # an old line (another 900 s ago), or one from the future: left
        for at in (now - 1000, now + 600):
            self.answer(self.line(three, at=at))
            self.run_agent()
            self.assertEqual(self.fetched(), [])
            nothing(None)
        # a zone that is not the one the line names, one not signed by the control node, none at all: not kept
        self.answer(self.line(three))
        for blob, sign, said in ((self.ZONE2, None, "the names piece is not the one asked for"),
                                 (b"kiwi-zone\t1\tkiwi\tgate\n", "0" * 64, "the names piece is not signed by the control node"),
                                 (None, None, "the control node did not give the names piece (404)")):
            if blob is None:
                os.remove(os.path.join(self.t, "zone"))
            else:
                self.serve(blob, sign)
            self.run_agent()
            self.assertEqual(len(self.fetched()), 1)
            nothing("the network's names did not come: " + said)
        # an answer without the line (a machine that answers for no names): nothing
        self.answer()
        self.run_agent()
        self.assertEqual(self.fetched(), [])
        nothing(None)


if __name__ == "__main__":
    unittest.main()
