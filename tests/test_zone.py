"""The network's names as one file, the zone (lib/kiwiserver/zone.py, docs/design/names.md; engine step 3): what
is in it for one and for two masters, who takes it, the signed line that offers it, and that an agent of
today passes over that line. No machine uses the zone yet."""
import ipaddress
import os
import re
import subprocess
import sys
import time
import unittest
from unittest import mock

import yaml

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_kiwiserver import Base, have, write  # noqa: E402

from kiwiserver import cli, config, control as controlmod, machineagent as agent, pieces, zone  # noqa: E402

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


def view(text, me, lan=None, site="home"):
    """A server's answers from the zone, as PR 4's view will work them out: a master its own column; a gateway the
    LAN address of a machine at its own site and LAN (not for a mesh-only name), else the first master's column."""
    head, recs = rows(text)
    col = head[3:].index(me) if me in head[3:] else 0
    out = []
    for (kind, name), f in recs.items():
        if kind != "A":
            continue
        addr = f[3 + col]
        if lan and f[0] != "-" and f[1] == site and "mesh-only" not in f[2].split(",") \
                and ipaddress.ip_address(f[0]) in ipaddress.ip_interface(lan).network:
            addr = f[0]
        out.append((addr, name))
    return sorted(out)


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
        self.assertEqual(recs[("A", "m1.kiwi")], ["192.168.1.6", "home", "-", "10.8.0.6"])        # its LAN address and site
        self.assertEqual(recs[("A", "pihole.m1.kiwi")], ["192.168.1.6", "home", "-", "10.8.0.6"])
        self.assertEqual(recs[("A", "papaya.kiwi")], ["192.168.2.30", "office", "-", "10.8.0.30"])
        self.assertEqual(recs[("A", "gate.kiwi")], ["-", "-", "-", "10.8.0.1"])                     # a master: no LAN address
        self.assertEqual(recs[("A", "lychee.kiwi")], ["-", "-", "-", "10.8.0.61"])                  # DHCP: none known
        self.assertEqual(recs[("A", "quince.kiwi")], ["192.168.1.40", "home", "-", "10.8.0.40"])
        self.assertEqual(recs[("A", "jabber.quince.kiwi")], ["192.168.1.40", "home", "mesh-only", "10.8.0.40"])
        self.assertEqual(recs[("A", "vault.papaya.kiwi")], ["192.168.2.30", "office", "moving", "10.8.0.30"])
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
        # it holds what the Pi-holes hold today: the master's names, and the gateway's at its LAN
        self.assertEqual(view(text, "gate"), sorted(names_file(r.script(f.hosts["gate"])[1]) + [("192.168.1.50", "nas.kiwi")]))
        self.assertEqual(view(text, "m1", lan="192.168.1.6/24"),
                         sorted(x for x in names_file(r.script(f.hosts["m1"])[1]) if x[1] != "printer.lan"))

    def test_two_masters(self):
        """docs/design/two-masters.md: each name at its address in each master's range, as records_for_master has it."""
        f = self.network(two=True)
        r = self.renderer(f)
        text = zone.make(f, self.roles, self.ms, r)
        head, recs = rows(text)
        self.assertEqual(head, ["kiwi-zone", "1", "kiwi", "gate", "gate-b"])
        self.assertEqual(recs[("A", "papaya.kiwi")], ["192.168.2.30", "office", "-", "10.8.0.30", "10.9.0.30"])
        self.assertEqual(recs[("A", "vault.papaya.kiwi")], ["192.168.2.30", "office", "moving", "10.8.0.30", "10.9.0.30"])
        self.assertEqual(recs[("A", "m1.kiwi")], ["192.168.1.6", "home", "-", "10.8.0.6", "10.9.0.6"])
        self.assertEqual(recs[("A", "lychee.kiwi")], ["-", "-", "-", "10.8.0.61", "10.8.0.61"])       # no place on gate-b yet
        self.assertEqual(recs[("A", "nas.kiwi")], ["-", "-", "extra", "192.168.1.50", "192.168.1.50"])
        self.assertEqual(recs[("TXT", "_kiwi-master.kiwi")], ["-", "-", "-", '"gate.kiwi"', '"gate-b.kiwi"'])
        records = r.dns_records()
        for i, m in enumerate(("gate", "gate-b")):
            self.assertEqual(sorted((f2[3 + i], n) for (k, n), f2 in recs.items() if k == "A" and "extra" not in f2[2]),
                             sorted(cli.records_for_master(f, f.hosts[m], records)))
            self.assertEqual(view(text, m), sorted(names_file(r.script(f.hosts[m])[1]) + [("192.168.1.50", "nas.kiwi")]))
        # a text only one master has: "-" on the other
        f.hosts["gate-b"].module_settings["vpn-server"]["federation"] = {}
        self.assertEqual(rows(zone.make(f, self.roles, self.ms, r))[1][("TXT", "_kiwi-master.kiwi")], ["-", "-", "-", '"gate.kiwi"', "-"])

    def test_the_masters_and_the_gateways_take_it(self):
        f = self.network(two=True)
        self.assertEqual(zone.takers(f, self.roles, self.ms), ["gate", "gate-b", "m1"])

    def control(self, f, clock=time.time):
        c = controlmod.Control(f.path, kiwi_cmd=["false"], clock=clock, run_dir=os.path.join(self.tmp, "ram"))
        locked = mock.patch.object(controlmod.Control, "locked", lambda _self: False)
        locked.start()
        self.addCleanup(locked.stop)
        return c

    def agent_sig(self, key, text):
        """The agent's own check (machineagent.SCRIPT's sig): an HMAC by openssl, with its key from a file."""
        line = re.search(r"(?m)^sig\(\) \{.*\}$", agent.SCRIPT).group(0)
        d = os.path.join(self.tmp, "agent")
        write(os.path.join(d, "key"), key)
        return subprocess.run(["bash", "-c", 'd=%s\n%s\nsig' % (d, line)], input=text, capture_output=True, check=True).stdout.decode().strip()

    @unittest.skipUnless(have("openssl"), "openssl not installed")
    def test_it_is_offered_signed_to_its_takers_only(self):
        f = self.network()
        c = self.control(f)
        self.assertIsNone(c.names_line("gate"))                         # no zone made yet
        total = zone.keep(f, self.roles, self.ms, c.pieces_dir)
        self.assertEqual(pieces.read_names(c.pieces_dir)["takers"], ["gate", "m1"])
        line = c.names_line("gate")
        kind, said, at, sign = line.split(" ")
        self.assertEqual((kind, said), ("names", total))
        key = agent.key(f, f.hosts["gate"])
        self.assertEqual(sign, pieces.names_signature(key, "gate", total, int(at)))
        self.assertEqual(sign, self.agent_sig(key, ("names\n%s\n%s\n%s" % ("gate", total, at)).encode()))
        self.assertNotEqual(sign, pieces.names_signature(agent.key(f, f.hosts["m1"]), "gate", total, int(at)))
        self.assertIsNotNone(c.names_line("m1"))
        for other in ("papaya", "lychee", "quince", "nobody"):          # they answer for no names: no new line
            self.assertIsNone(c.names_line(other))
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
        self.assertEqual(c.piece("papaya", when, pieces.request_signature(pk, "papaya", when, "names"), "names"),
                         (None, "this machine answers for no names"))
        self.assertEqual(c.piece("gate", when, pieces.request_signature(pk, "gate", when, "names"), "names")[1],
                         "the signature is not this machine's")
        # unchanged: the same checksum, the files left alone
        before = os.path.getmtime(os.path.join(c.pieces_dir, pieces.ZONE))
        self.assertEqual(zone.keep(f, self.roles, self.ms, c.pieces_dir), total)
        self.assertEqual(os.path.getmtime(os.path.join(c.pieces_dir, pieces.ZONE)), before)

    def test_the_pieces_command_makes_it(self):
        f = self.network()
        out = os.path.join(self.tmp, "ram", "pieces")
        with mock.patch.object(cli, "check", lambda *_a, **_k: []), \
                mock.patch.object(cli.Renderer, "pieces", lambda *_a, **_k: None):      # (the machines' own pieces: elsewhere)
            cli.main(["pieces", f.path, "--out", out])
        self.assertEqual(pieces.read_names(out)["sum"], pieces.checksum(pieces.read_zone(out)))
        self.assertEqual(pieces.read_names(out)["takers"], ["gate", "m1"])


class TestAgentOfToday(unittest.TestCase):
    """An agent that does not know the names line passes over it: orders and its pieces' line go on as before."""
    KEY = "a-machine-key-of-the-test"

    @unittest.skipUnless(have("openssl"), "openssl not installed")
    def test_it_skips_the_names_line(self):
        import tempfile
        t = tempfile.mkdtemp()
        self.addCleanup(lambda: subprocess.run(["rm", "-rf", t]))
        for d in ("agent", "state", "bin", "etc", "run"):
            os.makedirs(os.path.join(t, d))
        write(os.path.join(t, "agent/conf"), "URL=https://control.test\nNAME=gate\n")
        write(os.path.join(t, "agent/key"), self.KEY)
        write(os.path.join(t, "agent/ca.pem"), "")
        write(os.path.join(t, "agent/facts.sh"), "echo facts of gate\n")
        write(os.path.join(t, "etc/stack.env"), 'STACK_SERVICES="km-pihole"\n')
        stubs = {"curl": 'o=; while [ $# -gt 0 ]; do case $1 in -o) o=$2; shift ;; esac; shift; done\n'
                         'cp %(t)s/answer "$o" 2>/dev/null || : > "$o"; printf 200\n',
                 "systemctl": 'echo "systemctl $*" >> %(t)s/said\n',
                 "logger": 'echo "logger $*" >> %(t)s/logged\n',
                 "flock": 'exit 0\n'}
        for name, body in stubs.items():
            write(os.path.join(t, "bin", name), "#!/bin/bash\n" + body % {"t": t})
            os.chmod(os.path.join(t, "bin", name), 0o755)
        now = int(time.time())
        total = "ab" * 32
        order = "order o1 restart km-pihole %d %s\n" % (now, agent.order_signature(self.KEY, "gate", "o1", "restart", "km-pihole", now))
        want = "want %s %s %d now - %s\n" % ("cd" * 32, "ef" * 32, now, "0" * 64)          # signed by nobody: refused, so read
        write(os.path.join(t, "answer"), "names %s %d %s\n" % (total, now, pieces.names_signature(self.KEY, "gate", total, now))
              + order + want)
        script = (agent.SCRIPT.replace("/etc/kiwi-server/agent", t + "/agent").replace("/var/lib/kiwi-server/agent", t + "/state")
                  .replace("/etc/kiwi-server/stack.env", t + "/etc/stack.env"))
        path = os.path.join(t, "bin", "kiwi-agent")
        write(path, script)
        os.chmod(path, 0o755)
        r = subprocess.run([path], env=dict(os.environ, PATH=t + "/bin:" + os.environ["PATH"], KIWI_AGENT_RUN=t + "/run",
                                            KIWI_ENGINE_DIR=t + "/engine", KIWI_STACK_BIN=t + "/no-kiwi-stack"),
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(os.path.join(t, "said")) as fh:
            self.assertIn("systemctl restart km-pihole.service", fh.read())        # the order after it ran
        with open(os.path.join(t, "logged")) as fh:
            logged = fh.read()
        self.assertIn("the pieces to run are not signed by the control node", logged)      # the want line was read
        self.assertNotIn("names", logged)
        self.assertNotIn(total, logged)
        self.assertFalse(os.path.exists(os.path.join(t, "engine", "failed")))


if __name__ == "__main__":
    unittest.main()
