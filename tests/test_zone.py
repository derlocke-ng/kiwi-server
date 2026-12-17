"""The network's names as one file, the zone (lib/kiwiserver/zone.py, docs/design/names.md; engine step 3): what
is in it for one and for two masters, who takes it, the signed line that offers it, and how a master's or a
gateway's agent takes it and keeps it. No machine uses the zone yet: kiwi-stack's view of it (`kiwi-stack names`)
waits for a setting nothing sets yet. view() below is the reference for that view."""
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

from kiwiserver import cli, config, control as controlmod, machineagent as agent, pieces, util, zone  # noqa: E402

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

    @unittest.skipUnless("\nnames_view() {" in open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "roles", "common",
                                                                  "kiwi-stack")).read() and have("awk"),
                         "the vendored kiwi-stack has no `kiwi-stack names` yet (its next release), or no awk here")
    def test_kiwi_stack_works_out_the_same_view(self):
        """kiwi-stack's view of the zone (`kiwi-stack names`, awk on the machine) is view()'s: for each master, a
        standby (its master's), and a gateway at home and one at another site; for one and for two masters."""
        stack = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "roles", "common", "kiwi-stack")
        fn = subprocess.run(["sed", "-n", "/^names_view() {/,/^}/p", stack], capture_output=True, text=True, check=True).stdout
        path = os.path.join(self.tmp, "zone.tsv")

        def awk(text, master="", site="", lan=""):
            write(path, text)
            out = subprocess.run(["bash", "-c", fn + '\nnames_view "$0" "$1" "$2" "$3"', path, master, site, lan],
                                 capture_output=True, text=True, check=True).stdout
            return [tuple(x.split(" ")) for x in out.splitlines()]
        for two in (False, True):
            f = self.network(two=two)
            text = zone.make(f, self.roles, self.ms, self.renderer(f))
            for m in ("gate", "gate-b") if two else ("gate",):
                self.assertEqual(awk(text, m), view(text, m))
            self.assertEqual(awk(text, site="home", lan="192.168.1.6/24"), view(text, "m1", lan="192.168.1.6/24"))
            self.assertEqual(awk(text, site="office", lan="192.168.2.1/24"), view(text, "x", lan="192.168.2.1/24", site="office"))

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

    def test_the_control_nodes_container_knows_a_machine_added_after_it_started(self):
        """Its hosts file is a copy of the machine's from its start (16 Dec 2026: the Accounts page did not reach the
        server added that evening until the node restarted)."""
        rows = ["kiwi-zone\t1\tinternal\tgate", "A\tcloud.kumquat.internal\t-\t-\t-\t10.8.0.7", "A\tctl.internal\t192.168.2.71\thome\t-\t10.8.0.5",
                "A\tlime.internal\t192.168.2.9\thome\t-\t10.8.0.9", "A\tnashi.internal\t-\t-\t-\t10.8.0.8",
                "TXT\t_kiwi-master.internal\t-\t-\t-\t\"gate\""]
        was = "172.18.0.5\tctl.internal\n127.0.0.1\tlocalhost\n192.168.2.9\tlime.internal lime\n10.8.0.3\tnashi.internal nas\n"
        got = zone.for_hosts("\n".join(rows) + "\n", was, {"172.18.0.5"})
        self.assertEqual(got, "172.18.0.5\tctl.internal\n127.0.0.1\tlocalhost\n192.168.2.9\tlime.internal lime\n10.8.0.3\tnas\n"
                         + zone.HOSTS_MARK + "\n10.8.0.7\tcloud.kumquat.internal\n10.8.0.8\tnashi.internal\n")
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
            write(os.path.join(t, "bin", name), "#!/bin/bash\n" + body % {"t": t})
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
        self.assertEqual(self.read("views").splitlines(), ["names " + took])
        self.assertIn("takes the network's names %s" % one, self.read("logged"))
        self.assertIn("kiwi-engine agent 5", self.read("reported").splitlines())
        # the next report says which zone it holds; the same zone is not fetched again
        self.run_agent()
        self.assertEqual(pieces.said(self.read("reported"))["names"], one)
        self.assertEqual(self.fetched(), [])
        self.assertEqual(len(self.read("views").splitlines()), 1)
        # another zone: taken, the one before kept beside it. A kiwi-stack without the verb (one from before): said
        self.answer(self.line(two))
        self.serve(self.ZONE2)
        write(os.path.join(self.t, "old-stack"), "")
        self.run_agent()
        self.assertEqual((self.kept(), self.kept("zone.prev.tsv")), (self.ZONE2, self.ZONE1))
        self.assertEqual(self.read("views").splitlines(), ["names " + took] * 2)
        self.assertIn("kiwi-stack did not write this machine's view of the names: usage: kiwi-stack start|stop", self.read("logged"))
        self.run_agent()
        self.assertEqual(pieces.said(self.read("reported"))["names"], two)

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
            self.assertEqual(len(self.read("views").splitlines()), 1)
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
