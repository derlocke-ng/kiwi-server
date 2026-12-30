"""The control page's one name, control.<domain> (backlog 16, docs/design/control-twice.md): it says nothing about the
machine, so that another one can be the control node. Who has it, how rules name the page, and how the agents and the
controllers find it where the name gives no answer."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import yaml

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_orders import REPLY  # noqa: E402
from test_kiwiserver import Base, write  # noqa: E402

from kiwiserver import access, cli, clientagent, control, controlsync, federation, fleetstate, machineagent as agent, names, pieces, util, zone  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402


class Net(Base):
    def node(self, ip, *modules, **more):
        return dict({"vpn_ip": ip, "vpn-client": {"wireguard_config": "secrets/wg.conf"}, "modules": ["vpn-client", "reverse-proxy"] + list(modules)}, **more)

    def net(self, papaya=None, groups=None, **more):
        hosts = {"gate": {"role": "master", "network": {"dhcp": True}, "master": self.master(**({"vpn-server": {
                    "wg_host": "vpn.example.org", "groups": groups}} if groups else {}))},
                 "papaya": {"role": "node", "network": {"dhcp": False, "address": "192.168.1.30/24"},
                            "node": dict(self.node("10.8.0.30", "control"), **(papaya or {}))},
                 "quince": {"role": "node", "network": {"dhcp": True}, "node": self.node("10.8.0.40")}}
        hosts.update(more)
        write(os.path.join(self.tmp, "secrets", "seed"), "S" * 32)
        d = self.base_defaults(network={"dhcp": False, "gateway": "192.168.1.1"}, master={"mesh_subnet": "10.8.0.0/16"})
        return self.fleet({"defaults": d, "hosts": hosts})


class TestName(Net):
    def test_the_control_page_is_named_for_the_network(self):
        f = self.net()
        self.assertEqual(agent.url(f, self.ms), "https://control.kiwi")
        self.assertEqual(agent.url(f, None), "https://control.kiwi")
        names.assign(f, self.ms)
        self.assertEqual(f.hosts["papaya"].role_settings_raw["control"]["control_hostname"], "control.kiwi")
        self.assertIsNone(agent.url(self.net({"modules": ["vpn-client", "reverse-proxy"]}), self.ms))
        # a name set by hand counts
        f = self.net({"control": {"control_hostname": "kiwi.example.org"}})
        self.assertEqual(agent.url(f, self.ms), "https://kiwi.example.org")

    def test_a_name_something_else_has_is_refused(self):
        f = self.net(control={"role": "node", "network": {"dhcp": True}, "node": self.node("10.8.0.50")})
        with self.assertRaisesRegex(KiwiError, "control.kiwi is wanted twice: by control on papaya and by the machine control"):
            names.assign(f, self.ms)
        f = self.net(quince={"role": "node", "network": {"dhcp": True}, "node": self.node("10.8.0.40", "vault", vault={"vault_domain": "https://control.kiwi"})})
        with self.assertRaisesRegex(KiwiError, "control.kiwi is wanted twice"):
            names.assign(f, self.ms)

    def test_dns_certificate_and_rules_know_the_page_by_it(self):
        groups = {"family": {"subnet": "10.8.5.0/24", "reach": ["apps"]}, "phones": {"subnet": "10.8.6.0/24", "reach": ["control.papaya"]},
                  "ops": {"subnet": "10.8.7.0/24", "admin": True}}
        f = self.net(groups=groups)
        names.assign(f, self.ms)
        r = cli.Renderer(f, self.roles, os.path.join(self.tmp, "out"), None, self.ms)
        rec = {x.split("\t")[1]: x.split("\t")[2:] for x in zone.make(f, self.roles, self.ms, r).splitlines()[1:] if x.startswith("A\t")}
        self.assertEqual(rec["control.kiwi"], ["-", "-", "-", "10.8.0.30"])
        self.assertNotIn("control.papaya.kiwi", rec)
        host = f.hosts["papaya"]
        r.prepare(host)
        text = "\n".join(v[0] for v in r.bundle(host, self.roles["node"]).files.values() if isinstance(v[0], str) and "server_name" in v[0])
        block = text[text.index("server_name control.kiwi;"):].split("server_name", 2)[1]
        self.assertIn("10.8.5.0/24", block)                     # the apps, not the admin pages
        self.assertNotIn("10.8.6.0/24", block)                  # named for the page
        self.assertNotIn("10.8.7.0/24", block)                  # the admin pages
        found = access.machines(f, self.roles, r.dns_records(), r._admin, names.words(f, self.ms))
        papaya = next(m for m in found if m["name"] == "papaya")
        self.assertIn("control", papaya["services"])
        self.assertIn("control", papaya["admin"])
        self.assertEqual(access.canon("control.papaya", found, "kiwi"), "control.papaya")

    def test_a_rule_names_an_app_that_is_named_by_service(self):
        groups = {"guests": {"subnet": "10.8.1.0/24", "reach": ["paste.quince"]}, "work": {"subnet": "10.8.2.0/24", "reach": ["cloud.quince"]},
                  "family": {"subnet": "10.8.5.0/24", "reach": ["apps"]}}
        rules = access.node_rules(groups, "quince", "quince.kiwi", ["portainer.kiwi"], {"paste.kiwi": "paste", "portainer.kiwi": "portainer"})
        self.assertEqual(rules["names"], {"paste.kiwi": ["10.8.2.0/24"], "cloud.quince.kiwi": ["10.8.1.0/24"],
                                          "portainer.kiwi": ["10.8.1.0/24", "10.8.2.0/24", "10.8.5.0/24"]})
        self.assertEqual(rules["others"], ["10.8.1.0/24", "10.8.2.0/24"])

    def test_a_linked_network_opens_the_page_only_when_it_is_named(self):
        partner = lambda share: {"other": {"as": "10.10.0.0/16", "share": share}}       # noqa: E731
        for share, allow in ((["papaya"], []), (["control.papaya"], ["10.10.0.0/16"])):
            got = federation.admin_rules({}, partner(share), "papaya", ["control.kiwi"], "kiwi", {"control.kiwi": "control"})
            self.assertEqual(got["names"], {"control.kiwi": {"allow": allow, "deny": ["10.10.0.0/16"]}})


class TestAskingAServer(unittest.TestCase):
    """names.asked: one question to one DNS server, over real UDP."""

    def ask(self, answer):
        import socket
        import threading
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(s.close)
        s.bind(("127.0.0.1", 0))
        s.settimeout(5)
        got = []

        def serve():
            data, who = s.recvfrom(512)
            got.append(data)
            said = answer(data)
            if said is not None:
                s.sendto(said, who)
        t = threading.Thread(target=serve, daemon=True)
        t.start()
        out = names.asked("127.0.0.1", "control.kiwi", 0.5, s.getsockname()[1])
        t.join(5)
        self.assertEqual(got[0][2:], b"\x01\0\0\x01\0\0\0\0\0\0\x07control\x04kiwi\0\0\x01\0\x01")
        return out

    @staticmethod
    def records(*rows):
        import struct
        return lambda q: q[:2] + struct.pack(">HHHHH", 0x8580, 1, len(rows), 0, 0) + q[12:] + b"".join(
            name + struct.pack(">HHIH", kind, 1, 30, len(data)) + data for name, kind, data in rows)

    def test_its_addresses(self):
        here = b"\xc0\x0c"
        self.assertEqual(self.ask(self.records((here, 1, bytes([10, 8, 0, 40])))), ["10.8.0.40"])
        self.assertEqual(self.ask(self.records((here, 5, b"\x01x\0"), (b"\x01x\x04kiwi\0", 1, bytes([10, 8, 0, 40])), (here, 1, bytes([10, 9, 0, 40])))),
                         ["10.8.0.40", "10.9.0.40"])
        self.assertEqual(self.ask(self.records()), [])                      # it does not know the name

    def test_no_answer_and_a_broken_one(self):
        self.assertIsNone(self.ask(lambda q: None))
        self.assertIsNone(self.ask(lambda q: b"xx" + self.records()(q)[2:]))        # to another question
        self.assertIsNone(self.ask(lambda q: q))
        whole = self.records((b"\xc0\x0c", 1, bytes([10, 8, 0, 40])))
        for n in (0, 1, 5, 11, 30, 35):
            self.assertIn(self.ask(lambda q, n=n: whole(q)[:n]), (None, []), n)


class TestAddresses(Net):
    def test_who_asks_the_control_node_where(self):
        f = self.net(lychee={"role": "node", "network": {"dhcp": False, "address": "192.168.1.31/24"}, "node": self.node("10.8.0.31")},
                     far={"role": "node", "network": {"dhcp": True, "site": "office"}, "node": self.node("10.8.0.60")})
        at = lambda name: agent.addresses(f, f.hosts[name])       # noqa: E731
        self.assertEqual(at("lychee"), ["192.168.1.30", "10.8.0.30"])
        self.assertEqual(at("quince"), ["192.168.1.30", "10.8.0.30"])       # DHCP, the same site
        self.assertEqual(at("far"), ["10.8.0.30"])                          # another site: that address is someone else's there
        self.assertEqual(at("papaya"), [])                                  # itself
        self.assertEqual(agent.addresses(f), ["192.168.1.30", "10.8.0.30"])     # a desktop, wherever it is
        write(f.resolve_path("secrets/ca/kiwiCA.pem"), "CA\n")
        self.assertIn('URL=https://control.kiwi\nNAME=far\nAT="10.8.0.30"\n', agent.install_text(f, f.hosts["far"], self.ms))
        self.assertIn('URL=https://control.kiwi\nNAME=desk\nAT="192.168.1.30 10.8.0.30"\n',
                      clientagent.install_script(f, "desk", agent.url(f, self.ms), "CA\n"))


class TestAgent(unittest.TestCase):          # (another name of the page than control.kiwi: "NAME/WAY" in `served` and in what it asked)
    """The agents' shell for real, against a stand-in of curl: `served` holds which way ("name" or an address) answers with what."""
    CURL = "#!/bin/bash\n" + REPLY + r'''
w=name; o=; r=; n=
while [ $# -gt 0 ]; do case $1 in -o) o=$2; shift ;; --resolve) r=${2%:*}; w=${2##*:}; shift ;; https://*) n=${1#https://}; n=${n%%/*} ;; esac; shift; done
[ -z "$r" ] || [ "$r" = "$n:443" ] || exit 9
[ "$n" = control.kiwi ] || w=$n/$w
echo "$w" >> T/asked
c=$(sed -n "s|^$w ||p" T/served)
[ -n "$o" ] && echo "said $c" > "$o"
printf '%s' "${c:-000}"
[ -n "$c" ]
'''
    LAN, VPN = "192.168.1.30", "10.8.0.30"

    def setUp(self):
        self.t = tempfile.mkdtemp()
        self.addCleanup(subprocess.run, ["rm", "-rf", self.t])
        for d in ("agent", "state", "bin", "run"):
            os.makedirs(os.path.join(self.t, d))
        for name, text in (("agent/key", "k"), ("agent/ca.pem", ""), ("agent/facts.sh", "echo facts\n"),
                           ("bin/curl", self.CURL.replace("T/", self.t + "/")), ("bin/flock", "#!/bin/bash\nexit 0\n"),
                           ("bin/systemctl", '#!/bin/bash\n[ "$1" = is-system-running ] && echo stopping\nexit 0\n'),
                           ("bin/logger", '#!/bin/bash\necho "$*" >> %s/logged\n' % self.t), ("bin/kiwi-agent", agent.SCRIPT)):
            write(os.path.join(self.t, name), text)
            if name.startswith("bin/"):
                os.chmod(os.path.join(self.t, name), 0o755)
        self.conf("%s %s" % (self.LAN, self.VPN))

    def conf(self, at, name="control.kiwi"):
        write(os.path.join(self.t, "agent/conf"), 'URL=https://%s\nNAME=quince\nAT="%s"\n' % (name, at))

    def report(self, served, *args):
        """One run while {way: code} answers -> the ways it asked, in order."""
        write(os.path.join(self.t, "served"), "".join("%s %s\n" % kv for kv in served.items()))
        write(os.path.join(self.t, "asked"), "")
        r = subprocess.run([os.path.join(self.t, "bin/kiwi-agent")] + list(args), capture_output=True, text=True, timeout=60, env=dict(
            os.environ, PATH=self.t + "/bin:" + os.environ["PATH"], KIWI_AGENT_DIR=self.t + "/agent", KIWI_AGENT_STATE=self.t + "/state",
            KIWI_AGENT_RUN=self.t + "/run", KIWI_ENGINE_DIR=self.t + "/engine", KIWI_STACK_BIN=self.t + "/none"))
        self.assertEqual(r.returncode, 0, r.stderr)
        return util.read_text(os.path.join(self.t, "asked")).split()

    def kept(self):
        p = os.path.join(self.t, "state", "at")
        return util.read_text(p).strip() if os.path.exists(p) else None

    def test_a_way_that_answers_is_found_and_kept(self):
        self.assertEqual(self.report({"name": 200, self.LAN: 200}), ["name"])
        self.assertEqual(self.report({self.VPN: 200}), ["name", self.LAN, self.VPN])
        self.assertEqual(self.kept(), self.VPN)
        self.assertEqual(self.report({self.VPN: 200}), [self.VPN])               # no wait at each report
        self.assertEqual(self.report({"name": 200}), [self.VPN, "name"])         # that way is gone: the name first
        self.assertIsNone(self.kept())
        self.assertEqual(self.report({}), ["name", self.LAN, self.VPN])
        self.assertIsNone(self.kept())
        # an address the network does not have any more is dropped
        write(os.path.join(self.t, "state", "at"), "192.168.1.99\n")
        self.assertEqual(self.report({"name": 200}), ["name"])

    def test_a_web_server_without_the_page_is_no_answer(self):
        for code in (404, 421, 502, 503):
            self.assertEqual(self.report({"name": code, self.LAN: 200}), ["name", self.LAN])
            os.remove(os.path.join(self.t, "state", "at"))
        self.report({"name": 502, self.LAN: 421})
        self.assertIsNone(self.kept())
        self.assertIn("report to https://control.kiwi: 502", util.read_text(os.path.join(self.t, "logged")))        # what the name said
        self.assertEqual(self.report({"name": 403, self.LAN: 200}), ["name"])    # a refusal is the control node's answer

    def test_without_addresses_only_the_name(self):
        self.conf("")
        self.assertEqual(self.report({}), ["name"])

    def test_a_new_name_counts_once_it_took_a_report(self):
        """The control page's name changed, and the control node, applied last, does not serve it yet (22 Dec 2026)."""
        url = lambda: util.read_text(os.path.join(self.t, "state", "url")).strip()       # noqa: E731
        self.conf(self.LAN)
        self.report({"name": 200})
        self.assertEqual(url(), "https://control.kiwi")
        self.conf(self.LAN, "page.kiwi")
        new, new_lan = "page.kiwi/name", "page.kiwi/" + self.LAN
        self.assertEqual(self.report({"name": 200}), [new, new_lan, "name"])            # the new one first, each time
        self.assertEqual(self.report({self.LAN: 200}), [new, new_lan, "name", self.LAN])         # its name is gone from the DNS
        self.assertEqual(self.report({self.LAN: 200, new: 403}), [new_lan, new, "name", self.LAN])      # an answer that takes no report
        self.assertEqual(url(), "https://control.kiwi")
        self.assertIn("report to https://control.kiwi: 200", util.read_text(os.path.join(self.t, "logged")))
        # the way that answered the one before is asked of the new one too
        self.assertEqual(self.report({new_lan: 200, self.LAN: 200}), [new_lan])
        self.assertEqual(url(), "https://page.kiwi")
        self.assertEqual(self.report({}), [new_lan, new])                               # the one before is forgotten
        self.assertIn("report to https://page.kiwi: 000", util.read_text(os.path.join(self.t, "logged")))

    def test_neither_name_takes_it(self):
        self.report({"name": 200})
        self.conf("", "page.kiwi")
        self.assertEqual(self.report({}), ["page.kiwi/name", "name"])
        self.assertIn("report to https://page.kiwi: 000", util.read_text(os.path.join(self.t, "logged")))       # what the new one said
        self.assertEqual(self.report({"name": 200}, "last"), ["name"])                  # going down: the one that took the last one
        for bad in ("http://control.kiwi", "https://x y", "https://", "-o /etc/x"):      # (what is no address is not asked)
            write(os.path.join(self.t, "state", "url"), bad + "\n")
            self.assertEqual(self.report({}), ["page.kiwi/name"], bad)

    def test_the_last_report_asks_twice_at_most(self):
        self.assertEqual(self.report({self.VPN: 200}, "last"), ["name", self.LAN])

    def test_a_desktop_does_the_same(self):
        script = clientagent.SCRIPT % {"dir": "/etc/kiwi-client", "version": clientagent.VERSION, "cil": clientagent.CIL}
        self.assertIn(agent.WAYS.strip("\n"), script)
        r = subprocess.run(["bash", "-n"], input=script, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)


class TestTheNodesSide(Net):
    def node_of(self, f):
        now = [1000000.0]
        c = control.Control(f.path, run_dir=os.path.join(self.tmp, "ram"))
        c.clock = lambda: now[0]
        return c, now

    def test_a_new_name_is_old_news_after_fifteen_minutes_only(self):
        """Days of reports to the name of now, then another name is saved: every machine was said to be late at once, before
        anything was applied (a review, 23 Dec 2026)."""
        c, now = self.node_of(self.net())
        page = {"hosts": [{"name": "papaya", "control_url": "https://control.kiwi"}, {"name": "quince"}]}

        def minutes(n, at):
            for _ in range(n):
                now[0] += 60
                c.reported_to("quince", at)
                said.append(c.old_address("quince"))
            return said[-1]
        said = []
        with mock.patch.object(c, "fleet_info", lambda fresh=False: page):
            self.assertEqual(minutes(3 * 1440, "control.kiwi"), "")
            page["hosts"][0]["control_url"] = "https://page.kiwi"
            self.assertEqual(minutes(15, "control.kiwi"), "")
            self.assertEqual(set(said), {""})
            self.assertEqual(minutes(1, "control.kiwi"), "control.kiwi")
            self.assertEqual(minutes(1, "page.kiwi"), "")
            # back at the one before, long after the name changed: from then on
            self.assertEqual(minutes(60, "page.kiwi"), "")
            self.assertEqual(minutes(15, "control.kiwi"), "")
            self.assertEqual(minutes(1, "control.kiwi"), "control.kiwi")

    def test_the_control_node_that_takes_its_pieces_itself_has_the_new_address(self):
        f = self.net()
        cli.record_control_url(f, self.ms, "papaya")
        f = self.net({"control": {"control_hostname": "page.kiwi"}})
        moves = lambda: cli.control_url_moves(f, self.ms, ["quince"])       # noqa: E731
        self.assertIn("from https://control.kiwi to https://page.kiwi", moves())
        c, _now = self.node_of(f)
        sums = {"plain": "p", "secret": "s", "print": "P", "system": "S", "data": "D"}
        with mock.patch.object(pieces, "read_sums", lambda *a: sums), mock.patch.object(c, "_modules", lambda: self.ms):
            c._note_runs("quince", {"runs": ("p", "s"), "agent": 9})        # another machine's pieces say nothing of the page
            self.assertIn("until papaya is applied, which this run does not do", moves())
            c._note_runs("papaya", {"runs": ("p", "s"), "agent": 9})
        self.assertEqual(moves(), "")
        self.assertEqual(cli.fleet_state(f)["rendered"]["papaya"], "P")

    def test_a_report_of_the_start_that_is_being_erased_is_no_apply(self):
        """The lab, 25 Dec 2026: a master applied pieces in the seconds before it powered off erased, and that apply dropped its erase
        record (wipe.record). A report from another start: it was installed anew."""
        f = self.net()
        fleetstate.change(f.dir, lambda st: st.setdefault("erase", {}).__setitem__("papaya", {"step": "erased", "at": 1, "boot": "b-1"}))
        c, _now = self.node_of(f)
        sums = {"plain": "p", "secret": "s", "print": "P", "system": "S", "data": "D"}
        with mock.patch.object(pieces, "read_sums", lambda *a: sums), mock.patch.object(c, "_modules", lambda: self.ms):
            c._note_runs("papaya", {"runs": ("p", "s"), "agent": 9}, "b-1")
            self.assertNotIn("papaya", fleetstate.read(f.dir).get("applied") or {})
            c._erase_outlived("papaya", "b-1")
            self.assertIn("papaya", fleetstate.read(f.dir)["erase"])
            c._note_runs("papaya", {"runs": ("p", "s"), "agent": 9}, "b-2")
            self.assertIn("papaya", fleetstate.read(f.dir)["applied"])
        fleetstate.change(f.dir, lambda st: st.update(applied={}))
        c._erase_outlived("papaya", "b-2")
        self.assertNotIn("erase", fleetstate.read(f.dir))
        fleetstate.change(f.dir, lambda st: st.setdefault("erase", {}).__setitem__("papaya", {"step": "sent", "at": 1, "boot": "b-1"}))
        c._erase_outlived("papaya", "b-2")          # (told, not confirmed: its data disks may be gone while it started again)
        self.assertIn("papaya", fleetstate.read(f.dir)["erase"])

    def test_a_desktop_keeps_its_way_in_when_the_control_node_takes_the_new_name_itself(self):
        """23 Dec 2026: the machine's report noted the new address and forgot the one before, so the next pieces no longer
        served it, and every desktop that had not moved by then was cut off."""
        f = self.net()
        f.raw["clients"] = {"desk": {"kind": "managed"}}
        write(f.path, yaml.safe_dump(f.raw, sort_keys=False))
        write(f.resolve_path("secrets/pins.json"), json.dumps({clientagent.SIGNING % "desk": "x"}))
        cli.record_control_url(f, self.ms, "papaya")
        fleetstate.change(f.dir, lambda st: st.update(desktop_at={"desk": "control.kiwi"}))
        clients, f = f.raw["clients"], self.net({"control": {"control_hostname": "page.kiwi"}})
        f.raw["clients"] = clients
        write(f.path, yaml.safe_dump(f.raw, sort_keys=False))
        c, _now = self.node_of(f)
        sums = {"plain": "p", "secret": "s", "print": "P", "system": "S", "data": "D"}
        with mock.patch.object(pieces, "read_sums", lambda *a: sums), mock.patch.object(c, "_modules", lambda: self.ms), \
                mock.patch.object(c, "locked", lambda: False):        # (nothing is noted while the store is closed)
            c._note_runs("papaya", {"runs": ("p", "s"), "agent": 9})
            state = fleetstate.read(f.dir)
            self.assertEqual((state["control_url"], state["control_names"]), ("https://page.kiwi", ["control.kiwi"]))
            self.assertEqual(names.former(f, "page.kiwi"), ["control.kiwi"])
            # the name given away once no desktop needs it: a late report there does not take it back
            fleetstate.change(f.dir, lambda st: st.update(desktop_at={"desk": "page.kiwi"}))
            with mock.patch.object(names, "taken", lambda _f, _ms, name: name == "control.kiwi"):
                c._seen_at.clear()
                c.client_at("desk", "control.kiwi")
            self.assertEqual(fleetstate.read(f.dir)["desktop_at"], {"desk": "page.kiwi"})
            c.client_at("desk", "control.kiwi")
            self.assertEqual(fleetstate.read(f.dir)["desktop_at"], {"desk": "control.kiwi"})


class TestControllers(Net):
    def test_a_controller_without_the_vpn_asks_at_the_lan_address(self):
        self.net()
        write(os.path.join(self.tmp, controlsync.REMOTE), json.dumps({"url": "https://control.kiwi", "name": "laptop"}))
        write(os.path.join(self.tmp, controlsync.CA), "-----BEGIN CERTIFICATE-----\n")         # (written at the join)
        self.assertEqual(controlsync.home_address(self.tmp), "192.168.1.30")
        asked, answers = [], {"192.168.1.30"}

        class Api:
            def __init__(self, url, ca=None, address=None):
                self.url, self.address, self.timeout = url, address, 60

            def login(self, name, key, folder):
                asked.append(self.address)
                if self.address not in answers:
                    raise util.NamedError("control-node-silent", "%s does not answer" % self.url)

            def call(self, method, path, body=None, timeout=None):
                if self.address not in answers:
                    raise util.NamedError("control-node-silent", "%s does not answer" % self.url)
                return 200, {"role": "acting"}
        with mock.patch.object(controlsync, "Api", Api), mock.patch.object(util, "note", lambda *a, **k: None):
            self.assertEqual(controlsync.api_for(self.tmp, "key")[0].address, "192.168.1.30")
            self.assertEqual(asked, [None, "192.168.1.30"])
            answers.clear()
            with self.assertRaisesRegex(KiwiError, "does not answer"):
                controlsync.api_for(self.tmp, "key")

    def test_a_controller_takes_the_present_address(self):
        """Backlog 312: it kept the one it joined at. The control node says its page's address at each login; the controller goes
        there once it answers there, and while it does not, knows it for when the one before is silent."""
        self.net()
        old, new = "https://control.papaya.kiwi", "https://control.kiwi"
        path = os.path.join(self.tmp, controlsync.REMOTE)
        write(path, json.dumps({"url": old, "name": "laptop", "store": "s"}))
        write(os.path.join(self.tmp, controlsync.CA), "-----BEGIN CERTIFICATE-----\n")         # (written at the join)
        kept, served, said, asked = (lambda: json.loads(util.read_text(path))), {old: "acting"}, [new], []

        class Api:
            def __init__(self, url, ca=None, address=None):
                self.url, self.address, self.timeout, self.page = url, address, 60, ""

            def login(self, name, key, folder):
                self.call("POST", "")
                self.page = said[0]

            def call(self, method, path, body=None, timeout=None):
                asked.append(self.url)
                if self.address or self.url not in served:
                    raise util.NamedError("control-node-silent", "%s does not answer" % self.url)
                return 200, {"role": served[self.url]}

        def sync():
            asked.clear()
            return controlsync.api_for(self.tmp, "key")[0].url
        with mock.patch.object(controlsync, "Api", Api), mock.patch.object(util, "note", lambda *a, **k: None):
            for not_an_address in ("", "http://control.kiwi", "https://control.kiwi/x", "https://a@control.kiwi", "file:///etc/x", old):
                said[0] = not_an_address
                self.assertEqual((sync(), asked), (old, [old]))
                self.assertEqual(kept(), {"url": old, "name": "laptop", "store": "s"})
            said[0] = new
            self.assertEqual((sync(), asked), (old, [old, new]))                    # its machine is not applied yet
            self.assertEqual((kept()["url"], kept()["next"]), (old, new))
            self.assertEqual((sync(), asked), (old, [old]))                         # (not at every call)
            served[new] = "spare"                                                   # another machine that is not in charge
            with mock.patch.object(controlsync, "NEXT_EVERY", 0):
                self.assertEqual(sync(), old)
            self.assertEqual(kept()["url"], old)
            served.clear()                                                          # the one before is gone at that moment
            served[new] = "acting"
            self.assertEqual(sync(), new)
            self.assertEqual(kept(), {"url": new, "name": "laptop", "store": "s"})
            served[old] = "acting"                                                  # while both are served: the new one at once
            write(path, json.dumps({"url": old, "name": "laptop", "store": "s"}))
            self.assertEqual(sync(), old)
            self.assertEqual(kept(), {"url": new, "name": "laptop", "store": "s"})
            self.assertEqual((sync(), asked), (new, [new]))


if __name__ == "__main__":
    unittest.main()
