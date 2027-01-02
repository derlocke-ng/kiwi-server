"""A desktop's VPN and its kill switch (backlog 196, 18 Dec 2026; one master as two, 22 Dec 2026): kiwi-killswitch's network
file version 2 from the profile, and the machine agent's looks and its watch run for real against stand-ins: nmcli,
kiwi-killswitch, busctl, ip, curl, the tunnels' byte counters, the clock. With Auto-connect off the minute's report looks."""
import base64
import hashlib
import ipaddress
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from types import SimpleNamespace as NS
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

import desktop_keys  # noqa: E402
from kiwiserver import answers, clientagent, machtable, ui, util  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402

KEY = desktop_keys.pair("control")[1]     # the public half of what the control node signs its answers with: its profile names it
CA = "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n"
CONF_A = ("[Interface]\nPrivateKey = x\nAddress = 10.10.0.40/24\nDNS = 10.10.0.1\n[Peer]\nPublicKey = y\nPresharedKey = z\n"
          "AllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25\nEndpoint = 203.0.113.10:51820\n")
CONF_B = CONF_A.replace("DNS = 10.10.0.1", "DNS = 10.11.0.2").replace("203.0.113.10", "192.168.2.70")
MANGO = {"name": "mango", "ip": "10.79.0.30", "macs": ["52:54:00:04:d7:23"]}
ACT = "/org/freedesktop/NetworkManager/ActiveConnection/"
ONE = {"version": 2, "network": "home", "modes": ["full", "network", "off"], "default": "full", "locked": False,
       "masters": [{"name": "crumble", "vpn": "kiwi-home", "mesh": ["10.10.0.0/16"], "dns": ["10.10.0.1"], "domains": []}],
       "prefer": "crumble", "gateways": [], "auto_connect": True}


def host(name, role="node", modules=(), address=None, mesh=None):
    net = {"dhcp": False, "address": address} if address else {"dhcp": True}
    return NS(name=name, hostname=name + ".home", role=role, standby_of=None, modules=list(modules), fleet=None,
              role_settings={}, role_settings_raw={"modules": list(modules), **({"mesh_subnet": mesh} if mesh else {})}, cfg={"network": net})


class Fleet:
    """A network with the masters crumble (10.10.0.1) and, with `two`, crumble-b (10.10.0.2, its range for phones
    10.11.0.0/16); its control node damson on mango's LAN, as kiwi2's office-1 has it."""

    def __init__(self, folder, clients, two=True):
        self.dir = folder
        self.raw = {"clients": clients}
        self.defaults = {"domain": "home", "master": {"mesh_subnet": "10.10.0.0/16"}}
        ms = [host("crumble", "master", ["vpn-server"], mesh="10.10.0.0/16")]
        if two:
            ms.append(host("crumble-b", "master", ["vpn-server"], mesh="10.11.0.0/16"))
        self._masters = ms
        self.hosts = {h.name: h for h in ms + [host("damson", modules=["control"], address="10.79.0.5/24"),
                                               host("mango", modules=["gateway"], address="10.79.0.30/24")]}

    def masters(self):
        return list(self._masters)

    def mesh_default(self):
        return "10.10.0.0/16"

    def mesh_of(self, m):
        return m.role_settings_raw.get("mesh_subnet") or "10.10.0.0/16"

    def exit_order(self, address, name=""):
        return self.masters()

    def resolve_path(self, rel):
        return os.path.join(self.dir, rel)

    def name_mark(self, kind, name):
        return ()

    def pins(self):
        return {answers.PIN: "seed %s ways" % KEY}

    def derive_secret(self, *parts, length=32):
        return ("".join(parts).replace("-", "") + "x" * length)[:length]


def lines_of(body, key):
    return [line[len(key) + 1:] for line in body.decode().splitlines() if line.startswith(key + " ")]


def network_folder(test, two=True, clients=None):
    tmp = test.enterContext(tempfile.TemporaryDirectory())
    os.makedirs(os.path.join(tmp, "secrets", "ca"))
    os.makedirs(os.path.join(tmp, "secrets", "devices"))
    with open(os.path.join(tmp, "secrets", "ca", "kiwiCA.pem"), "w") as f:
        f.write(CA)
    with open(os.path.join(tmp, "secrets", "devices", "desk.conf"), "w") as f:
        f.write(CONF_A)
    if two:
        with open(os.path.join(tmp, "secrets", "devices", "desk@crumble-b.conf"), "w") as f:
            f.write(CONF_B)
    return Fleet(tmp, clients if clients is not None else {"desk": {}}, two)


class TestTheProfile(unittest.TestCase):
    """What the control node gives the desktop's agent."""

    def test_one_master_gets_the_file_version_2_as_two_do(self):
        """No version 1, and no gateways: no LAN is trusted (docs/design/pc-at-home.md)."""
        body = clientagent.profile(network_folder(self, two=False), "desk")
        self.assertEqual(json.loads(base64.b64decode(lines_of(body, "killswitch")[0])), ONE)
        self.assertEqual(lines_of(body, "master"), ["a crumble 10.10.0.1 home 10.10.0.1 10.10.0.1"])     # (its DNS server; where its connection reaches it; its own address)
        for key in ("gateway", "killswitch2", "auto_connect", "vpn_b"):
            self.assertEqual(lines_of(body, key), [], key)
        self.assertFalse(hasattr(clientagent, "killswitch_policy"))                # (the writer of version 1 is gone)

    def test_two_masters_give_both_in_one_file(self):
        body = clientagent.profile(network_folder(self), "desk")
        v2 = json.loads(base64.b64decode(lines_of(body, "killswitch")[0]))
        self.assertEqual(v2, {
            "version": 2, "network": "home", "modes": ["full", "network", "off"], "default": "full", "locked": False,
            "masters": [{"name": "crumble", "vpn": "kiwi-home", "mesh": ["10.10.0.0/16"], "dns": ["10.10.0.1"], "domains": []},
                        {"name": "crumble-b", "vpn": "kiwi-home-b", "mesh": ["10.11.0.0/16"], "dns": ["10.11.0.2"], "domains": []}],
            "prefer": "crumble", "gateways": [], "auto_connect": True})
        self.assertEqual(lines_of(body, "master"), ["a crumble 10.10.0.1 home 10.10.0.1 10.10.0.1", "b crumble-b 10.11.0.2 home 10.11.0.2 10.10.0.2"])
        # the one address alone on both connections: with its /24 on each, what goes to that range could leave through crumble-b's
        for key in ("vpn", "vpn_b"):
            self.assertIn("Address = 10.10.0.40/32\n", base64.b64decode(lines_of(body, key)[0]).decode())
        f = network_folder(self)                                                    # a master whose VPN address is not its DNS server's
        f.hosts["crumble"].overrides = {"master": {"vpn-server": {"server_ip": "10.10.0.254"}}}
        self.assertEqual(lines_of(clientagent.profile(f, "desk"), "master")[0], "a crumble 10.10.0.1 home 10.10.0.254 10.10.0.254")

    def test_a_desktop_as_it_was_added_and_a_managed_one(self):
        split = CONF_A.replace("0.0.0.0/0, ::/0", "10.10.0.0/16")
        one = [("crumble", "kiwi-home", split, "10.10.0.0/16")]
        self.assertEqual(clientagent.killswitch_masters("home", {}, one)["default"], "network")     # added without --full
        # a managed one (the owner, 22 Dec 2026): full or split as an admin set it, locked; with the choice its person picks
        # between the two and nothing else (`choice`: kiwi-killswitch 0.5.0).
        for block, modes, default, choice in (({}, ["full"], "full", None), ({"tunnel": "split"}, ["network"], "network", None),
                                              ({"tunnel": "off"}, ["off"], "off", None), ({"tunnel": False}, ["off"], "off", None),
                                              ({"tunnel_choice": True}, ["full", "network"], "full", True),
                                              ({"tunnel": "split", "tunnel_choice": True}, ["full", "network"], "network", True),
                                              ({"tunnel": "off", "tunnel_choice": True}, ["off"], "off", None)):
            m = clientagent.killswitch_masters("home", dict(block, kind="managed"), one)
            self.assertEqual((m["modes"], m["default"], m["locked"], m.get("choice")), (modes, default, True, choice), block)
            self.assertEqual(m["gateways"], [])
        for bad in ({"tunnel": "network"}, {"tunnel_choice": "maybe"}):
            with self.assertRaisesRegex(KiwiError, "tunnel"):
                clientagent.killswitch_masters("home", dict(bad, kind="managed"), one)
        # a person's own computer is never restricted
        got = clientagent.killswitch_masters("home", {"tunnel": "off", "tunnel_choice": True}, one)
        self.assertEqual((got["modes"], got["locked"], "choice" in got), (["full", "network", "off"], False, False))
        # without a kill switch there yet, its agent goes by the profile: the network's setting, not how its config was made
        for block, mode in (({}, "full"), ({"tunnel": "split"}, "split"), ({"tunnel": "off"}, "off")):
            f = network_folder(self, clients={"desk": dict(block, kind="managed")})
            self.assertEqual(lines_of(clientagent.profile(f, "desk"), "vpn_mode"), [mode])

    def test_the_file_keeps_to_kiwi_killswitchs_rules(self):
        """docs/network-masters.md there: no range, connection, name or domain twice; resolvers inside their master's
        ranges."""
        import ipaddress
        a = CONF_A.replace("0.0.0.0/0, ::/0", "10.10.0.0/16, 10.20.0.0/16")        # a linked network's range, named by both
        b = CONF_B.replace("0.0.0.0/0, ::/0", "10.11.0.0/16, 10.20.0.0/16").replace("DNS = 10.11.0.2", "DNS = 10.11.0.2, 9.9.9.9")
        v2 = clientagent.killswitch_masters("home", {"kind": "managed"}, [("crumble", "kiwi-home", a, "10.10.0.0/16"),
                                                                         ("crumble-b", "kiwi-home-b", b, "10.11.0.0/16")])
        self.assertEqual([m["mesh"] for m in v2["masters"]], [["10.10.0.0/16", "10.20.0.0/16"], ["10.11.0.0/16"]])
        self.assertEqual(v2["masters"][1]["dns"], ["10.11.0.2"])                    # (one outside its ranges is left out)
        for m in v2["masters"]:
            self.assertTrue(all(any(ipaddress.ip_address(r) in ipaddress.ip_network(n) for n in m["mesh"]) for r in m["dns"]))
        self.assertEqual((v2["modes"], v2["default"], v2["locked"]), (["full"], "full", True))     # a managed desktop's
        self.assertIsNone(clientagent.killswitch_masters("home", {}, []))

    def test_each_master_by_a_name_is_named_to_the_kill_switch(self):
        """Backlog 517 a: the kill switch looks a master's name up itself while no master has a session: `server`, the name its
        connection dials, without the port; none for a master at an address."""
        a = CONF_A.replace("203.0.113.10", "home.example.org")
        v2 = clientagent.killswitch_masters("home", {}, [("crumble", "kiwi-home", a, "10.10.0.0/16"),
                                                         ("crumble-b", "kiwi-home-b", CONF_B, "10.11.0.0/16")])
        self.assertEqual([m.get("server") for m in v2["masters"]], ["home.example.org", None])
        for bad in ("[2001:db8::1]", "-x.example.org", "a..b", "10.0.0.1"):
            self.assertEqual(clientagent._conf_server(CONF_A.replace("203.0.113.10", bad)), "", bad)

    def test_what_a_managed_desktop_may_reach_on_the_lan(self):
        one = [("crumble", "kiwi-home", CONF_A, "10.10.0.0/16")]
        block = {"kind": "managed", "lan_allow": [{"name": "Printer", "address": "192.168.1.50"}, {"name": "Lab", "address": "10.20.0.0/24", "anywhere": True}]}
        self.assertEqual(clientagent.killswitch_masters("home", block, one)["lan_allow"], block["lan_allow"])
        self.assertNotIn("lan_allow", clientagent.killswitch_masters("home", dict(block, kind=""), one))       # (its person's own: theirs to set)
        for bad in ("x", [{"address": "192.168.1.50"}], [{"name": "Web", "address": "203.0.113.5"}], [{"name": "All", "address": "0.0.0.0/0"}], [{"name": "P", "address": "192.168.1.50", "port": 9100}],
                    [{"name": 'a"b', "address": "192.168.1.50"}], [{"name": "P", "address": "192.168.1.50", "anywhere": "yes"}], [{"name": "P%d" % n, "address": "10.1.1.1"} for n in range(65)]):
            self.assertEqual(len(clientagent.tunnel_problems({"desk": {"kind": "managed", "lan_allow": bad}})), 1, bad)
        self.assertEqual(clientagent.tunnel_problems({"desk": block}), [])

    def test_the_file_is_never_over_what_the_kill_switch_takes(self):
        """One list over its limit and kiwi-killswitch refuses the whole file; a computer whose first file is refused is
        protected by nothing (the kill switch's session, 22 Dec 2026). The largest valid file is written, and the network
        is told which list, how many, and the limit."""
        self.assertEqual((clientagent.KS_MASTERS, clientagent.KS_RANGES, clientagent.KS_RESOLVERS, clientagent.KS_NODES,
                          clientagent.KS_ALLOW, clientagent.KS_BYTES), (8, 64, 8, 256, 64, 256 * 1024))       # kiwi-killswitch 0.7.0
        many = ", ".join("10.%d.%d.0/24" % (n, k) for n in range(20, 30) for k in range(10))
        conf = CONF_A.replace("0.0.0.0/0, ::/0", many).replace("DNS = 10.10.0.1", "DNS = " + ", ".join("10.10.0.%d" % n for n in range(1, 20)))
        v2 = clientagent.killswitch_masters("home", {}, [("crumble", "kiwi-home", conf, "10.10.0.0/16")])
        m = v2["masters"][0]
        self.assertEqual((len(m["mesh"]), m["mesh"][0], len(m["dns"])), (64, "10.10.0.0/16", 8))     # its own VPN subnet first
        # the largest file there can be (every list full, every name and address as long as they get) is under its size
        wide = [("m%d-%s" % (n, "x" * 59), "kiwi-%s-b" % ("n" * 50), CONF_A.replace("0.0.0.0/0, ::/0", ", ".join(
            "1%02d.1%02d.1%02d.128/25" % (n, k // 10, k % 10 + 10) for k in range(70))).replace(
            "DNS = 10.10.0.1", "DNS = " + ", ".join("1%02d.100.110.%d" % (n, 129 + k) for k in range(9))), "1%02d.100.110.128/25" % n)
            for n in range(9)]
        most = clientagent.killswitch_masters("n" * 50, {}, wide)
        self.assertEqual((len(most["masters"]), {len(x["mesh"]) for x in most["masters"]}, {len(x["dns"]) for x in most["masters"]}), (8, {64}, {8}))
        # (with the nodes the agent adds: 256, each name, key and endpoint as long as they get)
        node = {"name": "n" * 63, "key": "k" * 44, "endpoint": "192.168.100.100:65535"}
        self.assertLess(len(json.dumps(dict(most, nodes=[node] * 256))), clientagent.KS_BYTES)

    def test_a_setting_written_wrong_does_not_end_the_list(self):
        """`list --porcelain` ended with a traceback for `vip: 10.0.0.5`, and the page and the app showed no machine."""
        text = ("fleet: made-up\ndefaults:\n  domain: home\n  node: {preset: node}\nhosts:\n"
                "  gate: {role: master, target: debian, address: 192.0.2.1, master: {mesh_subnet: 10.8.0.0/16, endpoint: vpn.example.org}}\n"
                "  lime: {role: node, target: debian, address: 192.0.2.5%s}\nclients:\n  desk: {kind: managed}\n")
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        for extra in ("", ", node: {vip: 10.0.0.5}", ", node: {vip: {address: [10.0.0.5]}}"):
            d = tempfile.mkdtemp()
            self.addCleanup(shutil.rmtree, d, True)
            util.write_text(os.path.join(d, "fleet.yaml"), text % extra)
            r = subprocess.run([sys.executable, "-m", "kiwiserver", "list", os.path.join(d, "fleet.yaml"), "--porcelain"], capture_output=True, text=True,
                               env=dict(os.environ, PYTHONPATH=os.path.join(root, "lib")))
            self.assertNotIn("Traceback", r.stderr, extra)
            self.assertEqual(sorted(h["name"] for h in json.loads(r.stdout)["hosts"]), ["gate", "lime"], extra)

    def test_the_network_is_told_what_is_over_the_kill_switchs_limits(self):
        f = network_folder(self)
        self.assertEqual(clientagent.killswitch_problems(f), [])
        f.masters = lambda: [NS(name="m%d" % n) for n in range(9)]
        rows = clientagent.killswitch_over(f)
        self.assertEqual([(x["title"], x["line"]) for x in rows], [("Masters", "9 masters, the kill switch takes 8")])
        self.assertIn("more than 8 masters in use", clientagent.killswitch_problems(f)[0])

    def test_a_master_inside_another_masters_range_never_empties_the_file(self):
        """10.0.0.0/8 and 10.20.0.0/16: the second master's ranges all lay in the first one's, its mesh became [] and the
        kill switch refused the file. Each master's own VPN subnet is its own first; one that lies in another's is left out
        of the file, with its connection, and the network is refused where it is checked and where a master is added."""
        both = CONF_A.replace("0.0.0.0/0, ::/0", "10.10.0.0/16, 10.11.0.0/16")    # (a config that names both masters' ranges)
        v2 = clientagent.killswitch_masters("home", {}, [("crumble", "kiwi-home", both, "10.10.0.0/16"),
                                                         ("crumble-b", "kiwi-home-b", CONF_B, "10.11.0.0/16")])
        self.assertEqual([m["mesh"] for m in v2["masters"]], [["10.10.0.0/16"], ["10.11.0.0/16"]])
        v2 = clientagent.killswitch_masters("home", {}, [("crumble", "kiwi-home", CONF_A, "10.0.0.0/8"),
                                                         ("crumble-b", "kiwi-home-b", CONF_B, "10.20.0.0/16")])
        self.assertEqual([(m["name"], m["mesh"]) for m in v2["masters"]], [("crumble", ["10.0.0.0/8"])])
        f = network_folder(self)
        f.hosts["crumble"].role_settings_raw["mesh_subnet"] = "10.0.0.0/8"
        f.defaults["master"]["mesh_subnet"] = "10.0.0.0/8"
        f.hosts["crumble-b"].role_settings_raw["mesh_subnet"] = "10.20.0.0/16"
        body = clientagent.profile(f, "desk")
        self.assertEqual((lines_of(body, "master"), lines_of(body, "vpn_b")), (["a crumble 10.10.0.1 home 10.10.0.1 10.10.0.1"], []))
        # the network itself is refused: where the fleet file is checked, and where a master is added
        from kiwiserver import config, masters
        fleet = NS(hosts=f.hosts, mesh_of=f.mesh_of, masters=f.masters)
        said = config.Fleet._masters_problems(fleet)
        self.assertEqual(len(said), 2, said)
        self.assertIn("their ranges overlap (10.0.0.0/8, 10.20.0.0/16)", said[0])
        self.assertIn("10.20.0.0/16 is not as big as the VPN subnet 10.0.0.0/8", said[1])
        with mock.patch.object(masters, "used", lambda fleet, others=True: [("the VPN subnet of crumble", ipaddress.ip_network("10.0.0.0/8"))]):
            with self.assertRaisesRegex(KiwiError, "10.20.0.0/16 overlaps the VPN subnet of crumble"):
                masters.check_subnet(f, "10.20.0.0/16")

    def test_auto_connect_off_stays_off_and_keeps_the_file(self):
        """Its person's or the network's choice survives: the same file version 2, and the agent looks once a minute."""
        body = clientagent.profile(network_folder(self, clients={"desk": {"auto_connect": False}}), "desk")
        self.assertEqual(lines_of(body, "auto_connect"), ["off"])
        on = clientagent.profile(network_folder(self), "desk")
        for key in ("master",):
            self.assertEqual(lines_of(body, key), lines_of(on, key), key)
        self.assertEqual(lines_of(on, "auto_connect"), [])
        self.assertTrue(clientagent.auto_connect({}))
        self.assertFalse(clientagent.auto_connect({"auto_connect": False}))

    def test_what_its_report_says(self):
        got = clientagent.parse("exit_gateway lime or papaya\nauto_connect off\nexit_gateway bad\"name\nkillswitch old\n")
        self.assertEqual((got["exit_gateway"], got["auto_connect"], got["killswitch"]), ("lime or papaya", "off", "old"))
        self.assertNotIn("killswitch", clientagent.parse("killswitch 0.4.3\n"))
        masters = [{"name": "crumble", "mesh": "10.10.0.0/16", "dns": "10.10.0.1"}, {"name": "crumble-b", "mesh": "10.11.0.0/16", "dns": "10.11.0.2"}]
        self.assertEqual(machtable.desk_exit({"exit_gateway": "mango"}, masters), "mango")
        self.assertEqual(machtable.desk_exit({"exit_via": "10.11.0.2"}, masters), "crumble-b")

    def test_the_watch_is_installed_with_the_agent_and_removed_with_it(self):
        s = clientagent.install_script(Fleet(self.enterContext(tempfile.TemporaryDirectory()), {"desk": {}}), "desk", "https://control.home", CA)
        self.assertIn("kiwi_unit kiwi-client-watch.service <<'KIWI_EOF'\n[Unit]", s)
        self.assertIn("ExecStart=/usr/local/sbin/kiwi-client-agent watch\nExecStopPost=/usr/local/sbin/kiwi-client-agent forget\n", s)
        self.assertNotIn("kiwi_enable kiwi-client-watch", s)                      # (its profile enables it)
        self.assertIn("/etc/systemd/system/kiwi-client-watch.service", clientagent.SCRIPT.split('"${1:-}" = leave ]', 1)[1].split("exit 0\nfi", 1)[0])
        r = subprocess.run(["sh", "-n"], input=s, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)


class TestTheSetting(unittest.TestCase):
    """Auto-connect on a desktop's Settings, the same in Kiwi Server, on the control page and with `desktop set`."""

    def test_on_by_default_and_only_off_is_written(self):
        self.assertEqual(machtable.desk_settings({}, auto=False), {"auto_connect": False})
        self.assertEqual(machtable.desk_settings({"auto_connect": False, "kind": "managed"}, auto=True), {"kind": "managed"})
        self.assertEqual(machtable.desk_settings({"auto_connect": False}), {"auto_connect": False})     # (left as it is)
        with self.assertRaises(KiwiError):
            machtable.desk_settings({}, auto="maybe")

    def test_the_form_shows_it_with_a_place_on_the_vpn_or_while_it_is_off(self):
        v = {"name": "desk", "block": {}, "install": {}, "on_vpn": True}

        def fields(view):
            this = next(g for g in ui.desktop_settings(view)[-1]["parts"] if g["title"] == "This desktop")
            return {r["field"]["name"]: r["field"] for r in this["rows"] if r.get("field")}
        got = fields(v)
        self.assertEqual((got["auto_connect"]["kind"], got["auto_connect"]["value"]), ("switch", True))
        self.assertLessEqual(len(ui.AUTO_CONNECT_INFO), 140)
        self.assertNotIn("auto_connect", fields(dict(v, on_vpn=False)))                  # no VPN: nothing it would change
        self.assertIs(fields(dict(v, on_vpn=False, block={"auto_connect": False}))["auto_connect"]["value"], False)
        # sent back: a switch is there only when it is on
        self.assertEqual(ui.desktop_changes({}, {}, {"auto_shown": "1"}), ({"auto": False}, {}))
        self.assertEqual(ui.desktop_changes({}, {}, {"auto_shown": "1", "auto_connect": "yes"}), ({}, {}))
        self.assertEqual(ui.desktop_changes({"auto_connect": False}, {}, {"auto_shown": "1", "auto_connect": "yes"}), ({"auto": True}, {}))
        self.assertEqual(ui.desktop_changes({}, {}, {}), ({}, {}))                     # (not shown: not changed)

    def test_desktop_set_and_the_apps_changes_say_it_too(self):
        from kiwiserver import cli, form
        self.assertEqual(cli.desk_values(["auto_connect=no"]), ({"auto_connect": False}, {}))
        with self.assertRaisesRegex(KiwiError, "auto_connect=yes or auto_connect=no"):
            cli.desk_values(["auto_connect=maybe"])
        bodies, rest = form._desktop_bodies("desk", {}, {"auto_connect": False})
        self.assertEqual((bodies[0]["settings"], rest), ({"auto_connect": False}, []))
        bodies, rest = form._desktop_bodies("desk", {"auto_connect": False}, {})
        self.assertEqual(bodies[0]["settings"], {"auto_connect": True})

    def test_the_classic_drawing_has_the_switch_too(self):
        """Backlog 217: Kiwi Server's classic drawing of a desktop had no Auto-connect switch."""
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "gui", "kiwi-server-gui")) as f:
            gui = f.read()
        self.assertIn('Adw.SwitchRow(title="Auto-connect", active=auto_on, subtitle="Its VPN follows where it is")', gui)
        self.assertIn("lambda r, _p: change(auto=r.get_active())", gui)
        self.assertIn("info_button(uimod.AUTO_CONNECT_INFO)", gui)

    def test_the_tunnel_in_force_shows_on_the_desktops_page(self):
        """What the kill switch's status says (network_mode, network_choice), beside what the network set."""
        got = clientagent.parse("network_mode network\nnetwork_choice true\n")
        self.assertEqual((got["network_mode"], got["network_choice"]), ("network", True))
        self.assertEqual(clientagent.parse("network_mode loud\nnetwork_choice yes\n"), {"vpn": []})
        may = {"kind": "managed", "tunnel_choice": True}
        for facts, block, words in (
                ({}, may, None), ({"network_mode": "full"}, {}, "Full tunnel, set by its person"),
                ({"network_mode": "full", "network_choice": False}, {"kind": "managed"}, "Full tunnel, set by the network"),
                ({"network_mode": "network", "network_choice": True}, may, "Split tunnel, its person may change it"),
                ({"network_mode": "off", "killswitch": "aside 1000"}, {"kind": "managed"}, "Off on the computer itself, the network set full tunnel"),
                ({"network_mode": "off", "killswitch": "aside 1000"}, may, "Off on the computer itself, the network set full tunnel"),
                ({"network_mode": "full"}, {"kind": "managed", "tunnel": "split"}, "Full tunnel, the network set split tunnel"),
                ({"network_mode": "off"}, {"kind": "managed", "tunnel": "off"}, "Off, set by the network"),
                ({"network_mode": "full"}, {"kind": "managed", "tunnel": "loud"}, "Full tunnel, set by the network"),
                ({"network_mode": "full", "network_choice": False}, may, "Full tunnel, its person may change it once its profile is applied"),
                ({"network_mode": "full"}, may, "Full tunnel, its person may change it after the desktop's next kill switch update")):
            v = {"name": "desk", "block": block, "report": {"facts": facts, "seen": 0}, "row": {}}
            rows = [r for g in ui.desktop_overview(v, {"takes": True, "disk": "", "updates": "", "agent": ""}, 0)
                    if g.get("title") == "Status" for r in g["rows"]]
            self.assertEqual([r.get("subtitle") or r.get("sub") or r.get("value") for r in rows if r.get("title") == "Tunnel"],
                             [words] if words else [])

    def test_a_tunnel_nobody_knows_is_refused_and_can_be_repaired(self):
        """Written by hand: `validate` names it, the profile is not made with it, and the desktop's Settings still open and
        replace it (they could not be drawn; the review of 22 Dec 2026)."""
        self.assertEqual(clientagent.tunnel_problems({"a": {"kind": "managed", "tunnel": "network"}, "b": {"kind": "managed", "tunnel_choice": "on"},
                                                      "c": {"kind": "managed", "tunnel": "split"}, "d": None, "e": {"tunnel": "loud"}}),
                         ["clients.a.tunnel: one of full, split, off", "clients.b.tunnel_choice: true or false"])
        self.assertEqual(clientagent.tunnel_problems(["a"]), [])
        for bad in ({"tunnel": "network"}, {"tunnel_choice": "on"}):
            block = dict(bad, kind="managed")
            parts = ui.desktop_place({"name": "desk", "block": block, "row": {}, "install": {}}, "settings")["parts"]
            self.assertIn("Tunnel", [g.get("title") for p in parts for g in p.get("parts") or []])
            got, _install = ui.desktop_changes(block, {}, {"managed": "yes", "tunnel": "full"})
            self.assertEqual(machtable.desk_settings(block, **got), {"kind": "managed"})

    def test_a_kill_switch_that_is_too_old_shows_on_the_desktops_page(self):
        v = {"name": "desk", "block": {}, "report": {"facts": {"killswitch": "old"}, "seen": 0}, "row": {}}
        said = {"takes": True, "disk": "", "updates": "", "agent": ""}
        rows = [r for g in ui.desktop_overview(v, said, 0) if g.get("title") == "Status" for r in g["rows"]]
        self.assertEqual([r.get("subtitle") or r.get("sub") or r.get("value") for r in rows if r.get("title") == "Kill switch"],
                         ["Too old"])
        v["report"]["facts"] = {}
        rows = [r for g in ui.desktop_overview(v, said, 0) if g.get("title") == "Status" for r in g["rows"]]
        self.assertEqual([r for r in rows if r.get("title") == "Kill switch"], [])

    def test_a_refused_file_and_a_missing_kill_switch_show_on_every_surface(self):
        """Backlog 274: a freshly installed managed desktop had the network's locked file and no kill switch, its Internet
        beside the VPN, and no surface said so. And a file the kill switch refuses protects nothing: its reason shows."""
        got = clientagent.parse("killswitch refused masters: crumble: mesh: at least one network is needed\n")
        self.assertEqual(got["killswitch"], "refused masters: crumble: mesh: at least one network is needed")
        self.assertEqual(clientagent.parse("killswitch missing\n")["killswitch"], "missing")
        for bad in ("killswitch refused \x1b[31mred\n", "killswitch refused\n", "killswitch fine\n"):
            self.assertNotIn("killswitch", clientagent.parse(bad))
        self.assertIsNone(clientagent.killswitch_words({"facts": {}}))
        words = {v: clientagent.killswitch_words({"facts": {"killswitch": v}}) for v in ("missing", "refused prefer: no", "old")}
        self.assertEqual([(w[0], w[1]) for w in words.values()],
                         [("Kill switch missing", "bad"), ("Kill switch refused the network's file: prefer: no", "bad"),
                          ("Kill switch too old", "warn")])
        for w in words.values():
            self.assertLessEqual(len(w[2]), 140)
        # the desktop's own page, with the reason as the kill switch wrote it
        v = {"name": "desk", "block": {}, "report": {"facts": {"killswitch": "refused gateways: MAC needed"}, "seen": 0}, "row": {}}
        rows = [r for g in ui.desktop_overview(v, {"takes": True, "disk": "", "updates": "", "agent": ""}, 0)
                if g.get("title") == "Status" for r in g["rows"]]
        self.assertEqual([r.get("subtitle") or r.get("sub") or r.get("value") for r in rows if r.get("title") == "Kill switch"],
                         ["Refused the network's file: gateways: MAC needed"])
        # the tables: the shared look's state, the classic page's badge, Kiwi Server's line
        here = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
        for path, part in (("lib/kiwiserver/ui.py", "state = cell(ks[0], pill=ks[1], tip=ks[2])"),
                           ("lib/kiwiserver/web.py", '{% set kw = killswitch_words(c) %}{% if kw %}<span class="badge {{ kw[1] }}"'),
                           ("gui/kiwi-server-gui", "ks = clientagent.killswitch_words(report)")):
            with open(os.path.join(here, path)) as f:
                self.assertIn(part, f.read(), path)


NM_RUN = "8affdee65dfa4e808e67b2093b99aab6"
STUBS = {
    # a master's VPN address answers an echo, unless `silent` lists it (one a line): one that is gone, or about to stop
    "ping": 'echo "${@: -1}" >> T/pinged; echo "$*" >> T/ping-args; ! grep -qx "${@: -1}" T/silent 2>/dev/null',
    # the control node: the profile, signed, or the answer to a report; and the control page on the LAN (--interface)
    "curl": desktop_keys.REPLY + r'''o=; h=; u=; check=; all="$*"
while [ $# -gt 0 ]; do case $1 in -o) o=$2; shift ;; -D) h=$2; shift ;; --interface) check=1 ;; https://*) u=$1 ;; esac; shift; done
if [ -n "$check" ]; then
  echo "$all" >> T/curl-check; [ -s T/during-check ] && cp T/during-check T/sys/net/enp1s0/carrier_down_count
  [ -s T/check-says ] && exit "$(cat T/check-says)"        # (curl's own exit status: 60 a certificate that is not the network's)
  [ -e T/home-answers ] && exit 0; exit 7                  # (7: no connection)
fi
echo "$u" >> T/curl-asked; echo "$all" >> T/curl-all
# T/served: the names the control page answers at, "HOST CODE" (another: no answer; 60: a certificate that is not the network's)
n=${u#https://}; n=${n%%/*}
if [ -e T/served ]; then
  c=$(sed -n "s|^$n ||p" T/served)
  case $c in 200) ;; 60) printf 000; echo "curl: (60) SSL certificate problem" >&2; exit 60 ;; "") printf 000; exit 6 ;; *) printf '%s' "$c"; exit 0 ;; esac
fi
case $u in */api/client/profile) cp T/profile "$o"; printf "HTTP/2 200\r\nX-Kiwi-Sign: %s\r\n" "$(cat T/profile.sign)" > "$h"; printf 200 ;;
  */api/client/ca) if [ -e T/other-app ]; then echo "<html>"; else echo "-----BEGIN CERTIFICATE-----"; fi > "$o"; printf 200 ;;
  *) cp T/answer "$o" 2>/dev/null || : > "$o"; printf 200 ;; esac
''',
    # NetworkManager: its connections, which are up, and what each one's never-default, autoconnect and IPv6 part are
    # (T/nd.NAME, T/ac.NAME, T/v6.NAME: its method and rules); T/old-nm: one that knows no rule of the type unreachable
    # each connection has a UUID (of its name), and what is asked by it is written down with the name; T/twins: more of a name
    # another has, "UUID NAME", each with its own T/nd.UUID and file
    "nmcli": r'''id() { printf %s "$1" | md5sum | sed 's/^\(.\{8\}\)\(....\)\(....\)\(....\)\(.\{12\}\).*/\1-\2-\3-\4-\5/'; }
case " $* " in *" uuid "*)
  a=(); for x; do [ "$x" = uuid ] && continue; for c in $(cat T/conns); do [ "$x" = "$(id "$c")" ] && x=$c; done; a+=("$x"); done
  set -- "${a[@]}" ;;
esac
echo "nmcli $*" >> T/nm
[ "$1" = -w ] && shift 2
case "$1 $2" in "connection modify"|"connection up"|"connection delete") echo "$*" >> T/changes ;; esac
case "$*" in
  "connection delete "*) sed -i "/^$3 /d" T/twins; sed -i "/^$3$/d" T/active ;;
  "-t -f NAME,UUID,FILENAME connection show")
      while read -r u c; do echo "$c:$u:T/nmfiles/$u"; done < <(cat T/twins 2>/dev/null)
      for c in $(awk '!s[$0]++' T/conns 2>/dev/null); do echo "$c:$(id "$c"):T/nmfiles/$c"; done ;;
  "-t -f UUID connection show --active") for c in $(cat T/active 2>/dev/null); do grep -q "^$c " T/twins 2>/dev/null && echo "$c" || id "$c"; done ;;
  "connection modify "*) c=$3; shift 3
      case "$*" in *"type unreachable"*) [ -e T/old-nm ] && { echo "Error: failed to modify ipv6.routing-rules: invalid option type." >&2; exit 1; } ;; esac
      while [ $# -gt 1 ]; do
        case $1 in ipv4.never-default) [ -e "T/stubborn.$c" ] || echo "$2" > "T/nd.$c" ;;
          connection.autoconnect) echo "$2" > "T/ac.$c"; sed -i '/^autoconnect=/d' "T/nmfiles/$c" 2>/dev/null
              [ "$2" = yes ] || sed -i 's/^\[connection\]$/&\nautoconnect=false/' "T/nmfiles/$c" 2>/dev/null ;;
          wireguard.fwmark) grep -q '^fwmark=' "T/nmfiles/$c" 2>/dev/null || sed -i "s/^\[wireguard\]$/&\nfwmark=$2/" "T/nmfiles/$c" 2>/dev/null ;;
          ipv6.method) echo "$2" > "T/v6.$c" ;; ipv6.never-default|ipv6.routes|ipv6.routing-rules) echo "$1 $2" >> "T/v6.$c" ;; esac; shift 2
      done ;;
  "-g ipv4.never-default,ipv6.never-default,ipv6.routing-rules connection show "*)
      while read -r u c; do [ "$c" = "${*: -1}" ] && cat "T/nd.$u" && echo; done < <(cat T/twins 2>/dev/null)      # (of a name: all)
      cat "T/nd.${*: -1}" 2>/dev/null || echo no
      x=$(sed -n 's/^ipv6.never-default //p' "T/v6.${*: -1}" 2>/dev/null); echo "${x:-no}"
      sed -n 's/^ipv6.routing-rules //p' "T/v6.${*: -1}" 2>/dev/null | sed 's/:/\\\\:/g' ;;
  "-t -f NAME connection show") cat T/conns 2>/dev/null ;;
  "-t -f NAME,FILENAME connection show") for c in $(awk '!s[$0]++' T/conns 2>/dev/null); do echo "$c:T/nmfiles/$c"; done ;;
  "-t -f NAME connection show --active") cat T/active 2>/dev/null ;;
  "connection import type wireguard file "*) f=${*: -1}; b=$(basename "$f" .conf)
      [ -e T/import-fails ] && { rm -f T/import-fails; echo "Error: failed to import" >&2; exit 1; }     # (once)
      cp "$f" "T/imported.$b"; echo "$b" >> T/conns
      rm -f "T/nd.$b" "T/ac.$b" "T/v6.$b"; mkdir -p T/nmfiles     # (its file, as NetworkManager writes a WireGuard connection)
      { echo "[connection]"; echo "id=$b"; echo "[wireguard]"; sed -n 's/^PrivateKey = /private-key=/p' "$f"
        echo "[wireguard-peer.$(sed -n 's/^PublicKey = //p' "$f")]"; sed -n 's/^Endpoint = /endpoint=/p; s/^PresharedKey = /preshared-key=/p' "$f"
        sed -n 's/^AllowedIPs = /allowed-ips=/p' "$f" | sed 's/, */;/g; s/$/;/'; } > "T/nmfiles/$b" ;;
  "-g GENERAL.CON-PATH device show "*) cat "T/act.${*: -1}" 2>/dev/null ;;
  "connection up "*) grep -qx "$3" T/active 2>/dev/null || echo "$3" >> T/active ;;
  "connection down "*) grep -vx "$3" T/active > T/active.new; mv T/active.new T/active ;;
esac
exit 0
''',
    # the kill switch's status: T/ks-status, or what T/ks-status.sh says (one that answers to the file it reads); each asking counted
    "kiwi-killswitch": 'echo asked >> T/ks-asked\n[ -x T/ks-status.sh ] && exec T/ks-status.sh\ncat T/ks-status 2>/dev/null\n',
    # the system bus as the watch follows it: a message of several lines whenever T/ks-signal appears (the kill switch's Changed,
    # or its name with a new owner)
    "busctl": r'''echo "busctl $*" >> T/bus
[ "$2" = monitor ] || exit 0
for _ in $(seq 150); do
  if [ -e T/ks-signal ]; then rm -f T/ks-signal; printf '%s\n' "Type=signal" "Path=/eu/kiwinetwork/KillSwitch  Member=Changed" 'MESSAGE "" {' "};" ""; fi
  /bin/sleep 0.2
done
''',
    "kiwi-killswitchd": 'exit 0\n',
    "ip": r'''case "$*" in
  "-4 route show default table main") cat T/route 2>/dev/null ;;
  "neigh show "*) cat T/neigh 2>/dev/null ;;
esac
exit 0
''',
    # the clock: T/now when the test sets it
    "date": '[ "$1" = +%s ] && [ -s T/now ] && exec cat T/now\nexec /usr/bin/env PATH=/usr/bin:/bin date "$@"\n',
    "sleep": 'exit 0\n',
    "systemctl": r'''echo "systemctl $*" >> T/systemctl
[ "$*" = "show -p InvocationID --value NetworkManager.service" ] && exec cat T/nm-run
for a; do case $a in *.service|*.timer) u=$a ;; esac; done
case "$*" in
  *is-enabled*|*is-active*) if [ -e "T/enabled.$u" ]; then echo active; else echo "$(cat "T/state.$u" 2>/dev/null || echo inactive)"; exit 3; fi ;;
  "enable "*) : > "T/enabled.$u" ;;
  "disable "*) rm -f "T/enabled.$u" ;;
  "start "*) [ ! -e T/no-start ] && : > "T/enabled.$u" ;;
  "cat "*) [ -e "T/unit.$u" ] ;;
esac
''',
    "logger": 'shift 2; echo "$*" >> T/logged\n',
    "lsblk": 'exit 0\n',
    # what starts a job apart from the report: only written down
    "systemd-run": 'echo "systemd-run $*" >> T/systemd-run\n',
    # kiwi-updater's repository: its tags, one of them signed (unless T/unsigned), and its installer, which puts root's kiwi
    # there (T/kiwi-install.sh, T/kiwi-root: the tests write them); T/no-network: nothing to fetch from
    "git": r'''echo "git $*" >> T/git
case " $* " in
  *" clone "*) [ -e T/no-network ] && { echo "fatal: unable to access 'https://github.com/derlocke-ng/kiwi-updater.git/': Could not resolve host: github.com" >&2; exit 128; }
      mkdir -p "${*: -1}" && cp T/kiwi-install.sh "${*: -1}/install.sh" ;;
  *" tag -l "*) printf '%s\n' v3.2.2 v3.10.0 v3.3.0 wip-test ;;
  *" cat-file tag "*) t=${*: -1}; printf 'object 0\ntype commit\ntag %s\ntagger x\n\nmessage\n' "$(cat T/tag-says 2>/dev/null || echo "${t##*/}")" ;;
  *" verify-tag "*) [ ! -e T/unsigned ] ;;
esac
''',
    "ssh-keygen": 'exit 0\n',
    "update-ca-trust": 'exit 0\n',
}
FULL = ("version = 0.7.0\nnetwork = home\nnetwork_mode = full\nnetwork_version = 2\nnetwork_master_states = []\n"
        "network_nodes = allowed\nvpn = \n")


class Harness(unittest.TestCase):
    """The machine agent with a profile of two masters (`one`: of one), its looks one by one. flock is the real one: the watch
    and the profile's apply take turns."""
    two = True

    def setUp(self):
        self.t = self.enterContext(tempfile.TemporaryDirectory())
        for d in ("agent", "bin", "run", "state", "anchors", "sys/net", "udp"):
            os.makedirs(os.path.join(self.t, d))
        self.w("agent/conf", "URL=https://control.home\nNAME=desk\n")
        self.w("agent/answers.pub", KEY, 0o600)
        self.w("agent/sign.pem", desktop_keys.pair()[0], 0o600)
        self.w("control.pem", desktop_keys.pair("control")[0], 0o600)
        self.w("agent/salt", "s\n")
        self.w("agent/ca.pem", CA)
        self.w("agent/facts.sh", "echo os Test\n")
        self.w("boot_id", "boot-1\n")
        self.w("nm-run", NM_RUN + "\n")
        for name, body in STUBS.items():
            self.w("bin/" + name, "#!/bin/bash\n" + body.replace("T/", self.t + "/"), 0o755)
        self.w("ks-status", FULL)
        self.lan("")
        self.w("enabled.kiwi-killswitchd.service", "")                           # (the kill switch's service runs)
        self.script = ((clientagent.SCRIPT % {"dir": self.t + "/agent", "version": clientagent.VERSION, "cil": clientagent.CIL})
                       .replace("/var/lib/kiwi-client", self.t + "/state")
                       .replace("/etc/pki/ca-trust/source/anchors", self.t + "/anchors")
                       .replace("/usr/local/share/ca-certificates", self.t + "/no-certificates")
                       .replace("/etc/default/grub.d", self.t + "/grub.d")
                       .replace("/etc/systemd/system", self.t + "/units")
                       .replace("/etc/kanidm", self.t + "/sys/kanidm")
                       .replace("/etc/authselect", self.t + "/sys/authselect")
                       .replace("/etc/passwd", self.t + "/sys/passwd")
                       .replace("/etc/shadow", self.t + "/sys/shadow")
                       .replace("/etc/group", self.t + "/sys/group")
                       .replace("/etc/shells", self.t + "/sys/shells")
                       .replace("/etc/securetty", self.t + "/sys/securetty")
                       .replace("/etc/pam.d", self.t + "/sys/pam.d")
                       .replace("/etc/nsswitch.conf", self.t + "/sys/nsswitch.conf")
                       .replace("/etc/nologin", self.t + "/sys/nologin")
                       .replace("/etc/sudoers", self.t + "/sys/sudoers")
                       .replace("/etc/polkit-1", self.t + "/sys/polkit-1")
                       .replace("/etc/fapolicyd", self.t + "/sys/fapolicyd")
                       .replace("/etc/dconf", self.t + "/sys/dconf")
                       .replace("/etc/kiwi-killswitch", self.t + "/sys/kiwi-killswitch")
                       .replace("/app/etc/firefox", "/app-firefox")
                       .replace("/var/lib/flatpak", self.t + "/sys/flatpak")
                       .replace("/etc/firefox", self.t + "/sys/firefox")
                       .replace("/usr/local/sbin/kiwi-killswitchd", self.t + "/bin/kiwi-killswitchd")
                       .replace("/usr/local/bin/kiwi", self.t + "/root-bin/kiwi")
                       .replace("/usr/local/share/gnome-shell", self.t + "/gnome-shell")
                       .replace("/usr/share/kiwi-updater", self.t + "/share/kiwi-updater")
                       .replace("/etc/kiwi-updater", self.t + "/sys/kiwi-updater")
                       .replace("/run/kiwi-client", self.t + "/run/kiwi-client")
                       .replace("/etc/NetworkManager", self.t + "/sys/NetworkManager")
                       .replace("/etc/kiwi-client/boot", self.t + "/agent/pc")
                       .replace("/run/kiwi-pc-ssh", self.t + "/run/kiwi-pc-ssh")
                       .replace("/etc/kiwi-boot", self.t + "/sys/kiwi-boot")
                       .replace("/etc/kiwi-shadow", self.t + "/sys/kiwi-shadow")
                       .replace("/etc/shadow", self.t + "/sys/shadow")
                       .replace("/etc/passwd", self.t + "/sys/passwd")
                       .replace("/etc/group", self.t + "/sys/group")
                       # (the boot system's files for a laptop away from home: awayboot.py)
                       .replace("/etc/kiwi-away", self.t + "/sys/kiwi-away").replace("/etc/initramfs-tools", self.t + "/sys/initramfs-tools")
                       .replace("/etc/dracut.conf.d", self.t + "/sys/dracut.conf.d").replace("/etc/initrd-release", self.t + "/sys/initrd-release")
                       .replace("/etc/resolv.conf", self.t + "/sys/resolv.conf").replace("/usr/share/initramfs-tools", self.t + "/sys/no-initramfs-tools")
                       .replace("/usr/lib/dracut/modules.d", self.t + "/sys/no-dracut")
                       .replace("/sys/class/net", self.t + "/sys/net")
                       .replace("/sys/class/iscsi_session", self.t + "/sys/iscsi_session").replace("/sys/class/nvme", self.t + "/sys/nvme")
                       .replace("/proc/net/", self.t + "/sys/")
                       .replace("/sys/fs/cgroup", self.t + "/sys/cgroup")
                       .replace("/sys/fs/btrfs", self.t + "/sys/btrfs")
                       .replace("clock() { printf -v NOW '%(%s)T' -1; }", "clock() { NOW=$(date +%s); }")
                       .replace("/dev/udp/", self.t + "/udp/")
                       .replace("/proc/sys/kernel/random/boot_id", self.t + "/boot_id"))
        for path in ("/etc/", "/var/lib/", "/sys/class", "/sys/fs", "/dev/udp", "/proc/sys/kernel/random", "/proc/net", "printf -v NOW"):
            self.assertNotIn(path, self.script.replace(self.t, ""), "a system path left in the script under test")
        path = os.path.join(self.t, "bin", "kiwi-client-agent")
        with open(path, "w") as f:
            f.write(self.script)
        os.chmod(path, 0o755)
        self.give(clientagent.profile(network_folder(self, two=self.two), "desk"))

    def w(self, p, text, mode=0o644):
        path = os.path.join(self.t, p)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(text)
        os.chmod(path, mode)

    def read(self, p):
        try:
            with open(os.path.join(self.t, p)) as f:
                return f.read()
        except FileNotFoundError:
            return ""

    def there(self, p):
        return os.path.exists(os.path.join(self.t, p))

    def named(self, **names):
        """The masters' configs with a name as their server (CONF_A's address: `a`, CONF_B's: `b`), each name answered by the
        system's resolver (through the VPN) with T/ip.NAME, and outside it by resolvectl on a card with T/out.CARD.NAME; every
        question to resolvectl is written down (T/resolved)."""
        f = network_folder(self, two=self.two)
        for path, was in (("desk.conf", "203.0.113.10"), ("desk@crumble-b.conf", "192.168.2.70")):
            path = os.path.join(f.dir, "secrets", "devices", path)
            if os.path.exists(path):
                with open(path) as fh:
                    text = fh.read()
                with open(path, "w") as fh:
                    fh.write(text.replace(was, names["a" if was == "203.0.113.10" else "b"]))
        self.w("bin/getent", '#!/bin/bash\n[ "$1" = ahostsv4 ] && [ -s T/ip."$2" ] && sed "s/$/ STREAM $2/" T/ip."$2"\nexit 0\n'
               .replace("T/", self.t + "/"), 0o755)
        # (`resolvectl dns CARD`: its own DNS servers, none with T/nodns.CARD; T/resolve-fails: the query's exit status)
        self.w("bin/resolvectl", '#!/bin/bash\nif [ "$1" = dns ]; then [ -e "T/nodns.$2" ] && echo "Link 2 ($2):" || echo "Link 2 ($2): 192.0.2.53"; exit 0; fi\n'
               'echo "$*" >> T/resolved\nc=; for x; do [ "$p" = -i ] && c=$x; p=$x; done\n'
               '[ -s "T/out.$c.${*: -1}" ] && sed "1s/^/${*: -1}: /; 2,\\$s/^/          /" "T/out.$c.${*: -1}"\nexit "$(cat T/resolve-fails 2>/dev/null || echo 0)"\n'
               .replace("T/", self.t + "/"), 0o755)
        self.give(clientagent.profile(f, "desk"))

    def lan(self, gateway, mac="52:54:00:04:d7:23"):
        """The kernel's own word on the LAN (/proc/net/route, /proc/net/arp), beside what `ip` says (at_home): no router with ""."""
        rows = "enp1s0\t00000000\t%s\t0003\t0\t0\t100\t00000000\t0\t0\t0\n" % "".join(
            "%02X" % int(x) for x in reversed(gateway.split("."))) if gateway else ""
        self.w("sys/arp", "IP address HW type Flags HW address Mask Device\n%s 0x1 0x2 %s * enp1s0\n" % (gateway or "10.79.0.9", mac))
        self.w("sys/route", "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n" + rows)

    def give(self, body):
        self.body = body
        self.w("profile", body.decode())
        self.w("profile.sign", desktop_keys.answer("profile", "desk", body))

    def env(self, **more):
        return dict(os.environ, PATH=self.t + "/bin:" + os.environ["PATH"], **more)

    def run_agent(self, *args):
        r = subprocess.run([os.path.join(self.t, "bin", "kiwi-client-agent"), *args], env=self.env(),
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout

    def quiet_run(self, *args):
        """run_agent, and nothing on stderr (a function that is not there says so only there)."""
        r = subprocess.run([os.path.join(self.t, "bin", "kiwi-client-agent"), *args], env=self.env(), capture_output=True, text=True, timeout=60)
        self.assertEqual((r.returncode, r.stderr), (0, ""))
        return r.stdout

    def apply(self, fresh=False):
        """The minute's report, whose answer names its profile: applied when it is new (`fresh`: once more anyway)."""
        if fresh and self.there("state/profile.sum"):
            os.remove(os.path.join(self.t, "state", "profile.sum"))
        self.w("answer", "profile %s\n" % hashlib.sha256(self.body).hexdigest())
        self.run_agent()

    def look(self, now=None, quick=False):
        """One look of the watch: a whole one (as after every change NetworkManager announces, and every 15 s), or a quick one
        (every 3 s in between: only the byte counters of the master in use)."""
        if now is not None:
            self.w("now", "%d\n" % now)
        self.w("nm", "")
        return self.run_agent("look", *(["quick"] if quick else []))

    def policy(self):
        return json.loads(self.read("sys/kiwi-killswitch/network.json") or "null")

    def nd(self):
        """never-default of the two masters' connections, as NetworkManager has them."""
        return tuple((self.read("nd.%s" % c) or "no\n").strip() for c in ("kiwi-home", "kiwi-home-b"))

    V6_RULES = "priority 32700 from ::/0 table 254 suppress_prefixlength 6, priority 32701 from ::/0 type unreachable"
    V6_OFF = "disabled\nipv6.never-default no\nipv6.routes \nipv6.routing-rules \n"
    V6_NONE = V6_OFF.replace("default no", "default yes")       # (without a kill switch: it never asks for IPv6's default route)
    V6_BLOCKS = "disabled\nipv6.never-default yes\nipv6.routes \nipv6.routing-rules %s\n" % V6_RULES

    def v6(self):
        """The IPv6 part of the two masters' connections, as NetworkManager has it: its method, never-default, its rules."""
        return tuple(self.read("v6.%s" % c) for c in ("kiwi-home", "kiwi-home-b"))

    def at_home(self):
        self.w("route", "default via 10.79.0.30 dev enp1s0 proto dhcp src 10.79.0.40 metric 100\n")
        self.w("neigh", "10.79.0.30 dev enp1s0 lladdr 52:54:00:04:D7:23 REACHABLE\n")
        self.w("act.enp1s0", ACT + "7\n")
        self.w("home-answers", "")
        self.lan("10.79.0.30")

    def leave(self):
        """`kiwi-client-agent leave`, by root."""
        path = os.path.join(self.t, "bin", "kiwi-client-agent")
        with open(path, "w") as f:
            f.write(self.script.replace('[ "$(id -u)" = 0 ] || { echo "as root: sudo $0 leave" >&2; exit 2; }', ":"))
        r = subprocess.run([path, "leave"], env=self.env(), capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout

    def wait_for(self, true):
        """20 s at most, while `true` (a function, or None) is not true yet."""
        import time
        for _ in range(100):
            if true is None or true():
                break
            time.sleep(0.2)

    def watching(self, seconds, then=None, until=None, **env):
        """The watch for some seconds (`then` runs after the first two), stopped with everything it started; `until`: longer,
        20 s at most, while that is not true yet (a machine with much to do is slower than the watch's own times)."""
        import signal
        import time
        self.w("nm", "")
        p = subprocess.Popen([os.path.join(self.t, "bin", "kiwi-client-agent"), "watch"], env=self.env(**env), start_new_session=True,
                             stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        self.watch = p
        try:
            time.sleep(2)
            if then:
                then()
            time.sleep(seconds - 2)
            self.wait_for(until)
            self.assertIsNone(p.poll(), "the watch ended")
        finally:
            os.killpg(p.pid, signal.SIGKILL)
            self.assertEqual(p.communicate()[1], "")


class TestTheAgent(Harness):
    """Two masters: the file, the exit and the names moving to the master that answers, the kill switch's mode, the LAN checked."""

    def test_the_file_is_the_networks_and_the_masters_connections_are_the_agents(self):
        self.apply()
        v2 = json.loads(base64.b64decode(lines_of(self.body, "killswitch")[0]))
        self.assertEqual(self.policy(), v2)
        self.assertEqual(oct(os.stat(os.path.join(self.t, "sys/kiwi-killswitch/network.json")).st_mode & 0o777), "0o600")
        for conn, mesh in (("kiwi-home", "10.10.0.0/16"), ("kiwi-home-b", "10.11.0.0/16")):
            conf = self.read("imported." + conn)
            self.assertRegex(conf, r"AllowedIPs = %s, 0\.0\.0\.0/0" % mesh)           # its range, and the Internet if it is the exit
            self.assertEqual(conf.count("PersistentKeepalive"), 1)
        nm = self.read("nm")
        self.assertIn("connection modify kiwi-home ipv4.never-default no ipv4.dns-search ~.,~home ipv4.dns-priority -50 "
                      "ipv6.method disabled ipv6.never-default no ipv6.routes  ipv6.routing-rules  wireguard.fwmark 51820 wireguard.listen-port 0 connection.autoconnect yes", nm)
        self.assertIn("connection modify kiwi-home-b ipv4.never-default yes ipv4.dns-search ~.,~home ipv4.dns-priority -50 "
                      "ipv6.method disabled ipv6.never-default no ipv6.routes  ipv6.routing-rules  wireguard.fwmark 51820 wireguard.listen-port 0 connection.autoconnect yes", nm)
        self.assertEqual(self.nd(), ("no", "yes"))
        # the first file only after both connections: a kill switch that refuses it lets nothing out but them (24 Dec 2026)
        self.assertGreater(self.read("logged").index("the kill switch's network policy is in place"),
                           self.read("logged").index("its VPN connection kiwi-home-b is made"))
        self.assertIn("systemctl enable -q --now kiwi-client-watch.service", self.read("systemctl"))
        self.assertEqual(self.read("state/auto"), "on\n")
        for gone in ("ks.v2", "ks1.json", "ks2.json", "ks2.refused"):               # (what chose between two versions)
            self.assertFalse(self.there("state/" + gone), gone)

    def test_an_older_kill_switch_is_told_plainly(self):
        """The agent needs kiwi-killswitch 0.7.0 (clientagent.KS_NEEDS), told by `version` in its status and by nothing
        else: a status without it is an older one's. An older one gets the same file and no other. The agent says so once,
        and in each report."""
        old = "it needs %s or later" % clientagent.KS_NEEDS
        self.assertIn("KS_NEEDS=%s " % clientagent.KS_NEEDS, clientagent.SCRIPT)   # (the one place in the script that names it)
        self.assertIn("kiwi-killswitch here is too old for the network's policy: it needs $(ks_needs) or later.", clientagent.SCRIPT)
        self.assertNotIn("kiwi.manifest", clientagent.SCRIPT)                   # (not read where kiwi installed it any more)
        self.w("ks-status", FULL.replace("version = 0.7.0\n", ""))              # (one before 0.4.5: no `version`)
        self.apply()
        self.assertEqual(self.policy()["version"], 2)                           # (no version 1 for it)
        self.w("active", "kiwi-home\nkiwi-home-b\n")
        self.look(1000)
        self.look(1070)
        self.assertEqual(self.read("logged").count(old), 1)                     # said once
        self.assertTrue(self.there("state/ks.old"))
        self.assertIn("no", self.nd())                                          # a master keeps the default route
        facts = (clientagent.FACTS % {"version": clientagent.VERSION}).replace("/var/lib/kiwi-client", self.t + "/state")
        r = subprocess.run(["bash", "-c", facts], env=dict(self.env(), d=self.t + "/agent"), capture_output=True, text=True, timeout=30)
        self.assertEqual(clientagent.parse(r.stdout).get("killswitch"), "old")
        # one that names an older version, whatever else its status says
        self.w("ks-status", FULL.replace("0.7.0", "0.6.0"))
        self.look(1140)
        self.assertTrue(self.there("state/ks.old"))
        # updated: the report says nothing of it any more
        self.w("ks-status", FULL)
        self.look(1210)
        self.assertFalse(self.there("state/ks.old"))
        self.assertEqual(self.read("logged").count(old), 1)
        r = subprocess.run(["bash", "-c", facts], env=dict(self.env(), d=self.t + "/agent"), capture_output=True, text=True, timeout=30)
        self.assertIsNone(clientagent.parse(r.stdout).get("killswitch"))
        self.assertIn(clientagent.KS_NEEDS, clientagent.killswitch_words({"facts": {"killswitch": "old"}})[2])

    def test_a_kill_switch_that_has_not_read_the_networks_file_yet_is_not_an_old_one(self):
        """Its status before it read the file has no network_ line. The agent took it for an older one on its first run:
        "too old" in its journal with 0.4.4 installed, and `killswitch old` in one report (the kill switch's lab, 22 Dec
        2026). `version` is in every status."""
        self.w("ks-status", "version = 0.7.0\nstate = protected\nvpn = \n")
        self.apply()
        self.assertEqual((self.there("state/ks.old"), self.there("state/ks.ok")), (False, True))
        self.assertNotIn("too old", self.read("logged"))
        self.w("ks-status", "version = 0.10.0\nstate = protected\nvpn = \n")    # (compared as versions, not as text)
        self.look(1000)
        self.assertEqual((self.there("state/ks.old"), self.there("state/ks.ok")), (False, True))

    def test_the_internet_moves_to_the_master_that_answers_and_back(self):
        """A master gone without a word: an echo to its own VPN address with every look, 2 s apart, and after three without
        an answer the other one takes over. By the tunnels' byte counters it took 30 s in use, and 38 s after a start with
        it away (the kill switch's drills, 22 Dec 2026)."""
        self.apply()
        self.assertIn("a crumble 10.10.0.1 home 10.10.0.1 10.10.0.1\n", self.read("state/masters"))
        self.w("active", "kiwi-home\nkiwi-home-b\n")
        self.w("ks-status", FULL)
        self.look(1000)
        self.look(1002, quick=True)
        self.assertEqual(self.read("ping-args").splitlines()[-1], "-n -q -c 1 -W 1 -I kiwi-home 10.10.0.1")     # through its own connection
        self.assertNotIn("10.11.0.2", self.read("pinged"))                      # (the other one is not asked while this one answers)
        self.assertEqual((self.there("run/kiwi-client-watch/exit.missed"), self.read("nm")), (False, ""))
        self.w("silent", "10.10.0.1\n")                                         # crumble is gone
        self.look(1004, quick=True)
        self.look(1006, quick=True)
        self.assertEqual((self.read("run/kiwi-client-watch/exit.missed"), self.read("run/kiwi-client-watch/exit.quiet"), self.read("state/exit")),
                         ("2\n", "1004\n", ""))                                 # twice: not yet
        self.look(1008, quick=True)                                             # three times: crumble-b answers, it takes over
        nm = self.read("nm")
        # the one that takes the Internet first, then the one that gives it away: never a moment without (each up again)
        steps = ["connection modify kiwi-home-b ipv4.never-default no", "-w 15 connection up kiwi-home-b",
                 "connection modify kiwi-home ipv4.never-default yes", "-w 15 connection up kiwi-home\n"]
        self.assertEqual([nm.index(x) for x in steps], sorted(nm.index(x) for x in steps))
        self.assertNotIn("reapply", nm)
        self.assertEqual((self.read("state/exit"), self.nd()), ("b\n", ("yes", "no")))
        self.assertEqual(self.policy()["prefer"], "crumble-b")                  # (its names there too, should it go split)
        self.assertIn("its master crumble does not answer: its Internet goes through crumble-b now", self.read("logged"))
        self.assertIn("exit master crumble-b\n", self.read("run/kiwi-client/connect"))
        self.assertFalse(self.there("run/kiwi-client-watch/exit.missed"))
        self.w("silent", "")                                                    # crumble is back
        self.look(1010)                                                         # asked again only after 30 s
        self.assertEqual(self.read("state/exit"), "b\n")
        self.assertNotIn("connection modify", self.read("nm"))                  # (both as they should be: nothing anew)
        self.look(1036, quick=True)
        self.assertEqual(self.read("state/exit"), "b\n")
        self.look(1038, quick=True)
        self.assertEqual((self.read("state/exit"), self.nd()), ("", ("no", "yes")))
        self.assertIn("its master crumble answers again", self.read("logged"))
        self.assertEqual(self.policy()["prefer"], "crumble")
        # one echo answered in between: counted from the start again
        self.w("silent", "10.10.0.1\n")
        self.look(1040, quick=True)
        self.look(1042, quick=True)
        self.w("silent", "")
        self.look(1044, quick=True)
        self.w("silent", "10.10.0.1\n")
        self.look(1046, quick=True)
        self.look(1048, quick=True)
        self.assertEqual((self.read("state/exit"), self.read("run/kiwi-client-watch/exit.missed")), ("", "2\n"))

    QUESTION = b"\x4c\x69\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x0d_kiwi-leaving\x04home\x00\x00\x01\x00\x01"

    def says(self, ip, answers):
        """The DNS server at `ip` answers whether its master stops in a moment: a file read where the question ended."""
        self.w("udp/%s/53" % ip, "?" * len(self.QUESTION) + "Li\x01\x00\x00\x01\x00%s" % chr(answers) + "." * 20)

    def asked(self, ip):
        with open(os.path.join(self.t, "udp/%s/53" % ip), "rb") as f:
            return f.read().startswith(self.QUESTION)

    def test_a_master_that_says_it_stops_is_left_before_it_does(self):
        """kiwi-stack's ks_leave (22 Dec 2026): 35 s before a master stops on purpose its DNS server answers _kiwi-leaving.home,
        and its VPN address answers no echo any more. A whole look asks one that answers no echo, and does not wait for
        the third."""
        self.apply()
        self.w("active", "kiwi-home\nkiwi-home-b\n")
        self.w("ks-status", FULL)
        self.says("10.10.0.1", 1), self.says("10.11.0.2", 0)
        self.look(1000)
        self.assertEqual((self.read("state/exit"), self.asked("10.10.0.1")), ("", False))     # it answers an echo: not asked
        self.w("silent", "10.10.0.1\n10.11.0.2\n")
        self.look(1002, quick=True)
        self.assertEqual((self.read("state/exit"), self.asked("10.10.0.1")), ("", False))     # (a quick look asks nobody)
        self.look(1004)
        self.assertEqual((self.read("state/exit"), self.asked("10.10.0.1")), ("", True))      # the other answers no echo: nowhere to go
        self.w("silent", "10.10.0.1\n")
        self.w("run/kiwi-client-watch/exit.missed", "0\n")
        self.says("10.10.0.1", 0)
        self.look(1006)
        self.assertEqual(self.read("state/exit"), "")                           # silent, and it does not say that it stops: not at the first
        self.says("10.10.0.1", 1)
        self.w("run/kiwi-client-watch/exit.missed", "0\n")
        self.look(1008)
        self.assertEqual((self.read("state/exit"), self.nd()), ("b\n", ("yes", "no")))
        self.assertIn("its master crumble stops in a moment: its Internet goes through crumble-b now", self.read("logged"))
        self.assertFalse(self.asked("10.11.0.2"))                               # (the one that answers an echo is not asked)
        self.look(1040)                                                         # still no echo from crumble: it stays
        self.assertEqual(self.read("state/exit"), "b\n")
        self.w("silent", "")
        self.look(1072)
        self.assertEqual((self.read("state/exit"), self.nd()), ("", ("no", "yes")))

    def test_a_master_that_answers_an_echo_is_not_asked_whether_it_stops(self):
        """The question stays in its Pi-hole's log for 91 days: 32 MB for each desktop at one every 15 s (22 Dec 2026)."""
        self.apply()
        self.w("active", "kiwi-home\nkiwi-home-b\n")
        self.w("ks-status", FULL)
        self.says("10.10.0.1", 1), self.says("10.11.0.2", 1)
        for now in (1000, 1015, 1030):
            self.look(now)
        self.assertEqual((self.asked("10.10.0.1"), self.asked("10.11.0.2"), self.read("state/exit")), (False, False, ""))

    def test_neither_answers_it_stays(self):
        self.apply()
        self.w("active", "kiwi-home\nkiwi-home-b\n")
        self.w("ks-status", FULL)
        self.w("silent", "10.10.0.1\n10.11.0.2\n")
        for now in (1000, 1002, 1004, 1006, 1008):
            self.look(now, quick=now > 1000)
        self.assertEqual((self.read("state/exit"), self.read("run/kiwi-client-watch/exit.quiet"), self.read("run/kiwi-client-watch/exit.missed")),
                         ("", "1000\n", "2\n"))                                 # (counted from the start again after the third)
        self.assertNotIn("connection modify", self.read("nm"))

    def test_after_the_link_is_back_the_first_master_has_time_to_answer(self):
        """The card off for 25 s: neither master answers, which is not the first one's fault. 1.4 s after the link was back
        the watch gave the Internet to the second master, and took it back 30 s later (the full test of 22 Dec 2026, B1)."""
        self.apply()
        self.w("active", "kiwi-home\nkiwi-home-b\n")
        self.w("ks-status", FULL)
        self.look(1000)
        self.w("silent", "10.10.0.1\n10.11.0.2\n")                              # the card has no link
        for now in range(1002, 1026, 2):
            self.look(now, quick=True)
        self.w("silent", "10.10.0.1\n")                                         # it is back, and the second master answers first
        self.look(1026, quick=True)
        self.look(1028, quick=True)
        self.assertEqual((self.read("state/exit"), self.nd()), ("", ("no", "yes")))
        self.w("silent", "")                                                    # the first one answers: nothing was moved
        self.look(1030, quick=True)
        self.assertEqual((self.read("state/exit"), self.there("run/kiwi-client-watch/exit.missed")), ("", False))
        self.assertNotIn("does not answer", self.read("logged"))
        self.w("silent", "10.10.0.1\n")                                         # really gone: after three, as ever
        for now in (1032, 1034, 1036):
            self.look(now, quick=True)
        self.assertEqual(self.read("state/exit"), "b\n")

    def test_only_the_owner_can_read_the_temporary_policy_before_chmod(self):
        body = self.script[self.script.index("ks_put() {"):self.script.index("forget() {")]
        body += r'''
umask 022
st=$PWD/state
touch "$st/vpn.ready"
ks_text() { echo '{}'; }
chmod() {
    case "$2" in */network.json.new) stat -c %a "$2" ;; esac
    command chmod "$@"
}
ks_put '{}' quiet
ks_afresh
ks_look
echo old > sys/kiwi-killswitch/network.json.new
rm() { return 1; }
! ks_put '{"locked":true}' quiet
'''
        r = subprocess.run(["bash"], input=body, cwd=self.t, capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.read("sys/kiwi-killswitch/network.json.new"), "old\n")
        self.assertEqual(r.stdout.splitlines(), ["600"] * 3, r.stderr)

    def test_the_kill_switchs_file_is_mended_when_it_is_not_as_the_agent_wrote_it(self):
        """The agent compared what it wanted with what it remembered having written, and only looked whether the file was
        empty: another valid file put in its place (default off, not locked), and a symbolic link, were still there after
        its next run (the kill switch's drills, 22 Dec 2026). The file itself is compared, with the report and with a whole
        look, and a link is taken away, never written through."""
        self.apply()
        path = os.path.join(self.t, "sys/kiwi-killswitch/network.json")
        want = self.read("sys/kiwi-killswitch/network.json")
        before = os.stat(path)
        self.apply()                                                            # as written: left alone
        self.look(1000)
        after = os.stat(path)
        self.assertEqual((before.st_ino, before.st_mtime_ns), (after.st_ino, after.st_mtime_ns))
        os.chmod(path, 0o644)                                                   # an agent's before 77: for root alone now, and no word of it
        self.apply()
        self.assertEqual((oct(os.stat(path).st_mode & 0o777), self.read("sys/kiwi-killswitch/network.json")), ("0o600", want))
        self.assertNotIn("was not as this agent wrote it", self.read("logged"))
        other = json.dumps(dict(json.loads(want), default="off", locked=False, modes=["off"])) + "\n"
        self.w("sys/kiwi-killswitch/network.json", other)                       # another valid one in its place
        self.apply()                                                            # the minute's report
        self.assertEqual(self.read("sys/kiwi-killswitch/network.json"), want)
        self.assertEqual(self.read("logged").count("the kill switch's network file was not as this agent wrote it: written again"), 1)
        self.w("sys/kiwi-killswitch/network.json", other)
        self.look(1015)                                                         # and a whole look
        self.assertEqual(self.read("sys/kiwi-killswitch/network.json"), want)
        # a link in its place: taken away, the file written, and what it led to untouched
        self.w("elsewhere.json", other)
        os.remove(path)
        os.symlink(os.path.join(self.t, "elsewhere.json"), path)
        self.apply()
        self.assertFalse(os.path.islink(path))
        self.assertEqual((self.read("sys/kiwi-killswitch/network.json"), self.read("elsewhere.json")), (want, other))
        os.remove(path)
        os.symlink(self.t, path)                                                # (one to a folder)
        self.apply()
        self.assertEqual((os.path.islink(path), self.read("sys/kiwi-killswitch/network.json")), (False, want))
        self.assertFalse(self.there("network.json.new"))
        # writable for others: put right
        os.chmod(path, 0o666)
        self.apply()
        self.assertEqual(oct(os.stat(path).st_mode & 0o777), "0o600")
        # emptied and deleted, as before
        self.w("sys/kiwi-killswitch/network.json", "")
        self.apply()
        self.assertEqual(self.read("sys/kiwi-killswitch/network.json"), want)
        os.remove(path)
        self.look(1030)
        self.assertEqual(self.read("sys/kiwi-killswitch/network.json"), want)

    def test_the_kill_switchs_file_is_mended_in_every_state(self):
        """A file the kill switch refused (emptied) or no longer had (deleted) left the desktop on another version of the file
        for good, and a deleted one was never written again: 333 s without a connection (the full test of 22 Dec 2026, F7 and
        F8). Whatever the kill switch says of itself, the next look writes the file again; so does the minute's report."""
        self.apply()
        want, at = self.read("sys/kiwi-killswitch/network.json"), 1000
        path = os.path.join(self.t, "sys/kiwi-killswitch/network.json")
        for status in (FULL, FULL.replace("= full", "= network"), FULL.replace("= full", "= own"), FULL.replace("= full", "= off"),
                       FULL + "network_error = it is not valid JSON (JSONDecodeError)\n",      # it refused the one there
                       "version = 0.7.0\nnetwork = \nnetwork_mode = \n",                       # it has none any more
                       FULL.replace("0.7.0", "0.6.0"), ""):                                    # an old one; no answer at all
            for broken in ("", None):
                for again in (lambda: self.look(at), self.apply):
                    self.w("ks-status", status)
                    if broken is None:
                        os.remove(path)
                    else:
                        self.w("sys/kiwi-killswitch/network.json", broken)
                    at += 15
                    again()
                    self.assertEqual(self.read("sys/kiwi-killswitch/network.json"), want, (status, broken))

    def test_a_connection_networkmanager_lost_is_made_again_without_the_control_node(self):
        """Both VPN connections deleted, away from home: the watch said "did not come up now: tried again in 30 s" for
        connections that were not there, and they were made again only with a profile, which needs the VPN: no Internet
        until the desktop was on the network's own LAN again (the kill switch's drills, 22 Dec 2026). What makes them is
        kept from the last profile, root's only, and a missing one is made again at the next look."""
        self.apply()
        kept = os.path.join(self.t, "state", "vpn.profile")
        self.assertEqual(oct(os.stat(kept).st_mode & 0o777), "0o600")
        with open(kept) as f:
            keys = [line.split(" ", 1)[0] for line in f]
        self.assertEqual(keys, ["connection", "vpn", "vpn_mode", "search", "vpn_b", "master", "master", "killswitch"])
        self.w("active", "kiwi-home\nkiwi-home-b\n")
        self.look(1000)
        self.assertNotIn("import", self.read("nm"))                             # both there: nothing made, and NetworkManager not asked for its list
        self.assertNotIn("-t -f NAME connection show\n", self.read("nm"))
        for f in ("conns", "active", "imported.kiwi-home", "imported.kiwi-home-b", "profile", "curl-asked"):     # deleted; no control node
            self.w(f, "") if f in ("conns", "active", "curl-asked") else os.remove(os.path.join(self.t, f))
        self.look(1015)
        self.assertEqual((self.read("conns"), self.read("active")), ("kiwi-home\nkiwi-home-b\n",) * 2)
        self.assertRegex(self.read("imported.kiwi-home"), r"AllowedIPs = 10\.10\.0\.0/16, 0\.0\.0\.0/0")
        self.assertRegex(self.read("imported.kiwi-home-b"), r"AllowedIPs = 10\.11\.0\.0/16, 0\.0\.0\.0/0")
        nm = self.read("nm")
        self.assertIn("connection modify kiwi-home ipv4.never-default no ipv4.dns-search ~.,~home ipv4.dns-priority -50", nm)
        self.assertIn("connection modify kiwi-home-b ipv4.never-default yes ipv4.dns-search ~.,~home", nm)
        self.assertEqual(self.read("curl-asked"), "")                           # the control node was not asked
        logged = self.read("logged")
        self.assertIn("its VPN connection kiwi-home kiwi-home-b is gone from NetworkManager: made again from its last profile", logged)
        self.assertNotIn("did not come up now", logged)
        self.assertEqual((self.read("state/exit"), self.nd()), ("", ("no", "yes")))
        self.look(1030)                                                         # there again: nothing anew
        self.assertNotIn("import", self.read("nm"))
        # only the second one: the first is left as it is
        self.w("conns", "kiwi-home\n"), self.w("active", "kiwi-home\n")
        os.remove(os.path.join(self.t, "imported.kiwi-home"))
        self.look(1045)
        self.assertEqual((self.there("imported.kiwi-home"), self.there("imported.kiwi-home-b"), self.read("active")),
                         (False, True, "kiwi-home\nkiwi-home-b\n"))
        # set to its own connection or off: the connections are its person's, none is made
        self.w("conns", ""), self.w("active", "")
        self.w("ks-status", FULL.replace("= full", "= off"))
        self.look(1060)
        self.assertNotIn("import", self.read("nm"))
        # a desktop that leaves the VPN keeps none of it
        body = b"".join(line + b"\n" for line in self.body.splitlines() if not line.startswith((b"vpn", b"master ", b"killswitch ", b"gateway ")))
        self.give(body)
        self.apply()
        self.assertFalse(self.there("state/vpn.profile"))

    def test_a_master_by_name_is_made_again_at_its_address_of_before(self):
        """Away from the VPN every name is asked through the VPN that is being made: the name has no address then."""
        self.w("bin/getent", '#!/bin/bash\ncase "$2" in vpn.test) cat %s/master-ip 2>/dev/null ;; esac\n' % self.t, 0o755)
        self.w("master-ip", "203.0.113.9 STREAM vpn.test\n")
        named = network_folder(self)
        for f in ("desk.conf", "desk@crumble-b.conf"):
            path = os.path.join(named.dir, "secrets", "devices", f)
            with open(path) as fh:
                text = fh.read()
            with open(path, "w") as fh:
                fh.write(text.replace("203.0.113.10", "vpn.test").replace("192.168.2.70", "vpn.test"))
        self.give(clientagent.profile(named, "desk"))
        self.apply()
        self.assertIn("Endpoint = 203.0.113.9:51820", self.read("imported.kiwi-home"))
        self.assertEqual((self.read("state/vpn.endpoint"), self.read("state/vpn-b.endpoint")), ("vpn.test 203.0.113.9\n",) * 2)
        os.remove(os.path.join(self.t, "master-ip"))                            # no name is answered now
        self.w("conns", ""), self.w("active", "")
        for f in ("imported.kiwi-home", "imported.kiwi-home-b"):
            os.remove(os.path.join(self.t, f))
        self.look(1000)
        for f in ("imported.kiwi-home", "imported.kiwi-home-b"):
            self.assertIn("Endpoint = 203.0.113.9:51820", self.read(f), f)

    def test_a_look_makes_a_connection_anew_at_the_names_address_of_now(self):
        """A look of the watch makes a lost connection anew (conns_again) with its master's name asked now: the functions that
        ask it were defined only after the watch had started, and a look took the address of before."""
        self.named(a="vpn.test", b="vpn-b.test")
        self.w("ip.vpn.test", "203.0.113.9\n")
        self.w("ip.vpn-b.test", "198.51.100.4\n")
        self.apply()
        self.assertIn("Endpoint = 203.0.113.9:51820", self.read("imported.kiwi-home"))
        self.w("ip.vpn.test", "203.0.113.44\n")
        self.w("conns", ""), self.w("active", "")
        for f in ("imported.kiwi-home", "imported.kiwi-home-b"):
            os.remove(os.path.join(self.t, f))
        self.w("now", "1000\n"), self.w("nm", "")
        self.quiet_run("look")
        self.assertIn("Endpoint = 203.0.113.44:51820", self.read("imported.kiwi-home"))

    def moved_while_silent(self, a="203.0.113.20", b=None):
        """The first master is silent since the report before, and its name gives `a` through the second one's connection (`b`: the
        second one's name gives that now, through the VPN). Two reports."""
        self.w("silent", "10.10.0.1\n")
        self.w("out.kiwi-home-b.vpn.test", a + "\n")
        if b:
            self.w("ip.vpn-b.test", b + "\n")
        for now in (5000, 5060):
            self.w("now", "%d\n" % now)
            self.quiet_run()

    def test_a_new_address_of_the_first_master_leaves_the_internet_with_the_second(self):
        """Review of #1233, 4: the first master's connection made anew for its address alone is no other first master: the Internet
        stays where the looks put it (through the second while the first is silent)."""
        self.named(a="vpn.test", b="vpn-b.test")
        self.w("ip.vpn.test", "203.0.113.9\n"), self.w("ip.vpn-b.test", "198.51.100.4\n")
        self.apply()
        self.w("active", "kiwi-home\nkiwi-home-b\n")
        self.w("state/exit", "b\n"), self.w("state/prefer", "b\n")
        self.w("nm", "")
        self.moved_while_silent()
        self.assertIn("Endpoint = 203.0.113.20:51820", self.read("imported.kiwi-home"))
        self.assertEqual((self.read("state/exit"), self.read("state/prefer")), ("b\n", "b\n"))
        self.assertNotIn("connection modify kiwi-home ipv4.never-default no", self.read("nm"))         # (the first one takes no Internet)

    def test_two_masters_of_one_name_each_get_their_own_answer(self):
        """Review of #1233, 10: both masters at one name (one home line), each made anew with what was found for it: the first, silent,
        through the second; the second by the VPN's resolver."""
        self.named(a="vpn.test", b="vpn.test")
        self.w("ip.vpn.test", "203.0.113.9\n")
        self.apply()
        self.assertIn("Endpoint = 203.0.113.9:51820", self.read("imported.kiwi-home-b"))
        self.w("active", "kiwi-home\nkiwi-home-b\n")
        self.w("ip.vpn.test", "198.51.100.30\n")
        self.w("silent", "10.10.0.1\n"), self.w("out.kiwi-home-b.vpn.test", "203.0.113.20\n")
        for now in (4940, 5000, 5060):
            self.w("now", "%d\n" % now)
            self.quiet_run()
            self.assertNotIn("198.51.100.30", self.read("imported.kiwi-home"))      # (never the second one's answer)
        self.assertIn("Endpoint = 203.0.113.20:51820", self.read("imported.kiwi-home"))
        self.assertIn("Endpoint = 198.51.100.30:51820", self.read("imported.kiwi-home-b"))

    def test_nothing_is_made_anew_while_the_watch_holds_its_lock(self):
        """Review of #1233, 3: without the watch's lock nothing is changed (the next report tries again), and nothing is made anew
        once the computer is at home."""
        self.named(a="vpn.test", b="vpn-b.test")
        self.w("ip.vpn.test", "203.0.113.9\n"), self.w("ip.vpn-b.test", "198.51.100.4\n")
        self.apply()
        self.w("active", "kiwi-home\nkiwi-home-b\n")
        os.makedirs(os.path.join(self.t, "run", "kiwi-client-watch"), exist_ok=True)
        lock = os.path.join(self.t, "run", "kiwi-client-watch", "lock")
        held = subprocess.Popen(["flock", lock, "sleep", "20"])
        try:
            time.sleep(0.5)
            self.w("ip.vpn-b.test", "198.51.100.8\n")
            r = subprocess.run([os.path.join(self.t, "bin", "kiwi-client-agent")], env=self.env(KIWI_FOLLOW_WAIT="1"),
                               capture_output=True, text=True, timeout=60)
            self.assertEqual((r.returncode, r.stderr), (0, ""))
        finally:
            held.kill(), held.wait()
        self.assertIn("Endpoint = 198.51.100.4:51820", self.read("imported.kiwi-home-b"))
        self.assertEqual((self.read("state/vpn-b.endpoint"), self.read("nm").count("connection import")), ("vpn-b.test 198.51.100.4\n", 2))
        self.assertTrue(self.read("state/vpn-b.sum"))
        self.quiet_run()
        self.assertIn("Endpoint = 198.51.100.8:51820", self.read("imported.kiwi-home-b"))

    def test_off_set_while_it_waits_for_the_lock_leaves_the_connections_alone(self):
        """The person sets off (or own) while follow waits for the watch's lock: once it has the lock, the connections are the
        person's and nothing is made anew."""
        self.named(a="vpn.test", b="vpn-b.test")
        self.w("ip.vpn.test", "203.0.113.9\n"), self.w("ip.vpn-b.test", "198.51.100.4\n")
        self.apply()
        self.w("active", "kiwi-home\nkiwi-home-b\n")
        os.makedirs(os.path.join(self.t, "run", "kiwi-client-watch"), exist_ok=True)
        lock = os.path.join(self.t, "run", "kiwi-client-watch", "lock")
        self.w("ks-off", FULL.replace("= full", "= off"))
        self.w("pinged", "")
        # (the lock is let go after follow asked its masters, and the mode is off by then)
        held = subprocess.Popen(["flock", lock, "bash", "-c", 'for i in $(seq 100); do [ -s "$1/pinged" ] && break; sleep 0.1; done; '
                                 'sleep 1; cp "$1/ks-off" "$1/ks-status"', "-", self.t])
        try:
            self.w("ip.vpn-b.test", "198.51.100.8\n")
            r = subprocess.run([os.path.join(self.t, "bin", "kiwi-client-agent")], env=self.env(KIWI_FOLLOW_WAIT="20"),
                               capture_output=True, text=True, timeout=60)
            self.assertEqual((r.returncode, r.stderr), (0, ""))
        finally:
            held.kill(), held.wait()
        self.assertEqual((self.read("state/vpn-b.endpoint"), self.read("nm").count("connection import")), ("vpn-b.test 198.51.100.4\n", 2))

    def test_a_turned_master_key_stays_turned(self):
        """Review of #1233, 13: wg_next turned the connection to the master's announced key; made anew for a new address from the
        last profile (the key of before), it keeps the turned one."""
        new = "N" * 43 + "="
        self.named(a="vpn.test", b="vpn-b.test")
        self.w("ip.vpn.test", "203.0.113.9\n"), self.w("ip.vpn-b.test", "198.51.100.4\n")
        self.apply()
        self.w("active", "kiwi-home\nkiwi-home-b\n")
        self.w("nmfiles/kiwi-home", self.read("nmfiles/kiwi-home").replace("[wireguard-peer.y]", "[wireguard-peer.%s]" % new))
        self.w("state/vpn-next", "a 10.10.0.1 y %s\n" % new)
        self.moved_while_silent()
        self.assertIn("Endpoint = 203.0.113.20:51820", self.read("imported.kiwi-home"))
        self.assertIn("[wireguard-peer.%s]" % new, self.read("nmfiles/kiwi-home"))

    def test_a_forgotten_key_and_a_new_address_at_once(self):
        """The master moved while the connection still had a key the network has forgotten: one new connection puts both right."""
        self.named(a="vpn.test", b="vpn-b.test")
        self.w("ip.vpn.test", "203.0.113.9\n"), self.w("ip.vpn-b.test", "198.51.100.4\n")
        self.apply()
        self.w("active", "kiwi-home\nkiwi-home-b\n")
        self.w("nmfiles/kiwi-home", self.read("nmfiles/kiwi-home").replace("[wireguard-peer.y]", "[wireguard-peer.%s]" % ("N" * 43 + "=")))
        self.moved_while_silent()
        self.assertIn("Endpoint = 203.0.113.20:51820", self.read("imported.kiwi-home"))
        self.assertIn("[wireguard-peer.y]", self.read("nmfiles/kiwi-home"))

    def test_a_key_the_network_forgot_goes_with_its_announcement(self):
        """The key switch in the lab, 29 Dec 2026: the switch was cut off, wg_next turned the connection to the new key, and the network
        went back and forgot that key. The profile's config was the one of before, so the connection stayed on the forgotten key."""
        new, last, both, start = "N" * 43 + "=", "L" * 43 + "=", ("kiwi-home", "kiwi-home-b"), 3800
        self.named(a="vpn.test", b="vpn-b.test")
        self.w("ip.vpn.test", "203.0.113.9\n"), self.w("ip.vpn-b.test", "198.51.100.4\n"), self.lan("10.79.0.9")
        says = lambda key: "".join("vpn_next %s y %s\n" % (at, key) for at in ("a 10.10.0.1", "b 10.11.0.2")).encode()
        keys = lambda: [self.read("nmfiles/" + c).split("[wireguard-peer.")[1].split("]")[0] for c in both]
        before = self.body
        for then in (before, before + says(last)):                              # forgotten; and another new key announced since
            self.give(before + says(new)), self.apply()
            self.w("active", "kiwi-home\nkiwi-home-b\n"), self.w("silent", "10.10.0.1\n10.11.0.2\n")
            for now in (start, start + 160):                                    # (150 s without an answer: wg_next turns them)
                self.w("now", "%d\n" % now), self.quiet_run()
            self.assertEqual(keys(), [new, new])
            self.w("silent", ""), self.apply(fresh=True)
            self.assertEqual(keys(), [new, new])                                # its announcement stands: turned stays turned
            self.give(then), self.apply()
            self.assertEqual(keys(), ["y", "y"])
            start += 1000

    def test_own_and_off_leave_the_connections_alone(self):
        """Review of #1233, 11: in own and off the connections are its person's: no master's new address changes them."""
        self.named(a="vpn.test", b="vpn-b.test")
        self.w("ip.vpn.test", "203.0.113.9\n"), self.w("ip.vpn-b.test", "198.51.100.4\n")
        self.apply()
        self.w("active", "kiwi-home\nkiwi-home-b\n")
        for mode in ("own", "off"):
            self.w("ks-status", FULL.replace("= full", "= " + mode))
            self.w("ip.vpn-b.test", "198.51.100.%d\n" % (8 if mode == "own" else 9))
            self.quiet_run()
        self.assertEqual(self.read("nm").count("connection import"), 2)

    def test_both_masters_names_are_followed(self):
        """Backlog 478: the second master's name is followed as the first one's. One that answers: its name as the VPN gives it.
        One that is silent while the other answers: asked through the other one's tunnel (every name inside WireGuard, as the
        kill switch wants it), and not at the LAN's resolver."""
        self.named(a="vpn.test", b="vpn-b.test")
        self.w("ip.vpn.test", "203.0.113.9\n")
        self.w("ip.vpn-b.test", "198.51.100.4\n")
        self.lan("10.79.0.9")
        self.apply()
        self.assertIn("Endpoint = 198.51.100.4:51820", self.read("imported.kiwi-home-b"))
        self.w("active", "kiwi-home\nkiwi-home-b\n")
        self.w("ip.vpn-b.test", "198.51.100.8\n")                              # the second one's name has a new address
        self.quiet_run()
        self.assertIn("Endpoint = 198.51.100.8:51820", self.read("imported.kiwi-home-b"))
        self.assertIn("Endpoint = 203.0.113.9:51820", self.read("imported.kiwi-home"))
        self.assertIn("its master vpn-b.test is at 198.51.100.8 now (was 198.51.100.4): its VPN connection kiwi-home-b is made anew",
                      self.read("logged"))
        self.assertEqual(self.read("resolved"), "")
        # the first one moved and is silent; the system's resolver still has its address of before
        self.w("silent", "10.10.0.1\n")
        self.w("out.kiwi-home-b.vpn.test", "203.0.113.20\n")
        self.w("out.enp1s0.vpn.test", "192.0.2.1\n")
        self.w("now", "5000\n")
        self.quiet_run()                                                        # (silent once: nobody asked yet)
        self.assertEqual(self.read("resolved"), "")
        self.w("now", "5060\n")
        self.quiet_run()
        self.assertIn("Endpoint = 203.0.113.20:51820", self.read("imported.kiwi-home"))
        self.assertIn("Endpoint = 198.51.100.8:51820", self.read("imported.kiwi-home-b"))       # (the other one as it was)
        self.assertIn("-i kiwi-home-b vpn.test", self.read("resolved"))
        self.assertEqual(self.read("state/vpn.endpoint"), "vpn.test 203.0.113.20\n")
        self.assertNotIn("enp1s0", self.read("resolved"))

    def test_the_watch_moves_the_internet_within_seconds_of_a_master_going_silent(self):
        """An echo every 2 s, counted from when the look before began, and three without an answer: the other master has the
        Internet 6 s after the first one went (and the time NetworkManager takes; here none)."""
        import time
        self.apply()
        self.w("active", "kiwi-home\nkiwi-home-b\n")
        self.w("ks-status", FULL)
        self.monitor()
        self.says("10.10.0.1", 0)
        went = []

        def looked():       # its start's two whole looks are over (the mode is the last that one writes): a whole one may ask
            nm, mode = (os.path.join(self.t, p) for p in ("nm", "run/kiwi-client-watch/mode"))
            return (self.read("nm").count("connection show --active") >= 2 and os.path.exists(mode)
                    and os.stat(mode).st_mtime_ns >= os.stat(nm).st_mtime_ns)

        def gone():
            self.wait_for(looked)
            self.w("silent", "10.10.0.1\n")
            went.append(time.time())
        self.watching(10, gone, until=lambda: "exit master crumble-b\n" in self.read("run/kiwi-client/connect"))
        self.assertEqual((self.read("state/exit"), self.nd()), ("b\n", ("yes", "no")))
        # its quick looks ask no master whether it stops: the watch is one process, and each one after its first whole look
        # did, and waited for the answer of a master that was gone (found with two real masters, 22 Dec 2026)
        self.assertFalse(self.asked("10.10.0.1"))
        moved = os.stat(os.path.join(self.t, "state", "exit")).st_mtime
        self.assertLess(moved - went[0], 7.5)
        self.assertGreater(moved - went[0], 3.5)                                # (not at the first echo that is missed)
        echoes = self.read("ping-args").count("-I kiwi-home 10.10.0.1")
        self.assertTrue(4 <= echoes <= 7, echoes)                               # 2 s apart: one at its start, then about 5 s until it moved

    def test_never_default_lost_on_both_is_put_right(self):
        """An apply between two looks left neither with the default route (review of 18 Dec 2026): each whole look asks
        NetworkManager, not what it set last."""
        self.apply()
        self.w("active", "kiwi-home\nkiwi-home-b\n")
        self.w("ks-status", FULL)
        self.look(1000)
        self.assertNotIn("ipv4.never-default", self.read("nm").replace("-g ipv4.never-default", ""))
        self.w("nd.kiwi-home", "yes\n")
        self.look(1015)
        self.assertEqual(self.nd(), ("no", "yes"))
        self.assertIn("nmcli -w 15 connection up kiwi-home\n", self.read("nm"))

    def twin(self, name="kiwi-home", **file):
        """A second connection of this name, as an import that was cut off before the old one went leaves it."""
        u = "61111111-2222-4333-8444-555555555555"
        self.w("twins", "%s %s\n" % (u, name))
        self.w("nd." + u, "no\n")
        self.w("nmfiles/" + u, self.read("nmfiles/" + name).replace("fwmark=51820\n", ""))
        return u

    def test_two_connections_of_one_name_one_is_left(self):
        """Backlog 337: asked by name NetworkManager answers for both, never what was wanted: each look set it again, and brought
        the connection down and up."""
        for up in ("kiwi-home", "twin"):
            self.apply(fresh=True)
            u = self.twin()
            self.w("active", "%s\nkiwi-home-b\n" % (u if up == "twin" else up))
            self.w("ks-status", FULL)
            self.w("logged", "")
            self.look(1000)
            self.assertEqual(self.read("twins"), "", up)                            # the one that is not as the profile made it
            self.assertEqual(set(self.read("active").split()), {"kiwi-home", "kiwi-home-b"}, up)
            self.assertEqual(self.nd(), ("no", "yes"), up)
            self.assertIn("NetworkManager had two VPN connections of the name kiwi-home", self.read("logged"))
            self.w("changes", "")
            self.look(1015)
            self.assertEqual(self.read("changes"), "", up)

    def test_two_of_one_name_and_neither_as_the_profile_made_it(self):
        self.apply()
        self.twin()
        f = self.read("nmfiles/kiwi-home")
        self.w("nmfiles/kiwi-home", f.replace("endpoint=", "endpoint=9"))
        self.w("active", "kiwi-home\nkiwi-home-b\n")
        self.w("ks-status", FULL)
        self.look(1000)
        self.assertEqual((self.read("twins"), self.read("nmfiles/kiwi-home")), ("", f))      # one, made from the profile
        self.assertEqual(self.nd(), ("no", "yes"))

    def test_what_does_not_hold_is_set_again_after_a_pause_that_grows(self):
        self.apply()
        self.w("active", "kiwi-home\nkiwi-home-b\n")
        self.w("ks-status", FULL)
        self.look(1000)
        self.w("nd.kiwi-home", "yes\n"), self.w("stubborn.kiwi-home", "")
        ups = []
        for now in range(1010, 1260, 5):
            self.w("changes", "")
            self.look(now)
            if "connection up kiwi-home\n" in self.read("changes"):
                ups.append(now)
        self.assertEqual(ups, [1010, 1025, 1055, 1115, 1235])
        os.remove(os.path.join(self.t, "stubborn.kiwi-home"))
        # another change is not held up by it: the master is gone, and the other one takes over
        self.w("silent", "10.10.0.1\n")
        for now in (1262, 1264, 1266):
            self.look(now, quick=True)
        self.assertEqual(self.nd()[1], "no")

    def test_up_and_down_with_the_kill_switchs_mode_and_what_its_person_does_then(self):
        self.apply()
        self.w("active", "kiwi-home\nkiwi-home-b\n")
        self.w("ks-status", "version = 0.7.0\nnetwork = home\nnetwork_mode = own\nnetwork_version = 2\nvpn = my-vpn\n")
        self.look(1000)
        nm = self.read("nm")
        for c in ("kiwi-home", "kiwi-home-b"):
            self.assertIn("connection modify %s connection.autoconnect no" % c, nm)       # (and not up again by itself)
            self.assertIn("connection down %s" % c, nm)
        self.assertEqual(self.read("active"), "")
        self.assertIn("exit none\n", self.read("run/kiwi-client/connect"))
        # its person brings one up by hand: theirs, not taken down again with the next look (review of 18 Dec 2026)
        self.w("active", "kiwi-home-b\n")
        self.look(1001)
        self.assertNotIn("connection", self.read("nm").replace("connection show --active", ""))
        self.assertEqual(self.read("active"), "kiwi-home-b\n")
        self.w("ks-status", FULL)
        self.look(1002)
        nm = self.read("nm")
        for c in ("kiwi-home", "kiwi-home-b"):
            self.assertIn("connection modify %s connection.autoconnect yes" % c, nm)
        self.assertIn("-w 15 connection up kiwi-home", nm)
        self.assertEqual(self.nd(), ("no", "yes"))                              # the Internet through crumble again
        self.w("ks-status", FULL.replace("= full", "= network"))
        self.look(1003)
        self.assertEqual((self.read("state/exit"), self.nd()), ("none\n", ("yes", "yes")))   # the network only
        self.w("ks-status", "")                                                 # it does not answer: left as it is
        self.look(1004)
        self.assertNotIn("connection", self.read("nm"))
        # off: down once, and its person may bring the VPN up by hand there
        self.w("ks-status", FULL.replace("= full", "= off"))
        self.look(1005)
        self.assertEqual(self.read("active"), "")
        self.w("active", "kiwi-home\n")
        self.look(1006)
        self.assertEqual(self.read("active"), "kiwi-home\n")
        self.assertNotIn("connection modify", self.read("nm"))

    def test_the_connection_its_person_protects_in_own_is_never_touched(self):
        """Own mode with kiwi-home as the person's own VPN: the kill switch lets only that one out, and the agent took it
        down with every look (review of 18 Dec 2026: no Internet at all)."""
        self.apply()
        self.w("active", "kiwi-home\nkiwi-home-b\n")
        self.w("ks-status", "version = 0.7.0\nnetwork = home\nnetwork_mode = own\nnetwork_version = 2\nvpn = kiwi-home\n")
        self.look(1000)
        nm = self.read("nm")
        self.assertNotIn("modify kiwi-home ", nm)
        self.assertNotIn("down kiwi-home\n", nm)
        self.assertIn("connection down kiwi-home-b", nm)
        self.assertEqual(self.read("active"), "kiwi-home\n")
        # a profile applied in own: nothing of it either, and the other one not up again
        self.w("nm", "")
        self.apply(fresh=True)
        nm = self.read("nm")
        self.assertNotIn("modify kiwi-home ", nm)
        self.assertNotIn("connection up", nm)
        self.assertNotIn("connection down", nm)
        self.assertIn("connection modify kiwi-home-b ipv4.never-default yes", nm)
        self.assertNotIn("autoconnect", nm)                                     # (not made anew: as its person left it)
        self.assertEqual(self.read("active"), "kiwi-home\n")

    def test_names_move_to_the_master_that_answers_in_split_tunnel(self):
        """Split tunnel (network) and the gateway's LAN: no master has the default route, and every name goes to `prefer`;
        that one fails over as the exit does (review of 18 Dec 2026)."""
        self.apply()
        self.w("active", "kiwi-home\nkiwi-home-b\n")
        self.w("ks-status", FULL.replace("= full", "= network"))
        self.look(1000)
        self.assertEqual((self.read("state/exit"), self.nd(), self.policy()["prefer"]), ("none\n", ("yes", "yes"), "crumble"))
        self.w("silent", "10.10.0.1\n")                                         # crumble answers no echo
        for now in (1002, 1004, 1006):
            self.look(now, quick=True)
        self.assertEqual(self.policy()["prefer"], "crumble-b")
        self.assertIn("its names are asked at crumble-b now", self.read("logged"))
        self.assertEqual((self.read("state/exit"), self.nd()), ("none\n", ("yes", "yes")))   # (no default route for either)
        self.assertIn("prefer crumble-b\n", self.read("run/kiwi-client/connect"))

    def checks(self):
        return self.read("curl-check").count("--interface")

    def test_its_report_says_when_the_kill_switch_refused_the_file_or_is_missing(self):
        facts = (clientagent.FACTS % {"version": clientagent.VERSION}).replace("/var/lib/kiwi-client", self.t + "/state") \
            .replace("/usr/local/sbin/kiwi-killswitchd", self.t + "/bin/kiwi-killswitchd")

        def said():
            r = subprocess.run(["bash", "-c", facts], env=dict(self.env(), d=self.t + "/agent"), capture_output=True, text=True, timeout=30)
            return clientagent.parse(r.stdout).get("killswitch")
        self.apply()
        self.assertIsNone(said())
        self.w("ks-status", FULL + "network_error = masters: a range is \x1b[31mlisted twice\n")
        self.look(1000)
        self.look(1015)
        self.assertEqual(said(), "refused masters: a range is [31mlisted twice")      # (nothing but plain letters of it)
        self.assertEqual(self.read("logged").count("the kill switch refused the network's file: masters: a range"), 1)
        self.w("ks-status", FULL)                                               # it took the next one
        self.look(1030)
        self.assertIsNone(said())
        # a managed desktop without a kill switch: the network's locked file, and nothing that enforces it
        os.remove(os.path.join(self.t, "bin", "kiwi-killswitchd"))
        self.assertIsNone(said())                                               # (a person's own computer: theirs to install)
        self.w("state/kind", "managed\n")
        self.assertEqual(said(), "missing")

    def test_without_a_kill_switch_the_computer_is_as_it_was_added(self):
        """The same file (a kill switch installed later reads it at once); the masters'
        connections are the agent's all the same: everything through the VPN, or the network only."""
        os.remove(os.path.join(self.t, "bin", "kiwi-killswitchd"))
        self.apply()
        self.assertEqual(self.policy()["version"], 2)
        self.assertIn("kiwi-killswitch is not installed", self.read("logged"))
        self.assertEqual((self.read("state/exit"), self.nd()), ("", ("no", "yes")))    # added with --full
        self.assertEqual(self.read("ks-asked"), "")
        self.w("active", "kiwi-home\nkiwi-home-b\n")
        self.look(1000)
        self.assertEqual((self.read("state/exit"), self.nd()), ("", ("no", "yes")))
        self.w("silent", "10.10.0.1\n")                                         # and the exit moves as with one
        for now in (1002, 1004, 1006):
            self.look(now, quick=True)
        self.assertEqual((self.read("state/exit"), self.nd()), ("b\n", ("yes", "no")))
        self.assertEqual(self.v6(), (self.V6_NONE, self.V6_BLOCKS))               # (its IPv6 part moves with the Internet)
        # added without --full: only the network, from the first moment
        split = network_folder(self)
        for f in ("desk.conf", "desk@crumble-b.conf"):
            p = os.path.join(split.dir, "secrets", "devices", f)
            with open(p) as fh:
                text = fh.read()
            with open(p, "w") as fh:
                fh.write(text.replace("0.0.0.0/0, ::/0", "10.10.0.0/16, 10.11.0.0/16"))
        for f in ("state/vpn.sum", "state/vpn-b.sum", "state/exit", "nd.kiwi-home", "nd.kiwi-home-b"):
            os.remove(os.path.join(self.t, f)) if self.there(f) else None
        self.w("nm", "")
        self.give(clientagent.profile(split, "desk"))
        self.apply()
        self.assertEqual((self.read("state/exit"), self.nd()), ("none\n", ("yes", "yes")))
        self.assertNotIn("ipv4.never-default no", self.read("nm"))              # (not even for a moment)
        self.assertEqual(self.v6(), (self.V6_NONE, self.V6_NONE))               # the network only: its IPv6 is its own
        self.assertNotIn("unreachable", self.read("nm"))

    def test_without_a_kill_switch_no_ipv6_leaves_beside_a_vpn_that_takes_everything(self):
        """The network's VPN carries IPv4 only, and a LAN card keeps its own IPv6: a computer added with everything through
        the VPN, without kiwi-killswitch, sent IPv6 beside the tunnel wherever the LAN has IPv6 (measured on a desktop's
        NetworkManager, tests/drills/desktop-ipv6.py). The connection that carries the Internet has two policy rules in its
        own profile, the LAN's routes first, then no way: NetworkManager sets them with the connection and takes them away with
        it. No unreachable routes: a NetworkManager restarted with the connection up left those behind, and the computer had
        no IPv6 with its VPN off (25 Dec 2026). With the kill switch here nothing changes: it blocks IPv6 itself."""
        self.apply()                                                            # with the kill switch: as ever
        self.assertEqual(self.v6(), (self.V6_OFF, self.V6_OFF))
        self.assertNotIn("unreachable", self.read("nm"))
        os.remove(os.path.join(self.t, "bin", "kiwi-killswitchd"))              # it is taken off the computer
        self.w("active", "kiwi-home\nkiwi-home-b\n")
        self.look(1000)
        # (the other master's connection too: its config may name ::/0, and NetworkManager's own rules for that come first)
        self.assertEqual((self.nd(), self.v6()), (("no", "yes"), (self.V6_BLOCKS, self.V6_NONE)))
        nm = self.read("nm")
        self.assertIn("connection modify kiwi-home ipv4.never-default no ipv6.method disabled ipv6.never-default yes "
                      "ipv6.routes  ipv6.routing-rules %s\n" % self.V6_RULES, nm)
        self.assertNotIn("type=unreachable", nm)
        self.assertIn("-w 15 connection up kiwi-home\n", nm)                    # up again: the rules count from then on
        self.assertIn("connection modify kiwi-home-b ipv4.never-default yes ipv6.method disabled ipv6.never-default yes ", nm)
        self.look(1015)                                                         # as it should be: nothing set anew
        self.assertNotIn("connection modify", self.read("nm"))
        self.w("bin/kiwi-killswitchd", "#!/bin/bash\nexit 0\n", 0o755)          # installed again: its IPv6 is the kill switch's
        self.look(1030)
        self.assertEqual((self.nd(), self.v6()), (("no", "yes"), (self.V6_OFF, self.V6_OFF)))
        # a new profile without the kill switch: set with the connection, before it comes up
        os.remove(os.path.join(self.t, "bin", "kiwi-killswitchd"))
        self.w("nm", "")
        self.apply(fresh=True)
        nm = self.read("nm")
        self.assertIn("connection modify kiwi-home ipv4.never-default no ipv4.dns-search ~.,~home ipv4.dns-priority -50 "
                      "ipv6.method disabled ipv6.never-default yes ipv6.routes  ipv6.routing-rules %s "
                      "wireguard.fwmark 51820 wireguard.listen-port 0 connection.autoconnect yes" % self.V6_RULES, nm)
        self.assertLess(nm.index("type unreachable"), nm.index("connection up kiwi-home"))
        self.assertEqual(self.v6(), (self.V6_BLOCKS, self.V6_NONE))

    def test_a_networkmanager_that_knows_no_unreachable_rule_keeps_everything_else(self):
        """An old one: the connection's other settings are set all the same, it is said once, and not tried with every look."""
        os.remove(os.path.join(self.t, "bin", "kiwi-killswitchd"))
        self.w("old-nm", "")
        self.apply()
        self.assertEqual((self.nd(), self.v6()), (("no", "yes"), (self.V6_OFF, self.V6_OFF)))
        self.assertIn("connection modify kiwi-home ipv4.never-default no ipv4.dns-search ~.,~home ipv4.dns-priority -50 "
                      "ipv6.method disabled ipv6.never-default no ipv6.routes  ipv6.routing-rules  wireguard.fwmark 51820", self.read("nm"))
        said = "NetworkManager does not take an unreachable IPv6 rule for its VPN connection kiwi-home (Error: failed to modify"
        self.assertEqual(self.read("logged").count(said), 1)
        self.w("active", "kiwi-home\nkiwi-home-b\n")
        self.look(1000)
        self.look(1015)
        self.assertNotIn("unreachable", self.read("nm"))
        self.assertEqual(self.read("logged").count(said), 1)
        os.remove(os.path.join(self.t, "old-nm"))                               # NetworkManager updated: with the next profile
        self.apply(fresh=True)
        self.assertEqual(self.v6(), (self.V6_BLOCKS, self.V6_NONE))

    def test_a_master_that_goes_is_down_before_the_file_stops_naming_it(self):
        """kiwi-killswitch's docs/network-masters.md. The file is written over, never taken away: the kill switch forgets its
        person's mode with the file."""
        self.apply()
        self.give(clientagent.profile(network_folder(self, two=False), "desk"))
        self.w("nm", "")
        self.w("state/exit", "b\n")
        self.w("state/prefer", "b\n")
        self.apply()
        self.assertEqual(self.policy(), ONE)
        logged = self.read("logged")
        self.assertLess(logged.index("its VPN connection kiwi-home-b is gone"), logged.rindex("the kill switch's network policy is in place"))
        self.assertNotIn("the kill switch's network policy is gone", logged)
        self.assertEqual((self.read("state/exit"), self.read("state/prefer"), self.read("state/masters")), ("", "", "a crumble 10.10.0.1 home 10.10.0.1 10.10.0.1\n"))
        self.assertNotIn("kiwi-home-b", self.read("nm").split("connection delete kiwi-home-b", 1)[1])
        # off the VPN altogether: its connection first, then the file
        body = b"".join(line for line in self.body.splitlines(True) if line.split(b" ")[0] in (b"profile", b"network", b"connection", b"ca"))
        self.give(body)
        self.apply()
        logged = self.read("logged")
        self.assertLess(logged.index("its VPN connection kiwi-home is gone"), logged.index("the kill switch's network policy is gone"))
        self.assertFalse(self.there("sys/kiwi-killswitch/network.json"))
        self.assertFalse(self.there("state/masters"))
        self.assertIn("systemctl disable -q --now kiwi-client-watch.service", self.read("systemctl"))

    def test_another_first_master_takes_the_internet_at_once(self):
        """Its group's exit becomes the other master while the first did not answer: the profile flips its connections, and
        the Internet goes through the new first one, not through the second (the old first, gone) until the next look
        (agent 18)."""
        self.apply()
        self.w("state/exit", "b\n")
        f = network_folder(self)
        f.exit_order = lambda address, name="": list(reversed(f.masters()))
        self.give(clientagent.profile(f, "desk"))
        self.assertEqual(lines_of(self.body, "master"), ["a crumble-b 10.11.0.2 home 10.11.0.2 10.10.0.2", "b crumble 10.10.0.1 home 10.10.0.1 10.10.0.1"])
        self.apply()
        self.assertEqual((self.read("state/exit"), self.nd()), ("", ("no", "yes")))
        self.assertEqual(self.policy()["prefer"], "crumble-b")
        self.assertIn("Address = 10.10.0.40/32", self.read("imported.kiwi-home"))      # (its one address, through crumble-b now)
        self.assertIn("AllowedIPs = 10.11.0.0/16, 0.0.0.0/0, ::/0", self.read("imported.kiwi-home"))

    def test_leave_takes_the_kill_switchs_file_away(self):
        """Backlog 217: `leave` left /etc/kiwi-killswitch/network.json, and the kill switch kept the network's policy."""
        self.apply()
        self.w("nm", "")
        said = self.leave()
        self.assertFalse(self.there("sys/kiwi-killswitch/network.json"))
        self.assertIn("the kill switch no longer has the network's policy", said)
        self.assertLess(said.index("its VPN connection kiwi-home-b is gone"), said.index("the kill switch no longer has"))
        self.assertFalse(self.there("state"))

    def test_leave_keeps_a_file_that_is_not_the_agents(self):
        self.w("sys/kiwi-killswitch/network.json", "{}\n")
        self.assertNotIn("the kill switch", self.leave())
        self.assertTrue(self.there("sys/kiwi-killswitch/network.json"))

    def test_the_watch_and_an_apply_take_turns(self):
        """Both change the masters' connections: one at a time (review of 18 Dec 2026)."""
        import fcntl
        import time
        self.apply()
        os.makedirs(os.path.join(self.t, "run", "kiwi-client-watch"), exist_ok=True)
        with open(os.path.join(self.t, "run", "kiwi-client-watch", "lock"), "w") as held:
            fcntl.flock(held, fcntl.LOCK_EX)
            self.w("nd.kiwi-home", "yes\n")
            self.look(1000)                                                     # the other one has it: this look is left
            self.assertEqual((self.read("nm"), self.nd()), ("", ("yes", "yes")))
            self.w("nm", "")
            self.w("answer", "profile %s\n" % hashlib.sha256(self.body).hexdigest())
            os.remove(os.path.join(self.t, "state", "profile.sum"))
            agent = subprocess.Popen([os.path.join(self.t, "bin", "kiwi-client-agent")], env=self.env(),
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            time.sleep(1.5)
            self.assertNotIn("connection modify kiwi-home", self.read("nm"))       # it waits for the lock
            fcntl.flock(held, fcntl.LOCK_UN)
        self.assertEqual(agent.wait(timeout=60), 0)
        self.assertIn("connection modify kiwi-home ipv4.never-default no", self.read("nm"))

    def test_its_report_says_the_exit_and_the_setting(self):
        facts = clientagent.FACTS % {"version": clientagent.VERSION}
        facts = facts.replace("/var/lib/kiwi-client", self.t + "/state").replace("/run/kiwi-client", self.t + "/run/kiwi-client")
        self.apply()
        self.w("state/exit", "a\n")
        self.w("run/kiwi-client-watch/home", "a mango 10.10.0.30 KEY= kiwi-home\n")
        self.w("state/vpn-b.sum", "x\n")
        r = subprocess.run(["bash", "-c", facts], env=dict(self.env(), d=self.t + "/agent"), capture_output=True, text=True, timeout=30)
        got = clientagent.parse(r.stdout)
        self.assertEqual((got.get("exit_gateway"), got.get("auto_connect"), got.get("exit")), ("mango", "on", None))

    def test_the_watch_looks_when_networkmanager_says_something_changed(self):
        self.apply()
        self.w("active", "kiwi-home\nkiwi-home-b\n")
        self.w("ks-status", FULL)
        self.w("run/kiwi-client-watch/home", "a mango 10.10.0.30 KEY= kiwi-home\n")
        nm = self.read("bin/nmcli").replace('[ "$1" = -w ] && shift 2\n',
                                             '[ "$1" = -w ] && shift 2\n[ "$1" = monitor ] && { echo "enp1s0: connected"; exec /bin/sleep 30; }\n')
        self.w("bin/nmcli", nm, 0o755)
        self.w("nm", "")
        r = subprocess.run(["timeout", "5", os.path.join(self.t, "bin", "kiwi-client-agent"), "watch"], env=self.env(),
                           capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 124, r.stderr)                           # still watching when it was stopped
        self.assertEqual(r.stderr, "")
        self.assertFalse(self.there("run/kiwi-client-watch/home"))             # the node of before it ran: gone first
        self.assertGreaterEqual(self.read("nm").count("nmcli monitor"), 1)
        self.assertIn("exit master crumble\n", self.read("run/kiwi-client/connect"))

    def test_the_watch_does_not_start_itself_again_with_what_it_changes(self):
        """NetworkManager tells of each change, the watch's own too: with two connections of one name, and with a change that does
        not hold, it went round about once a second (backlog 337)."""
        self.apply()
        nm = self.read("bin/nmcli").replace('[ "$1" = -w ] && shift 2\n', '[ "$1" = -w ] && shift 2\n'
             '[ "$1" = monitor ] && { while :; do if [ -s %s/changes ]; then cat %s/changes >> %s/all; : > %s/changes; echo changed; fi; '
             '/bin/sleep 0.1; done; }\n' % ((self.t,) * 4))
        self.w("bin/nmcli", nm, 0o755)
        self.w("ks-status", FULL)
        for what in ("two of one name", "it does not hold"):
            self.w("active", "kiwi-home\nkiwi-home-b\n"), self.w("all", ""), self.w("changes", "")
            if what == "two of one name":
                self.twin()
            else:
                self.w("nd.kiwi-home", "yes\n"), self.w("stubborn.kiwi-home", "")
            subprocess.run(["timeout", "10", os.path.join(self.t, "bin", "kiwi-client-agent"), "watch"], env=self.env(),
                           capture_output=True, text=True, timeout=30)
            ups = (self.read("all") + self.read("changes")).count("connection up kiwi-home\n")
            self.assertLessEqual(ups, 1, what)
            self.assertEqual(self.read("twins"), "", what)

    def monitor(self, every=None):
        """NetworkManager's monitor: a line at its start, and with `every` one each so many seconds."""
        more = "while :; do /bin/sleep %s; echo 'enp1s0: connected'; done" % every if every else "exec /bin/sleep 30"
        nm = self.read("bin/nmcli").replace('[ "$1" = -w ] && shift 2\n',
                                             '[ "$1" = -w ] && shift 2\n[ "$1" = monitor ] && { echo "enp1s0: connected"; %s; }\n' % more)
        self.w("bin/nmcli", nm, 0o755)

    def test_the_watch_reads_the_kill_switchs_status_when_it_signals_not_with_every_look(self):
        """Backlog 217: its D-Bus signal Changed, sent after each change of its status, instead of `status` every 15 s."""
        self.apply()
        self.w("active", "kiwi-home\nkiwi-home-b\n")
        self.monitor(every=0.8)                                                 # (NetworkManager has the watch look every 0.8 s)
        self.w("ks-asked", "")

        def own():
            self.wait_for(lambda: self.read("nm").count("connection show --active") >= 2)
            self.assertEqual(self.read("ks-asked").count("asked"), 1)           # once, at its start
            self.assertGreaterEqual(self.read("nm").count("connection show --active"), 2)       # (in several whole looks)
            self.w("ks-status", FULL.replace("= full", "= own"))
            self.w("ks-signal", "")
        self.watching(4, own, until=lambda: "mode own\n" in self.read("run/kiwi-client/connect"))
        self.assertEqual(self.read("ks-asked").count("asked"), 2)               # and once more, when it signalled
        self.assertIn("connection down kiwi-home\n", self.read("nm"))          # (followed within the second)
        self.assertIn("mode own\n", self.read("run/kiwi-client/connect"))
        bus = self.read("bus")
        self.assertIn("--system monitor", bus)
        for part in ("path='/eu/kiwinetwork/KillSwitch',interface='eu.kiwinetwork.KillSwitch',member='Changed'",
                     "member='NameOwnerChanged',arg0='eu.kiwinetwork.KillSwitch'"):    # its bus name with a new owner: read once
            self.assertIn(part, bus)

    def test_the_watch_reads_it_again_after_a_while_without_a_signal(self):
        """The slow poll (5 minutes; 3 s here): a signal that was lost."""
        self.apply()
        self.w("active", "kiwi-home\nkiwi-home-b\n")
        self.monitor(every=0.8)
        self.w("ks-asked", "")
        self.watching(6, lambda: self.w("ks-status", FULL.replace("= full", "= own")), KIWI_KS_POLL="3",
                      until=lambda: "mode own\n" in self.read("run/kiwi-client/connect"))
        self.assertIn(self.read("ks-asked").count("asked"), (2, 3))
        self.assertIn("mode own\n", self.read("run/kiwi-client/connect"))

    def test_a_word_cut_in_two_as_a_wait_ends_is_one_word(self):
        """Bash's read -t can end in the middle of NetworkManager's word. The half one was taken for a bus that is gone: the kill
        switch was asked with every look, and both monitors started again (CI, 28 Dec 2026)."""
        self.apply()
        self.w("active", "kiwi-home\nkiwi-home-b\n")
        self.monitor(every=0.8)
        halves = """read() {
    local rc
    if [ -n "${HALF:-}" ]; then what=m HALF=; return 0; fi
    builtin read "$@"; rc=$?
    case "$*:$rc:${what:-}" in *" -u "*:0:nm) what=n HALF=1; echo cut >> %s/cut; return 142 ;; esac
    return $rc
}
""" % self.t
        self.assertEqual(self.script.count("\nwatch() {"), 1)
        self.w("bin/kiwi-client-agent", self.script.replace("\nwatch() {", "\n" + halves + "watch() {"), 0o755)
        self.w("ks-asked", "")
        self.watching(4, until=lambda: self.read("cut").count("cut") >= 3 and self.read("nm").count("connection show --active") >= 3)
        self.assertGreaterEqual(self.read("cut").count("cut"), 3)
        self.assertEqual(self.read("ks-asked").count("asked"), 1)
        self.assertEqual(self.read("bus").count("--system monitor"), 1)

    def test_the_watch_asks_with_every_look_while_it_gets_no_signals(self):
        self.apply()
        self.w("active", "kiwi-home\nkiwi-home-b\n")
        self.monitor(every=0.8)
        self.w("bin/busctl", "#!/bin/bash\nexit 1\n", 0o755)                  # (the bus refuses the monitor)
        self.w("ks-asked", "")
        self.watching(4, lambda: self.w("ks-status", FULL.replace("= full", "= own")),
                      until=lambda: "mode own\n" in self.read("run/kiwi-client/connect") and self.read("ks-asked").count("asked") >= 3)
        self.assertGreaterEqual(self.read("ks-asked").count("asked"), 3)
        self.assertIn("mode own\n", self.read("run/kiwi-client/connect"))

    def test_a_persons_own_auto_connect_counts_where_the_network_allows_it(self):
        """Decided 23 Dec 2026: Auto-connect goes with `tunnel_choice`, one permission; a computer that is not managed is its
        person's own. The kill switch keeps the choice and says it in its status (network_auto_connect)."""
        now = 1000
        for block, theirs in (({}, True), ({"kind": "managed"}, False), ({"kind": "managed", "tunnel_choice": True}, True)):
            for network, own in ((True, "off"), (False, "on")):
                with self.subTest(block=block, network=network, own=own):
                    word = "on\n" if network else "off\n"
                    self.w("ks-status", FULL)
                    self.give(clientagent.profile(network_folder(self, clients={"desk": dict(block, auto_connect=network)}), "desk"))
                    self.apply()
                    self.look(now)
                    self.assertEqual(self.read("state/auto"), word)
                    self.w("ks-status", FULL.rstrip("\n") + "\nnetwork_auto_connect = %s\n" % own)
                    self.look(now + 20)
                    self.assertEqual(self.read("state/auto"), own + "\n" if theirs else word)
                    self.w("ks-status", FULL.rstrip("\n") + "\nnetwork_auto_connect = perhaps\n")       # (no choice)
                    self.look(now + 40)
                    self.assertEqual(self.read("state/auto"), word)
                now += 100
        # allowed no more: the network's setting with the profile that says so
        self.w("ks-status", FULL.rstrip("\n") + "\nnetwork_auto_connect = off\n")
        for choice, word in ((True, "off\n"), (False, "on\n")):
            self.give(clientagent.profile(network_folder(self, clients={"desk": {"kind": "managed", "tunnel_choice": choice}}), "desk"))
            self.apply()
            self.assertEqual(self.read("state/auto"), word)

    def test_auto_connect_off_moves_nothing_and_the_watch_still_follows_the_mode(self):
        """Decided 22 Dec 2026: the watch always runs, for the kill switch's signals; Auto-connect only decides whether the
        VPN is moved, to the other master or to the node at home. (Off was "no watch": a new mode was followed with
        the next minute's report.)"""
        self.apply()
        v2 = self.policy()
        self.give(clientagent.profile(network_folder(self, clients={"desk": {"auto_connect": False}}), "desk"))
        self.w("systemctl", "")
        self.apply()
        self.assertNotIn("disable -q --now kiwi-client-watch.service", self.read("systemctl"))
        self.assertTrue(self.there("enabled.kiwi-client-watch.service"))        # its watch runs on
        self.assertEqual(self.read("logged").count("Auto-connect is off: its VPN stays with its first master, on every LAN"), 1)
        self.assertEqual((self.policy(), self.read("state/auto")), (dict(v2, auto_connect=False), "off\n"))
        self.w("active", "kiwi-home\nkiwi-home-b\n")
        self.w("silent", "10.10.0.1\n")                                         # and its first master silent: not left
        for now in (1000, 1002, 1004, 1006, 1015):
            self.look(now, quick=now in (1002, 1004, 1006))
        self.assertEqual((self.read("state/exit"), self.nd(), self.policy()["prefer"]), ("", ("no", "yes"), "crumble"))
        self.assertIn("auto off\nmode full\nexit master crumble\n", self.read("run/kiwi-client/connect"))
        self.w("ks-status", FULL.replace("= full", "= network"))                # its person picks another mode: followed
        self.look(1030)
        self.assertEqual((self.read("state/exit"), self.nd()), ("none\n", ("yes", "yes")))
        self.w("ks-status", FULL.replace("= full", "= off"))
        self.look(1045)
        self.assertEqual(self.read("active"), "")
        # on again: it moves again
        self.give(clientagent.profile(network_folder(self), "desk"))
        self.apply()
        self.assertEqual(self.read("state/auto"), "on\n")
        self.assertIn("Auto-connect is on: its VPN follows where it is", self.read("logged"))
        self.w("ks-status", FULL)
        self.w("active", "kiwi-home\nkiwi-home-b\n")
        for now in (1100, 1102, 1104, 1106):
            self.look(now, quick=now > 1100)
        self.assertEqual(self.read("state/exit"), "b\n")

    def test_in_off_every_masters_connection_goes_down(self):
        """The kill switch's status names the first master's connection as `vpn` in off too. The agent took that for the
        connection its person protects in own and left it up: it carried the Internet beside a kill switch that was off
        (the full test of 22 Dec 2026, F2 and F6)."""
        self.apply()
        self.w("active", "kiwi-home\nkiwi-home-b\n")
        self.w("ks-status", FULL)
        self.look(1000)
        self.w("ks-status", FULL.replace("= full", "= off").replace("vpn = ", "vpn = kiwi-home"))
        self.look(1015)
        self.assertEqual(self.read("active"), "")
        state = self.read("run/kiwi-client/connect")
        self.assertIn("mode off\nexit none\n", state)                           # and what it says of them is what is true
        self.assertIn("master a kiwi-home down crumble\nmaster b kiwi-home-b down crumble-b\n", state)
        self.w("active", "kiwi-home\nkiwi-home-b\n")
        self.w("ks-status", FULL)
        self.look(1030)
        self.w("ks-status", FULL.replace("= full", "= own").replace("vpn = ", "vpn = kiwi-home"))     # in own that one is theirs
        self.look(1045)
        self.assertEqual(self.read("active"), "kiwi-home\n")

    def test_a_connection_that_is_not_as_its_profile_made_it_is_made_again(self):
        """A master's connection with its server set to another address, as root: the agent did not put it back in 200 s,
        and WireGuard packets went to that address while the kill switch said protected (the full test of 22 Dec 2026,
        F4). Each whole look compares what makes the connection the profile's: its keys, the master's server, its ranges,
        the kill switch's mark. And `autoconnect no` stayed "no" after the connection was up again."""
        self.apply()
        self.w("active", "kiwi-home\nkiwi-home-b\n")
        made = self.read("nmfiles/kiwi-home")
        self.assertIn("endpoint=203.0.113.10:51820\n", made)
        self.assertIn("fwmark=51820\n", made)
        self.look(1000)
        self.assertNotIn("import", self.read("nm"))                             # as made: left alone
        self.w("nmfiles/kiwi-home", made.replace("endpoint=203.0.113.10:51820", "endpoint=192.0.2.55:51820"))
        os.remove(os.path.join(self.t, "imported.kiwi-home-b"))
        self.look(1015)
        self.assertIn("endpoint=203.0.113.10:51820\n", self.read("nmfiles/kiwi-home"))
        self.assertIn("its VPN connection kiwi-home is not as its profile made it", self.read("logged"))
        self.assertFalse(self.there("imported.kiwi-home-b"))                    # (the other one: not touched)
        self.assertEqual((self.read("state/exit"), self.nd(), self.read("active")), ("", ("no", "yes"), "kiwi-home\nkiwi-home-b\n"))
        for line, other in (("allowed-ips=", "allowed-ips=0.0.0.0/0;"), ("fwmark=", "fwmark=7"), ("[wireguard-peer.", "[wireguard-peer.other]"),
                            ("preshared-key=", "preshared-key=other"), ("private-key=", "private-key=other")):
            now = self.read("nmfiles/kiwi-home-b")
            self.w("nmfiles/kiwi-home-b", "".join(other + "\n" if x.startswith(line) else x + "\n" for x in now.splitlines()))
            self.look(1030)
            self.assertEqual(self.read("nmfiles/kiwi-home-b"), now, line)
        # autoconnect: asked of its file with every look
        self.w("nm", "")
        self.w("nmfiles/kiwi-home", self.read("nmfiles/kiwi-home").replace("[connection]\n", "[connection]\nautoconnect=false\n"))
        self.look(1045)
        self.assertIn("connection modify kiwi-home connection.autoconnect yes", self.read("nm"))
        self.assertNotIn("autoconnect=false", self.read("nmfiles/kiwi-home"))
        self.assertNotIn("import", self.read("nm"))                             # (that alone makes nothing anew)

    def test_a_kill_switch_that_does_not_run_is_said_and_started_on_a_managed_desktop(self):
        """`systemctl stop kiwi-killswitchd` as root: systemd starts no service again that was stopped on purpose. Its rules
        stayed loaded, nothing started it in 200 s, and the agent's journal said nothing (the full test of 22 Dec 2026, F11)."""
        facts = (clientagent.FACTS % {"version": clientagent.VERSION}).replace("/var/lib/kiwi-client", self.t + "/state") \
            .replace("/usr/local/sbin/kiwi-killswitchd", self.t + "/bin/kiwi-killswitchd")

        def said():
            r = subprocess.run(["bash", "-c", facts], env=dict(self.env(), d=self.t + "/agent"), capture_output=True, text=True, timeout=30)
            return clientagent.parse(r.stdout).get("killswitch")
        self.apply()
        self.assertIsNone(said())
        os.remove(os.path.join(self.t, "enabled.kiwi-killswitchd.service"))     # stopped
        self.w("systemctl", "")
        self.apply()
        self.assertEqual(said(), "stopped")                                     # a person's own computer: said, and left to them
        self.assertNotIn("start kiwi-killswitchd.service", self.read("systemctl"))
        self.assertEqual(self.read("logged").count("kiwi-killswitch does not run on this computer"), 1)
        self.apply()
        self.assertEqual(self.read("logged").count("kiwi-killswitch does not run on this computer"), 1)     # (once)
        words = clientagent.killswitch_words({"facts": {"killswitch": said()}})
        self.assertEqual((words[0], words[1]), ("Kill switch not running", "bad"))
        self.assertLessEqual(len(words[2]), 140)
        self.w("state/kind", "managed\n")
        self.w("bin/nft", "#!/bin/bash\n[ \"$*\" = 'list table inet kiwi_ks' ] && [ -e %s/table ]\n" % self.t, 0o755)
        for _ in range(3):                                                      # its rules are gone: root's panic, not a plain stop
            self.apply()
        self.assertEqual((said(), "start kiwi-killswitchd.service" in self.read("systemctl")), ("stopped", False))
        self.w("table", "")                                                     # a managed one with its rules loaded: started again
        self.w("no-start", "")
        self.apply()
        self.assertIn("systemctl start kiwi-killswitchd.service", self.read("systemctl"))
        self.assertEqual(said(), "stopped")                                     # (it did not start: still said)
        os.remove(os.path.join(self.t, "no-start"))
        self.apply()
        self.assertIsNone(said())
        self.assertIn("kiwi-killswitch is started again", self.read("logged"))
        # stopped once more: this report says so, the next one starts it. `kiwi-killswitch panic` stops it before it takes
        # its rules away, and an agent that started it at once would come in between
        os.remove(os.path.join(self.t, "enabled.kiwi-killswitchd.service"))
        self.w("systemctl", "")
        self.apply()
        self.assertEqual((said(), "start kiwi-killswitchd.service" in self.read("systemctl")), ("stopped", False))
        self.apply()
        self.assertEqual((said(), "start kiwi-killswitchd.service" in self.read("systemctl")), (None, True))
        os.remove(os.path.join(self.t, "enabled.kiwi-killswitchd.service"))     # one that is about to start is not a stopped one
        self.w("state.kiwi-killswitchd.service", "activating\n")
        self.apply()
        self.assertIsNone(said())

    def test_the_tunnel_in_force_is_in_its_report(self):
        def said():
            facts = (clientagent.FACTS % {"version": clientagent.VERSION}).replace("/var/lib/kiwi-client", self.t + "/state") \
                .replace("/usr/local/sbin/kiwi-killswitchd", self.t + "/bin/kiwi-killswitchd")
            r = subprocess.run(["bash", "-c", facts], env=dict(self.env(), d=self.t + "/agent"), capture_output=True, text=True, timeout=30)
            got = clientagent.parse(r.stdout)
            return got.get("network_mode"), got.get("network_choice")
        self.apply()
        self.assertEqual(said(), ("full", None))                                # (before 0.5.0: no word of a choice)
        os.remove(os.path.join(self.t, "ks-status.sh")) if self.there("ks-status.sh") else None
        self.w("ks-status", FULL.replace("= full", "= network") + "network_choice = True\n")
        self.look(1000)
        self.assertEqual(said(), ("network", True))
        self.assertEqual(self.nd(), ("yes", "yes"))                             # its person's pick is followed: split tunnel
        self.w("state/ks.stopped", "")                                          # (not of one that does not run)
        self.assertEqual(said(), (None, None))
        os.remove(os.path.join(self.t, "state", "ks.stopped"))
        os.remove(os.path.join(self.t, "bin", "kiwi-killswitchd"))
        self.look(1015)
        self.assertEqual(said(), (None, None))
        self.assertNotEqual(self.read("active"), "")
        self.w("state/vpn.mode", "off\n")                                       # set to off, no kill switch there yet: no VPN either
        self.look(1030)
        self.assertEqual(self.read("active"), "")

    def test_the_choice_taken_back_and_allowed_again(self):
        """The kill switch keeps a person's pick (a stand-in for 0.5.0's rule: the pick counts while the file has the choice and
        lists it, else the default). The file for each state, the VPN that follows, and the mode in force in the report."""
        self.w("ks-status.sh", ("#!/bin/bash\necho 'version = 0.5.0'; echo 'network = home'; echo 'network_version = 2'; echo 'vpn = '\n"
                                "f=T/sys/kiwi-killswitch/network.json; d=$(sed 's/.*\"default\": \"\\([a-z]*\\)\".*/\\1/' $f); c=False\n"
                                "grep -q '\"choice\": true' $f && { c=True; [ -s T/pick ] && d=$(cat T/pick); }\n"
                                "echo \"network_mode = $d\"; echo \"network_choice = $c\"\n").replace("T/", self.t + "/"), 0o755)
        facts = (clientagent.FACTS % {"version": clientagent.VERSION}).replace("/var/lib/kiwi-client", self.t + "/state") \
            .replace("/usr/local/sbin/kiwi-killswitchd", self.t + "/bin/kiwi-killswitchd")
        both = ["full", "network"]
        for n, (block, pick, file, mode, nd) in enumerate((
                ({"tunnel_choice": True}, "", (both, "full", True), ("full", True), ("no", "yes")),
                ({"tunnel_choice": True}, "network", (both, "full", True), ("network", True), ("yes", "yes")),     # the person picks split
                ({}, "network", (["full"], "full", None), ("full", False), ("no", "yes")),                # taken back: the admin's, at once
                ({"tunnel_choice": True}, "network", (both, "full", True), ("network", True), ("yes", "yes")))):   # allowed again: the pick
            self.w("pick", pick)
            self.give(clientagent.profile(network_folder(self, clients={"desk": dict(block, kind="managed")}), "desk"))
            self.apply(fresh=True)
            self.look(1000 + 15 * n)
            p = self.policy()
            self.assertEqual((p["modes"], p["default"], p.get("choice"), p["locked"]), file + (True,), n)
            self.assertEqual(p["gateways"], [])
            r = subprocess.run(["bash", "-c", facts], env=dict(self.env(), d=self.t + "/agent"), capture_output=True, text=True, timeout=30)
            got = clientagent.parse(r.stdout)
            self.assertEqual((got.get("network_mode"), got.get("network_choice")), mode, n)
            self.assertEqual(self.nd(), nd, n)

    def test_a_kill_switch_set_aside_is_said_and_not_undone_by_a_look(self):
        """`kiwi-killswitch panic` is root's way out of a file that locks a computer out: no protection until the network
        sends other settings (its status: network_aside). The agent does not end it: any other file would, also one that
        differs only in the agent's own part. It says so in its report, and writes the network's changed settings."""
        self.apply()
        self.w("active", "kiwi-home\nkiwi-home-b\n")
        self.look(1000)
        path = os.path.join(self.t, "sys/kiwi-killswitch/network.json")
        before = self.read("sys/kiwi-killswitch/network.json")
        self.w("ks-status", FULL.replace("= full", "= off") + "network_aside = True\n")
        self.look(1015)
        self.assertIn("the kill switch is set aside on this computer (kiwi-killswitch panic)", self.read("logged"))
        self.assertEqual(self.read("active"), "")                               # off: its connections down
        os.chmod(path, 0o644)
        self.w("state/near", "mango bWFuZ28= cHNr 10.10.0.30 192.168.1.30:51830 192.168.1.1\n")      # what would put a node into the file
        self.run_agent("forget")
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        self.apply()
        self.look(1030)
        self.assertEqual(self.read("sys/kiwi-killswitch/network.json"), before)     # byte for byte as it was
        facts = (clientagent.FACTS % {"version": clientagent.VERSION}).replace("/var/lib/kiwi-client", self.t + "/state") \
            .replace("/usr/local/sbin/kiwi-killswitchd", self.t + "/bin/kiwi-killswitchd")
        r = subprocess.run(["bash", "-c", facts], env=dict(self.env(), d=self.t + "/agent"), capture_output=True, text=True, timeout=30)
        self.assertEqual(clientagent.parse(r.stdout).get("killswitch"), "aside 1015")
        words = clientagent.killswitch_words({"facts": {"killswitch": "aside 1015"}})
        self.assertEqual((words[0], words[1]), ("Kill switch set aside", "bad"))
        self.assertLessEqual(len(words[2]), 140)
        self.assertEqual(clientagent.parse("killswitch aside\n")["killswitch"], "aside")
        # a file somebody changed meanwhile is still put back
        self.w("sys/kiwi-killswitch/network.json", "{}\n")
        self.look(1045)
        self.assertNotEqual(self.read("sys/kiwi-killswitch/network.json"), "{}\n")
        # the network sends changed settings: written, which ends it on the kill switch's side
        self.w("sys/kiwi-killswitch/network.json", before)
        self.w("state/killswitch.sum", hashlib.sha256(before.rstrip("\n").encode()).hexdigest() + "\n")
        f = network_folder(self, clients={"desk": {"kind": "managed", "tunnel": "split"}})
        self.give(clientagent.profile(f, "desk"))
        self.apply()
        self.assertEqual(self.policy()["default"], "network")
        self.w("ks-status", FULL)                                               # it applies again: nothing more is said of it
        self.look(1060)
        self.assertFalse(self.there("state/ks.aside"))

    def test_enforce_again_ends_a_set_aside_on_a_managed_desktop(self):
        """The control page's Enforce again: an order that writes the network's file afresh, which ends the kill switch's
        set-aside (it is of the file's exact bytes). No mode is picked: the kill switch would keep the network's default as
        its person's pick. Signed like every order, only on a managed desktop, and its answer says what came of it."""
        import time
        self.w("bin/kiwi-killswitch", ('''#!/bin/bash
echo "$*" >> T/ks-ran
if [ -e T/ks-aside ] && [ ! -e T/ks-stays ] && [ "$(sha256sum < T/sys/kiwi-killswitch/network.json)" != "$(cat T/ks-aside)" ]; then
  cp T/ks-back T/ks-status; rm T/ks-aside; fi
cat T/ks-status
''').replace("T/", self.t + "/"), 0o755)
        back = FULL + "network_default = full\n"
        self.w("ks-back", back)
        aside = back.replace("network_mode = full", "network_mode = off") + "network_aside = True\n"

        def order(oid):
            at = int(self.read("now") or time.time())
            self.w("answer", "profile %s\norder %s enforce - %d %s\n" % (hashlib.sha256(self.body).hexdigest(), oid, at,
                                                                     desktop_keys.by_control(clientagent.order_text("desk", oid, "enforce", "-", at))))
            self.w("ks-ran", "")
            self.w("logged", "")
            self.run_agent()
            return self.read("logged")
        self.apply()
        self.w("now", "%d\n" % time.time())
        self.w("ks-status", aside)
        path = os.path.join(self.t, "sys/kiwi-killswitch/network.json")
        with open(path, "rb") as f:
            self.w("ks-aside", hashlib.sha256(f.read()).hexdigest() + "  -\n")
        self.look(int(time.time()))
        self.assertTrue(self.there("state/ks.aside"))
        self.assertIn("enforce: exit 2", order("e1"))                           # a person's own: theirs
        self.assertNotIn("mode ", self.read("ks-ran"))
        self.w("state/kind", "managed\n")
        before = self.read("sys/kiwi-killswitch/network.json")
        self.w("ks-stays", "")
        self.assertIn("enforce: exit 1", order("e2"))                           # it did not take it: said, and still set aside
        self.assertTrue(self.there("state/ks.aside"))
        with open(path, "rb") as f:                                             # (root's panic once more, with the file e2 left)
            self.w("ks-aside", hashlib.sha256(f.read()).hexdigest() + "  -\n")
        os.remove(os.path.join(self.t, "ks-stays"))
        self.assertIn("enforce: exit 0", order("e3"))
        self.assertNotIn("mode ", self.read("ks-ran"))
        self.assertNotIn("not as this agent wrote it", self.read("logged"))
        self.assertFalse(self.there("state/ks.aside"))
        self.assertEqual(self.read("sys/kiwi-killswitch/network.json"), before)
        # one that is only stopped, its firewall table gone (its report leaves it stopped): started, and its person's pick stays
        self.w("ks-status", back.replace("network_mode = full", "network_mode = network") + "network_choice = True\n")
        self.w("systemctl", "")
        self.w("state/ks.stopped", "")
        os.remove(os.path.join(self.t, "enabled.kiwi-killswitchd.service"))
        self.assertIn("enforce: exit 0", order("e4"))
        self.assertIn("systemctl start kiwi-killswitchd.service", self.read("systemctl"))
        self.assertNotIn("mode ", self.read("ks-ran"))
        self.assertFalse(self.there("state/ks.stopped"))
        self.w("enabled.kiwi-killswitchd.service", "")
        self.w("ks-status", "")                                                 # one that says nothing
        self.assertIn("enforce: exit 1", order("e5"))
        self.assertNotIn("mode ", self.read("ks-ran"))

    def test_enforce_again_is_offered_where_it_ends_something(self):
        from kiwiserver import ui
        from test_ui import made_up_desktop

        def place(kind="managed", said="aside 1000", agent=str(clientagent.ENFORCES)):
            v = made_up_desktop()
            v["block"] = {"kind": kind} if kind else {}
            v["report"]["facts"].update(killswitch=said, agent=agent)
            parts = ui.desktop_place(v, now=1000 + 3 * 3600)["parts"]
            return next((r for p in parts for r in p.get("rows") or [] if r["title"] == "Kill switch"), None)
        got = place()
        self.assertEqual((got["sub"], got["buttons"][0]["label"], got["buttons"][0]["do"], got["buttons"][0]["ask"][2]),
                         ("Set aside 3 h ago", "Enforce again", "desk-order:enforce:annas-laptop", "Enforce again"))
        for more in ({"kind": ""}, {"said": "old"}, {"agent": str(clientagent.ENFORCES - 1)}):
            self.assertNotIn("buttons", place(**more), more)
        got = place(said="stopped")                                             # stopped, which its agent alone may leave so
        self.assertEqual((got["sub"], got["buttons"][0]["do"]), ("Not running", "desk-order:enforce:annas-laptop"))
        self.assertIn("It was stopped there", got["buttons"][0]["ask"][1])
        for said in ("stopped", "aside 1000"):                                  # its ⓘ names the button only where it is
            self.assertIn("Enforce again", place(said=said)["info"])
            self.assertNotIn("Enforce again", place(kind="", said=said)["info"])
            self.assertLessEqual(max(len(place(kind=k, said=said)["info"]) for k in ("", "managed")), 140)
        self.assertEqual(place(said="aside")["sub"], "Set aside")               # (a report that does not say since when)
        self.assertIsNone(clientagent.killswitch_aside({"facts": {"killswitch": "old"}}))

    def test_a_managed_desktop_runs_no_tailscale(self):
        """Bluefin brings tailscaled. It tries its servers and asks the router for a port from the LAN address every few
        seconds: it was what left the desktop whenever the firewall was open (the full test of 22 Dec 2026). The owner wants
        none on a managed computer; a person's own is left alone."""
        self.w("unit.tailscaled.service", "")
        self.apply()                                                            # a person's own computer
        self.assertNotIn("tailscaled", self.read("systemctl"))
        managed = self.body + b"kind managed\naccounts https://idm.home\nlogin_groups computers\nadmin_groups admins\ntech_groups tech\nlock_software no\n"
        self.give(managed)
        self.apply()
        log = self.read("systemctl")
        self.assertIn("systemctl disable -q --now tailscaled.service\nsystemctl mask -q tailscaled.service\n", log)
        self.assertEqual(self.read("logged").count("Tailscale is stopped and masked on this managed computer"), 1)
        self.apply(fresh=True)
        self.assertEqual(self.read("systemctl").count("mask -q tailscaled.service"), 1)     # once
        self.give(self.body[:-len(b"kind managed\naccounts https://idm.home\nlogin_groups computers\nadmin_groups admins\ntech_groups tech\nlock_software no\n")])
        self.apply()                                                            # managed no more: as it was before
        self.assertIn("systemctl unmask -q tailscaled.service", self.read("systemctl"))
        self.assertNotIn("start tailscaled", self.read("systemctl"))
        self.give(managed)
        self.apply()
        self.w("systemctl", "")
        self.assertIn("Tailscale is no longer masked", self.leave())            # and one that leaves the network
        self.assertIn("systemctl unmask -q tailscaled.service", self.read("systemctl"))


# (T/cut: "N fails" or "N cut": the installer ends with an error after its Nth file, or takes the agent with it, as a power cut does)
CUT = """n=0
step() { n=$((n + 1)); [ -e T/cut ] && read -r at how < T/cut && [ "$n" = "$at" ] || return 0
    [ "$how" = cut ] && { kill -9 $PPID; exit 1; }; echo "error: disk full" >&2; exit 1; }
"""
KIWI_INSTALL = """#!/bin/bash
echo "install.sh $*" >> T/installer
""" + CUT + """
[ -e T/installer-fails ] && { echo ":: installing root's part of kiwi"; echo "error: the new kiwi-system does not start" >&2; exit 1; }
mkdir -p T/root-bin T/units && cp T/kiwi-root T/root-bin/kiwi && chmod 755 T/root-bin/kiwi; step
touch T/kiwi-lists; step
touch T/units/kiwi-updater-root.timer; step
touch T/kiwi-timer-on
"""
KIWI_ROOT = """#!/bin/bash
echo "kiwi $*" >> T/kiwi-ran
""" + CUT + """
[ -f T/sys/kiwi-killswitch/gui-for-all ] && echo "for everybody" >> T/gui-ran
[ -e T/kiwi-fails ] && { echo "warning: kiwi-killswitch: v0.4.5 is signed by SHA256:x, not by the key root trusts for it" >&2; exit 1; }
[ "$1" = install ] || { echo "skipping (not installed)"; exit 0; }
printf '#!/bin/bash\\nexit 0\\n' > T/bin/kiwi-killswitchd; chmod 755 T/bin/kiwi-killswitchd; step
touch T/ks-units; step
[ -e T/ks-answers ] && cp T/ks-answers T/ks-status; step
touch T/ks-app; step
"""
KS_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOgQc/J6GUopStnNbqhY0QM/k5krVteKyWj4e6qyZX+r"


class TestTheQuietWatch(Harness):
    """Backlog 337: the watch took 5.5 % of a core all the time. While nothing changes it starts an echo every 2 s and one `stat`
    each round, and still notices everything it did before."""
    FAST = {"KIWI_WATCH_EVERY": "1", "KIWI_WATCH_AGAIN": "3"}               # (a round every second, not every 15)
    PROGRAMS = ("cat awk sed grep cut tr head tail date sha256sum rm mv chmod mkdir id base64 find flock timeout od stat ip ping nmcli "
                "systemctl curl kiwi-killswitch").split()

    def setUp(self):
        super().setUp()
        for name in self.PROGRAMS:                                          # each start written down
            path = os.path.join(self.t, "bin", name)
            real = shutil.which(name)
            if os.path.exists(path):
                os.rename(path, path + ".is")
                real = path + ".is"
            self.w("bin/" + name, "#!/bin/bash\necho '%s '\"$*\" >> %s/started\nexec %s \"$@\"\n" % (name, self.t, real), 0o755)
        self.w("bin/ping.is", self.read("bin/ping.is").replace("grep ", "/usr/bin/grep "), 0o755)      # (the stand-ins' own, not the watch's)
        self.w("bin/date.is", self.read("bin/date.is").replace("exec cat ", "exec /usr/bin/cat "), 0o755)
        self.w("bin/busctl", self.read("bin/busctl").replace("seq 150", "seq 1500"), 0o755)
        self.apply()
        self.w("active", "kiwi-home\nkiwi-home-b\n" if self.two else "kiwi-home\n")
        self.w("bin/nmcli.is", self.read("bin/nmcli.is").replace(
            '[ "$1" = -w ] && shift 2\n', '[ "$1" = -w ] && shift 2\n[ "$1" = monitor ] && { while [ ! -e %s/nm-gone ]; do /bin/sleep 0.2; done; exit 0; }\n'
            % self.t), 0o755)

    def started(self):
        return [x.split()[0] for x in self.read("started").splitlines()]

    def quiet(self):
        """Until its whole looks are over: three rounds that ask NetworkManager nothing."""
        import time
        for _ in range(60):
            self.w("started", "")
            time.sleep(3.2)
            if self.started().count("stat") >= 2 and "nmcli" not in self.started():
                return
        self.fail("it never came to rest: %s" % self.read("started"))

    def said_by_watch(self, what):
        """What a failed wait names: whether the watch still runs, and how often it started each program meanwhile (stat: its
        rounds; flock: the whole looks it began). Three failures in CI on 26 Dec 2026 said "0 nmcli" alone, and none came again in
        110 runs under load (backlog 530)."""
        import collections
        ended = self.watch.poll()
        return "%s: the watch %s; it started %s" % (what, "runs" if ended is None else "ended with %s" % ended,
                                                    dict(collections.Counter(self.started())) or "nothing")

    def looks_again(self, what, change, until=lambda: True, **env):
        """After `change`, which no event tells of, a whole look comes with the next round (`until`: what it puts right)."""
        def then():
            self.quiet()
            self.w("started", "")
            change()
            self.wait_for(lambda: self.started().count("nmcli") >= 2 and until())
            self.assertGreaterEqual(self.started().count("nmcli"), 2, self.said_by_watch(what))
            self.assertTrue(until(), what)
        self.watching(2, then, **dict(self.FAST, **env))

    def test_while_nothing_changes_it_starts_the_echo_and_one_stat_a_round(self):
        def then():
            self.quiet()
            self.w("started", "")
            import time
            time.sleep(8)
            got = self.started()
            self.assertEqual(set(got), {"ping", "stat"} if self.two else {"stat"}, got)
            self.assertLessEqual(got.count("ping"), 9)
        self.watching(2, then, **self.FAST)

    def test_without_any_master_it_rests_too_and_moves_to_the_first_that_answers(self):
        def then():
            import time
            self.quiet()
            self.w("silent", "10.10.0.1\n10.11.0.2\n")
            if not self.two:                                   # nowhere else to go, so no echo even to the silent master
                self.w("started", "")
                self.wait_for(lambda: self.started().count("stat") >= 3)
                self.assertGreaterEqual(self.started().count("stat"), 3)
                self.assertEqual(set(self.started()), {"stat"})
                self.assertEqual(self.read("state/exit"), "")
                return
            self.wait_for(lambda: self.there("run/kiwi-client-watch/exit.quiet"))
            time.sleep(1)
            self.w("run/kiwi-client-watch/exit.quiet", "%d\n" % (time.time() - 100))
            self.quiet()
            self.w("started", "")
            time.sleep(8)
            self.assertEqual(set(self.started()), {"ping", "stat", "date"}, self.started())        # (date: the tests' clock)
            self.assertEqual(self.read("state/exit"), "")
            self.w("silent", "10.10.0.1\n")
            t = time.time()
            self.wait_for(lambda: self.read("state/exit") == "b\n")
            self.assertEqual(self.read("state/exit"), "b\n")
            self.assertLess(time.time() - t, 8.5)
        self.watching(2, then, **self.FAST)

    def test_the_name_of_its_connection_is_never_left_empty(self):
        """A cut right after the connection was made emptied the file, and the watch ended each look before it began, for good (CI, 30 Dec 2026)."""
        name = os.path.join(self.t, "state/vpn.name")
        before = os.stat(name).st_ino
        self.w("nmfiles/kiwi-home", self.read("nmfiles/kiwi-home").replace("endpoint=203.0.113.10", "endpoint=198.51.100.9"))
        self.look()
        self.assertIn("endpoint=203.0.113.10", self.read("nmfiles/kiwi-home"))
        self.assertEqual(os.stat(name).st_ino, before)          # (made anew under the same name: the file is not touched)
        self.w("state/vpn.name", "")
        self.looks_again("another router", lambda: self.lan("192.0.2.1"))
        self.assertEqual(self.read("state/vpn.name"), "kiwi-home\n")

    def test_what_no_event_tells_of_is_noticed_with_the_next_round(self):
        def mine():
            self.w("sys/kiwi-killswitch/network.json", "{}\n")
        policy = os.path.join(self.t, "sys/kiwi-killswitch/network.json")
        self.looks_again("the kill switch's file", mine, lambda: '"version": 2' in self.read("sys/kiwi-killswitch/network.json"))
        self.looks_again("its mode", lambda: os.chmod(policy, 0o666), lambda: os.stat(policy).st_mode & 0o777 == 0o600)

        def endpoint():
            self.w("nmfiles/kiwi-home", self.read("nmfiles/kiwi-home").replace("endpoint=203.0.113.10", "endpoint=198.51.100.9"))
        self.looks_again("its VPN connection", endpoint, lambda: "endpoint=203.0.113.10" in self.read("nmfiles/kiwi-home"))
        self.looks_again("another router", lambda: self.lan("192.0.2.1"))
        self.looks_again("another router with the same address", lambda: self.lan("192.0.2.1", "52:54:00:00:00:01"))

        def link():
            self.w("sys/net/enp1s0/carrier_down_count", "3\n")
        self.looks_again("a lost link", link)
        self.looks_again("NetworkManager started again", lambda: self.w("sys/cgroup/system.slice/NetworkManager.service/cgroup.procs", "4242\n"))
        self.looks_again("Auto-connect", lambda: self.w("state/auto", "off\n"))

    def test_the_slow_look_comes_anyway(self):
        """An event that was lost and shows in no file: the kill switch's status after its 5 minutes (here 8 s)."""
        self.looks_again("the slow look", lambda: None, KIWI_KS_POLL="8")

    def bus_until_gone(self):
        self.w("bin/busctl", "#!/bin/bash\necho busctl >> %s/bus-starts\nwhile [ ! -e %s/bus-gone ]; do /bin/sleep 0.2; done\n" % (self.t, self.t), 0o755)

    def test_an_event_source_that_dies_leaves_it_awake(self):
        """The bus alone, then NetworkManager's monitor: whole looks with every round until they are followed again."""
        self.bus_until_gone()

        def then():
            def whole_nmcli():   # nmcli of a whole look, not the monitor restarted every 3 s (that alone would reach 6 in 20 s while resting)
                return sum(1 for line in self.read("started").splitlines() if line.startswith("nmcli ") and line != "nmcli monitor")
            for gone in ("bus-gone", "nm-gone"):
                self.quiet()
                before = self.read("bus-starts").count("busctl")
                self.w("started", "")
                self.w(gone, "")
                self.wait_for(lambda: whole_nmcli() >= 6)
                self.assertGreaterEqual(whole_nmcli(), 6, gone)     # no rest without it
                os.remove(os.path.join(self.t, gone))
                self.wait_for(lambda: self.read("bus-starts").count("busctl") > before)
                self.assertGreater(self.read("bus-starts").count("busctl"), before, gone)
            self.quiet()                                                    # followed again: at rest again
        self.watching(2, then, **self.FAST)

    def test_the_bus_goes_as_a_round_ends(self):
        """Bash's read -t can time out part way through ks-gone. Let it have the rest only after another round."""
        self.bus_until_gone()
        split = "printf ks-; touch %s/part; while [ ! -e %s/rest ]; do /bin/sleep 0.1; done; echo gone" % (self.t, self.t)
        self.w("bin/kiwi-client-agent", self.script.replace("echo ks-gone", split), 0o755)

        def then():
            self.quiet()
            self.w("bus-gone", "")
            self.wait_for(lambda: self.there("part"))
            self.assertTrue(self.there("part"))
            self.w("started", "")
            self.wait_for(lambda: self.started().count("stat") >= 2)
            self.assertGreaterEqual(self.started().count("stat"), 2, self.said_by_watch("another round"))
            self.w("rest", "")
            self.wait_for(lambda: self.read("started").count("connection show --active") >= 2)
            self.assertGreaterEqual(self.read("started").count("connection show --active"), 2, self.said_by_watch("bus-gone"))
            self.wait_for(lambda: self.read("bus-starts").count("busctl") >= 2)
            self.assertGreaterEqual(self.read("bus-starts").count("busctl"), 2)
        self.watching(2, then, **self.FAST)

    def test_a_changed_connection_wakes_it_at_once(self):
        """The bus names a connection NetworkManager changed, also one kept in its memory only."""
        self.w("bin/busctl", "#!/bin/bash\nwhile [ ! -e %s/told ]; do /bin/sleep 0.1; done\n"
               "echo '  Sender=:1.9  Path=/org/freedesktop/NetworkManager/Settings/4  Interface=org.freedesktop.NetworkManager.Settings.Connection  Member=Updated'\n"
               "exec /bin/sleep 60\n" % self.t, 0o755)

        def then():
            self.wait_for(lambda: self.read("started").count("nmcli") >= 6)
            import time
            time.sleep(3)
            self.w("nd.kiwi-home", "yes\n"), self.w("nd.kiwi-home-b", "yes\n")
            self.w("told", "")
        self.watching(2, then, until=lambda: self.nd()[0] == "no")           # (rounds of 15 s: the event alone brings it)
        self.assertEqual(self.nd()[0], "no")


class TestTheQuietWatchWithOneMaster(TestTheQuietWatch):
    two = False


class TestAManagedDesktopsKillSwitch(Harness):
    """Backlog 274: a freshly installed managed desktop had the network's locked file and no kiwi-killswitch, its Internet
    beside the VPN (22 Dec 2026). Its machine agent installs it: kiwi (kiwi-updater) for root first, its newest release
    checked against its release key, then kiwi-killswitch from its signed release. Tried for real in a container with
    systemd (kiwi-updater 3.3.0, kiwi-killswitch 0.4.4); here against stand-ins for git, kiwi's installer and root's kiwi."""

    def setUp(self):
        super().setUp()
        self.w("kiwi-install.sh", KIWI_INSTALL.replace("T/", self.t + "/"), 0o755)
        self.w("kiwi-root", KIWI_ROOT.replace("T/", self.t + "/"), 0o755)
        self.apply()
        os.remove(os.path.join(self.t, "bin", "kiwi-killswitchd"))
        self.w("state/kind", "managed\n")
        self.w("ks-status", FULL.replace("0.7.0", clientagent.KS_MANAGED))

    def install(self):
        """`kiwi-client-agent ks-install`, by root (as the report's job starts it): its exit status."""
        path = os.path.join(self.t, "bin", "kiwi-client-agent")
        with open(path, "w") as f:
            f.write(self.script.replace('[ "$(id -u)" = 0 ] || { echo "as root: sudo $0 ks-install" >&2; exit 2; }', ":"))
        return subprocess.run([path, "ks-install"], env=self.env(), capture_output=True, text=True, timeout=60)

    def said(self):
        facts = (clientagent.FACTS % {"version": clientagent.VERSION}).replace("/var/lib/kiwi-client", self.t + "/state") \
            .replace("/usr/local/sbin/kiwi-killswitchd", self.t + "/bin/kiwi-killswitchd")
        r = subprocess.run(["bash", "-c", facts], env=dict(self.env(), d=self.t + "/agent"), capture_output=True, text=True, timeout=30)
        return clientagent.parse(r.stdout).get("killswitch")

    def test_its_report_starts_the_install_and_tries_again_only_after_an_hour(self):
        job = "systemd-run --quiet --collect --unit=kiwi-client-killswitch %s/bin/kiwi-client-agent ks-install\n" % self.t
        self.run_agent()
        self.assertEqual(self.read("systemd-run"), job)
        self.run_agent()
        self.run_agent()
        self.assertEqual(self.read("systemd-run"), job)                         # (not with every report)
        then = os.stat(os.path.join(self.t, "state", "ks.tried")).st_mtime - 61 * 60
        os.utime(os.path.join(self.t, "state", "ks.tried"), (then, then))
        self.run_agent()
        self.assertEqual(self.read("systemd-run"), job * 2)
        # it is there and new enough: nothing more to do
        self.w("bin/kiwi-killswitchd", "#!/bin/bash\nexit 0\n", 0o755)
        os.utime(os.path.join(self.t, "state", "ks.tried"), (then, then))
        self.run_agent()
        self.assertEqual(self.read("systemd-run"), job * 2)
        # one that is too old for this agent: updated the same way
        self.w("state/ks.old", "")
        self.run_agent()
        self.assertEqual(self.read("systemd-run"), job * 3)

    def test_never_on_a_persons_own_computer(self):
        os.remove(os.path.join(self.t, "state", "kind"))
        self.run_agent()
        self.assertEqual(self.read("systemd-run"), "")
        r = self.install()
        self.assertEqual((r.returncode, self.read("git"), self.there("root-bin/kiwi")), (2, "", False))
        self.assertIn("only on a managed computer", r.stderr)
        self.assertIsNone(self.said())

    def test_kiwi_from_its_signed_release_then_the_kill_switch_from_its_own(self):
        r = self.install()
        self.assertEqual(r.returncode, 0, r.stderr)
        git = self.read("git")
        self.assertIn("clone -q https://github.com/derlocke-ng/kiwi-updater.git %s/state/kiwi-updater." % self.t, git)
        self.assertIn("verify-tag -- v3.10.0\n", git)                            # its newest release, by its number
        self.assertIn("gpg.ssh.allowedSignersFile=%s/state/kiwi-updater." % self.t, git)
        self.assertLess(git.index("verify-tag"), git.index("checkout -q v3.10.0"))     # checked before anything of it runs
        self.assertEqual(self.read("installer"), "install.sh install --with-system=timer --from-copy\n")
        # the kill switch's key pinned first; then root's own kiwi, signed releases only, never through pkexec
        self.assertEqual(self.read("sys/kiwi-updater/signers/kiwi-killswitch"), 'kiwi-killswitch namespaces="git" %s\n' % KS_KEY)
        self.assertEqual(self.read("kiwi-ran"), "kiwi install --system --signed-only kiwi-killswitch\n")
        self.assertTrue(self.there("bin/kiwi-killswitchd"))
        self.assertEqual((self.there("state/ks.why"), self.said()), (False, None))
        self.assertEqual([x for x in os.listdir(os.path.join(self.t, "state")) if x.startswith("kiwi-updater.")], [])     # its copy is gone
        logged = self.read("logged")
        self.assertIn("kiwi (kiwi-updater) is installed for root, with root's own update timer", logged)
        self.assertIn("kiwi-killswitch 0.7.0 is on this computer, from its signed release", logged)
        # once more: kiwi is there, a key root pinned is left as it is, and the kill switch is only updated
        self.w("sys/kiwi-updater/signers/kiwi-killswitch", "another key\n")
        self.w("git", "")
        self.assertEqual(self.install().returncode, 0)
        self.assertEqual((self.read("git"), self.read("installer").count("install.sh")), ("", 1))
        self.assertEqual(self.read("sys/kiwi-updater/signers/kiwi-killswitch"), "another key\n")
        self.assertEqual(self.read("kiwi-ran").splitlines()[-1], "kiwi install --system --signed-only kiwi-killswitch")

    def test_a_copy_in_the_os_image_asks_no_network(self):
        """kiwi-updater 3.3.0's docs/install.md, "From a copy, without a network": a git clone under /usr/share/kiwi-updater."""
        self.w("share/kiwi-updater/install.sh", KIWI_INSTALL.replace("T/", self.t + "/"), 0o755)
        self.w("no-network", "")
        self.assertEqual(self.install().returncode, 0)
        self.assertEqual((self.read("git"), self.read("installer")), ("", "install.sh install --with-system=timer --from-copy\n"))
        self.assertTrue(self.there("bin/kiwi-killswitchd"))

    def test_what_does_not_work_is_in_its_report_and_nothing_unchecked_runs(self):
        def fails(why, again="an hour"):
            r = self.install()
            self.assertEqual(r.returncode, 1)
            self.assertEqual(self.said(), "missing: " + why)
            self.assertIn("its kill switch waits: %s. Tried again in %s" % (why, again), self.read("logged"))
            self.assertEqual([x for x in os.listdir(os.path.join(self.t, "state")) if x.startswith("kiwi-updater.")], [])
        self.assertEqual(self.said(), "missing")
        self.w("no-network", "")
        fails("kiwi could not be fetched (unable to access: Could not resolve host: github.com)", again="10 minutes")
        self.w("systemd-run", "")
        self.run_agent()
        self.assertEqual(self.read("systemd-run"), "")                          # (not with the next report)
        then = os.stat(os.path.join(self.t, "state", "ks.tried")).st_mtime - 11 * 60
        os.utime(os.path.join(self.t, "state", "ks.tried"), (then, then))
        self.run_agent()
        self.assertIn("ks-install", self.read("systemd-run"))                   # 10 minutes later
        os.remove(os.path.join(self.t, "no-network"))
        self.w("unsigned", "")
        fails("kiwi's newest release v3.10.0 is not signed with its release key")
        self.assertEqual(self.read("installer"), "")                            # its installer never ran
        os.remove(os.path.join(self.t, "unsigned"))
        self.w("tag-says", "v3.2.2\n")                                          # another release's tag under the newest one's name
        fails("kiwi's newest release v3.10.0 is not signed with its release key")
        self.assertEqual(self.read("installer"), "")
        os.remove(os.path.join(self.t, "tag-says"))
        self.w("installer-fails", "")
        fails("kiwi v3.10.0 did not install (the new kiwi-system does not start)")
        os.remove(os.path.join(self.t, "installer-fails"))
        self.w("kiwi-fails", "")
        fails("kiwi-killswitch did not install (kiwi-killswitch: v0.4.5 is signed by SHA256:x, not by the key root trusts for it)")
        words = clientagent.killswitch_words({"facts": {"killswitch": self.said()}})
        self.assertEqual((words[0][:44], words[1]), ("Kill switch missing: kiwi-killswitch did not", "bad"))
        self.assertLessEqual(len(words[2]), 140)
        os.remove(os.path.join(self.t, "kiwi-fails"))
        self.assertEqual((self.install().returncode, self.said()), (0, None))   # and it says nothing of it once it worked

    def test_an_install_that_failed_or_was_cut_after_any_file_is_done_again(self):
        """The kill switch's installer copies its program first, kiwi's its command: that they are there says nothing. An installer
        that ends with an error or is cut after any of its files is run again, and the report says until then that the kill switch
        is missing (the review of 22 Dec 2026)."""
        job = "ks-install\n"
        tried = os.path.join(self.t, "state", "ks.tried")
        self.w("ks-answers", self.read("ks-status"))
        for what, files in (("installer", 3), ("kiwi", 4)):
            for n in range(1, files + 1):
                for how in ("fails", "cut"):
                    with self.subTest(what=what, file=n, how=how):
                        for f in ("root-bin/kiwi", "kiwi-lists", "units/kiwi-updater-root.timer", "kiwi-timer-on", "bin/kiwi-killswitchd", "ks-units",
                                  "ks-app", "state/ks.ok", "state/ks.why", "state/ks.going", "state/kiwi.going", "state/ks.tried", "cut"):
                            if self.there(f):
                                os.remove(os.path.join(self.t, f))
                        self.w("ks-status", "")
                        self.w("boot_id", "boot-a\n")
                        if what == "kiwi":                                      # (kiwi itself is there already)
                            self.w("cut", "")
                            subprocess.run(["bash", os.path.join(self.t, "kiwi-install.sh")], check=True, capture_output=True)
                        self.w("cut", "%d %s\n" % (n, how))
                        self.w("systemd-run", "")
                        self.run_agent()
                        self.assertEqual(self.read("systemd-run").count(job), 1)
                        self.assertNotEqual(self.install().returncode, 0)
                        os.remove(os.path.join(self.t, "cut"))
                        self.run_agent()
                        self.assertTrue((self.said() or "").startswith("missing"), self.said())
                        self.assertEqual(self.read("systemd-run").count(job), 1)            # (not at once)
                        if how == "cut":
                            self.w("boot_id", "boot-b\n")                       # a restart: at once
                        else:
                            then = os.stat(tried).st_mtime - 61 * 60
                            os.utime(tried, (then, then))
                        self.run_agent()
                        self.assertEqual(self.read("systemd-run").count(job), 2)
                        self.assertEqual(self.install().returncode, 0)
                        for f in ("kiwi-lists", "units/kiwi-updater-root.timer", "kiwi-timer-on", "ks-units", "ks-app"):
                            self.assertTrue(self.there(f), f)
                        then = os.stat(tried).st_mtime - 61 * 60
                        os.utime(tried, (then, then))
                        self.run_agent()
                        self.assertEqual((self.said(), self.read("systemd-run").count(job)), (None, 2))     # done: nothing more
        # root's panic afterwards stops the service: its way out, not an install to repeat
        self.w("ks-status", "")
        os.remove(os.path.join(self.t, "enabled.kiwi-killswitchd.service"))
        self.run_agent()
        self.assertEqual((self.said(), self.read("systemd-run").count(job)), ("stopped", 2))

    def test_the_file_for_everybody_an_admin_made_stays(self):
        """Any admin may make gui-for-all on a computer (kiwi-killswitch's docs/install.md): only the agent's own goes."""
        mark = os.path.join(self.t, "sys/kiwi-killswitch/gui-for-all")
        self.w("sys/kiwi-killswitch/gui-for-all", "")
        os.remove(os.path.join(self.t, "state", "kind"))
        self.apply(fresh=True)                                                  # a person's own computer, a new profile
        self.assertTrue(os.path.exists(mark))
        self.w("state/kind", "managed\n")
        self.assertEqual(self.install().returncode, 0)                          # managed for a while: there already
        self.leave()
        self.assertTrue(os.path.exists(mark))

    def test_its_app_and_switch_are_for_everybody_on_it(self):
        """The settings app and the Quick Settings switch once, under /usr/local: a managed desktop's people run no scripts
        from their own folders. kiwi-killswitch's installer puts them there while the file gui-for-all is there."""
        self.assertEqual(self.install().returncode, 0)
        self.assertEqual(self.read("gui-ran"), "for everybody\n")               # there before the installer runs
        mark = os.path.join(self.t, "sys/kiwi-killswitch/gui-for-all")
        self.assertEqual((os.path.getsize(mark), oct(os.stat(mark).st_mode & 0o777)), (0, "0o644"))
        self.w("bin/dconf", '#!/bin/bash\necho "dconf $*" >> %s/dconf-ran\n' % self.t, 0o755)
        self.w("bin/gsettings", '#!/bin/bash\n[ "$GSETTINGS_BACKEND" = memory ] && cat %s/extensions\n' % self.t, 0o755)
        self.w("extensions", "['appindicatorsupport@rgcjonas.gmail.com']\n")
        shell = "sys/dconf/db/local.d/40-kiwi-killswitch"
        self.run_agent()
        self.assertFalse(self.there(shell))                                     # (0.4.6 brings no extension for everybody)
        self.w("gnome-shell/extensions/kiwi-killswitch@kiwi-network.eu/metadata.json", "{}")
        self.run_agent()
        # on for everybody, beside the extensions that the system has on
        self.assertIn("[org/gnome/shell]\nenabled-extensions=['appindicatorsupport@rgcjonas.gmail.com', "
                      "'kiwi-killswitch@kiwi-network.eu']\n", self.read(shell))
        self.assertIn("system-db:local", self.read("sys/dconf/profile/user"))
        self.w("extensions", "@as []\n")
        self.run_agent()
        self.assertIn("appindicatorsupport", self.read(shell))                  # (read once for each start)
        self.assertEqual(self.read("dconf-ran"), "dconf update\n")
        self.w("boot_id", "boot-2\n")
        self.run_agent()
        self.assertIn("enabled-extensions=['kiwi-killswitch@kiwi-network.eu']\n", self.read(shell))
        self.w("extensions", "nonsense\n")                                      # what is no list changes nothing
        self.w("boot_id", "boot-3\n")
        self.run_agent()
        self.assertIn("enabled-extensions=['kiwi-killswitch@kiwi-network.eu']\n", self.read(shell))
        self.apply(fresh=True)                                                  # managed no more: its person's again
        self.assertEqual((self.there(shell), os.path.exists(mark)), (False, False))

    def test_one_that_stays_too_old_says_so(self):
        """Its newest release is older than this agent needs on a managed desktop (clientagent.KS_MANAGED)."""
        self.w("bin/kiwi-killswitchd", "#!/bin/bash\nexit 0\n", 0o755)
        self.w("ks-status", FULL.replace("0.7.0", "0.6.0"))
        self.look(1015)
        self.assertTrue(self.there("state/ks.old"))
        self.assertIn("it needs 0.7.0 or later", self.read("logged"))
        r = self.install()
        self.assertEqual(r.returncode, 1)
        self.assertEqual(self.read("kiwi-ran"), "kiwi install --system --signed-only kiwi-killswitch\n")
        self.assertEqual(self.said(), "old: its newest release, 0.6.0, is older than %s" % clientagent.KS_MANAGED)
        words = clientagent.killswitch_words({"facts": {"killswitch": self.said()}, "kind": "managed"})
        self.assertEqual((words[0], words[1]), ("Kill switch too old: its newest release, 0.6.0, is older than 0.7.0", "warn"))
        self.assertIn("needs kiwi-killswitch 0.7.0 or later", words[2])
        self.assertLessEqual(len(words[2]), 140)
        self.assertIn("KS_MANAGED=%s " % clientagent.KS_MANAGED, clientagent.SCRIPT)
        self.w("ks-status", FULL)                                               # the next release is out
        self.assertEqual((self.install().returncode, self.there("state/ks.why")), (0, False))


class TestOneMaster(Harness):
    """One master (22 Dec 2026): the same file version 2, its connection the agent's, the watch as with two."""
    two = False

    def test_the_connection_is_the_agents_and_there_is_no_second_one(self):
        self.apply()
        self.assertEqual(self.policy(), ONE)
        conf = self.read("imported.kiwi-home")
        # its master's range beside the Internet: the kill switch adds no route of its own under version 2, and with the
        # network only, or the gateway carrying the Internet, the network would not be reached at all
        self.assertIn("AllowedIPs = 10.10.0.0/16, 0.0.0.0/0, ::/0\n", conf)
        self.assertEqual(conf.count("PersistentKeepalive"), 1)
        self.assertIn("connection modify kiwi-home ipv4.never-default no ipv4.dns-search ~.,~home ipv4.dns-priority -50 "
                      "ipv6.method disabled ipv6.never-default no ipv6.routes  ipv6.routing-rules  wireguard.fwmark 51820 wireguard.listen-port 0 connection.autoconnect yes", self.read("nm"))
        self.assertIn("systemctl enable -q --now kiwi-client-watch.service", self.read("systemctl"))
        self.w("active", "kiwi-home\n")
        self.look(1000)
        self.w("silent", "10.10.0.1\n")                                         # silent: nowhere else to go, and nothing asked
        self.w("pinged", "")
        self.look(1030)
        self.assertEqual(self.read("pinged"), "")
        self.assertEqual((self.read("state/exit"), self.nd()[0]), ("", "no"))
        self.assertNotIn("kiwi-home-b", self.read("nm") + self.read("logged") + self.read("run/kiwi-client/connect"))
        self.assertEqual(self.read("run/kiwi-client/connect"),
                         "auto on\nmode full\nexit master crumble\nprefer crumble\nmaster a kiwi-home up crumble\n")

    def test_it_follows_the_kill_switchs_mode(self):
        """What the kill switch did for the connection of a file version 1 is the agent's now."""
        self.apply()
        self.w("active", "kiwi-home\n")
        self.w("ks-status", FULL.replace("= full", "= network"))
        self.look(1000)
        self.assertEqual((self.read("state/exit"), self.nd()[0]), ("none\n", "yes"))      # only the network
        self.w("ks-status", FULL.replace("= full", "= off"))
        self.look(1001)
        self.assertEqual((self.read("active"), self.read("ac.kiwi-home")), ("", "no\n"))   # down once, and not brought up again
        self.w("active", "kiwi-home\n")                                        # its person's from then on
        self.look(1002)
        self.assertEqual(self.read("active"), "kiwi-home\n")
        self.w("active", "")
        self.w("ks-status", FULL)
        self.look(1003)
        self.assertEqual((self.read("active"), self.read("ac.kiwi-home"), self.read("state/exit"), self.nd()[0]),
                         ("kiwi-home\n", "yes\n", "", "no"))

    def silent_at(self, *nows):
        for now in nows:
            self.w("now", "%d\n" % now)
            self.quiet_run()

    def test_an_import_that_was_refused_is_tried_again(self):
        """Review of #1233, 1: NetworkManager refused the connection made anew once: what it dials stays the address of before, and
        the next report tries again with the same answer."""
        self.named(a="vpn.test")
        self.w("ip.vpn.test", "203.0.113.9\n")
        self.lan("10.79.0.9")
        self.apply()
        self.w("active", "kiwi-home\n"), self.w("silent", "10.10.0.1\n"), self.w("served", "")
        self.w("out.enp1s0.vpn.test", "203.0.113.77\n")
        self.w("import-fails", "")
        self.silent_at(5000, 5060)
        self.assertEqual((self.read("state/vpn.endpoint"), self.there("import-fails")), ("vpn.test 203.0.113.9\n", False))
        self.assertIn("Endpoint = 203.0.113.9:51820", self.read("imported.kiwi-home"))
        self.silent_at(5120)
        self.assertIn("Endpoint = 203.0.113.77:51820", self.read("imported.kiwi-home"))
        self.assertEqual(self.read("state/vpn.endpoint"), "vpn.test 203.0.113.77\n")

    def test_a_lookup_that_failed_gives_no_address(self):
        """Review of #1233, 7: what a resolver printed before it failed or timed out is not taken, nor a word that is no address, nor
        a card without DNS servers of its own."""
        self.named(a="vpn.test")
        self.w("ip.vpn.test", "203.0.113.9\n")
        self.lan("10.79.0.9")
        self.apply()
        self.w("active", "kiwi-home\n"), self.w("silent", "10.10.0.1\n"), self.w("served", "")
        self.w("out.enp1s0.vpn.test", "203.0.113.77\n")
        self.w("resolve-fails", "124\n")
        self.silent_at(5000, 5060)
        self.w("resolve-fails", "0\n")
        self.w("out.enp1s0.vpn.test", "203.0.113.300\n127.0.0.1\n")
        self.silent_at(5120)
        self.w("out.enp1s0.vpn.test", "203.0.113.77\n"), self.w("nodns.enp1s0", "")
        self.silent_at(5180)
        self.assertEqual(self.read("nm").count("connection import"), 1)
        os.remove(os.path.join(self.t, "nodns.enp1s0"))
        self.silent_at(5240)
        self.assertIn("Endpoint = 203.0.113.77:51820", self.read("imported.kiwi-home"))

    def test_with_the_kill_switch_armed_nothing_is_asked_outside_the_vpn(self):
        """Review of #1233, 5 and 8: an armed kill switch drops every lookup outside the VPN on purpose: the agent asks none there."""
        self.named(a="vpn.test")
        self.w("ip.vpn.test", "203.0.113.9\n")
        self.lan("10.79.0.9")
        self.apply()
        self.w("ks-status", FULL + "armed = true\n")
        self.w("active", "kiwi-home\n"), self.w("silent", "10.10.0.1\n"), self.w("served", "")
        self.w("out.enp1s0.vpn.test", "203.0.113.77\n")
        self.silent_at(5000, 5060, 5120)
        self.assertEqual((self.read("resolved"), self.read("nm").count("connection import")), ("", 1))

    def test_the_address_the_kill_switch_found_is_taken(self):
        """Backlog 517 a: with the kill switch armed the agent asks no name outside the VPN; the kill switch does, and says what it found
        (network_master_found). The watch's look makes the connection anew at once, and so does a report; an answer that names the
        address in use, or another master, changes nothing."""
        self.named(a="vpn.test")
        self.w("ip.vpn.test", "203.0.113.9\n")
        self.lan("10.79.0.9")
        self.apply()
        self.w("active", "kiwi-home\n"), self.w("silent", "10.10.0.1\n"), self.w("served", "")
        self.w("out.enp1s0.vpn.test", "203.0.113.5\n")
        armed = FULL + "armed = true\n"
        for found in ("crumble 203.0.113.9", "other 203.0.113.44, nobody 203.0.113.45", "crumble 300.1.2.3"):
            self.w("ks-status", armed + "network_master_found = %s\n" % found)
            self.w("now", "4000\n"), self.w("nm", "")
            self.quiet_run("look")
        self.assertEqual(self.read("imported.kiwi-home").count("203.0.113.9:51820"), 1)
        self.w("ks-status", armed + "network_master_found = other 198.51.100.1, crumble 203.0.113.77\n")
        self.w("now", "4015\n"), self.w("nm", "")
        self.quiet_run("look")
        self.assertIn("Endpoint = 203.0.113.77:51820", self.read("imported.kiwi-home"))
        self.assertEqual(self.read("state/vpn.endpoint"), "vpn.test 203.0.113.77\n")
        self.assertIn("the kill switch found its master vpn.test at 203.0.113.77 (was 203.0.113.9)", self.read("logged"))
        # a report finds it as well (the watch did not run), and asks nothing outside the VPN itself
        self.w("ks-status", armed + "network_master_found = vpn.test 203.0.113.78\n")
        self.silent_at(5000, 5060)
        self.assertIn("Endpoint = 203.0.113.78:51820", self.read("imported.kiwi-home"))
        self.assertEqual(self.read("resolved"), "")
        self.assertEqual(self.policy()["masters"][0]["server"], "vpn.test")

    def test_one_wrong_answer_does_not_shut_the_right_address_out(self):
        """A captive portal answers every name with its own address while the master is silent: the connection moves there once, and
        the next report that gets the right answer moves it back, although that address was left within ten minutes; it never
        answered at the portal's. The ten minutes hold again for a master that answers."""
        self.named(a="vpn.test")
        self.w("ip.vpn.test", "203.0.113.9\n")
        self.lan("10.79.0.9")
        self.apply()
        self.w("active", "kiwi-home\n"), self.w("silent", "10.10.0.1\n"), self.w("served", "")
        self.w("out.enp1s0.vpn.test", "192.0.2.80\n")                         # (the portal's)
        self.silent_at(5000, 5060)
        self.assertEqual(self.read("state/vpn.endpoint"), "vpn.test 192.0.2.80\n")
        self.w("out.enp1s0.vpn.test", "203.0.113.9\n")
        self.silent_at(5120)
        self.assertIn("Endpoint = 203.0.113.9:51820", self.read("imported.kiwi-home"))
        self.assertEqual(self.read("state/vpn.endpoint"), "vpn.test 203.0.113.9\n")
        # it answers there: the portal's address, left a minute ago, is not taken again from the VPN's answer
        os.remove(os.path.join(self.t, "silent"))
        self.w("ip.vpn.test", "192.0.2.80\n")
        self.silent_at(5180, 5240)
        self.assertEqual((self.read("state/vpn.endpoint"), self.read("nm").count("connection import")), ("vpn.test 203.0.113.9\n", 3))
        # and once it answered there, the ten minutes hold while it is silent as well
        self.w("silent", "10.10.0.1\n"), self.w("out.enp1s0.vpn.test", "192.0.2.80\n")
        self.silent_at(5300, 5360)
        self.assertEqual((self.read("state/vpn.endpoint"), self.read("nm").count("connection import")), ("vpn.test 203.0.113.9\n", 3))

    def test_a_turned_master_key_stays_turned_at_the_address_the_kill_switch_found(self):
        """wg_next turned the connection to the master's announced key; made anew at the address the kill switch found, from the last
        profile (the key of before), it keeps the turned one, as with follow."""
        new = "N" * 43 + "="
        self.named(a="vpn.test")
        self.w("ip.vpn.test", "203.0.113.9\n")
        self.lan("10.79.0.9")
        self.apply()
        self.w("active", "kiwi-home\n"), self.w("silent", "10.10.0.1\n"), self.w("served", "")
        self.w("ks-status", FULL + "armed = true\n")
        self.w("state/vpn-next", "a 10.10.0.1 y %s\n" % new)
        self.silent_at(3800, 3960)                                              # (150 s without an answer: wg_next turns it)
        self.assertIn("[wireguard-peer.%s]" % new, self.read("nmfiles/kiwi-home"))
        self.w("ks-status", FULL + "armed = true\nnetwork_master_found = crumble 203.0.113.77\n")
        self.look(4000)
        self.assertIn("Endpoint = 203.0.113.77:51820", self.read("imported.kiwi-home"))
        self.assertIn("[wireguard-peer.%s]" % new, self.read("nmfiles/kiwi-home"))

    def test_the_address_the_kill_switch_left_is_not_taken_again_at_once(self):
        """Made anew at the address the kill switch found: the address it left counts as left for follow too, so a VPN answer that
        still names it does not move the connection back while the master answers at the new one."""
        self.named(a="vpn.test")
        self.w("ip.vpn.test", "203.0.113.9\n")
        self.lan("10.79.0.9")
        self.apply()
        self.w("active", "kiwi-home\n"), self.w("silent", "10.10.0.1\n"), self.w("served", "")
        self.w("ks-status", FULL + "armed = true\nnetwork_master_found = crumble 203.0.113.77\n")
        self.look(4000)
        self.assertEqual(self.read("state/vpn.endpoint"), "vpn.test 203.0.113.77\n")
        os.remove(os.path.join(self.t, "silent"))                               # it answers there; the VPN's answer is late
        self.w("ks-status", FULL + "armed = true\n")
        self.silent_at(4060, 4120)
        self.assertEqual((self.read("state/vpn.endpoint"), self.read("nm").count("connection import")), ("vpn.test 203.0.113.77\n", 1))

    def test_silence_from_before_a_sleep_is_no_silence(self):
        """One lost answer before the computer slept or was switched off, and a report an hour later: that is the first silent one,
        not one after 50 s of silence (nothing asked outside the VPN yet)."""
        self.named(a="vpn.test")
        self.w("ip.vpn.test", "203.0.113.9\n")
        self.lan("10.79.0.9")
        self.apply()
        self.w("active", "kiwi-home\n"), self.w("silent", "10.10.0.1\n"), self.w("served", "")
        self.w("out.enp1s0.vpn.test", "203.0.113.77\n")
        self.silent_at(5000, 8600)
        self.assertEqual((self.read("resolved"), self.read("nm").count("connection import")), ("", 1))
        self.silent_at(8660)
        self.assertEqual(self.read("state/vpn.endpoint"), "vpn.test 203.0.113.77\n")

    def test_at_home_nothing_is_asked_or_made_anew(self):
        """At home the masters are sent nothing (the site's gateway node carries the VPN): their silence says nothing."""
        self.named(a="vpn.test")
        self.w("ip.vpn.test", "203.0.113.9\n")
        self.lan("10.79.0.9")
        self.apply()
        self.w("active", "kiwi-home\n"), self.w("silent", "10.10.0.1\n"), self.w("served", "")
        self.w("out.enp1s0.vpn.test", "203.0.113.77\n")
        self.w("run/kiwi-client-watch/home", "node 10.79.0.30\n")
        self.silent_at(5000, 5060, 5120)
        self.assertEqual((self.read("resolved"), self.read("state/vpn.endpoint")), ("", "vpn.test 203.0.113.9\n"))

    def test_a_name_without_an_address_at_first_is_followed(self):
        """Review of #1233, 9: the name gave no address when the connection was made (NetworkManager was left to ask it): follow
        knows the name all the same, and makes it anew at the first address the name gives."""
        self.named(a="vpn.test")
        self.apply()
        self.assertEqual(self.read("state/vpn.endpoint"), "vpn.test -\n")
        self.assertIn("Endpoint = vpn.test:51820", self.read("imported.kiwi-home"))
        self.w("active", "kiwi-home\n"), self.w("ip.vpn.test", "203.0.113.9\n")
        self.quiet_run()
        self.assertIn("Endpoint = 203.0.113.9:51820", self.read("imported.kiwi-home"))
        self.assertEqual(self.read("state/vpn.endpoint"), "vpn.test 203.0.113.9\n")

    def test_the_only_master_at_a_new_address_is_asked_for_outside_its_silent_tunnel(self):
        """Backlog 478: the only master by a DNS name (a home line's address), and the line got a new one. Its tunnel ends at the
        old address, every name goes into it, and no report gets through: the name is asked outside the VPN, at the DNS servers
        of the card with the default route, and its connection is made anew from the last profile. Outside only while it is
        silent: the name is not told to a LAN's resolver while the VPN answers."""
        self.named(a="vpn.test")
        self.w("ip.vpn.test", "203.0.113.9\n")
        self.lan("10.79.0.9")
        self.apply()
        self.assertIn("Endpoint = 203.0.113.9:51820", self.read("imported.kiwi-home"))
        self.w("active", "kiwi-home\n")
        self.quiet_run()                                                        # it answers: nothing asked outside, nothing anew
        self.assertEqual((self.read("resolved"), self.read("nm").count("connection import")), ("", 1))
        os.remove(os.path.join(self.t, "ip.vpn.test"))                          # the line's new address: the tunnel ends nowhere
        self.w("silent", "10.10.0.1\n")
        self.w("served", "")                                                    # (no report gets through)
        self.w("out.enp1s0.vpn.test", "203.0.113.77\n")
        self.w("now", "5000\n")
        self.quiet_run()                                                        # two lost pings are no silence yet
        self.assertEqual((self.read("resolved"), self.read("nm").count("connection import")), ("", 1))
        self.w("now", "5060\n")
        self.quiet_run()
        self.assertIn("Endpoint = 203.0.113.77:51820", self.read("imported.kiwi-home"))
        self.assertEqual(self.read("state/vpn.endpoint"), "vpn.test 203.0.113.77\n")
        self.assertIn("-4 --legend=no -i enp1s0 vpn.test", self.read("resolved"))
        self.assertIn("its master vpn.test is at 203.0.113.77 now (was 203.0.113.9): its VPN connection kiwi-home is made anew",
                      self.read("logged"))
        # there: once, not with every minute while it is still silent (the name says the same)
        for now in (5120, 5180):
            self.w("now", "%d\n" % now)
            self.quiet_run()
        self.assertEqual(self.read("nm").count("connection import"), 2)
        # still silent, and the name gives another address beside it: that one is tried
        self.w("out.enp1s0.vpn.test", "203.0.113.5\n203.0.113.77\n")
        self.w("now", "5240\n")
        self.quiet_run()
        self.assertIn("Endpoint = 203.0.113.5:51820", self.read("imported.kiwi-home"))
        # it answers there, and an address it left within ten minutes is not taken again: two answers by turns move it once
        os.remove(os.path.join(self.t, "silent"))
        self.w("ip.vpn.test", "203.0.113.77\n203.0.113.9\n")
        for now in (5300, 5360, 5420):
            self.w("now", "%d\n" % now)
            self.quiet_run()
        self.assertEqual(self.read("nm").count("connection import"), 3)
        self.w("now", "5900\n")                                                # (.77 was left at 5240: ten minutes later)
        self.quiet_run()
        self.assertIn("Endpoint = 203.0.113.77:51820", self.read("imported.kiwi-home"))

    def test_the_watch_looks_without_a_second_master(self):
        self.apply()
        self.w("active", "kiwi-home\n")
        self.watching(4, lambda: (self.w("ks-status", FULL.replace("= full", "= network")), self.w("ks-signal", "")),
                      until=lambda: "mode network\n" in self.read("run/kiwi-client/connect"))
        self.assertEqual((self.read("state/exit"), self.nd()[0]), ("none\n", "yes"))
        self.assertNotIn("kiwi-home-b", self.read("nm"))


if __name__ == "__main__":
    unittest.main()
