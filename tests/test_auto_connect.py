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
MANGO_PAGE = dict(MANGO, pages=["mango"])                      # (as gateways_of gives it: its reverse proxy answers there)
ONE = {"version": 2, "network": "home", "modes": ["full", "network", "off"], "default": "full", "locked": False,
       "masters": [{"name": "crumble", "vpn": "kiwi-home", "mesh": ["10.10.0.0/16"], "dns": ["10.10.0.1"], "domains": []}],
       "prefer": "crumble", "gateways": [dict(MANGO, check=["10.79.0.5:443"])]}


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

    def exit_order(self, address):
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


def network_folder(two=True, clients=None):
    tmp = tempfile.mkdtemp()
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
        """A gateway stands in for the VPN only after the agent's check: version 1 took it by its address and MAC address,
        which any LAN can copy (security scan K1/K3, 22 Dec 2026). No version 1 is written any more."""
        body = clientagent.profile(network_folder(two=False), "desk", gateways=[MANGO])
        self.assertEqual(json.loads(base64.b64decode(lines_of(body, "killswitch")[0])), ONE)
        self.assertEqual(lines_of(body, "master"), ["a crumble 10.10.0.1 home 10.10.0.1"])     # (its DNS server, and its own address)
        self.assertEqual(lines_of(body, "gateway"), ["10.79.0.30 52:54:00:04:d7:23 10.79.0.5:443 mango"])
        for key in ("killswitch2", "auto_connect", "vpn_b"):
            self.assertEqual(lines_of(body, key), [], key)
        self.assertFalse(hasattr(clientagent, "killswitch_policy"))                # (the writer of version 1 is gone)

    def test_two_masters_give_both_in_one_file(self):
        body = clientagent.profile(network_folder(), "desk", gateways=[MANGO])
        v2 = json.loads(base64.b64decode(lines_of(body, "killswitch")[0]))
        self.assertEqual(v2, {
            "version": 2, "network": "home", "modes": ["full", "network", "off"], "default": "full", "locked": False,
            "masters": [{"name": "crumble", "vpn": "kiwi-home", "mesh": ["10.10.0.0/16"], "dns": ["10.10.0.1"], "domains": []},
                        {"name": "crumble-b", "vpn": "kiwi-home-b", "mesh": ["10.11.0.0/16"], "dns": ["10.11.0.2"], "domains": []}],
            "prefer": "crumble",
            "gateways": [dict(MANGO, check=["10.79.0.5:443"])]})                   # the control page on mango's LAN
        self.assertNotIn("verified", v2)                                           # (the agent's own word, after its check)
        self.assertEqual(lines_of(body, "master"), ["a crumble 10.10.0.1 home 10.10.0.1", "b crumble-b 10.11.0.2 home 10.11.0.2"])
        # the one address alone on both connections: with its /24 on each, what goes to that range could leave through crumble-b's
        for key in ("vpn", "vpn_b"):
            self.assertIn("Address = 10.10.0.40/32\n", base64.b64decode(lines_of(body, key)[0]).decode())
        f = network_folder()                                                    # a master whose VPN address is not its DNS server's
        f.hosts["crumble"].overrides = {"master": {"vpn-server": {"server_ip": "10.10.0.254"}}}
        self.assertEqual(lines_of(clientagent.profile(f, "desk", gateways=[MANGO]), "master")[0], "a crumble 10.10.0.1 home 10.10.0.254")
        self.assertEqual(lines_of(body, "gateway"), ["10.79.0.30 52:54:00:04:d7:23 10.79.0.5:443 mango"])

    def test_a_desktop_as_it_was_added_and_a_managed_one(self):
        split = CONF_A.replace("0.0.0.0/0, ::/0", "10.10.0.0/16")
        one = [("crumble", "kiwi-home", split, "10.10.0.0/16")]
        self.assertEqual(clientagent.killswitch_masters("home", {}, one, [])["default"], "network")     # added without --full
        # a managed one (the owner, 22 Dec 2026): full or split as an admin set it, locked; with the choice its person picks
        # between the two and nothing else (`choice`: kiwi-killswitch 0.5.0). The gateways stay in every case
        for block, modes, default, choice in (({}, ["full"], "full", None), ({"tunnel": "split"}, ["network"], "network", None),
                                              ({"tunnel": "off"}, ["off"], "off", None), ({"tunnel": False}, ["off"], "off", None),
                                              ({"tunnel_choice": True}, ["full", "network"], "full", True),
                                              ({"tunnel": "split", "tunnel_choice": True}, ["full", "network"], "network", True),
                                              ({"tunnel": "off", "tunnel_choice": True}, ["off"], "off", None)):
            m = clientagent.killswitch_masters("home", dict(block, kind="managed"), one, [MANGO])
            self.assertEqual((m["modes"], m["default"], m["locked"], m.get("choice")), (modes, default, True, choice), block)
            self.assertEqual([g["name"] for g in m["gateways"]], ["mango"])
        for bad in ({"tunnel": "network"}, {"tunnel_choice": "maybe"}):
            with self.assertRaisesRegex(KiwiError, "tunnel"):
                clientagent.killswitch_masters("home", dict(bad, kind="managed"), one, [])
        # a person's own computer is never restricted
        got = clientagent.killswitch_masters("home", {"tunnel": "off", "tunnel_choice": True}, one, [])
        self.assertEqual((got["modes"], got["locked"], "choice" in got), (["full", "network", "off"], False, False))
        # without a kill switch there yet, its agent goes by the profile: the network's setting, not how its config was made
        for block, mode in (({}, "full"), ({"tunnel": "split"}, "split"), ({"tunnel": "off"}, "off")):
            f = network_folder(clients={"desk": dict(block, kind="managed")})
            self.assertEqual(lines_of(clientagent.profile(f, "desk", gateways=[MANGO]), "vpn_mode"), [mode])

    def test_the_file_keeps_to_kiwi_killswitchs_rules(self):
        """docs/network-masters.md there: no range, connection, name or domain twice; resolvers inside their master's
        ranges; a gateway's name once, at most 4 checks, literal address:port."""
        import ipaddress
        a = CONF_A.replace("0.0.0.0/0, ::/0", "10.10.0.0/16, 10.20.0.0/16")        # a linked network's range, named by both
        b = CONF_B.replace("0.0.0.0/0, ::/0", "10.11.0.0/16, 10.20.0.0/16").replace("DNS = 10.11.0.2", "DNS = 10.11.0.2, 9.9.9.9")
        gws = [MANGO, dict(MANGO, ip="10.79.0.31"), {"name": "medlar", "ip": "10.1.0.1", "macs": []}]
        v2 = clientagent.killswitch_masters("home", {"kind": "managed"}, [("crumble", "kiwi-home", a, "10.10.0.0/16"),
                                                                         ("crumble-b", "kiwi-home-b", b, "10.11.0.0/16")],
                                            gws, {"10.79.0.30": ["10.79.0.5:443"] * 2 + ["10.79.0.%d:443=x.home" % n for n in range(6, 12)]})
        self.assertEqual([m["mesh"] for m in v2["masters"]], [["10.10.0.0/16", "10.20.0.0/16"], ["10.11.0.0/16"]])
        self.assertEqual(v2["masters"][1]["dns"], ["10.11.0.2"])                    # (one outside its ranges is left out)
        for m in v2["masters"]:
            self.assertTrue(all(any(ipaddress.ip_address(r) in ipaddress.ip_network(n) for n in m["mesh"]) for r in m["dns"]))
        self.assertEqual([g["name"] for g in v2["gateways"]], ["mango", "mango (10.79.0.31)"])    # no MAC: not trusted; a name once
        self.assertEqual(v2["gateways"][0]["check"], ["10.79.0.5:443", "10.79.0.6:443", "10.79.0.7:443", "10.79.0.8:443"])
        self.assertNotIn("check", v2["gateways"][1])
        self.assertEqual((v2["modes"], v2["default"], v2["locked"]), (["full"], "full", True))     # a managed desktop's
        self.assertEqual(set(v2["gateways"][0]), {"name", "ip", "macs", "check"})   # (nothing else goes into the file)
        self.assertIsNone(clientagent.killswitch_masters("home", {}, [], [], {}))

    def test_a_gateway_elsewhere_has_no_check(self):
        """Only where the control node stands on the gateway's LAN, at its site: a LAN with the same numbers at another
        site is not this one."""
        f = network_folder()
        self.assertEqual(clientagent.gateway_checks(f, [MANGO, {"name": "quince", "ip": "192.168.5.1", "macs": ["x"]}]),
                         {"10.79.0.30": ["10.79.0.5:443"]})
        f.hosts["mango"].cfg["network"]["site"] = "office"
        self.assertEqual(clientagent.gateway_checks(f, [MANGO]), {})
        f.hosts["damson"].cfg["network"] = {"dhcp": True}                        # no static address: nothing to ask there
        self.assertEqual(clientagent.gateway_checks(f, [MANGO]), {})

    def test_the_gateways_own_page_is_a_second_place_to_check(self):
        """Backlog 217: a site without the control node is recognised too. The gateway's reverse proxy answers at its own
        address with the machine's name and a certificate of the network's CA."""
        f = network_folder()
        self.assertEqual(clientagent.gateway_checks(f, [MANGO_PAGE]), {"10.79.0.30": ["10.79.0.5:443", "10.79.0.30:443=mango.home"]})
        f.hosts["damson"].cfg["network"] = {"dhcp": True}                        # the control node elsewhere: its own page alone
        self.assertEqual(clientagent.gateway_checks(f, [MANGO_PAGE]), {"10.79.0.30": ["10.79.0.30:443=mango.home"]})
        body = clientagent.profile(f, "desk", gateways=[MANGO_PAGE])
        self.assertEqual(lines_of(body, "gateway"), ["10.79.0.30 52:54:00:04:d7:23 10.79.0.30:443=mango.home mango"])
        v2 = json.loads(base64.b64decode(lines_of(body, "killswitch")[0]))
        self.assertEqual(v2["gateways"], [dict(MANGO, check=["10.79.0.30:443"])])  # the file: address and port, as it reads them
        # a moving address: whichever machine holds it answers with its own name
        f.hosts["lime"] = host("lime", modules=["vip", "reverse-proxy"], address="10.79.0.31/24")
        f.hosts["papaya"] = host("papaya", modules=["vip"], address="10.79.0.32/24")
        hosts = [("lime", ["vip", "reverse-proxy"], "10.79.0.31", "10.79.0.2"), ("papaya", ["vip"], "10.79.0.32", "10.79.0.2")]
        gws = clientagent.gateways_of(hosts, {"lime": "52:54:00:00:00:01", "papaya": "52:54:00:00:00:02"}.get)
        self.assertEqual(gws, [{"name": "lime or papaya", "ip": "10.79.0.2", "macs": ["52:54:00:00:00:01", "52:54:00:00:00:02"],
                                "pages": ["lime"]}])
        self.assertEqual(clientagent.gateway_checks(f, gws), {"10.79.0.2": ["10.79.0.2:443=lime.home"]})

    def test_a_moving_address_one_machine_holds_has_its_check(self):
        """It has that machine's name, as the machine's own gateway line has: the second of the two is renamed in the file,
        and the checks went by the name, so that LAN was never recognised (the kill switch's session, 22 Dec 2026)."""
        f = network_folder()
        f.hosts["mango"].cfg["network"]["address"] = "10.79.0.30/24"
        hosts = [("mango", ["gateway", "vip", "reverse-proxy"], "10.79.0.30", "10.79.0.1")]
        gws = clientagent.gateways_of(hosts, {"mango": "52:54:00:04:d7:23"}.get)
        self.assertEqual([(g["name"], g["ip"]) for g in gws], [("mango", "10.79.0.30"), ("mango", "10.79.0.1")])
        body = clientagent.profile(f, "desk", gateways=gws)
        v2 = json.loads(base64.b64decode(lines_of(body, "killswitch")[0]))
        self.assertEqual([(g["name"], g["check"]) for g in v2["gateways"]],
                         [("mango", ["10.79.0.5:443", "10.79.0.30:443"]), ("mango (10.79.0.1)", ["10.79.0.5:443", "10.79.0.1:443"])])
        self.assertEqual(lines_of(body, "gateway")[1],
                         "10.79.0.1 52:54:00:04:d7:23 10.79.0.5:443,10.79.0.1:443=mango.home mango (10.79.0.1)")

    def test_the_file_is_never_over_what_the_kill_switch_takes(self):
        """One list over its limit and kiwi-killswitch refuses the whole file; a computer whose first file is refused is
        protected by nothing (the kill switch's session, 22 Dec 2026). The largest valid file is written, and the network
        is told which list, how many, and the limit."""
        self.assertEqual((clientagent.KS_MASTERS, clientagent.KS_RANGES, clientagent.KS_RESOLVERS, clientagent.KS_GATEWAYS,
                          clientagent.KS_MACS, clientagent.KS_CHECKS, clientagent.KS_BYTES),
                         (8, 64, 8, 256, 16, 4, 256 * 1024))                     # kiwi-killswitch 0.4.5
        many = ", ".join("10.%d.%d.0/24" % (n, k) for n in range(20, 30) for k in range(10))
        conf = CONF_A.replace("0.0.0.0/0, ::/0", many).replace("DNS = 10.10.0.1", "DNS = " + ", ".join("10.10.0.%d" % n for n in range(1, 20)))
        gws = [{"name": "g%d" % n, "ip": "10.%d.%d.1" % (79 + n // 250, n % 250),
                "macs": ["52:54:00:%02x:%02x:%02x" % (n // 250, n % 250, m) for m in range(20)]} for n in range(300)]
        v2 = clientagent.killswitch_masters("home", {}, [("crumble", "kiwi-home", conf, "10.10.0.0/16")], gws,
                                            {g["ip"]: ["10.79.0.%d:443" % n for n in range(9)] for g in gws})
        m = v2["masters"][0]
        self.assertEqual((len(m["mesh"]), m["mesh"][0], len(m["dns"])), (64, "10.10.0.0/16", 8))     # its own VPN subnet first
        self.assertEqual((len(v2["gateways"]), len(v2["gateways"][0]["macs"]), len(v2["gateways"][0]["check"])), (256, 16, 4))
        # the largest file there can be (every list full, every name and address as long as they get) is under its size
        wide = [("m%d-%s" % (n, "x" * 59), "kiwi-%s-b" % ("n" * 50), CONF_A.replace("0.0.0.0/0, ::/0", ", ".join(
            "1%02d.1%02d.1%02d.128/25" % (n, k // 10, k % 10 + 10) for k in range(70))).replace(
            "DNS = 10.10.0.1", "DNS = " + ", ".join("1%02d.100.110.%d" % (n, 129 + k) for k in range(9))), "1%02d.100.110.128/25" % n)
            for n in range(9)]
        big = [{"name": "%03d%s" % (n, "g" * 61), "ip": "2%02d.1%02d.100.101" % (n // 100, n % 100),
                "macs": ["52:54:00:%02x:%02x:%02x" % (n // 250, n % 250, k) for k in range(16)]} for n in range(256)]
        most = clientagent.killswitch_masters("n" * 50, {}, wide, big, {g["ip"]: ["2%02d.1%02d.100.1%02d:65535" % (
            n // 100, n % 100, k) for k in range(4)] for n, g in enumerate(big)})
        self.assertEqual((len(most["masters"]), {len(x["mesh"]) for x in most["masters"]}, {len(x["dns"]) for x in most["masters"]},
                          len(most["gateways"]), {len(g["check"]) for g in most["gateways"]}), (8, {64}, {8}, 256, {4}))
        self.assertLess(len(json.dumps(most)) + 512, clientagent.KS_BYTES)       # (with the agent's own record, `verified`)
        # the desktop's own site first: the gateway it reports from behind, then that site's, then the others
        f = network_folder()
        for n in range(300):
            f.hosts["g%d" % n] = host("g%d" % n, modules=["gateway"], address="10.%d.%d.1/24" % (79 + n // 250, n % 250))
            f.hosts["g%d" % n].cfg["network"]["site"] = "site-%d" % (n // 2)
        import hashlib
        place = hashlib.sha256(("%s\n%s" % (clientagent.salt(f), "52:54:00:01:31:00")).encode()).hexdigest()[:16]     # behind g299
        body = clientagent.profile(f, "desk", gateways=gws, place=place)
        named = [g["name"] for g in json.loads(base64.b64decode(lines_of(body, "killswitch")[0]))["gateways"]]
        self.assertEqual((named[:3], len(named)), (["g299", "g298", "g0"], 256))
        self.assertEqual(clientagent.own_first(f, gws[:5], place), gws[:5])      # (fewer than its limit: as given, wherever it is)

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
        f = network_folder()
        self.assertEqual(clientagent.killswitch_problems(f), [])
        for n in range(257):
            f.hosts["g%d" % n] = host("g%d" % n, address="10.%d.%d.1/24" % (81 + n // 250, n % 250))
            f.hosts["g%d" % n].cfg["node"] = {"modules": ["gateway"]}
        for n in range(17):
            f.hosts["v%d" % n] = host("v%d" % n, address="10.80.0.%d/24" % (n + 2))
            f.hosts["v%d" % n].cfg["node"] = {"modules": ["vip"], "vip": {"address": "10.80.0.1/24"}}
        said = clientagent.killswitch_problems(f)
        self.assertEqual(len(said), 2)
        self.assertIn("the network has 258 gateways", said[0])
        self.assertIn("kiwi-killswitch takes 256 in a desktop's file", said[0])
        self.assertIn("the moving address 10.80.0.1 is held by 17 machines, and kiwi-killswitch takes 16 MAC addresses", said[1])
        # the same as rows of Overview, on every surface: short enough, and nothing without them
        from kiwiserver import ui
        from test_ui import made_up_net
        rows = clientagent.killswitch_over(f)
        self.assertEqual([(x["title"], x["line"]) for x in rows], [
            ("Gateways", "258 gateways, the kill switch takes 256"),
            ("Machines on 10.80.0.1", "17 machines, the kill switch takes 16")])
        net = made_up_net()
        self.assertFalse([p for p in ui.home(net)["parts"] if p.get("key") == "limits"])
        self.assertEqual(ui.home_json(net)["limits"], [])
        net["info"] = dict(net["info"], limits=[{k: x[k] for k in ("title", "line", "info")} for x in rows])
        part = next(p for p in ui.home(net)["parts"] if p.get("key") == "limits")
        self.assertEqual([(r["title"], r["dot"]) for r in part["rows"]], [("Gateways", "warn"), ("Machines on 10.80.0.1", "warn")])
        self.assertEqual(ui.home_json(net)["limits"][0]["text"], "258 gateways, the kill switch takes 256")
        # a desktop's own config: more ranges or DNS servers than the kill switch takes were cut without a word
        util.write_text(f.resolve_path("secrets/devices/desk.conf"), CONF_A.replace("0.0.0.0/0, ::/0", ", ".join(
            "10.%d.%d.0/24" % (n, k) for n in range(20, 27) for k in range(10))).replace(
                "DNS = 10.10.0.1", "DNS = " + ", ".join("10.10.0.%d" % n for n in range(1, 10))))
        rows += [x for x in clientagent.killswitch_over(f) if x not in rows]
        self.assertEqual([(x["title"], x["line"]) for x in rows[2:]], [
            ("Subnets", "71 subnets, the kill switch takes 64"), ("DNS servers", "9 DNS servers, the kill switch takes 8")])
        self.assertIn("the desktop desk has 71 subnets for one master", rows[2]["text"])
        for x in rows:
            self.assertTrue(len(x["title"]) <= 40 and len(x["line"]) <= 60 and len(x["info"]) <= 140, x)
        f.raw["clients"] = {}                                                    # no desktops: nothing to say
        self.assertEqual(clientagent.killswitch_problems(f), [])

    def test_a_master_inside_another_masters_range_never_empties_the_file(self):
        """10.0.0.0/8 and 10.20.0.0/16: the second master's ranges all lay in the first one's, its mesh became [] and the
        kill switch refused the file. Each master's own VPN subnet is its own first; one that lies in another's is left out
        of the file, with its connection, and the network is refused where it is checked and where a master is added."""
        both = CONF_A.replace("0.0.0.0/0, ::/0", "10.10.0.0/16, 10.11.0.0/16")    # (a config that names both masters' ranges)
        v2 = clientagent.killswitch_masters("home", {}, [("crumble", "kiwi-home", both, "10.10.0.0/16"),
                                                         ("crumble-b", "kiwi-home-b", CONF_B, "10.11.0.0/16")], [])
        self.assertEqual([m["mesh"] for m in v2["masters"]], [["10.10.0.0/16"], ["10.11.0.0/16"]])
        v2 = clientagent.killswitch_masters("home", {}, [("crumble", "kiwi-home", CONF_A, "10.0.0.0/8"),
                                                         ("crumble-b", "kiwi-home-b", CONF_B, "10.20.0.0/16")], [])
        self.assertEqual([(m["name"], m["mesh"]) for m in v2["masters"]], [("crumble", ["10.0.0.0/8"])])
        f = network_folder()
        f.hosts["crumble"].role_settings_raw["mesh_subnet"] = "10.0.0.0/8"
        f.defaults["master"]["mesh_subnet"] = "10.0.0.0/8"
        f.hosts["crumble-b"].role_settings_raw["mesh_subnet"] = "10.20.0.0/16"
        body = clientagent.profile(f, "desk", gateways=[MANGO])
        self.assertEqual((lines_of(body, "master"), lines_of(body, "vpn_b")), (["a crumble 10.10.0.1 home 10.10.0.1"], []))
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
        body = clientagent.profile(network_folder(clients={"desk": {"auto_connect": False}}), "desk", gateways=[MANGO])
        self.assertEqual(lines_of(body, "auto_connect"), ["off"])
        on = clientagent.profile(network_folder(), "desk", gateways=[MANGO])
        for key in ("killswitch", "master", "gateway"):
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
        s = clientagent.install_script(Fleet(tempfile.mkdtemp(), {"desk": {}}), "desk", "https://control.home", CA)
        self.assertIn("kiwi_unit kiwi-client-watch.service <<'KIWI_EOF'\n[Unit]", s)
        self.assertIn("ExecStart=/usr/local/sbin/kiwi-client-agent watch\nExecStopPost=/usr/local/sbin/kiwi-client-agent forget\n", s)
        self.assertNotIn("kiwi_enable kiwi-client-watch", s)                      # (its profile enables it)
        self.assertIn("/etc/systemd/system/kiwi-client-watch.service", clientagent.REMOVE)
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
    "curl": r'''o=; h=; u=; check=; all="$*"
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
    # (T/nd.NAME, T/ac.NAME, T/v6.NAME: its method and routes); T/old-nm: one that knows no route of the type unreachable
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
      case "$*" in *type=unreachable*) [ -e T/old-nm ] && { echo "Error: failed to modify ipv6.routes: invalid option type." >&2; exit 1; } ;; esac
      while [ $# -gt 1 ]; do
        case $1 in ipv4.never-default) [ -e "T/stubborn.$c" ] || echo "$2" > "T/nd.$c" ;;
          connection.autoconnect) echo "$2" > "T/ac.$c"; sed -i '/^autoconnect=/d' "T/nmfiles/$c" 2>/dev/null
              [ "$2" = yes ] || sed -i 's/^\[connection\]$/&\nautoconnect=false/' "T/nmfiles/$c" 2>/dev/null ;;
          wireguard.fwmark) grep -q '^fwmark=' "T/nmfiles/$c" 2>/dev/null || sed -i "s/^\[wireguard\]$/&\nfwmark=$2/" "T/nmfiles/$c" 2>/dev/null ;;
          ipv6.method) echo "$2" > "T/v6.$c" ;; ipv6.never-default|ipv6.routes) echo "$1 $2" >> "T/v6.$c" ;; esac; shift 2
      done ;;
  "-g ipv4.never-default,ipv6.method connection show "*)
      while read -r u c; do [ "$c" = "${*: -1}" ] && cat "T/nd.$u" && echo disabled; done < <(cat T/twins 2>/dev/null)      # (of a name: all)
      cat "T/nd.${*: -1}" 2>/dev/null || echo no
      head -n 1 "T/v6.${*: -1}" 2>/dev/null || echo disabled ;;
  "-t -f NAME connection show") cat T/conns 2>/dev/null ;;
  "-t -f NAME connection show --active") cat T/active 2>/dev/null ;;
  "connection import type wireguard file "*) f=${*: -1}; b=$(basename "$f" .conf); cp "$f" "T/imported.$b"; echo "$b" >> T/conns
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
FULL = ("version = 0.4.5\nnetwork = home\nnetwork_mode = full\nnetwork_version = 2\nnetwork_master_states = []\n"
        "network_gateway = not checked\nvpn = \n")                               # kiwi-killswitch 0.4.5
# one that says what it reads: a gateway is trusted once the file names it as checked (as kiwi-killswitch does within a second)
TRUSTS = ("#!/bin/bash\necho 'version = 0.4.5'; echo 'network = home'; echo 'network_mode = %s'; echo 'network_version = 2'\n"
          "echo 'network_master_states = []'; echo 'vpn = '\n"
          "grep -q '\"verified\"' T/sys/kiwi-killswitch/network.json 2>/dev/null && echo 'network_gateway = trusted' || echo 'network_gateway = not checked'\n")


class Harness(unittest.TestCase):
    """The machine agent with a profile of two masters (`one`: of one), its looks one by one. flock is the real one: the watch
    and the profile's apply take turns."""
    two = True

    def setUp(self):
        self.t = tempfile.mkdtemp()
        for d in ("agent", "bin", "run", "state", "anchors", "sys/net", "udp"):
            os.makedirs(os.path.join(self.t, d))
        self.w("agent/conf", "URL=https://control.home\nNAME=desk\n")
        self.w("agent/answers.pub", KEY, 0o600)
        self.w("agent/sign.pem", desktop_keys.pair()[0], 0o600)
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
                       .replace("/etc/sudoers.d", self.t + "/sys/sudoers.d")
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
                       .replace("/sys/class/net", self.t + "/sys/net")
                       .replace("/proc/net/", self.t + "/sys/")
                       .replace("/sys/fs/cgroup", self.t + "/sys/cgroup")
                       .replace("clock() { printf -v NOW '%(%s)T' -1; }", "clock() { NOW=$(date +%s); }")
                       .replace("/dev/udp/", self.t + "/udp/")
                       .replace("/proc/sys/kernel/random/boot_id", self.t + "/boot_id"))
        for path in ("/etc/", "/var/lib/", "/sys/class", "/sys/fs", "/dev/udp", "/proc/sys/kernel/random", "/proc/net", "printf -v NOW"):
            self.assertNotIn(path, self.script.replace(self.t, ""), "a system path left in the script under test")
        path = os.path.join(self.t, "bin", "kiwi-client-agent")
        with open(path, "w") as f:
            f.write(self.script)
        os.chmod(path, 0o755)
        self.give(clientagent.profile(network_folder(two=self.two), "desk", gateways=[MANGO]))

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

    def trusts(self, mode="full"):
        """A kill switch that trusts a gateway once the file names it as checked."""
        self.w("ks-status.sh", (TRUSTS % mode).replace("T/", self.t + "/"), 0o755)

    def run_agent(self, *args):
        r = subprocess.run([os.path.join(self.t, "bin", "kiwi-client-agent"), *args], env=self.env(),
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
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

    V6_OFF = "disabled\nipv6.never-default no\nipv6.routes \n"
    V6_BLOCKS = "link-local\nipv6.never-default yes\nipv6.routes ::/1 type=unreachable, 8000::/1 type=unreachable\n"

    def v6(self):
        """The IPv6 part of the two masters' connections, as NetworkManager has it: its method, never-default, its routes."""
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
        self.assertEqual(oct(os.stat(os.path.join(self.t, "sys/kiwi-killswitch/network.json")).st_mode & 0o777), "0o644")
        for conn, mesh in (("kiwi-home", "10.10.0.0/16"), ("kiwi-home-b", "10.11.0.0/16")):
            conf = self.read("imported." + conn)
            self.assertRegex(conf, r"AllowedIPs = %s, 0\.0\.0\.0/0" % mesh)           # its range, and the Internet if it is the exit
            self.assertEqual(conf.count("PersistentKeepalive"), 1)
        nm = self.read("nm")
        self.assertIn("connection modify kiwi-home ipv4.never-default no ipv4.dns-search ~.,~home ipv4.dns-priority -50 "
                      "ipv6.method disabled ipv6.never-default no ipv6.routes  wireguard.fwmark 51820 wireguard.listen-port 0 connection.autoconnect yes", nm)
        self.assertIn("connection modify kiwi-home-b ipv4.never-default yes ipv4.dns-search ~.,~home ipv4.dns-priority -50 "
                      "ipv6.method disabled ipv6.never-default no ipv6.routes  wireguard.fwmark 51820 wireguard.listen-port 0 connection.autoconnect yes", nm)
        self.assertEqual(self.nd(), ("no", "yes"))
        # the file before the connections: their handshakes need the kill switch to know the masters
        self.assertLess(self.read("logged").index("the kill switch's network policy is in place"),
                        self.read("logged").index("its VPN connection kiwi-home is made"))
        self.assertIn("systemctl enable -q --now kiwi-client-watch.service", self.read("systemctl"))
        self.assertEqual(self.read("state/auto"), "on\n")
        for gone in ("ks.v2", "ks1.json", "ks2.json", "ks2.refused"):               # (what chose between two versions)
            self.assertFalse(self.there("state/" + gone), gone)

    def test_an_older_kill_switch_is_told_plainly_and_no_lan_counts_as_checked(self):
        """The agent needs kiwi-killswitch 0.4.5 (clientagent.KS_NEEDS), told by `version` in its status and by nothing
        else: a status without it is an older one's. An older one gets the same file and no other. The agent says so once,
        and in each report, and takes no LAN as checked."""
        old = "it needs %s or later" % clientagent.KS_NEEDS
        self.assertIn("KS_NEEDS=%s " % clientagent.KS_NEEDS, clientagent.SCRIPT)   # (the one place in the script that names it)
        self.assertIn("kiwi-killswitch here is too old for the network's policy: it needs $(ks_needs) or later.", clientagent.SCRIPT)
        self.assertNotIn("kiwi.manifest", clientagent.SCRIPT)                   # (not read where kiwi installed it any more)
        self.w("ks-status", FULL.replace("version = 0.4.5\n", ""))              # before 0.4.5: no `version`
        self.apply()
        self.assertEqual(self.policy()["version"], 2)                           # (no version 1 for it)
        self.w("active", "kiwi-home\nkiwi-home-b\n")
        self.at_home()
        self.w("curl-check", "")
        self.look(1000)
        self.look(1070)
        self.assertEqual(self.read("logged").count(old), 1)                     # said once
        self.assertTrue(self.there("state/ks.old"))
        self.assertEqual((self.read("curl-check"), "verified" in self.policy()), ("", False))
        self.assertIn("no", self.nd())                                          # a master keeps the default route
        facts = (clientagent.FACTS % {"version": clientagent.VERSION}).replace("/var/lib/kiwi-client", self.t + "/state")
        r = subprocess.run(["bash", "-c", facts], env=dict(self.env(), d=self.t + "/agent"), capture_output=True, text=True, timeout=30)
        self.assertEqual(clientagent.parse(r.stdout).get("killswitch"), "old")
        # one that names an older version, whatever else its status says
        self.w("ks-status.sh", (TRUSTS % "full").replace("T/", self.t + "/").replace("0.4.5", "0.4.4"), 0o755)
        self.look(1140)
        self.assertTrue(self.there("state/ks.old"))
        self.assertNotIn("verified", self.policy())
        # updated: checked and trusted, and the report says nothing of it any more
        self.trusts()
        self.look(1210)
        self.assertFalse(self.there("state/ks.old"))
        self.assertEqual((self.policy()["verified"]["gateway"], self.read("state/exit")), ("mango", "gw\n"))
        self.assertEqual(self.read("logged").count(old), 1)
        r = subprocess.run(["bash", "-c", facts], env=dict(self.env(), d=self.t + "/agent"), capture_output=True, text=True, timeout=30)
        self.assertIsNone(clientagent.parse(r.stdout).get("killswitch"))
        self.assertIn(clientagent.KS_NEEDS, clientagent.killswitch_words({"facts": {"killswitch": "old"}})[2])

    def test_a_kill_switch_that_has_not_read_the_networks_file_yet_is_not_an_old_one(self):
        """Its status before it read the file has no network_ line. The agent took it for an older one on its first run:
        "too old" in its journal with 0.4.4 installed, and `killswitch old` in one report (the kill switch's lab, 22 Dec
        2026). `version` is in every status."""
        self.w("ks-status", "version = 0.4.5\nstate = protected\nvpn = \n")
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
        self.assertIn("a crumble 10.10.0.1 home 10.10.0.1\n", self.read("state/masters"))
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
        self.assertEqual(oct(os.stat(path).st_mode & 0o777), "0o644")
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
                       "version = 0.4.5\nnetwork = \nnetwork_mode = \n",                       # it has none any more
                       FULL.replace("0.4.5", "0.4.4"), ""):                                    # an old one; no answer at all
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
        self.assertEqual(keys, ["connection", "vpn", "vpn_mode", "search", "vpn_b", "master", "master", "gateway", "killswitch"])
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
        named = network_folder()
        for f in ("desk.conf", "desk@crumble-b.conf"):
            path = os.path.join(named.dir, "secrets", "devices", f)
            with open(path) as fh:
                text = fh.read()
            with open(path, "w") as fh:
                fh.write(text.replace("203.0.113.10", "vpn.test").replace("192.168.2.70", "vpn.test"))
        self.give(clientagent.profile(named, "desk", gateways=[MANGO]))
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
        self.w("ks-status", "version = 0.4.5\nnetwork = home\nnetwork_mode = own\nnetwork_version = 2\nvpn = my-vpn\n")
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
        self.w("ks-status", "version = 0.4.5\nnetwork = home\nnetwork_mode = own\nnetwork_version = 2\nvpn = kiwi-home\n")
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

    def test_home_only_after_its_own_check_and_never_on_a_new_activation(self):
        self.apply()
        self.w("active", "kiwi-home\nkiwi-home-b\n")
        self.trusts()
        self.at_home()
        os.remove(os.path.join(self.t, "home-answers"))
        self.look(1000)                                                         # the control page does not answer there
        self.assertNotIn("verified", self.policy())
        check = self.read("curl-check")
        for part in ("https://control.home:443/", "--interface enp1s0", "--resolve control.home:443:10.79.0.5", "--cacert"):
            self.assertIn(part, check)
        self.assertEqual(self.read("state/exit"), "")
        self.w("home-answers", "")
        self.look(1003)                                                         # (tried once each minute)
        self.assertNotIn("verified", self.policy())
        os.remove(os.path.join(self.t, "run", "kiwi-client-watch", "tried"))
        self.look(1070)
        # all four, with NetworkManager's run (kiwi-killswitch refuses a record without it)
        self.assertEqual(self.policy()["verified"], {"gateway": "mango", "device": "enp1s0", "activation": ACT + "7",
                                                     "nm_invocation": NM_RUN, "link_losses": 0})
        self.assertFalse(self.there("state/verified"))                         # (in RAM only)
        self.assertEqual((self.read("state/exit"), self.nd()), ("gw\n", ("yes", "yes")))   # the gateway carries it
        state = self.read("run/kiwi-client/connect")
        self.assertIn("exit gateway mango\n", state)
        self.assertIn("home enp1s0 mango\n", state)
        self.look(1075, quick=True)                                             # the gateway carries it: nothing to watch
        self.assertEqual(self.read("nm"), "")
        # nothing new: the file is not written again
        before = os.stat(os.path.join(self.t, "sys/kiwi-killswitch/network.json"))
        self.look(1080)
        after = os.stat(os.path.join(self.t, "sys/kiwi-killswitch/network.json"))
        self.assertEqual((before.st_ino, before.st_mtime_ns), (after.st_ino, after.st_mtime_ns))
        self.assertFalse(self.there("sys/kiwi-killswitch/network.json.new"))
        self.assertNotIn("nmcli connection modify", self.read("nm"))
        # a resume, a cable: a new activation. What was checked goes at once; checked again, and it does not pass now
        os.remove(os.path.join(self.t, "home-answers"))
        self.w("act.enp1s0", ACT + "8\n")
        self.look(1090)
        self.assertNotIn("verified", self.policy())
        self.assertEqual((self.read("state/exit"), self.nd()), ("", ("no", "yes")))
        # a LAN that copies the gateway's address but not its MAC address: not asked at all
        self.w("curl-check", "")
        self.w("neigh", "10.79.0.30 dev enp1s0 lladdr 02:00:00:00:00:01 REACHABLE\n")
        self.w("act.enp1s0", ACT + "9\n")
        self.look(1200)
        self.assertEqual(self.read("curl-check"), "")
        self.assertNotIn("verified", self.policy())

    def checks(self):
        return self.read("curl-check").count("--interface")

    def test_the_record_names_how_often_the_card_lost_its_link_as_it_was_before_the_check(self):
        """`link_losses` in the agent's record: the kernel's count for the card and for what lies directly under it (a
        bridge's or a bond's cards), a JSON number, read before the certificate is checked. A lost link is checked again."""
        self.apply()
        self.w("active", "kiwi-home\nkiwi-home-b\n")
        self.trusts()
        self.at_home()
        self.w("sys/net/enp1s0/carrier_down_count", "3\n")
        self.w("sys/net/enp1s0/lower_eno1/carrier_down_count", "2\n")
        self.w("sys/net/enp1s0/lower_eno2/carrier_down_count", "1\n")
        self.w("sys/net/eno3/carrier_down_count", "40\n")                       # (another card's: not counted)
        self.w("during-check", "7\n")                                           # (the count changes while the check runs)
        self.look(1000)
        self.assertEqual(self.checks(), 1)
        self.assertIn('"link_losses": 6, ', self.read("sys/kiwi-killswitch/network.json"))     # the count of before the check
        self.assertEqual(self.read("run/kiwi-client-watch/verified"), "mango|enp1s0|%s7|boot-1|%s|6\n" % (ACT, NM_RUN))
        os.remove(os.path.join(self.t, "during-check"))
        self.look(1015)                                                         # the count is another now: checked again, at once
        self.assertEqual(self.checks(), 2)
        self.assertEqual(self.policy()["verified"]["link_losses"], 10)
        self.look(1030)                                                         # as it was: nothing asked
        self.assertEqual(self.checks(), 2)
        self.w("sys/net/enp1s0/lower_eno2/carrier_down_count", "2\n")           # a card under it lost its link
        os.remove(os.path.join(self.t, "home-answers"))
        self.look(1045)
        self.assertEqual(self.checks(), 3)
        self.assertNotIn("verified", self.policy())                             # the record went before the check, which fails
        self.assertEqual((self.read("state/exit"), self.nd()), ("", ("no", "yes")))
        # a card without a count: 0, a number all the same
        import shutil
        shutil.rmtree(os.path.join(self.t, "sys", "net", "enp1s0"))
        self.w("home-answers", "")
        os.remove(os.path.join(self.t, "run", "kiwi-client-watch", "tried"))
        self.look(1200)
        self.assertEqual(self.policy()["verified"]["link_losses"], 0)

    def test_the_check_is_repeated_and_the_record_ends_with_the_first_answer_that_is_not_the_networks(self):
        """Every 20 s while the record stands. No answer at all (no connection, none in time) ends the record the second
        time in a row; an answer with a certificate that is not of the network's CA, or not for that name, ends it at once."""
        self.apply()
        self.w("active", "kiwi-home\nkiwi-home-b\n")
        self.trusts()
        self.at_home()
        self.look(1000)
        self.assertEqual((self.checks(), self.read("state/exit")), (1, "gw\n"))
        for now in (1005, 1015, 1019):                                          # within 20 s: not asked again
            self.look(now)
        self.assertEqual(self.checks(), 1)
        self.look(1020)
        self.assertEqual(self.checks(), 2)
        before = os.stat(os.path.join(self.t, "sys/kiwi-killswitch/network.json"))
        os.remove(os.path.join(self.t, "home-answers"))                         # nothing answers there (curl: no connection)
        self.look(1030)
        self.look(1040)                                                         # once: the record stays
        self.assertEqual((self.checks(), self.read("state/exit"), "verified" in self.policy()), (3, "gw\n", True))
        self.w("home-answers", "")
        self.look(1050)
        self.look(1060)                                                         # it answers again: the one time counts no more
        self.assertEqual(self.checks(), 4)
        self.w("check-says", "28\n")                                            # no answer in time
        self.look(1080)
        self.assertEqual((self.checks(), self.read("state/exit"), "verified" in self.policy()), (5, "gw\n", True))
        after = os.stat(os.path.join(self.t, "sys/kiwi-killswitch/network.json"))
        self.assertEqual((before.st_ino, before.st_mtime_ns), (after.st_ino, after.st_mtime_ns))     # (the file not written meanwhile)
        self.look(1100)                                                         # twice in a row: the record goes
        self.assertEqual(self.checks(), 6)
        self.assertNotIn("verified", self.policy())
        self.assertFalse(self.there("run/kiwi-client-watch/verified"))
        self.assertEqual((self.read("state/exit"), self.nd()), ("", ("no", "yes")))    # a master carries the Internet again
        self.assertIn("the check of the gateway mango on enp1s0 got no answer twice in a row", self.read("logged"))
        os.remove(os.path.join(self.t, "check-says"))
        self.look(1105)                                                         # asked again a minute later, as a first check is
        self.assertEqual((self.checks(), "verified" in self.policy()), (6, False))
        os.remove(os.path.join(self.t, "run", "kiwi-client-watch", "tried"))
        self.look(1180)
        self.assertEqual((self.checks(), self.read("state/exit")), (7, "gw\n"))
        # an answer, and not the network's: curl's 60 (the certificate), 51 (its name), 35 (no TLS), each at the first
        for n, code in enumerate((60, 51, 35)):
            self.w("check-says", "%d\n" % code)
            self.look(1200 + 100 * n)
            self.assertEqual((self.checks(), "verified" in self.policy(), self.read("state/exit")), (8 + 2 * n, False, ""), code)
            self.assertEqual(self.read("logged").count("the check of the gateway mango on enp1s0 was answered without the network's certificate"), n + 1)
            os.remove(os.path.join(self.t, "check-says"))
            os.remove(os.path.join(self.t, "run", "kiwi-client-watch", "tried"))
            self.look(1250 + 100 * n)                                           # the real one again: checked anew
            self.assertEqual((self.checks(), self.read("state/exit")), (9 + 2 * n, "gw\n"), code)
        # the clock set back: asked at once, not after the time it was set back by
        self.look(900)
        self.assertEqual(self.checks(), 14)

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

    def test_the_gateway_carries_the_internet_only_once_the_kill_switch_trusts_it(self):
        """The master keeps the default route until the kill switch's status says `trusted`: no moment without either, and
        no lock-out when the kill switch does not take the agent's record (22 Dec 2026)."""
        self.apply()
        self.w("active", "kiwi-home\nkiwi-home-b\n")
        self.w("ks-status", FULL)                                               # it reads no record (yet)
        self.at_home()
        self.look(1000)
        self.assertEqual(self.policy()["verified"]["gateway"], "mango")         # the agent checked, and said so
        self.assertEqual((self.read("state/exit"), self.nd()), ("", ("no", "yes")))
        self.assertIn("home enp1s0 mango\n", self.read("run/kiwi-client/connect"))
        self.w("ks-status", FULL.replace("not checked", "trusted"))
        self.look(1015)
        self.assertEqual((self.read("state/exit"), self.nd()), ("gw\n", ("yes", "yes")))
        self.w("ks-status", FULL.replace("not checked", "mango does not answer on enp1s0"))
        self.look(1030)
        self.assertEqual((self.read("state/exit"), self.nd()), ("", ("no", "yes")))

    def test_the_watch_waits_for_the_kill_switchs_word_on_a_record_of_this_very_look(self):
        """What the watch keeps of the kill switch's status is of before the record: `trusted` there is another LAN's."""
        self.apply()
        self.w("active", "kiwi-home\nkiwi-home-b\n")
        self.w("ks-status", FULL.replace("not checked", "trusted"))             # (it says so whatever the file says)
        self.at_home()
        self.monitor()
        self.watching(4, until=lambda: "verified" in self.policy() and self.there("run/kiwi-client/connect"))
        self.assertEqual(self.policy()["verified"]["gateway"], "mango")
        self.assertEqual((self.read("state/exit"), self.nd()), ("", ("no", "yes")))    # no signal came: the master keeps it
        self.w("act.enp1s0", ACT + "8\n")                                      # the next LAN: checked, and now it signals
        self.watching(4, lambda: self.w("ks-signal", ""), until=lambda: "exit gateway mango\n" in self.read("run/kiwi-client/connect"))
        self.assertEqual((self.read("state/exit"), self.nd()), ("gw\n", ("yes", "yes")))

    def test_two_sites_with_the_same_router_address_are_told_apart_by_the_mac_address(self):
        """192.168.1.1 at both: the first line with the address was taken for both, and the second site never matched
        (the kill switch's session, 22 Dec 2026)."""
        self.apply()
        self.w("state/gateways", "10.79.0.30 52:54:00:00:00:99 10.79.0.5:443 quince\n"
                                 "10.79.0.30 52:54:00:04:d7:23,52:54:00:04:d7:24 10.79.0.5:443 mango\n")
        self.w("active", "kiwi-home\nkiwi-home-b\n")
        self.trusts()
        self.at_home()                                                          # (the router there has mango's MAC address)
        self.look(1000)
        self.assertEqual(self.read("run/kiwi-client-watch/verified").split("|")[0], "mango")

    def test_the_gateways_own_page_is_asked_with_its_own_name(self):
        """Backlog 217: the second place to check, where the control node is not on the gateway's LAN."""
        f = network_folder()
        f.hosts["damson"].cfg["network"] = {"dhcp": True}
        self.give(clientagent.profile(f, "desk", gateways=[MANGO_PAGE]))
        self.apply()
        self.w("active", "kiwi-home\nkiwi-home-b\n")
        self.trusts()
        self.at_home()
        self.w("curl-check", "")
        self.look(1000)
        check = self.read("curl-check")
        for part in ("https://mango.home:443/", "--interface enp1s0", "--resolve mango.home:443:10.79.0.30", "--cacert"):
            self.assertIn(part, check)
        self.assertNotIn("control.home", check)
        self.assertEqual((self.policy()["verified"]["gateway"], self.read("state/exit")), ("mango", "gw\n"))
        self.assertEqual(self.policy()["gateways"][0]["check"], ["10.79.0.30:443"])
        # a name that is none is never asked for
        self.w("state/gateways", "10.79.0.30 52:54:00:04:d7:23 10.79.0.30:443=bad;name mango\n")
        self.w("act.enp1s0", ACT + "8\n")
        self.w("curl-check", "")
        self.look(1100)
        self.assertEqual((self.read("curl-check"), "verified" in self.policy()), ("", False))

    def test_a_check_never_outlives_its_boot_nor_networkmanagers_run(self):
        """NetworkManager numbers its activations from 1 again after a start: a record of before could name another LAN's
        (review of 18 Dec 2026). It is in RAM with the boot and NetworkManager's run; the minute's report, the watch's start
        and its stop take it out of the kill switch's file."""
        self.apply()
        self.w("active", "kiwi-home\nkiwi-home-b\n")
        self.w("ks-status", FULL)
        self.at_home()
        self.look(1000)
        self.assertIn("verified", self.policy())
        self.w("boot_id", "boot-2\n")                                           # the record of another boot: not taken
        self.apply()
        self.assertNotIn("verified", self.policy())
        self.w("boot_id", "boot-1\n")
        self.apply()
        self.assertIn("verified", self.policy())
        self.w("nm-run", "0" * 32 + "\n")                                       # NetworkManager started again
        self.apply()
        self.assertNotIn("verified", self.policy())
        self.look(1010)                                                         # checked again in its new run
        self.assertEqual(self.policy()["verified"]["nm_invocation"], "0" * 32)
        self.w("nm-run", "\n")                                                  # its run unknown: nothing the kill switch takes
        self.look(1020)
        self.assertNotIn("verified", self.policy())
        self.w("nm-run", NM_RUN + "\n")
        self.look(1030)
        self.assertIn("verified", self.policy())
        self.run_agent("forget")                                                # the watch stops (ExecStopPost) or starts
        self.assertNotIn("verified", self.policy())
        self.assertFalse(self.there("run/kiwi-client-watch/verified"))
        self.assertIn("ExecStopPost=/usr/local/sbin/kiwi-client-agent forget\n", clientagent.WATCH)

    def test_a_record_of_a_gateway_the_network_no_longer_lists_is_left_out(self):
        """The kill switch refuses a whole file whose `verified` names no gateway of it."""
        self.apply()
        self.w("run/kiwi-client-watch/verified", "mango|enp1s0|%s7|boot-1|%s|0\n" % (ACT, NM_RUN))
        self.apply()
        self.assertEqual(self.policy()["verified"]["gateway"], "mango")
        self.w("state/gateways", "10.79.0.31 52:54:00:04:d7:23 - quince\n")      # a new profile: mango is gone
        self.apply()
        self.assertNotIn("verified", self.policy())

    def test_the_first_minute_after_a_start_no_gateway_stands_in(self):
        """A power cut on the network's own LAN: the file on disk still names the LAN as checked, and the masters' connections
        come up without the default route. The record is of another boot: out of the file with the first report, a master
        carries the Internet again with the first look, and the gateway only after a new check."""
        self.apply()
        self.w("active", "kiwi-home\nkiwi-home-b\n")
        self.trusts()
        self.at_home()
        self.look(1000)
        self.assertEqual((self.read("state/exit"), self.nd(), "verified" in self.policy()), ("gw\n", ("yes", "yes"), True))
        import shutil
        shutil.rmtree(os.path.join(self.t, "run", "kiwi-client-watch"))         # (RAM)
        self.w("boot_id", "boot-2\n")
        self.w("nm-run", "1" * 32 + "\n")                                      # NetworkManager counts from 1 again: the same activation
        os.remove(os.path.join(self.t, "home-answers"))                         # (a LAN that copies the gateway)
        self.apply()                                                            # the minute's report
        self.assertNotIn("verified", self.policy())
        self.look(1060)
        self.assertNotIn("verified", self.policy())
        self.assertEqual((self.read("state/exit"), self.nd()), ("", ("no", "yes")))
        self.w("home-answers", "")                                              # the real one: checked anew, then trusted
        os.remove(os.path.join(self.t, "run", "kiwi-client-watch", "tried"))
        self.look(1130)
        self.assertEqual(self.policy()["verified"]["nm_invocation"], "1" * 32)
        self.assertEqual(self.read("state/exit"), "gw\n")

    def test_without_a_kill_switch_the_computer_is_as_it_was_added(self):
        """The same file (a kill switch installed later reads it at once, and trusts no gateway before a check); the masters'
        connections are the agent's all the same: everything through the VPN, or the network only."""
        os.remove(os.path.join(self.t, "bin", "kiwi-killswitchd"))
        self.apply()
        self.assertEqual(self.policy()["version"], 2)
        self.assertIn("kiwi-killswitch is not installed", self.read("logged"))
        self.assertEqual((self.read("state/exit"), self.nd()), ("", ("no", "yes")))    # added with --full
        self.assertEqual(self.read("ks-asked"), "")
        self.w("active", "kiwi-home\nkiwi-home-b\n")
        self.at_home()
        self.w("curl-check", "")
        self.look(1000)
        # the LAN is checked for the nodes at this site (test_home_lan.py); the gateway stands in for nothing
        self.assertEqual((self.read("curl-check").count("\n"), "verified" in self.policy(), self.read("state/exit"), self.nd()),
                         (1, False, "", ("no", "yes")))
        self.w("silent", "10.10.0.1\n")                                         # and the exit moves as with one
        for now in (1002, 1004, 1006):
            self.look(now, quick=True)
        self.assertEqual((self.read("state/exit"), self.nd()), ("b\n", ("yes", "no")))
        self.assertEqual(self.v6(), (self.V6_OFF, self.V6_BLOCKS))               # (its IPv6 part moves with the Internet)
        # added without --full: only the network, from the first moment
        split = network_folder()
        for f in ("desk.conf", "desk@crumble-b.conf"):
            p = os.path.join(split.dir, "secrets", "devices", f)
            with open(p) as fh:
                text = fh.read()
            with open(p, "w") as fh:
                fh.write(text.replace("0.0.0.0/0, ::/0", "10.10.0.0/16, 10.11.0.0/16"))
        for f in ("state/vpn.sum", "state/vpn-b.sum", "state/exit", "nd.kiwi-home", "nd.kiwi-home-b"):
            os.remove(os.path.join(self.t, f)) if self.there(f) else None
        self.w("nm", "")
        self.give(clientagent.profile(split, "desk", gateways=[MANGO]))
        self.apply()
        self.assertEqual((self.read("state/exit"), self.nd()), ("none\n", ("yes", "yes")))
        self.assertNotIn("ipv4.never-default no", self.read("nm"))              # (not even for a moment)
        self.assertEqual(self.v6(), (self.V6_OFF, self.V6_OFF))                 # the network only: its IPv6 is its own
        self.assertNotIn("unreachable", self.read("nm"))

    def test_without_a_kill_switch_no_ipv6_leaves_beside_a_vpn_that_takes_everything(self):
        """The network's VPN carries IPv4 only, and a LAN card keeps its own IPv6: a computer added with everything through
        the VPN, without kiwi-killswitch, sent IPv6 beside the tunnel wherever the LAN has IPv6 (measured in network
        namespaces, tests/netns/ipv6.sh of the IPv6 design, 22 Dec 2026), or into the tunnel, where it is dropped and a
        program waits 3 s (NetworkManager with a config whose AllowedIPs name ::/0). The connection that carries the
        Internet has an unreachable route for all of IPv6 in its own profile: NetworkManager sets it with the connection
        and takes it away with it. With the kill switch here nothing changes: it blocks IPv6 itself."""
        self.apply()                                                            # with the kill switch: as ever
        self.assertEqual(self.v6(), (self.V6_OFF, self.V6_OFF))
        self.assertNotIn("unreachable", self.read("nm"))
        os.remove(os.path.join(self.t, "bin", "kiwi-killswitchd"))              # it is taken off the computer
        self.w("active", "kiwi-home\nkiwi-home-b\n")
        self.look(1000)
        self.assertEqual((self.nd(), self.v6()), (("no", "yes"), (self.V6_BLOCKS, self.V6_OFF)))
        nm = self.read("nm")
        self.assertIn("connection modify kiwi-home ipv4.never-default no ipv6.method link-local ipv6.never-default yes "
                      "ipv6.routes ::/1 type=unreachable, 8000::/1 type=unreachable", nm)
        self.assertIn("-w 15 connection up kiwi-home\n", nm)                    # up again: the route counts from then on
        self.assertNotIn("connection modify kiwi-home-b", nm)                   # (the one that does not carry it: as it was)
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
                      "ipv6.method link-local ipv6.never-default yes ipv6.routes ::/1 type=unreachable, 8000::/1 type=unreachable "
                      "wireguard.fwmark 51820 wireguard.listen-port 0 connection.autoconnect yes", nm)
        self.assertLess(nm.index("ipv6.routes ::/1 type=unreachable"), nm.index("connection up kiwi-home"))
        self.assertEqual(self.v6(), (self.V6_BLOCKS, self.V6_OFF))

    def test_a_networkmanager_that_knows_no_unreachable_route_keeps_everything_else(self):
        """Before 1.36: the connection's other settings are set all the same, it is said once, and not tried with every look."""
        os.remove(os.path.join(self.t, "bin", "kiwi-killswitchd"))
        self.w("old-nm", "")
        self.apply()
        self.assertEqual((self.nd(), self.v6()), (("no", "yes"), (self.V6_OFF, self.V6_OFF)))
        self.assertIn("connection modify kiwi-home ipv4.never-default no ipv4.dns-search ~.,~home ipv4.dns-priority -50 "
                      "ipv6.method disabled ipv6.never-default no ipv6.routes  wireguard.fwmark 51820", self.read("nm"))
        said = "NetworkManager does not take an unreachable IPv6 route for its VPN connection kiwi-home (Error: failed to modify"
        self.assertEqual(self.read("logged").count(said), 1)
        self.w("active", "kiwi-home\nkiwi-home-b\n")
        self.look(1000)
        self.look(1015)
        self.assertNotIn("unreachable", self.read("nm"))
        self.assertEqual(self.read("logged").count(said), 1)
        os.remove(os.path.join(self.t, "old-nm"))                               # NetworkManager updated: with the next profile
        self.apply(fresh=True)
        self.assertEqual(self.v6(), (self.V6_BLOCKS, self.V6_OFF))

    def test_a_master_that_goes_is_down_before_the_file_stops_naming_it(self):
        """kiwi-killswitch's docs/network-masters.md. The file is written over, never taken away: the kill switch forgets its
        person's mode with the file."""
        self.apply()
        self.give(clientagent.profile(network_folder(two=False), "desk", gateways=[MANGO]))
        self.w("nm", "")
        self.w("state/exit", "b\n")
        self.w("state/prefer", "b\n")
        self.apply()
        self.assertEqual(self.policy(), ONE)
        logged = self.read("logged")
        self.assertLess(logged.index("its VPN connection kiwi-home-b is gone"), logged.rindex("the kill switch's network policy is in place"))
        self.assertNotIn("the kill switch's network policy is gone", logged)
        self.assertEqual((self.read("state/exit"), self.read("state/prefer"), self.read("state/masters")), ("", "", "a crumble 10.10.0.1 home 10.10.0.1\n"))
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
        f = network_folder()
        f.exit_order = lambda address: list(reversed(f.masters()))
        self.give(clientagent.profile(f, "desk", gateways=[MANGO]))
        self.assertEqual(lines_of(self.body, "master"), ["a crumble-b 10.11.0.2 home 10.11.0.2", "b crumble 10.10.0.1 home 10.10.0.1"])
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
        self.w("state/exit", "gw\n")
        self.w("run/kiwi-client-watch/verified", "mango|enp1s0|%s7|boot-1|%s|0\n" % (ACT, NM_RUN))
        self.w("state/vpn-b.sum", "x\n")
        r = subprocess.run(["bash", "-c", facts], env=dict(self.env(), d=self.t + "/agent"), capture_output=True, text=True, timeout=30)
        got = clientagent.parse(r.stdout)
        self.assertEqual((got.get("exit_gateway"), got.get("auto_connect"), got.get("exit")), ("mango", "on", None))

    def test_the_watch_looks_when_networkmanager_says_something_changed(self):
        self.apply()
        self.w("active", "kiwi-home\nkiwi-home-b\n")
        self.w("ks-status", FULL)
        self.w("run/kiwi-client-watch/verified", "mango|enp1s0|%s7|boot-1|%s|0\n" % (ACT, NM_RUN))
        nm = self.read("bin/nmcli").replace('[ "$1" = -w ] && shift 2\n',
                                             '[ "$1" = -w ] && shift 2\n[ "$1" = monitor ] && { echo "enp1s0: connected"; exec /bin/sleep 30; }\n')
        self.w("bin/nmcli", nm, 0o755)
        self.w("nm", "")
        r = subprocess.run(["timeout", "5", os.path.join(self.t, "bin", "kiwi-client-agent"), "watch"], env=self.env(),
                           capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 124, r.stderr)                           # still watching when it was stopped
        self.assertEqual(r.stderr, "")
        self.assertFalse(self.there("run/kiwi-client-watch/verified"))         # what was checked before it ran: gone first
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
                    self.give(clientagent.profile(network_folder(clients={"desk": dict(block, auto_connect=network)}), "desk", gateways=[MANGO]))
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
            self.give(clientagent.profile(network_folder(clients={"desk": {"kind": "managed", "tunnel_choice": choice}}), "desk", gateways=[MANGO]))
            self.apply()
            self.assertEqual(self.read("state/auto"), word)

    def test_auto_connect_off_moves_nothing_and_the_watch_still_follows_the_mode(self):
        """Decided 22 Dec 2026: the watch always runs, for the kill switch's signals; Auto-connect only decides whether the
        VPN is moved, to the other master or to the network's gateway. (Off was "no watch": a new mode was followed with
        the next minute's report.)"""
        self.apply()
        v2 = self.policy()
        self.give(clientagent.profile(network_folder(clients={"desk": {"auto_connect": False}}), "desk", gateways=[MANGO]))
        self.w("systemctl", "")
        self.apply()
        self.assertNotIn("disable -q --now kiwi-client-watch.service", self.read("systemctl"))
        self.assertTrue(self.there("enabled.kiwi-client-watch.service"))        # its watch runs on
        self.assertEqual(self.read("logged").count("Auto-connect is off: its VPN stays with its first master, on every LAN"), 1)
        self.assertEqual((self.policy(), self.read("state/auto")), (v2, "off\n"))
        self.w("active", "kiwi-home\nkiwi-home-b\n")
        self.trusts()
        self.at_home()                                                          # on the gateway's LAN: not checked, not taken
        self.w("curl-check", "")
        self.w("silent", "10.10.0.1\n")                                         # and its first master silent: not left
        for now in (1000, 1002, 1004, 1006, 1015):
            self.look(now, quick=now in (1002, 1004, 1006))
        self.assertEqual((self.read("curl-check"), "verified" in self.policy()), ("", False))
        self.assertEqual((self.read("state/exit"), self.nd(), self.policy()["prefer"]), ("", ("no", "yes"), "crumble"))
        self.assertIn("auto off\nmode full\nexit master crumble\n", self.read("run/kiwi-client/connect"))
        os.remove(os.path.join(self.t, "ks-status.sh"))
        self.w("ks-status", FULL.replace("= full", "= network"))                # its person picks another mode: followed
        self.look(1030)
        self.assertEqual((self.read("state/exit"), self.nd()), ("none\n", ("yes", "yes")))
        self.w("ks-status", FULL.replace("= full", "= off"))
        self.look(1045)
        self.assertEqual(self.read("active"), "")
        # on again: it moves again
        self.give(clientagent.profile(network_folder(), "desk", gateways=[MANGO]))
        self.apply()
        self.assertEqual(self.read("state/auto"), "on\n")
        self.assertIn("Auto-connect is on: its VPN follows where it is", self.read("logged"))
        self.trusts()
        self.w("active", "kiwi-home\nkiwi-home-b\n")
        self.look(1100)
        self.assertEqual((self.policy()["verified"]["gateway"], self.read("state/exit")), ("mango", "gw\n"))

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
            self.give(clientagent.profile(network_folder(clients={"desk": dict(block, kind="managed")}), "desk", gateways=[MANGO]))
            self.apply(fresh=True)
            self.look(1000 + 15 * n)
            p = self.policy()
            self.assertEqual((p["modes"], p["default"], p.get("choice"), p["locked"]), file + (True,), n)
            self.assertEqual([g["name"] for g in p["gateways"]], ["mango"])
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
        self.trusts()
        self.at_home()
        self.look(1000)
        self.assertIn("verified", self.policy())
        path = os.path.join(self.t, "sys/kiwi-killswitch/network.json")
        before = self.read("sys/kiwi-killswitch/network.json")
        self.w("ks-status", FULL.replace("= full", "= off") + "network_aside = True\n")
        os.remove(os.path.join(self.t, "ks-status.sh"))
        self.look(1015)
        self.assertIn("the kill switch is set aside on this computer (kiwi-killswitch panic)", self.read("logged"))
        self.assertEqual(self.read("active"), "")                               # off: its connections down
        self.w("act.enp1s0", ACT + "8\n")                                       # what would take the record out of the file
        self.run_agent("forget")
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
        f = network_folder(clients={"desk": {"kind": "managed", "tunnel": "split"}})
        self.give(clientagent.profile(f, "desk", gateways=[MANGO]))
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

    def looks_again(self, what, change, until=lambda: True, **env):
        """After `change`, which no event tells of, a whole look comes with the next round (`until`: what it puts right)."""
        def then():
            self.quiet()
            self.w("started", "")
            change()
            self.wait_for(lambda: self.started().count("nmcli") >= 2 and until())
            self.assertGreaterEqual(self.started().count("nmcli"), 2, what)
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
        if type(self) is not TestTheQuietWatch:
            return

        def then():
            import time
            self.quiet()
            self.w("silent", "10.10.0.1\n10.11.0.2\n")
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

    def test_what_no_event_tells_of_is_noticed_with_the_next_round(self):
        def mine():
            self.w("sys/kiwi-killswitch/network.json", "{}\n")
        policy = os.path.join(self.t, "sys/kiwi-killswitch/network.json")
        self.looks_again("the kill switch's file", mine, lambda: '"version": 2' in self.read("sys/kiwi-killswitch/network.json"))
        self.looks_again("its mode", lambda: os.chmod(policy, 0o666), lambda: os.stat(policy).st_mode & 0o777 == 0o644)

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

    def test_an_event_source_that_dies_leaves_it_awake(self):
        """The bus alone, then NetworkManager's monitor: whole looks with every round until they are followed again."""
        self.w("bin/busctl", "#!/bin/bash\necho busctl >> %s/bus-starts\nwhile [ ! -e %s/bus-gone ]; do /bin/sleep 0.2; done\n" % (self.t, self.t), 0o755)
        import time

        def then():
            for gone in ("bus-gone", "nm-gone"):
                self.quiet()
                before = self.read("bus-starts").count("busctl")
                self.w("started", "")
                self.w(gone, "")
                time.sleep(6)
                self.assertGreaterEqual(self.started().count("nmcli"), 6, gone)     # no rest without it
                os.remove(os.path.join(self.t, gone))
                self.wait_for(lambda: self.read("bus-starts").count("busctl") > before)
                self.assertGreater(self.read("bus-starts").count("busctl"), before, gone)
            self.quiet()                                                    # followed again: at rest again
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


class TestTheQuietWatchAtTheGateway(TestTheQuietWatch):
    """The same on a LAN that was checked: the check every 20 s is one curl, and it ends the record as before."""

    def setUp(self):
        super().setUp()
        self.trusts()
        self.at_home()
        self.w("now", "1000\n")

    def at_rest(self):
        """The gateway carries the Internet (the kill switch signalled that it trusts it), and the watch rests."""
        self.wait_for(lambda: "verified" in self.policy())
        self.w("ks-signal", "")
        self.wait_for(lambda: self.read("state/exit") == "gw\n")
        self.assertEqual(self.read("state/exit"), "gw\n")
        self.w("run/kiwi-client-watch/near.said", self.read("run/kiwi-client-watch/verified"))      # (its report told of this LAN)
        self.quiet()

    def test_while_nothing_changes_it_starts_the_echo_and_one_stat_a_round(self):
        import time

        def then():
            self.at_rest()
            self.w("started", "")
            time.sleep(5)
            self.assertEqual(set(self.started()), {"ping", "stat", "date"})     # (date: the tests' clock)
            self.w("started", "")
            self.w("now", "1030\n")
            time.sleep(4)
            self.assertEqual(set(self.started()), {"ping", "stat", "date", "curl"})
            self.assertEqual(self.started().count("curl"), 1)
        self.watching(2, then, **self.FAST)

    def test_the_gateway_goes_when_its_check_fails_twice_or_is_answered_otherwise(self):
        def then():
            self.at_rest()
            os.remove(os.path.join(self.t, "home-answers"))
            self.w("now", "1030\n")
            self.wait_for(lambda: self.there("run/kiwi-client-watch/failed"))
            self.assertIn("verified", self.policy())                        # once is not enough
            self.w("now", "1060\n")
            self.wait_for(lambda: "verified" not in self.policy())
            self.assertNotIn("verified", self.policy())
            self.wait_for(lambda: self.read("state/exit") == "")
        self.watching(2, then, **self.FAST)
        self.assertEqual(self.nd()[0], "no")                                # the master carries the Internet again

    def test_another_certificate_ends_it_at_once(self):
        def then():
            self.at_rest()
            self.w("check-says", "60")
            self.w("now", "1030\n")
            self.wait_for(lambda: "verified" not in self.policy())
            self.assertNotIn("verified", self.policy())
        self.watching(2, then, **self.FAST)

    def test_another_lan_ends_it_with_the_next_round(self):
        def then():
            self.at_rest()
            self.w("neigh", "10.79.0.30 dev enp1s0 lladdr 52:54:00:00:00:01 REACHABLE\n")
            self.lan("10.79.0.30", "52:54:00:00:00:01")
            self.wait_for(lambda: "verified" not in self.policy())
            self.assertNotIn("verified", self.policy())
        self.watching(2, then, **self.FAST)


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
        self.w("ks-status", FULL.replace("0.4.5", clientagent.KS_MANAGED))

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
        self.assertIn("kiwi-killswitch 0.5.0 is on this computer, from its signed release", logged)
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
        """Its newest release is older than this agent needs on a managed desktop (clientagent.KS_MANAGED), where a person's own
        desktop takes it (KS_NEEDS)."""
        self.w("bin/kiwi-killswitchd", "#!/bin/bash\nexit 0\n", 0o755)
        self.w("ks-status", FULL.replace("0.4.5", "0.4.6"))
        os.remove(os.path.join(self.t, "state", "kind"))
        self.look(1000)
        self.assertFalse(self.there("state/ks.old"))                            # a person's own: new enough
        self.w("state/kind", "managed\n")
        self.look(1015)
        self.assertTrue(self.there("state/ks.old"))
        self.assertIn("it needs 0.5.0 or later", self.read("logged"))
        r = self.install()
        self.assertEqual(r.returncode, 1)
        self.assertEqual(self.read("kiwi-ran"), "kiwi install --system --signed-only kiwi-killswitch\n")
        self.assertEqual(self.said(), "old: its newest release, 0.4.6, is older than %s" % clientagent.KS_MANAGED)
        words = clientagent.killswitch_words({"facts": {"killswitch": self.said()}, "kind": "managed"})
        self.assertEqual((words[0], words[1]), ("Kill switch too old: its newest release, 0.4.6, is older than 0.5.0", "warn"))
        self.assertIn("needs kiwi-killswitch 0.5.0 or later", words[2])
        self.assertLessEqual(len(words[2]), 140)
        self.assertIn("KS_MANAGED=%s " % clientagent.KS_MANAGED, clientagent.SCRIPT)
        self.w("ks-status", FULL.replace("0.4.5", "0.5.0"))                     # the next release is out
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
                      "ipv6.method disabled ipv6.never-default no ipv6.routes  wireguard.fwmark 51820 wireguard.listen-port 0 connection.autoconnect yes", self.read("nm"))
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

    def test_the_gateway_stands_in_only_on_a_lan_the_agent_checked(self):
        """Version 1 took a gateway by its address and MAC address, which any LAN can copy (K1/K3)."""
        self.apply()
        self.w("active", "kiwi-home\n")
        self.trusts()
        self.at_home()
        os.remove(os.path.join(self.t, "home-answers"))                         # the address and the MAC address alone
        self.look(1000)
        self.assertNotIn("verified", self.policy())
        self.assertEqual((self.read("state/exit"), self.nd()[0]), ("", "no"))     # the VPN is used on that LAN too
        self.w("home-answers", "")
        os.remove(os.path.join(self.t, "run", "kiwi-client-watch", "tried"))
        self.look(1070)
        self.assertEqual(self.policy()["verified"], {"gateway": "mango", "device": "enp1s0", "activation": ACT + "7",
                                                     "nm_invocation": NM_RUN, "link_losses": 0})
        self.assertEqual((self.read("state/exit"), self.nd()[0]), ("gw\n", "yes"))
        self.assertIn("exit gateway mango\n", self.read("run/kiwi-client/connect"))

    def test_a_network_without_a_gateway_that_can_be_checked(self):
        f = network_folder(two=False)
        f.hosts["damson"].cfg["network"] = {"dhcp": True}                        # no control node there, no page of its own
        self.give(clientagent.profile(f, "desk", gateways=[MANGO]))
        self.apply()
        self.assertNotIn("check", self.policy()["gateways"][0])
        self.w("active", "kiwi-home\n")
        self.trusts()
        self.at_home()
        self.w("curl-check", "")
        self.look(1000)
        self.assertEqual((self.read("curl-check"), "verified" in self.policy(), self.nd()[0]), ("", False, "no"))

    def test_the_watch_looks_without_a_second_master(self):
        self.apply()
        self.w("active", "kiwi-home\n")
        self.watching(4, lambda: (self.w("ks-status", FULL.replace("= full", "= network")), self.w("ks-signal", "")),
                      until=lambda: "mode network\n" in self.read("run/kiwi-client/connect"))
        self.assertEqual((self.read("state/exit"), self.nd()[0]), ("none\n", "yes"))
        self.assertNotIn("kiwi-home-b", self.read("nm"))


if __name__ == "__main__":
    unittest.main()
